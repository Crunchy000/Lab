//! Verified dynamic load balancing: a chunked work queue.
//!
//! `n` independent items, `W` worker threads. A single shared `AtomicU64`
//! (`next`) hands out the next chunk `[next, next + chunk)` by compare-and-swap,
//! so a worker that finishes early just claims more. With uneven item costs
//! this keeps every core busy, unlike fixed lanes.
//!
//! Output slots are `PCell<u64>`s whose ghost permissions live in a VerusSync
//! state machine (`WorkQ`). Claiming a chunk hands the worker exactly the
//! permissions for that chunk, so:
//!
//! * two workers can never write the same slot (no data race, no double work),
//! * a worker can only give a slot back once it holds `expected[i]`,
//! * at the end, once every worker has returned its (idle) token and `next == n`,
//!   `finish` hands the caller every permission, each holding the correct
//!   result: **every item was processed exactly once, correctly**.

#![allow(unused_imports)]

use std::sync::Arc;
use vstd::atomic_ghost::*;
use vstd::cell::pcell_maybe_uninit::{PCell, PointsTo};
use vstd::cell::CellId;
use vstd::prelude::*;
use vstd::thread::{spawn, JoinHandle};

verus! {

use verus_state_machines_macros::tokenized_state_machine;
use vstd::tokens::MapToken;

broadcast use vstd::set_lib::range_set_properties;

// This demo targets 64-bit hosts.
global size_of usize == 8;

/// A worker's current claim: it still owes results for `[cur, hi)`.
pub ghost struct Claim {
    pub cur: nat,
    pub hi: nat,
}

tokenized_state_machine!{WorkQ {
    fields {
        #[sharding(constant)]
        pub cells: Seq<CellId>,

        /// The required result for each item.
        #[sharding(constant)]
        pub expected: Seq<u64>,

        #[sharding(constant)]
        pub nworkers: nat,

        /// Output-slot permissions not held by any worker.
        #[sharding(storage_map)]
        pub storage: Map<nat, PointsTo<u64>>,

        /// Mirrors the shared atomic: items `[0, next)` have been handed out.
        #[sharding(variable)]
        pub next: nat,

        /// One token per worker.
        #[sharding(map)]
        pub workers: Map<nat, Claim>,

        /// Held by the coordinator until `finish`.
        #[sharding(variable)]
        pub live: bool,
    }

    pub open spec fn n(&self) -> nat {
        self.cells.len()
    }

    pub open spec fn owns(&self, w: nat, i: nat) -> bool {
        self.workers.dom().contains(w) && self.workers[w].cur <= i && i < self.workers[w].hi
    }

    pub open spec fn in_flight(&self, i: nat) -> bool {
        exists|w: nat| #[trigger] self.owns(w, i)
    }

    pub open spec fn valid_slot(&self, i: nat) -> bool {
        if i >= self.next {
            // not handed out yet: empty slot, parked here
            &&& self.storage.dom().contains(i)
            &&& self.storage[i].id() == self.cells[i as int]
            &&& self.storage[i].is_uninit()
        } else if self.in_flight(i) {
            // a worker holds the permission
            !self.storage.dom().contains(i)
        } else {
            // done: holds the right answer
            &&& self.storage.dom().contains(i)
            &&& self.storage[i].id() == self.cells[i as int]
            &&& self.storage[i].is_init()
            &&& self.storage[i].value() == self.expected[i as int]
        }
    }

    #[invariant]
    pub fn basics(&self) -> bool {
        &&& self.expected.len() == self.cells.len()
        &&& self.next <= self.n()
        &&& forall|w: nat| #[trigger] self.workers.dom().contains(w) ==>
                w < self.nworkers
                && self.workers[w].cur <= self.workers[w].hi
                && self.workers[w].hi <= self.next
    }

    /// No item is owned by two workers.
    #[invariant]
    pub fn disjoint(&self) -> bool {
        forall|w1: nat, w2: nat, i: nat| #[trigger] self.owns(w1, i) && #[trigger] self.owns(w2, i) ==> w1 == w2
    }

    #[invariant]
    pub fn slots(&self) -> bool {
        self.live ==> forall|i: nat| i < self.n() ==> #[trigger] self.valid_slot(i)
    }

    #[invariant]
    pub fn all_workers_present_while_live(&self) -> bool {
        self.live || self.workers.dom().is_empty()
    }

    init!{
        initialize(cells: Seq<CellId>, expected: Seq<u64>, nworkers: nat, storage: Map<nat, PointsTo<u64>>) {
            require(expected.len() == cells.len());
            require(forall|i: nat| i < cells.len() ==>
                #[trigger] storage.dom().contains(i)
                && storage[i].id() == cells[i as int]
                && storage[i].is_uninit());
            init cells = cells;
            init expected = expected;
            init nworkers = nworkers;
            init storage = storage;
            init next = 0;
            init workers = Map::new(Set::range(0nat, nworkers), |w: nat| Claim { cur: 0, hi: 0 });
            init live = true;
        }
    }

    /// Worker `w` (idle) claims `[next, new_next)`; performed inside the CAS.
    transition!{
        claim(w: nat, new_next: nat) {
            remove workers -= [w => let c];
            require(c.cur == c.hi);
            require(pre.next < new_next && new_next <= pre.cells.len());
            add workers += [w => Claim { cur: pre.next, hi: new_next }];
            update next = new_next;
            birds_eye let m = pre.storage.restrict(Set::range(pre.next, new_next));
            withdraw storage -= (m) by {
                assert forall|i: nat| #[trigger] m.dom().contains(i) implies pre.storage.dom().contains(i) by {
                    assert(pre.valid_slot(i));
                }
            };
            assert(forall|i: nat| pre.next <= i && i < new_next ==>
                #[trigger] m.dom().contains(i)
                && m[i].id() == pre.cells[i as int]
                && m[i].is_uninit()) by {
                assert forall|i: nat| pre.next <= i && i < new_next implies
                    #[trigger] m.dom().contains(i)
                    && m[i].id() == pre.cells[i as int]
                    && m[i].is_uninit() by {
                    assert(pre.valid_slot(i));
                }
            };
        }
    }

    /// Worker `w` hands back slot `cur`, which now holds the right answer.
    transition!{
        complete(w: nat, perm: PointsTo<u64>) {
            remove workers -= [w => let c];
            require(c.cur < c.hi);
            require(perm.id() == pre.cells[c.cur as int]);
            require(perm.is_init() && perm.value() == pre.expected[c.cur as int]);
            add workers += [w => Claim { cur: c.cur + 1, hi: c.hi }];
            deposit storage += [c.cur => perm] by {
                assert(pre.owns(w, c.cur));
                assert(pre.valid_slot(c.cur));
            };
        }
    }

    /// All workers are back and idle and every item was handed out:
    /// take all result permissions.
    transition!{
        finish(m: Map<nat, Claim>) {
            require(pre.live);
            require(m.dom() =~= Set::range(0nat, pre.nworkers));
            require(forall|w: nat| #[trigger] m.dom().contains(w) ==> m[w].cur == m[w].hi);
            remove workers -= (m);
            require(pre.next == pre.cells.len());
            update live = false;
            birds_eye let all = pre.storage;
            withdraw storage -= (all) by { };
            assert(forall|i: nat| i < pre.cells.len() ==>
                #[trigger] all.dom().contains(i)
                && all[i].id() == pre.cells[i as int]
                && all[i].is_init()
                && all[i].value() == pre.expected[i as int]) by {
                assert forall|i: nat| i < pre.cells.len() implies
                    #[trigger] all.dom().contains(i)
                    && all[i].id() == pre.cells[i as int]
                    && all[i].is_init()
                    && all[i].value() == pre.expected[i as int] by {
                    assert(pre.valid_slot(i));
                    if pre.in_flight(i) {
                        let w = choose|w: nat| #[trigger] pre.owns(w, i);
                        assert(m.dom().contains(w));
                    }
                }
            };
        }
    }

    #[inductive(initialize)]
    fn initialize_inductive(post: Self, cells: Seq<CellId>, expected: Seq<u64>, nworkers: nat,
        storage: Map<nat, PointsTo<u64>>) {
        assert forall|i: nat| i < post.n() implies #[trigger] post.valid_slot(i) by {
            assert(storage.dom().contains(i));
        }
    }

    #[inductive(claim)]
    fn claim_inductive(pre: Self, post: Self, w: nat, new_next: nat) {
        assert forall|w1: nat, w2: nat, i: nat| #[trigger] post.owns(w1, i) && #[trigger] post.owns(w2, i)
            implies w1 == w2 by {
            if w1 != w && w2 != w {
                assert(pre.owns(w1, i) && pre.owns(w2, i));
            }
        }
        if post.live {
            assert forall|i: nat| i < post.n() implies #[trigger] post.valid_slot(i) by {
                assert(pre.valid_slot(i));
                if i < pre.next {
                    if pre.in_flight(i) {
                        let w1 = choose|w1: nat| #[trigger] pre.owns(w1, i);
                        assert(w1 != w);
                        assert(post.owns(w1, i));
                    } else {
                        assert forall|w1: nat| !#[trigger] post.owns(w1, i) by {
                            if w1 != w { assert(!pre.owns(w1, i)); }
                        }
                    }
                } else if i < new_next {
                    assert(post.owns(w, i));
                }
            }
        }
    }

    #[inductive(complete)]
    fn complete_inductive(pre: Self, post: Self, w: nat, perm: PointsTo<u64>) {
        let c = pre.workers[w];
        assert forall|w1: nat, w2: nat, i: nat| #[trigger] post.owns(w1, i) && #[trigger] post.owns(w2, i)
            implies w1 == w2 by {
            assert(pre.owns(w1, i) && pre.owns(w2, i));
        }
        if post.live {
            assert forall|i: nat| i < post.n() implies #[trigger] post.valid_slot(i) by {
                assert(pre.valid_slot(i));
                if i < pre.next {
                    if i == c.cur {
                        assert(pre.owns(w, i));
                        assert forall|w1: nat| !#[trigger] post.owns(w1, i) by {
                            if w1 != w { assert(!pre.owns(w1, i)); }
                        }
                    } else if pre.in_flight(i) {
                        let w1 = choose|w1: nat| #[trigger] pre.owns(w1, i);
                        assert(post.owns(w1, i));
                    } else {
                        assert forall|w1: nat| !#[trigger] post.owns(w1, i) by {
                            assert(!pre.owns(w1, i));
                        }
                    }
                }
            }
        }
    }

    #[inductive(finish)]
    fn finish_inductive(pre: Self, post: Self, m: Map<nat, Claim>) {
        assert(post.workers.dom() =~= Set::empty()) by {
            assert forall|w: nat| !post.workers.dom().contains(w) by {
                if pre.workers.dom().contains(w) { assert(m.dom().contains(w)); }
            }
        }
    }
}}

/// Number of mixing rounds an item needs: its low 12 bits.
pub open spec fn rounds(x: u64) -> nat {
    (x % 4096) as nat
}

/// xorshift64 step.
pub open spec fn mix(x: u64) -> u64 {
    let a = x ^ (x << 13u64);
    let b = a ^ (a >> 7u64);
    b ^ (b << 17u64)
}

pub open spec fn iterate(x: u64, k: nat) -> u64
    decreases k,
{
    if k == 0 { x } else { mix(iterate(x, (k - 1) as nat)) }
}

/// The work function: cost proportional to `rounds(x)`, so costs can be very
/// uneven across items.
pub open spec fn work_spec(x: u64) -> u64 {
    iterate(x, rounds(x))
}

pub fn work(x: u64) -> (r: u64)
    ensures
        r == work_spec(x),
{
    let k = x % 4096;
    let mut acc = x;
    let mut i: u64 = 0;
    while i < k
        invariant
            i <= k,
            k == x % 4096,
            acc == iterate(x, i as nat),
        decreases k - i,
    {
        let a = acc ^ (acc << 13u64);
        let b = a ^ (a >> 7u64);
        acc = b ^ (b << 17u64);
        i = i + 1;
    }
    acc
}

struct_with_invariants!{
    pub struct Pool {
        inputs: Vec<u64>,
        out: Vec<PCell<u64>>,
        instance: Tracked<WorkQ::Instance>,
        _pad0: [u64; 8],
        next: AtomicU64<_, WorkQ::next, _>,
        _pad1: [u64; 8],
    }

    pub closed spec fn wf(&self) -> bool {
        predicate {
            &&& self.instance@.cells().len() == self.out@.len()
            &&& self.inputs@.len() == self.out@.len()
            &&& forall|i: int| 0 <= i < self.out@.len() ==>
                    self.instance@.cells()[i] == #[trigger] self.out@[i].id()
            &&& forall|i: int| 0 <= i < self.out@.len() ==>
                    self.instance@.expected()[i] == work_spec(#[trigger] self.inputs@[i])
        }

        invariant on next with (instance) is (v: u64, g: WorkQ::next) {
            &&& g.instance_id() == instance@.id()
            &&& g.value() == v as nat
        }
    }
}

impl Pool {
    pub closed spec fn id(&self) -> InstanceId {
        self.instance@.id()
    }

    pub closed spec fn len(&self) -> nat {
        self.out@.len()
    }
}

/// A worker thread: claim chunks until the queue is exhausted.
fn worker(pool: &Pool, tok: Tracked<WorkQ::workers>, chunk: u64) -> (r: Tracked<WorkQ::workers>)
    requires
        pool.wf(),
        tok@.instance_id() == pool.id(),
        tok@.value().cur == tok@.value().hi,
        chunk >= 1,
    ensures
        r@.instance_id() == pool.id(),
        r@.key() == tok@.key(),
        r@.value().cur == r@.value().hi,
{
    let Tracked(mut tok) = tok;
    let ghost w = tok.key();
    let n = pool.out.len() as u64;
    loop
        invariant
            pool.wf(),
            tok.instance_id() == pool.id(),
            tok.key() == w,
            tok.value().cur == tok.value().hi,
            n == pool.out@.len(),
            chunk >= 1,
    {
        let cur = atomic_with_ghost!(&pool.next => load(); ghost g => { });
        if cur >= n {
            break;
        }
        let new_next = if n - cur > chunk { cur + chunk } else { n };
        let tracked mut perms: Map<nat, PointsTo<u64>> = Map::tracked_empty();
        let res = atomic_with_ghost!(&pool.next => compare_exchange(cur, new_next);
            returning res;
            ghost g => {
                if res is Ok {
                    let tracked (_, Tracked(pm), Tracked(t2)) =
                        pool.instance.borrow().claim(w, new_next as nat, &mut g, tok);
                    perms = pm;
                    tok = t2;
                }
            }
        );
        if res.is_ok() {
            let mut i = cur;
            while i < new_next
                invariant
                    pool.wf(),
                    cur <= i <= new_next <= n,
                    n == pool.out@.len(),
                    tok.instance_id() == pool.id(),
                    tok.key() == w,
                    tok.value().cur == i,
                    tok.value().hi == new_next,
                    forall|j: nat| i <= j < new_next ==>
                        #[trigger] perms.dom().contains(j)
                        && perms[j].id() == pool.instance@.cells()[j as int]
                        && perms[j].is_uninit(),
                decreases new_next - i,
            {
                assert(perms.dom().contains(i as nat));
                let tracked mut p = perms.tracked_remove(i as nat);
                assert(p.id() == pool.instance@.cells()[i as int]);
                assert(p.is_uninit());
                assert((i as usize) as int == i as int);
                assert(pool.instance@.cells()[i as int] == pool.out@[i as int].id());
                assert(pool.instance@.expected()[i as int] == work_spec(pool.inputs@[i as int]));
                let r = work(pool.inputs[i as usize]);
                pool.out[i as usize].put(Tracked(&mut p), r);
                proof {
                    let tracked t2 = pool.instance.borrow().complete(w, p, p, tok);
                    tok = t2;
                }
                i = i + 1;
            }
        }
    }
    Tracked(tok)
}

/// Process every input on `nworkers` threads, `chunk` items per claim.
/// Proven: the result has one entry per input and `out[i] == work_spec(inputs[i])`.
pub fn run_pool(inputs: Vec<u64>, nworkers: u64, chunk: u64) -> (r: Option<Vec<u64>>)
    requires
        1 <= nworkers <= 1024,
        chunk >= 1,
    ensures
        r matches Some(out) ==> {
            &&& out@.len() == inputs@.len()
            &&& forall|i: int| 0 <= i < out@.len() ==> #[trigger] out@[i] == work_spec(inputs@[i])
        },
{
    let n = inputs.len();
    let ghost in0 = inputs@;
    let mut out: Vec<PCell<u64>> = Vec::with_capacity(n);
    let tracked mut perms = Map::<nat, PointsTo<u64>>::tracked_empty();
    while out.len() < n
        invariant
            out@.len() <= n,
            forall|j: nat| j < out@.len() ==>
                #[trigger] perms.dom().contains(j)
                && out@[j as int].id() == perms[j].id()
                && perms[j].is_uninit(),
        decreases n - out.len(),
    {
        let ghost i = out.len();
        let (cell, Tracked(perm)) = PCell::empty();
        out.push(cell);
        proof {
            perms.tracked_insert(i as nat, perm);
        }
        assert forall|j: nat| j < out@.len() implies
            #[trigger] perms.dom().contains(j)
            && out@[j as int].id() == perms[j].id()
            && perms[j].is_uninit() by {
            if j < i { assert(perms.dom().contains(j)); }
        }
    }
    let ghost cells = Seq::new(out@.len(), |i: int| out@[i].id());
    let ghost expected = Seq::new(inputs@.len(), |i: int| work_spec(inputs@[i]));
    let tracked (
        Tracked(instance),
        Tracked(next_token),
        Tracked(worker_tokens),
        Tracked(live_token),
    ) = WorkQ::Instance::initialize(cells, expected, nworkers as nat, perms, perms);
    let tracked mut worker_tokens = worker_tokens.into_map();
    let tracked_inst: Tracked<WorkQ::Instance> = Tracked(instance.clone());
    let next = AtomicU64::new(Ghost(tracked_inst), 0, Tracked(next_token));
    let pool = Arc::new(Pool { inputs, out, instance: Tracked(instance), _pad0: [0; 8], next, _pad1: [0; 8] });
    let ghost pid = pool.id();

    let mut handles: Vec<JoinHandle<Tracked<WorkQ::workers>>> = Vec::new();
    let mut w: u64 = 0;
    while w < nworkers
        invariant
            pool.wf(),
            pool.id() == pid,
            pool.inputs@ == in0,
            pool.out@.len() == n,
            w <= nworkers,
            chunk >= 1,
            handles@.len() == w,
            forall|k: nat| w <= k < nworkers ==> #[trigger] worker_tokens.dom().contains(k)
                && worker_tokens[k].instance_id() == pid
                && worker_tokens[k].key() == k
                && worker_tokens[k].value() == (Claim { cur: 0, hi: 0 }),
            forall|j: int, t: Tracked<WorkQ::workers>| 0 <= j < w ==>
                (#[trigger] handles@[j].predicate(t)) ==>
                    t@.instance_id() == pid && t@.key() == j && t@.value().cur == t@.value().hi,
        decreases nworkers - w,
    {
        assert(worker_tokens.dom().contains(w as nat));
        let tracked tok = worker_tokens.tracked_remove(w as nat);
        let p = pool.clone();
        assert(p.wf() && p.id() == pid);
        assert(tok.instance_id() == pid && tok.key() == w as nat);
        let ghost k = w as nat;
        let h = spawn(
            move || -> (r: Tracked<WorkQ::workers>)
                requires
                    p.wf(),
                    p.id() == pid,
                    tok.instance_id() == pid,
                    tok.key() == k,
                    tok.value().cur == tok.value().hi,
                    chunk >= 1,
                ensures
                    r@.instance_id() == pid,
                    r@.key() == k,
                    r@.value().cur == r@.value().hi,
            { worker(&*p, Tracked(tok), chunk) },
        );
        handles.push(h);
        w = w + 1;
    }

    // Join all workers and collect their (idle) tokens.
    let tracked mut back = Map::<nat, WorkQ::workers>::tracked_empty();
    let ghost mut claims = Map::<nat, Claim>::empty();
    let mut ok = true;
    while handles.len() > 0
        invariant
            pool.wf(),
            pool.id() == pid,
            pool.inputs@ == in0,
            pool.out@.len() == n,
            handles@.len() <= nworkers,
            forall|j: int, t: Tracked<WorkQ::workers>| 0 <= j < handles@.len() ==>
                (#[trigger] handles@[j].predicate(t)) ==>
                    t@.instance_id() == pid && t@.key() == j && t@.value().cur == t@.value().hi,
            ok ==> back.dom() =~= Set::range(handles@.len() as nat, nworkers as nat),
            ok ==> claims.dom() == back.dom(),
            ok ==> forall|k: nat| #[trigger] back.dom().contains(k) ==>
                back[k].instance_id() == pid && back[k].key() == k
                && back[k].value() == claims[k] && claims[k].cur == claims[k].hi,
        decreases handles.len(),
    {
        let ghost j = (handles@.len() - 1) as nat;
        let h = handles.pop().unwrap();
        match h.join() {
            Ok(tt) => {
                let Tracked(t) = tt;
                proof {
                    if ok {
                        claims = claims.insert(j, t.value());
                        back.tracked_insert(j, t);
                    }
                }
            },
            Err(_) => {
                ok = false;
            },
        }
    }
    if !ok {
        return None;
    }

    // Every item handed out?  (Always true once all workers have exited.)
    let n64 = n as u64;
    let tracked mut results: Map<nat, PointsTo<u64>> = Map::tracked_empty();
    let done = atomic_with_ghost!(&pool.next => load();
        returning v;
        ghost g => {
            if v == n64 {
                let tracked mut live = live_token;
                let tracked bt = MapToken::from_map(pool.instance@.id(), back);
                let tracked (_, Tracked(all)) = pool.instance.borrow().finish(claims, &g, bt, &mut live);
                results = all;
            }
        }
    );
    if done != n64 {
        return None;
    }

    // Read every result out with its permission.
    let mut res: Vec<u64> = Vec::with_capacity(n);
    let mut i: usize = 0;
    while i < n
        invariant
            pool.wf(),
            pool.id() == pid,
            n == pool.out@.len(),
            n == in0.len(),
            pool.inputs@ == in0,
            i <= n,
            res@.len() == i,
            forall|k: int| 0 <= k < i ==> #[trigger] res@[k] == work_spec(in0[k]),
            forall|k: nat| k < n ==>
                #[trigger] results.dom().contains(k)
                && results[k].id() == pool.instance@.cells()[k as int]
                && results[k].is_init()
                && results[k].value() == pool.instance@.expected()[k as int],
        decreases n - i,
    {
        assert(results.dom().contains(i as nat));
        assert(pool.instance@.cells()[i as int] == pool.out@[i as int].id());
        assert(pool.instance@.expected()[i as int] == work_spec(pool.inputs@[i as int]));
        let v = *pool.out[i].borrow(Tracked(results.tracked_borrow(i as nat)));
        res.push(v);
        i = i + 1;
    }
    Some(res)
}

} // verus!
