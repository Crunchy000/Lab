//! Verified thread table: which thread runs where, which task's page tables
//! each core has installed, and who may wake whom.
//!
//! A task (on this core: a process with its own address space) may have
//! several threads. They share its address space and page map; each has its
//! own registers. Each task is pinned to one core (`pin`): its threads run
//! there and nowhere else, one after another, and many tasks may share a
//! core. The scheduler goes through this table for every change of a
//! thread's state and every switch of a core's page tables.
//!
//! Proven here:
//!
//! * **One thread per core.** At most one thread is on a core at any time
//!   (running there, or killed while running and not yet reaped), by the
//!   table's invariant, kept by every operation.
//! * **Who is on each core.** The table keeps, per core, the thread on it
//!   (`on`), and the invariant `on_ok` says that record is exact: it names a
//!   thread only if that thread is on that core, and it is empty only if no
//!   thread is. So `install` and `dispatch` decide "is this core free?" from
//!   one entry instead of looking at every thread (they run on every system
//!   call), and what they decide is what a full scan would have found.
//! * **Own tables on a shared core.** Every thread on a core is a thread of
//!   the task whose page tables that core has installed (invariant
//!   `own_space`). `install` changes a core's tables only when no thread is
//!   on it, and `dispatch` puts a thread on a core only if the tables there
//!   are its own task's. With `mmu.rs` (a task's tables reach only its own
//!   region), a task on a core it shares with others reaches none of their
//!   memory. No operation but `install` changes any core's tables.
//! * **Placement.** `dispatch` puts a thread on a core only if the thread is
//!   ready, the core is the one its task is pinned to, the core's tables
//!   are its task's, and no other thread is on that core.
//! * **Pinned: one core per task** (invariant `pinned`). Every thread on a
//!   core is on the core its task is pinned to; `install` takes only the
//!   tables of a task pinned to that core; a task is pinned (or moved) only
//!   while it has no thread at all (`pin`). So at most one thread of a task
//!   is ever on a core, anywhere (`lemma_one_thread_per_task`): a task's
//!   state is only ever worked on by one core at a time, and always the
//!   same core. That is what lets each core own its tasks' state without a
//!   lock shared with the other cores.
//! * **Slots.** `spawn_in` gives a task a free slot from its own range, so
//!   one task cannot use up another's threads (and a restarted task always
//!   gets its first thread back).
//! * **Futex isolation.** `wake` and `requeue` change only threads of the
//!   calling task that wait on exactly the given address; every other
//!   thread, of this task or any other, is untouched. `wake` wakes at most
//!   `n`, and when it wakes fewer, none is left waiting there.
//! * **Kill.** After `kill`, no thread of the task is ready, waiting or
//!   running: each is free, or marked dying on the core it was running on,
//!   so it is never dispatched again. Other tasks' threads are untouched.
//! * **Quiet.** `quiet` is true exactly when the task has no thread left in
//!   any state. The core wipes and reloads a task's memory only then, so no
//!   thread of it can still be running on another core.
//!
//! Trusted: that the core writes TTBR0 (and flushes the TLB) to the tables
//! `install` recorded before it enters EL0 (`activate` in `guest/core.rs`),
//! and that it saves and restores every register a thread can see.

#![allow(unused_imports)]

use alloc::vec::Vec;
use vstd::prelude::*;

verus! {

/// Cores the table knows (enough for a 192-core host with room to spare).
pub const MAX_CORES: usize = 256;

/// Threads per task, and tasks.
pub const PER_PROC: usize = 16;
pub const PROCS: usize = 16;
pub const MAX_THREADS: usize = 256;

#[derive(Clone, Copy)]
pub enum St {
    Free,
    /// May be dispatched.
    Ready,
    /// At EL0 (or in a syscall) on this core.
    Running(usize),
    /// Blocked in `futex` on this address (or sleeping).
    Waiting(u64),
    /// Its container was killed while it ran on this core; that core reaps it.
    Dying(usize),
}

#[derive(Clone, Copy)]
pub struct Thread {
    pub owner: u8,
    pub st: St,
}

/// Is `t` on core `c` (running there, or dying there)?
pub open spec fn occ(t: Thread, c: usize) -> bool {
    match t.st {
        St::Running(x) => x == c,
        St::Dying(x) => x == c,
        _ => false,
    }
}

pub open spec fn one_per_core(s: Seq<Thread>) -> bool {
    forall|i: int, j: int, c: usize|
        #![trigger occ(s[i], c), occ(s[j], c)]
        0 <= i < s.len() && 0 <= j < s.len() && i != j && occ(s[i], c) ==> !occ(s[j], c)
}

/// Every thread on a core belongs to the task whose tables that core has
/// installed (`sp[c]`).
pub open spec fn own_space(s: Seq<Thread>, sp: Seq<Option<u8>>) -> bool {
    forall|i: int, c: usize|
        #![trigger occ(s[i], c)]
        0 <= i < s.len() && occ(s[i], c) ==> (c as int) < sp.len() && sp[c as int] == Some(s[i].owner)
}

/// Every thread on a core is on the core its task is pinned to (`pin[o]`).
pub open spec fn pinned(s: Seq<Thread>, pin: Seq<Option<usize>>) -> bool {
    forall|i: int, c: usize|
        #![trigger occ(s[i], c)]
        0 <= i < s.len() && occ(s[i], c) ==> (s[i].owner as int) < pin.len() && pin[s[i].owner as int] == Some(c)
}

/// Fewer threads on cores than before (or the same): one-per-core still holds.
/// (And no thread came onto a core or changed task: own-space and the pins
/// still hold.)
proof fn lemma_shrink(a: Seq<Thread>, b: Seq<Thread>, sp: Seq<Option<u8>>, pin: Seq<Option<usize>>)
    requires
        a.len() == b.len(),
        one_per_core(a),
        own_space(a, sp),
        pinned(a, pin),
        forall|k: int, c: usize| #![trigger occ(b[k], c)] 0 <= k < b.len() && occ(b[k], c) ==> occ(a[k], c) && b[k].owner == a[k].owner,
    ensures
        one_per_core(b),
        own_space(b, sp),
        pinned(b, pin),
{
    assert forall|i: int, j: int, c: usize|
        0 <= i < b.len() && 0 <= j < b.len() && i != j && occ(b[i], c) implies !occ(b[j], c) by {
        if occ(b[j], c) {
            assert(occ(a[i], c));
            assert(occ(a[j], c));
        }
    }
}

/// `on` says exactly who is on each core: `on[c]` names the thread on core
/// `c`, and is `None` only when no thread is on it.
pub open spec fn on_ok(s: Seq<Thread>, on: Seq<Option<usize>>) -> bool {
    forall|c: usize|
        #![trigger on[c as int]]
        (c as int) < on.len() ==> match on[c as int] {
            Some(i) => (i as int) < s.len() && occ(s[i as int], c),
            None => forall|k: int| 0 <= k < s.len() ==> !occ(#[trigger] s[k], c),
        }
}

/// The threads changed, but none came onto a core or left one: the record of
/// who is on each core still holds.
proof fn lemma_same_cores(a: Seq<Thread>, b: Seq<Thread>, on: Seq<Option<usize>>)
    requires
        a.len() == b.len(),
        on_ok(a, on),
        forall|k: int, c: usize| 0 <= k < b.len() ==> (#[trigger] occ(b[k], c) <==> occ(a[k], c)),
    ensures
        on_ok(b, on),
{
    assert forall|c: usize| (c as int) < on.len() implies match #[trigger] on[c as int] {
        Some(i) => (i as int) < b.len() && occ(b[i as int], c),
        None => forall|k: int| 0 <= k < b.len() ==> !occ(#[trigger] b[k], c),
    } by {
        match on[c as int] {
            Some(i) => {
                assert(occ(a[i as int], c));
            },
            None => {
                assert forall|k: int| 0 <= k < b.len() implies !occ(#[trigger] b[k], c) by {
                    assert(!occ(a[k], c));
                }
            },
        }
    }
}

/// Thread `i` left core `c` and nothing else changed: with `on[c]` cleared,
/// the record holds.
proof fn lemma_left(a: Seq<Thread>, b: Seq<Thread>, on: Seq<Option<usize>>, i: int, c: usize)
    requires
        0 <= i < a.len(),
        a.len() == b.len(),
        (c as int) < on.len(),
        one_per_core(a),
        on_ok(a, on),
        occ(a[i], c),
        forall|d: usize| !occ(b[i], d),
        forall|k: int| 0 <= k < a.len() && k != i ==> b[k] == a[k],
    ensures
        on_ok(b, on.update(c as int, None)),
{
    let on2 = on.update(c as int, None);
    assert forall|d: usize| (d as int) < on2.len() implies match #[trigger] on2[d as int] {
        Some(j) => (j as int) < b.len() && occ(b[j as int], d),
        None => forall|k: int| 0 <= k < b.len() ==> !occ(#[trigger] b[k], d),
    } by {
        if d == c {
            assert forall|k: int| 0 <= k < b.len() implies !occ(#[trigger] b[k], d) by {
                if k != i {
                    assert(occ(a[i], c));
                    assert(!occ(a[k], c));
                }
            }
        } else {
            assert(on2[d as int] == on[d as int]);
            match on[d as int] {
                Some(j) => {
                    assert(occ(a[j as int], d));
                    assert(j as int != i);
                },
                None => {
                    assert forall|k: int| 0 <= k < b.len() implies !occ(#[trigger] b[k], d) by {
                        assert(!occ(a[k], d));
                    }
                },
            }
        }
    }
}

/// Thread `i`, on no core, was put on core `c` and nothing else changed:
/// with `on[c]` naming it, the record holds.
proof fn lemma_arrived(a: Seq<Thread>, b: Seq<Thread>, on: Seq<Option<usize>>, i: usize, c: usize)
    requires
        (i as int) < a.len(),
        a.len() == b.len(),
        (c as int) < on.len(),
        on_ok(a, on),
        forall|d: usize| !occ(a[i as int], d),
        b[i as int].st == St::Running(c),
        forall|k: int| 0 <= k < a.len() && k != i ==> b[k] == a[k],
    ensures
        on_ok(b, on.update(c as int, Some(i))),
{
    let on2 = on.update(c as int, Some(i));
    assert forall|d: usize| (d as int) < on2.len() implies match #[trigger] on2[d as int] {
        Some(j) => (j as int) < b.len() && occ(b[j as int], d),
        None => forall|k: int| 0 <= k < b.len() ==> !occ(#[trigger] b[k], d),
    } by {
        if d != c {
            assert(on2[d as int] == on[d as int]);
            match on[d as int] {
                Some(j) => {
                    assert(occ(a[j as int], d));
                    assert(j != i);
                },
                None => {
                    assert forall|k: int| 0 <= k < b.len() implies !occ(#[trigger] b[k], d) by {
                        assert(!occ(a[k], d));
                    }
                },
            }
        }
    }
}

pub struct ThreadTable {
    pub t: Vec<Thread>,
    /// Whose page tables each core has installed (`None`: no task's yet).
    /// Changed only by `install`.
    pub sp: Vec<Option<u8>>,
    /// The thread on each core, if any: exact, by `on_ok`. Changed only where
    /// a thread comes onto a core (`dispatch`) or leaves one (`park`, `wait`,
    /// `exit`).
    pub on: Vec<Option<usize>>,
    /// The core each task is pinned to (`None`: not yet). Changed only by
    /// `pin`, and only for a task with no thread.
    pub pin: Vec<Option<usize>>,
}

impl ThreadTable {
    pub open spec fn wf(self) -> bool {
        &&& self.t@.len() == MAX_THREADS
        &&& self.sp@.len() == MAX_CORES
        &&& self.on@.len() == MAX_CORES
        &&& self.pin@.len() == PROCS
        &&& one_per_core(self.t@)
        &&& own_space(self.t@, self.sp@)
        &&& on_ok(self.t@, self.on@)
        &&& pinned(self.t@, self.pin@)
    }

    /// Slot `i` is a thread of container `o` (in any state but free).
    pub open spec fn owns(self, i: int, o: u8) -> bool {
        0 <= i < self.t@.len() && !(self.t@[i].st is Free) && self.t@[i].owner == o
    }

    pub open spec fn waits(t: Thread, o: u8, addr: u64) -> bool {
        t.owner == o && t.st == St::Waiting(addr)
    }

    pub fn new() -> (r: ThreadTable)
        ensures
            r.wf(),
            forall|i: int| 0 <= i < MAX_THREADS ==> r.t@[i].st is Free,
            forall|o: int| 0 <= o < PROCS ==> #[trigger] r.pin@[o] is None,
    {
        let mut t: Vec<Thread> = Vec::new();
        let mut i = 0;
        while i < MAX_THREADS
            invariant
                i <= MAX_THREADS,
                t@.len() == i,
                forall|j: int| 0 <= j < i ==> t@[j].st is Free,
            decreases MAX_THREADS - i,
        {
            t.push(Thread { owner: 0, st: St::Free });
            i += 1;
        }
        let mut sp: Vec<Option<u8>> = Vec::new();
        let mut c = 0;
        while c < MAX_CORES
            invariant
                c <= MAX_CORES,
                sp@.len() == c,
            decreases MAX_CORES - c,
        {
            sp.push(None);
            c += 1;
        }
        let mut on: Vec<Option<usize>> = Vec::new();
        let mut c = 0;
        while c < MAX_CORES
            invariant
                c <= MAX_CORES,
                on@.len() == c,
                forall|j: int| 0 <= j < c ==> on@[j] is None,
            decreases MAX_CORES - c,
        {
            on.push(None);
            c += 1;
        }
        let mut pin: Vec<Option<usize>> = Vec::new();
        let mut o = 0;
        while o < PROCS
            invariant
                o <= PROCS,
                pin@.len() == o,
                forall|q: int| 0 <= q < o ==> #[trigger] pin@[q] is None,
            decreases PROCS - o,
        {
            pin.push(None);
            o += 1;
        }
        assert(one_per_core(t@));
        assert(own_space(t@, sp@));
        assert(on_ok(t@, on@));
        assert(pinned(t@, pin@));
        ThreadTable { t, sp, on, pin }
    }

    /// Core `c`'s own table, for a machine whose tasks are pinned as `home`
    /// says (task `o` to core `home[o]`): a table with no thread yet, in
    /// which exactly the tasks whose home is `c` are pinned, to `c`. Each
    /// core keeps its own and no other core ever reaches it, so no lock:
    /// built from the same `home`, two cores' tables never pin the same task
    /// (`lemma_tables_apart`), and a table puts threads only on its own core.
    pub fn for_core(home: &Vec<usize>, c: usize) -> (r: ThreadTable)
        requires
            c < MAX_CORES,
        ensures
            r.wf(),
            forall|i: int| 0 <= i < MAX_THREADS ==> r.t@[i].st is Free,
            forall|o: int| 0 <= o < PROCS ==> #[trigger] r.pin@[o] == (if o < home@.len() && home@[o] == c { Some(c) } else { None }),
    {
        let mut t = ThreadTable::new();
        let mut o: usize = 0;
        while o < PROCS
            invariant
                t.wf(),
                c < MAX_CORES,
                o <= PROCS,
                forall|i: int| 0 <= i < MAX_THREADS ==> t.t@[i].st is Free,
                forall|q: int| 0 <= q < o ==> #[trigger] t.pin@[q] == (if q < home@.len() && home@[q] == c { Some(c) } else { None }),
                forall|q: int| o <= q < PROCS ==> #[trigger] t.pin@[q] is None,
            decreases PROCS - o,
        {
            if o < home.len() && home[o] == c {
                proof {
                    assert forall|k: int| 0 <= k < MAX_THREADS implies !#[trigger] t.owns(k, o as u8) by {
                        assert(t.t@[k].st is Free);
                    }
                }
                let ok = t.pin(o as u8, c);
                assert(ok);
            }
            o += 1;
        }
        t
    }

    /// The core task `o` is pinned to, if any.
    pub fn pinned_to(&self, o: u8) -> (r: Option<usize>)
        requires
            self.wf(),
        ensures
            (o as int) < PROCS ==> r == self.pin@[o as int],
            (o as int) >= PROCS ==> r is None,
    {
        if (o as usize) < self.pin.len() { self.pin[o as usize] } else { None }
    }

    /// Pin task `o` to core `c`: only while it has no thread in any state
    /// (at boot, before its first; or between two runs). Nothing else changes.
    pub fn pin(&mut self, o: u8, c: usize) -> (r: bool)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).t@ == old(self).t@,
            final(self).sp@ == old(self).sp@,
            final(self).on@ == old(self).on@,
            r ==> (o as int) < PROCS && c < MAX_CORES
                && (forall|k: int| 0 <= k < MAX_THREADS ==> !#[trigger] old(self).owns(k, o))
                && final(self).pin@ == old(self).pin@.update(o as int, Some(c)),
            !r ==> final(self).pin@ == old(self).pin@,
            ((o as int) < PROCS && c < MAX_CORES
                && forall|k: int| 0 <= k < MAX_THREADS ==> !#[trigger] old(self).owns(k, o)) ==> r,
    {
        if o as usize >= self.pin.len() || c >= MAX_CORES {
            return false;
        }
        if !self.quiet(o) {
            return false;
        }
        let ghost a = self.pin@;
        let ghost pre = *self;
        self.pin.set(o as usize, Some(c));
        proof {
            let s = self.t@;
            assert forall|i: int, d: usize| 0 <= i < s.len() && occ(s[i], d)
                implies (s[i].owner as int) < self.pin@.len() && self.pin@[s[i].owner as int] == Some(d) by {
                // A thread on a core is not free, so it is not one of `o`'s.
                assert(!pre.owns(i, o));
                assert(s[i].owner != o);
                assert(self.pin@[s[i].owner as int] == a[s[i].owner as int]);
            }
        }
        true
    }

    /// Slot `i`, if there is one.
    pub fn get(&self, i: usize) -> (r: Option<Thread>)
        requires
            self.wf(),
        ensures
            match r {
                Some(x) => i < MAX_THREADS && x == self.t@[i as int],
                None => i >= MAX_THREADS,
            },
    {
        if i < self.t.len() { Some(self.t[i]) } else { None }
    }

    /// A new ready thread for `owner`, in a free slot of its own range
    /// `[owner * PER_PROC, (owner + 1) * PER_PROC)`. Nothing else changes.
    pub fn spawn_in(&mut self, owner: u8) -> (r: Option<usize>)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).sp@ == old(self).sp@,
            final(self).pin@ == old(self).pin@,
            match r {
                Some(i) => (owner as int) * PER_PROC <= i < (owner as int + 1) * PER_PROC
                    && i < MAX_THREADS
                    && old(self).t@[i as int].st is Free
                    && final(self).t@[i as int] == (Thread { owner, st: St::Ready })
                    && forall|k: int| k != i ==> final(self).t@[k] == old(self).t@[k],
                None => final(self).t@ == old(self).t@,
            },
    {
        if owner as usize >= PROCS {
            return None;
        }
        let lo = owner as usize * PER_PROC;
        let hi = lo + PER_PROC;
        let mut i = lo;
        while i < hi
            invariant
                self.sp@ == old(self).sp@,
                self.pin@ == old(self).pin@,
                lo <= i <= hi,
                lo == owner as int * PER_PROC,
                hi == lo + PER_PROC,
                hi <= MAX_THREADS,
                self.t@ == old(self).t@,
                self.wf(),
            decreases hi - i,
        {
            if matches!(self.t[i].st, St::Free) {
                let ghost a = self.t@;
                self.t.set(i, Thread { owner, st: St::Ready });
                proof {
                    lemma_shrink(a, self.t@, self.sp@, self.pin@);
                    lemma_same_cores(a, self.t@, self.on@);
                }
                return Some(i);
            }
            i += 1;
        }
        None
    }

    /// Core `c` installs task `o`'s page tables: only if `o` is pinned to
    /// `c`, and only when no thread is on `c` (so none is running with the
    /// old ones). Nothing else changes.
    pub fn install(&mut self, c: usize, o: u8) -> (r: bool)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).t@ == old(self).t@,
            final(self).pin@ == old(self).pin@,
            r ==> c < MAX_CORES
                && (o as int) < PROCS && old(self).pin@[o as int] == Some(c)
                && (forall|k: int| 0 <= k < MAX_THREADS ==> !occ(#[trigger] old(self).t@[k], c))
                && final(self).sp@ == old(self).sp@.update(c as int, Some(o)),
            !r ==> final(self).sp@ == old(self).sp@,
    {
        if c >= self.sp.len() {
            return false;
        }
        if o as usize >= self.pin.len() || self.pin[o as usize] != Some(c) {
            return false;
        }
        // No thread is on `c` exactly when its entry of `on` is empty
        // (`on_ok`): a running thread and a dying one both hold it.
        let busy = match self.on[c] {
            Some(_) => true,
            None => false,
        };
        if busy {
            return false;
        }
        assert(self.on@[c as int] is None);
        let ghost a = self.sp@;
        self.sp.set(c, Some(o));
        proof {
            let s = self.t@;
            assert forall|i: int, d: usize| 0 <= i < s.len() && occ(s[i], d)
                implies (d as int) < self.sp@.len() && self.sp@[d as int] == Some(s[i].owner) by {
                assert(d != c);
                assert(self.sp@[d as int] == a[d as int]);
            }
        }
        true
    }

    /// Put ready thread `i` on core `c`: only if its task is pinned to `c`,
    /// `c` has its task's page tables installed, and no other thread is on
    /// `c`.
    pub fn dispatch(&mut self, i: usize, c: usize) -> (r: bool)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).sp@ == old(self).sp@,
            final(self).pin@ == old(self).pin@,
            r ==> i < MAX_THREADS && c < MAX_CORES
                && old(self).t@[i as int].st is Ready
                && (old(self).t@[i as int].owner as int) < PROCS
                && old(self).pin@[old(self).t@[i as int].owner as int] == Some(c)
                && old(self).sp@[c as int] == Some(old(self).t@[i as int].owner)
                && (forall|k: int| 0 <= k < MAX_THREADS ==> !occ(#[trigger] old(self).t@[k], c))
                && final(self).t@[i as int] == (Thread { owner: old(self).t@[i as int].owner, st: St::Running(c) })
                && (forall|k: int| k != i ==> final(self).t@[k] == old(self).t@[k]),
            !r ==> final(self).t@ == old(self).t@,
    {
        if i >= self.t.len() || c >= self.sp.len() {
            return false;
        }
        let th = self.t[i];
        if !matches!(th.st, St::Ready) {
            return false;
        }
        if th.owner as usize >= self.pin.len() || self.pin[th.owner as usize] != Some(c) {
            return false;
        }
        if self.sp[c] != Some(th.owner) {
            return false;
        }
        let taken = match self.on[c] {
            Some(_) => true,
            None => false,
        };
        if taken {
            return false;
        }
        assert(self.on@[c as int] is None);
        let ghost a = self.t@;
        let ghost on0 = self.on@;
        self.t.set(i, Thread { owner: th.owner, st: St::Running(c) });
        self.on.set(c, Some(i));
        proof {
            lemma_arrived(a, self.t@, on0, i, c);
            let b = self.t@;
            assert forall|x: int, y: int, d: usize|
                0 <= x < b.len() && 0 <= y < b.len() && x != y && occ(b[x], d) implies !occ(b[y], d) by {
                if x != i && y != i {
                    if occ(b[y], d) {
                        assert(occ(a[x], d));
                        assert(occ(a[y], d));
                    }
                } else if x == i {
                    assert(d == c);
                    assert(!occ(a[y], c));
                } else {
                    assert(!occ(a[x], c));
                }
            }
            assert forall|x: int, d: usize| 0 <= x < b.len() && occ(b[x], d)
                implies (d as int) < self.sp@.len() && self.sp@[d as int] == Some(b[x].owner) by {
                if x != i {
                    assert(occ(a[x], d));
                }
            }
            assert forall|x: int, d: usize| 0 <= x < b.len() && occ(b[x], d)
                implies (b[x].owner as int) < self.pin@.len() && self.pin@[b[x].owner as int] == Some(d) by {
                if x != i {
                    assert(occ(a[x], d));
                }
            }
        }
        true
    }

    /// Thread `i`, running on core `c`, steps off it and is ready again.
    pub fn park(&mut self, i: usize, c: usize) -> (r: bool)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).sp@ == old(self).sp@,
            final(self).pin@ == old(self).pin@,
            r ==> i < MAX_THREADS && old(self).t@[i as int].st == St::Running(c)
                && final(self).t@[i as int] == (Thread { owner: old(self).t@[i as int].owner, st: St::Ready })
                && (forall|k: int| k != i ==> final(self).t@[k] == old(self).t@[k]),
            !r ==> final(self).t@ == old(self).t@,
    {
        self.step(i, c, St::Ready)
    }

    /// Thread `i`, running on core `c`, blocks on futex address `addr`.
    pub fn wait(&mut self, i: usize, c: usize, addr: u64) -> (r: bool)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).sp@ == old(self).sp@,
            final(self).pin@ == old(self).pin@,
            r ==> i < MAX_THREADS && old(self).t@[i as int].st == St::Running(c)
                && final(self).t@[i as int] == (Thread { owner: old(self).t@[i as int].owner, st: St::Waiting(addr) })
                && (forall|k: int| k != i ==> final(self).t@[k] == old(self).t@[k]),
            !r ==> final(self).t@ == old(self).t@,
    {
        self.step(i, c, St::Waiting(addr))
    }

    fn step(&mut self, i: usize, c: usize, to: St) -> (r: bool)
        requires
            old(self).wf(),
            to is Ready || to is Waiting,
        ensures
            final(self).wf(),
            final(self).sp@ == old(self).sp@,
            final(self).pin@ == old(self).pin@,
            r ==> i < MAX_THREADS && old(self).t@[i as int].st == St::Running(c)
                && final(self).t@[i as int] == (Thread { owner: old(self).t@[i as int].owner, st: to })
                && (forall|k: int| k != i ==> final(self).t@[k] == old(self).t@[k]),
            !r ==> final(self).t@ == old(self).t@,
    {
        if i >= self.t.len() {
            return false;
        }
        let th = self.t[i];
        let here = match th.st {
            St::Running(x) => x == c,
            _ => false,
        };
        if !here {
            return false;
        }
        let ghost a = self.t@;
        let ghost on0 = self.on@;
        assert(occ(a[i as int], c));
        self.t.set(i, Thread { owner: th.owner, st: to });
        self.on.set(c, None);
        proof {
            lemma_shrink(a, self.t@, self.sp@, self.pin@);
            lemma_left(a, self.t@, on0, i as int, c);
        }
        true
    }

    /// A waiting thread's timeout ran out: it is ready again.
    pub fn timeout(&mut self, i: usize) -> (r: bool)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).sp@ == old(self).sp@,
            final(self).pin@ == old(self).pin@,
            r ==> i < MAX_THREADS && old(self).t@[i as int].st is Waiting
                && final(self).t@[i as int] == (Thread { owner: old(self).t@[i as int].owner, st: St::Ready })
                && (forall|k: int| k != i ==> final(self).t@[k] == old(self).t@[k]),
            !r ==> final(self).t@ == old(self).t@,
    {
        if i >= self.t.len() {
            return false;
        }
        let th = self.t[i];
        if !matches!(th.st, St::Waiting(_)) {
            return false;
        }
        let ghost a = self.t@;
        self.t.set(i, Thread { owner: th.owner, st: St::Ready });
        proof {
            lemma_shrink(a, self.t@, self.sp@, self.pin@);
            lemma_same_cores(a, self.t@, self.on@);
        }
        true
    }

    /// Thread `i` is gone from core `c` (it exited, or it was dying there).
    pub fn exit(&mut self, i: usize, c: usize) -> (r: bool)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).sp@ == old(self).sp@,
            final(self).pin@ == old(self).pin@,
            r ==> i < MAX_THREADS && occ(old(self).t@[i as int], c)
                && final(self).t@[i as int].st is Free
                && final(self).t@[i as int].owner == old(self).t@[i as int].owner
                && (forall|k: int| k != i ==> final(self).t@[k] == old(self).t@[k]),
            !r ==> final(self).t@ == old(self).t@,
    {
        if i >= self.t.len() {
            return false;
        }
        let th = self.t[i];
        let here = match th.st {
            St::Running(x) => x == c,
            St::Dying(x) => x == c,
            _ => false,
        };
        if !here {
            return false;
        }
        let ghost a = self.t@;
        let ghost on0 = self.on@;
        assert(occ(a[i as int], c));
        self.t.set(i, Thread { owner: th.owner, st: St::Free });
        self.on.set(c, None);
        proof {
            lemma_shrink(a, self.t@, self.sp@, self.pin@);
            lemma_left(a, self.t@, on0, i as int, c);
        }
        true
    }

    /// FUTEX_WAKE: make ready at most `n` threads of `owner` waiting on
    /// `addr`. No other thread changes.
    pub fn wake(&mut self, owner: u8, addr: u64, n: usize) -> (r: usize)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).sp@ == old(self).sp@,
            final(self).pin@ == old(self).pin@,
            r <= n,
            forall|k: int| 0 <= k < MAX_THREADS ==> #[trigger] final(self).t@[k] == old(self).t@[k]
                || (Self::waits(old(self).t@[k], owner, addr) && final(self).t@[k] == (Thread { owner, st: St::Ready })),
            r < n ==> forall|k: int| 0 <= k < MAX_THREADS ==> !Self::waits(#[trigger] final(self).t@[k], owner, addr),
    {
        let mut k = 0;
        let mut woke = 0;
        while k < self.t.len() && woke < n
            invariant
                self.sp@ == old(self).sp@,
                self.pin@ == old(self).pin@,
                self.wf(),
                k <= MAX_THREADS,
                woke <= n,
                forall|j: int| 0 <= j < MAX_THREADS ==> #[trigger] self.t@[j] == old(self).t@[j]
                    || (Self::waits(old(self).t@[j], owner, addr) && self.t@[j] == (Thread { owner, st: St::Ready })),
                woke < n ==> forall|j: int| 0 <= j < k ==> !Self::waits(#[trigger] self.t@[j], owner, addr),
                forall|j: int| k <= j < MAX_THREADS ==> #[trigger] self.t@[j] == old(self).t@[j],
            decreases MAX_THREADS - k,
        {
            let th = self.t[k];
            let hit = th.owner == owner && match th.st {
                St::Waiting(a) => a == addr,
                _ => false,
            };
            if hit {
                let ghost a = self.t@;
                self.t.set(k, Thread { owner, st: St::Ready });
                proof {
                    lemma_shrink(a, self.t@, self.sp@, self.pin@);
                    lemma_same_cores(a, self.t@, self.on@);
                }
                woke += 1;
            }
            k += 1;
        }
        woke
    }

    /// FUTEX_REQUEUE's second half: move at most `n` of `owner`'s threads
    /// waiting on `from` to wait on `to` instead. No other thread changes.
    pub fn requeue(&mut self, owner: u8, from: u64, to: u64, n: usize) -> (r: usize)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).sp@ == old(self).sp@,
            final(self).pin@ == old(self).pin@,
            r <= n,
            forall|k: int| 0 <= k < MAX_THREADS ==> #[trigger] final(self).t@[k] == old(self).t@[k]
                || (Self::waits(old(self).t@[k], owner, from) && final(self).t@[k] == (Thread { owner, st: St::Waiting(to) })),
    {
        let mut k = 0;
        let mut moved = 0;
        while k < self.t.len() && moved < n
            invariant
                self.sp@ == old(self).sp@,
                self.pin@ == old(self).pin@,
                self.wf(),
                k <= MAX_THREADS,
                moved <= n,
                forall|j: int| 0 <= j < MAX_THREADS ==> #[trigger] self.t@[j] == old(self).t@[j]
                    || (Self::waits(old(self).t@[j], owner, from) && self.t@[j] == (Thread { owner, st: St::Waiting(to) })),
                forall|j: int| k <= j < MAX_THREADS ==> #[trigger] self.t@[j] == old(self).t@[j],
            decreases MAX_THREADS - k,
        {
            let th = self.t[k];
            let hit = th.owner == owner && match th.st {
                St::Waiting(a) => a == from,
                _ => false,
            };
            if hit {
                let ghost a = self.t@;
                self.t.set(k, Thread { owner, st: St::Waiting(to) });
                proof {
                    lemma_shrink(a, self.t@, self.sp@, self.pin@);
                    lemma_same_cores(a, self.t@, self.on@);
                }
                moved += 1;
            }
            k += 1;
        }
        moved
    }

    /// The container `owner` ends (restart or exit): its threads that are not
    /// on a core are freed, the ones on a core are marked dying there, so none
    /// is ever dispatched again. Other containers' threads are untouched.
    pub fn kill(&mut self, owner: u8)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).sp@ == old(self).sp@,
            final(self).pin@ == old(self).pin@,
            forall|k: int| 0 <= k < MAX_THREADS && !old(self).owns(k, owner) ==> #[trigger] final(self).t@[k] == old(self).t@[k],
            forall|k: int| 0 <= k < MAX_THREADS && #[trigger] final(self).owns(k, owner) ==> final(self).t@[k].st is Dying,
            forall|k: int, c: usize| 0 <= k < MAX_THREADS ==> (#[trigger] occ(final(self).t@[k], c) <==> occ(old(self).t@[k], c)),
    {
        let mut k = 0;
        while k < self.t.len()
            invariant
                self.sp@ == old(self).sp@,
                self.pin@ == old(self).pin@,
                self.wf(),
                old(self).wf(),
                k <= MAX_THREADS,
                forall|j: int| 0 <= j < MAX_THREADS && !old(self).owns(j, owner) ==> #[trigger] self.t@[j] == old(self).t@[j],
                forall|j: int| 0 <= j < k && #[trigger] self.owns(j, owner) ==> self.t@[j].st is Dying,
                forall|j: int| k <= j < MAX_THREADS ==> #[trigger] self.t@[j] == old(self).t@[j],
                forall|j: int, c: usize| 0 <= j < MAX_THREADS ==> (#[trigger] occ(self.t@[j], c) <==> occ(old(self).t@[j], c)),
            decreases MAX_THREADS - k,
        {
            let th = self.t[k];
            assert(self.t@[k as int] == old(self).t@[k as int]);
            if th.owner == owner && !matches!(th.st, St::Free) {
                let to = match th.st {
                    St::Running(c) => St::Dying(c),
                    St::Dying(c) => St::Dying(c),
                    _ => St::Free,
                };
                let ghost a = self.t@;
                let ghost pre = *self;
                self.t.set(k, Thread { owner, st: to });
                proof {
                    lemma_shrink(a, self.t@, self.sp@, self.pin@);
                    lemma_same_cores(a, self.t@, self.on@);
                    assert(old(self).owns(k as int, owner));
                    assert(to is Dying || to is Free);
                    assert forall|j: int| 0 <= j <= k && #[trigger] self.owns(j, owner) implies self.t@[j].st is Dying by {
                        if j < k {
                            assert(self.t@[j] == a[j]);
                            assert(pre.owns(j, owner));
                        } else {
                            assert(self.t@[j].st == to);
                        }
                    }
                }
            }
            k += 1;
        }
    }

    /// Does `owner` have no thread left at all?
    pub fn quiet(&self, owner: u8) -> (r: bool)
        requires
            self.wf(),
        ensures
            r == forall|k: int| 0 <= k < MAX_THREADS ==> !#[trigger] self.owns(k, owner),
    {
        let mut k = 0;
        while k < self.t.len()
            invariant
                self.wf(),
                k <= MAX_THREADS,
                forall|j: int| 0 <= j < k ==> !#[trigger] self.owns(j, owner),
            decreases MAX_THREADS - k,
        {
            if self.t[k].owner == owner && !matches!(self.t[k].st, St::Free) {
                assert(self.owns(k as int, owner));
                return false;
            }
            k += 1;
        }
        true
    }
}

/// Whatever runs on core `c` (at EL0, or killed there and not yet reaped)
/// runs with its own task's page tables.
pub proof fn lemma_runs_in_own_space(tt: ThreadTable, i: int, c: usize)
    requires
        tt.wf(),
        0 <= i < MAX_THREADS,
        occ(tt.t@[i], c),
    ensures
        (c as int) < MAX_CORES,
        tt.sp@[c as int] == Some(tt.t@[i].owner),
{
}

/// No multicore threading: two threads of one task are never on cores at
/// the same time. Both would be on the core the task is pinned to, and a
/// core has one thread at a time. So whatever a task's thread does in the
/// core, no other thread of that task is doing it anywhere, and it is done
/// on the same core every time.
pub proof fn lemma_one_thread_per_task(tt: ThreadTable, i: int, j: int, c: usize, d: usize)
    requires
        tt.wf(),
        0 <= i < MAX_THREADS,
        0 <= j < MAX_THREADS,
        occ(tt.t@[i], c),
        occ(tt.t@[j], d),
        tt.t@[i].owner == tt.t@[j].owner,
    ensures
        i == j,
        c == d,
        tt.pin@[tt.t@[i].owner as int] == Some(c),
{
    assert(tt.pin@[tt.t@[j].owner as int] == Some(d));
}

/// Two cores' tables, built for the same pinning: no task is pinned in both,
/// and a table pins tasks only to its own core. So every thread of a task
/// is in its own core's table, and a table never puts a thread on another
/// core (`dispatch` needs the task pinned to that core).
pub proof fn lemma_tables_apart(home: Seq<usize>, a: ThreadTable, c: usize, b: ThreadTable, d: usize, o: int)
    requires
        c != d,
        0 <= o < PROCS,
        forall|q: int| 0 <= q < PROCS ==> #[trigger] a.pin@[q] == (if q < home.len() && home[q] == c { Some(c) } else { None }),
        forall|q: int| 0 <= q < PROCS ==> #[trigger] b.pin@[q] == (if q < home.len() && home[q] == d { Some(d) } else { None }),
    ensures
        a.pin@[o] is None || b.pin@[o] is None,
        a.pin@[o] is None || a.pin@[o] == Some(c),
{
    assert(a.pin@[o] == (if o < home.len() && home[o] == c { Some(c) } else { None }));
    assert(b.pin@[o] == (if o < home.len() && home[o] == d { Some(d) } else { None }));
}

/// Two threads of different tasks on the same core, one after the other:
/// between them the core's tables were switched by `install`, which ran
/// with neither on it.
pub proof fn lemma_shared_core(before: ThreadTable, after: ThreadTable, i: int, j: int, c: usize)
    requires
        before.wf(),
        after.wf(),
        0 <= i < MAX_THREADS,
        0 <= j < MAX_THREADS,
        occ(before.t@[i], c),
        occ(after.t@[j], c),
        before.t@[i].owner != after.t@[j].owner,
    ensures
        before.sp@[c as int] != after.sp@[c as int],
{
}

} // verus!
