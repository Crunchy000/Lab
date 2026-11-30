//! Verified lock-free single-producer / single-consumer ring buffer.
//!
//! Design (grown from the VerusSync FIFO tutorial; adds a functional spec,
//! cached indices and batched publication):
//!
//! * The ring is a `Vec<PCell<T>>`. A `PCell` has no runtime lock or flag; access
//!   to a slot needs a *ghost* `PointsTo` permission, which exists exactly once.
//! * `head` and `tail` are plain `AtomicU64`s on separate cache lines. Each
//!   atomic carries a ghost invariant tying its value to a state-machine token.
//! * Going forward around the ring from `head`, the slots are split into
//!   regions, each owned by exactly one side:
//!
//!   ```text
//!   head ── consumed, not yet released ── rhead ── full, published ── tail
//!        ── written, not yet published ── wtail ── free ── (back to head)
//!   ```
//!
//!   `rhead` is private to the consumer, `wtail` private to the producer. The
//!   producer writes slots at `wtail` and publishes a whole batch with a single
//!   store to `tail`; the consumer reads at `rhead` and releases a batch with a
//!   single store to `head`. Atomic stores are the expensive part (vstd atomics
//!   are SeqCst), so batching is what makes this fast.
//! * Each side also caches the other side's index and only re-reads the shared
//!   atomic when its cached view says "full" / "empty". The proofs show stale
//!   caches are always conservative.
//! * Ghost sequences: `sent` (published), `pending` (written, unpublished) on
//!   the producer token and `recv` on the consumer token. The invariant proves
//!   `recv` is a prefix of `sent`: FIFO order, no loss, no duplication, and no
//!   slot is ever accessed by both threads (no data race).
//!
//! Everything is checked by Verus + Z3 at build time; ghost state is erased.

#![allow(unused_imports)]

use std::sync::Arc;
use vstd::atomic_ghost::*;
use vstd::cell::pcell_maybe_uninit::{PCell, PointsTo};
use vstd::cell::CellId;
use vstd::prelude::*;

verus! {

use verus_state_machines_macros::tokenized_state_machine;

/// Ghost view of the producer.
pub ghost struct ProducerState<T> {
    /// Published tail (mirrors the shared atomic).
    pub tail: nat,
    /// Private write position: slots `[tail, wtail)` are written, unpublished.
    pub wtail: nat,
    /// Last `head` the producer read; the real head can only be further ahead.
    pub seen_head: nat,
    /// Holding the permission for slot `wtail` right now?
    pub busy: bool,
    /// Every published value, in order.
    pub sent: Seq<T>,
    /// Values in `[tail, wtail)`, in order.
    pub pending: Seq<T>,
}

/// Ghost view of the consumer.
pub ghost struct ConsumerState<T> {
    /// Released head (mirrors the shared atomic).
    pub head: nat,
    /// Private read position: slots `[head, rhead)` are read, unreleased.
    pub rhead: nat,
    /// Last `tail` the consumer read; the real tail can only be further ahead.
    pub seen_tail: nat,
    /// Holding the permission for slot `rhead` right now?
    pub busy: bool,
    /// Every value received, in order (includes the one at `rhead` if busy).
    pub recv: Seq<T>,
}

tokenized_state_machine!{Spsc<T> {
    fields {
        #[sharding(constant)]
        pub cells: Seq<CellId>,

        /// Slot permissions not currently in either thread's hands.
        #[sharding(storage_map)]
        pub storage: Map<nat, PointsTo<T>>,

        #[sharding(variable)]
        pub head: nat,

        #[sharding(variable)]
        pub tail: nat,

        #[sharding(variable)]
        pub producer: ProducerState<T>,

        #[sharding(variable)]
        pub consumer: ConsumerState<T>,
    }

    pub open spec fn len(&self) -> nat {
        self.cells.len()
    }

    pub open spec fn inc(i: nat, len: nat) -> nat {
        if i + 1 == len { 0 } else { i + 1 }
    }

    /// Ring steps from `a` forward to `b`.
    pub open spec fn dist(&self, a: nat, b: nat) -> nat {
        if a <= b { (b - a) as nat } else { (b + self.len() - a) as nat }
    }

    /// Position of slot `i` measured from the released head.
    pub open spec fn pos(&self, i: nat) -> nat {
        self.dist(self.head, i)
    }

    /// Items the consumer has completely finished reading.
    pub open spec fn done(&self) -> nat {
        if self.consumer.busy { (self.consumer.recv.len() - 1) as nat } else { self.consumer.recv.len() }
    }

    pub open spec fn is_checked_out(&self, i: nat) -> bool {
        (self.producer.busy && self.producer.wtail == i)
        || (self.consumer.busy && self.consumer.rhead == i)
    }

    pub open spec fn valid_slot(&self, i: nat) -> bool {
        let p = self.pos(i);
        let r = self.pos(self.consumer.rhead);
        let t = self.pos(self.tail);
        let w = self.pos(self.producer.wtail);
        if self.is_checked_out(i) {
            !self.storage.dom().contains(i)
        } else {
            &&& self.storage.dom().contains(i)
            &&& self.storage[i].id() == self.cells[i as int]
            &&& if r <= p < t {
                    // full, published: next values of `sent` after `done`
                    &&& self.storage[i].is_init()
                    &&& self.storage[i].value() == self.producer.sent[(self.done() + (p - r)) as int]
                } else if t <= p < w {
                    // written, not yet published
                    &&& self.storage[i].is_init()
                    &&& self.storage[i].value() == self.producer.pending[(p - t) as int]
                } else {
                    // consumed-unreleased, or free
                    self.storage[i].is_uninit()
                }
        }
    }

    #[invariant]
    pub fn in_bounds(&self) -> bool {
        &&& self.len() > 1
        &&& self.head < self.len()
        &&& self.tail < self.len()
        &&& self.producer.tail == self.tail
        &&& self.consumer.head == self.head
        &&& self.producer.wtail < self.len()
        &&& self.consumer.rhead < self.len()
        &&& self.producer.seen_head < self.len()
        &&& self.consumer.seen_tail < self.len()
    }

    /// head <= rhead <= tail <= wtail going around the ring, never lapping.
    #[invariant]
    pub fn ordered(&self) -> bool {
        &&& self.pos(self.consumer.rhead) <= self.pos(self.tail)
        &&& self.pos(self.tail) <= self.pos(self.producer.wtail)
        &&& self.dist(self.consumer.rhead, self.tail) == self.pos(self.tail) - self.pos(self.consumer.rhead)
        &&& self.dist(self.tail, self.producer.wtail) == self.pos(self.producer.wtail) - self.pos(self.tail)
        &&& (self.producer.busy ==> Self::inc(self.producer.wtail, self.len()) != self.head)
        &&& (self.consumer.busy ==> self.consumer.rhead != self.tail)
    }

    /// Cached indices are stale but conservative.
    #[invariant]
    pub fn cached_views(&self) -> bool {
        &&& self.dist(self.producer.seen_head, self.producer.wtail) >= self.pos(self.producer.wtail)
        &&& (self.producer.busy ==> Self::inc(self.producer.wtail, self.len()) != self.producer.seen_head)
        &&& self.dist(self.consumer.rhead, self.consumer.seen_tail) <= self.dist(self.consumer.rhead, self.tail)
        &&& (self.consumer.busy ==> self.consumer.rhead != self.consumer.seen_tail)
    }

    #[invariant]
    pub fn counts(&self) -> bool {
        &&& (self.consumer.busy ==> self.consumer.recv.len() >= 1)
        &&& self.done() + self.dist(self.consumer.rhead, self.tail) == self.producer.sent.len()
        &&& self.producer.pending.len() == self.dist(self.tail, self.producer.wtail)
    }

    /// Functional correctness: received is a prefix of sent.
    #[invariant]
    pub fn fifo(&self) -> bool {
        &&& self.consumer.recv.len() <= self.producer.sent.len()
        &&& forall|k: int| 0 <= k < self.consumer.recv.len()
                ==> #[trigger] self.consumer.recv[k] == self.producer.sent[k]
    }

    #[invariant]
    pub fn slots(&self) -> bool {
        forall|i: nat| i < self.len() ==> #[trigger] self.valid_slot(i)
    }

    init!{
        initialize(cells: Seq<CellId>, storage: Map<nat, PointsTo<T>>) {
            require(cells.len() > 1);
            require(forall|i: nat| i < cells.len() ==>
                #[trigger] storage.dom().contains(i)
                && storage[i].id() == cells[i as int]
                && storage[i].is_uninit());
            init cells = cells;
            init storage = storage;
            init head = 0;
            init tail = 0;
            init producer = ProducerState {
                tail: 0, wtail: 0, seen_head: 0, busy: false,
                sent: Seq::empty(), pending: Seq::empty() };
            init consumer = ConsumerState {
                head: 0, rhead: 0, seen_tail: 0, busy: false, recv: Seq::empty() };
        }
    }

    // ---------------- producer ----------------

    /// Re-read the shared head (performed inside the atomic load).
    transition!{
        produce_refresh() {
            require(!pre.producer.busy);
            update producer = ProducerState { seen_head: pre.head, ..pre.producer };
        }
    }

    /// Take the free slot at `wtail` (pure ghost step, no atomic).
    transition!{
        produce_start() {
            require(!pre.producer.busy);
            let w = pre.producer.wtail;
            require(Self::inc(w, pre.cells.len()) != pre.producer.seen_head);
            update producer = ProducerState { busy: true, ..pre.producer };
            withdraw storage -= [w => let perm] by {
                assert(pre.valid_slot(w));
            };
            assert(perm.id() == pre.cells[w as int] && perm.is_uninit()) by {
                assert(pre.valid_slot(w));
            };
        }
    }

    /// Return the now-written slot; it becomes "written, unpublished".
    transition!{
        produce_end(perm: PointsTo<T>) {
            require(pre.producer.busy);
            let w = pre.producer.wtail;
            require(perm.id() == pre.cells[w as int] && perm.is_init());
            update producer = ProducerState {
                wtail: Self::inc(w, pre.cells.len()),
                busy: false,
                pending: pre.producer.pending.push(perm.value()),
                ..pre.producer };
            deposit storage += [w => perm] by {
                assert(pre.valid_slot(w));
            };
        }
    }

    /// Publish the batch: `tail := wtail` (performed inside the atomic store).
    transition!{
        produce_publish() {
            require(!pre.producer.busy);
            update tail = pre.producer.wtail;
            update producer = ProducerState {
                tail: pre.producer.wtail,
                sent: pre.producer.sent + pre.producer.pending,
                pending: Seq::empty(),
                ..pre.producer };
        }
    }

    // ---------------- consumer ----------------

    /// Re-read the shared tail (performed inside the atomic load).
    transition!{
        consume_refresh() {
            require(!pre.consumer.busy);
            update consumer = ConsumerState { seen_tail: pre.tail, ..pre.consumer };
        }
    }

    /// Take the full slot at `rhead` (pure ghost step).
    transition!{
        consume_start() {
            require(!pre.consumer.busy);
            let r = pre.consumer.rhead;
            require(r != pre.consumer.seen_tail);
            birds_eye let perm = pre.storage[r];
            withdraw storage -= [r => perm] by {
                assert(pre.valid_slot(r));
            };
            update consumer = ConsumerState {
                busy: true, recv: pre.consumer.recv.push(perm.value()), ..pre.consumer };
            assert(perm.id() == pre.cells[r as int] && perm.is_init()) by {
                assert(pre.valid_slot(r));
            };
        }
    }

    /// Return the emptied slot; it becomes "consumed, unreleased".
    transition!{
        consume_end(perm: PointsTo<T>) {
            require(pre.consumer.busy);
            let r = pre.consumer.rhead;
            require(perm.id() == pre.cells[r as int] && perm.is_uninit());
            update consumer = ConsumerState {
                rhead: Self::inc(r, pre.cells.len()), busy: false, ..pre.consumer };
            deposit storage += [r => perm] by {
                assert(pre.valid_slot(r));
            };
        }
    }

    /// Release the batch: `head := rhead` (performed inside the atomic store).
    transition!{
        consume_release() {
            require(!pre.consumer.busy);
            update head = pre.consumer.rhead;
            update consumer = ConsumerState { head: pre.consumer.rhead, ..pre.consumer };
        }
    }

    /// Anyone holding both end tokens learns the FIFO relation.
    property!{
        recv_is_prefix_of_sent() {
            assert(pre.consumer.recv.is_prefix_of(pre.producer.sent + pre.producer.pending)) by {
                let all = pre.producer.sent + pre.producer.pending;
                assert forall|k: int| 0 <= k < pre.consumer.recv.len()
                    implies pre.consumer.recv[k] == all[k] by {
                    assert(pre.consumer.recv[k] == pre.producer.sent[k]);
                };
                assert(pre.consumer.recv =~= all.subrange(0, pre.consumer.recv.len() as int));
            };
        }
    }

    // ---------------- inductiveness proofs ----------------

    #[inductive(initialize)]
    fn initialize_inductive(post: Self, cells: Seq<CellId>, storage: Map<nat, PointsTo<T>>) {
        assert forall|i: nat| i < post.len() implies post.valid_slot(i) by {
            assert(storage.dom().contains(i));
        }
    }

    #[inductive(produce_refresh)]
    fn produce_refresh_inductive(pre: Self, post: Self) {
        assert forall|i: nat| i < post.len() implies post.valid_slot(i) by {
            assert(pre.valid_slot(i));
        }
    }

    #[inductive(produce_start)]
    fn produce_start_inductive(pre: Self, post: Self) {
        assert forall|i: nat| i < post.len() implies post.valid_slot(i) by {
            assert(pre.valid_slot(i));
        }
    }

    #[inductive(produce_end)]
    fn produce_end_inductive(pre: Self, post: Self, perm: PointsTo<T>) {
        let w = pre.producer.wtail;
        assert(post.pos(post.producer.wtail) == pre.pos(w) + 1);
        assert forall|i: nat| i < post.len() implies post.valid_slot(i) by {
            assert(pre.valid_slot(i));
        }
    }

    #[inductive(produce_publish)]
    fn produce_publish_inductive(pre: Self, post: Self) {
        assert forall|i: nat| i < post.len() implies post.valid_slot(i) by {
            assert(pre.valid_slot(i));
            let p = pre.pos(i);
            let r = pre.pos(pre.consumer.rhead);
            let t = pre.pos(pre.tail);
            if t <= p < pre.pos(pre.producer.wtail) && !pre.is_checked_out(i) {
                assert(pre.done() + (p - r) == pre.producer.sent.len() + (p - t));
            }
        }
        assert forall|k: int| 0 <= k < post.consumer.recv.len()
            implies #[trigger] post.consumer.recv[k] == post.producer.sent[k] by {
            assert(pre.consumer.recv[k] == pre.producer.sent[k]);
        }
    }

    #[inductive(consume_refresh)]
    fn consume_refresh_inductive(pre: Self, post: Self) {
        assert forall|i: nat| i < post.len() implies post.valid_slot(i) by {
            assert(pre.valid_slot(i));
        }
    }

    #[inductive(consume_start)]
    fn consume_start_inductive(pre: Self, post: Self) {
        let r = pre.consumer.rhead;
        assert(pre.valid_slot(r));
        assert forall|k: int| 0 <= k < post.consumer.recv.len()
            implies #[trigger] post.consumer.recv[k] == post.producer.sent[k] by {
            if k < pre.consumer.recv.len() {
                assert(pre.consumer.recv[k] == pre.producer.sent[k]);
            }
        }
        assert forall|i: nat| i < post.len() implies post.valid_slot(i) by {
            assert(pre.valid_slot(i));
        }
    }

    #[inductive(consume_end)]
    fn consume_end_inductive(pre: Self, post: Self, perm: PointsTo<T>) {
        let r = pre.consumer.rhead;
        assert(post.pos(post.consumer.rhead) == pre.pos(r) + 1);
        assert forall|i: nat| i < post.len() implies post.valid_slot(i) by {
            assert(pre.valid_slot(i));
        }
    }

    #[inductive(consume_release)]
    fn consume_release_inductive(pre: Self, post: Self) {
        let r = pre.consumer.rhead;
        assert forall|i: nat| i < post.len() implies post.valid_slot(i) by {
            assert(pre.valid_slot(i));
            if pre.pos(i) >= pre.pos(r) {
                assert(post.pos(i) == pre.pos(i) - pre.pos(r));
            } else {
                assert(post.pos(i) >= post.pos(pre.producer.wtail));
            }
        }
    }
}}

struct_with_invariants!{
    /// The shared part of the queue. `head` and `tail` are separated by padding
    /// so the producer and consumer do not false-share a cache line.
    #[repr(C)]
    pub struct Queue<T> {
        buffer: Vec<PCell<T>>,
        instance: Tracked<Spsc::Instance<T>>,
        _pad0: [u64; 8],
        head: AtomicU64<_, Spsc::head<T>, _>,
        _pad1: [u64; 8],
        tail: AtomicU64<_, Spsc::tail<T>, _>,
        _pad2: [u64; 8],
    }

    pub closed spec fn wf(&self) -> bool {
        predicate {
            &&& self.instance@.cells().len() == self.buffer@.len()
            &&& forall|i: int| 0 <= i < self.buffer@.len() ==>
                    self.instance@.cells()[i] == #[trigger] self.buffer@[i].id()
        }

        invariant on head with (instance) is (v: u64, g: Spsc::head<T>) {
            &&& g.instance_id() == instance@.id()
            &&& g.value() == v as nat
            &&& (v as nat) < instance@.cells().len()
        }

        invariant on tail with (instance) is (v: u64, g: Spsc::tail<T>) {
            &&& g.instance_id() == instance@.id()
            &&& g.value() == v as nat
            &&& (v as nat) < instance@.cells().len()
        }
    }
}

/// The sending end. Owned by exactly one thread (moved, never shared).
pub struct Producer<T> {
    queue: Arc<Queue<T>>,
    wtail: usize,
    cached_head: usize,
    unpublished: usize,
    batch: usize,
    token: Tracked<Spsc::producer<T>>,
}

/// The receiving end. Owned by exactly one thread.
pub struct Consumer<T> {
    queue: Arc<Queue<T>>,
    rhead: usize,
    cached_tail: usize,
    unreleased: usize,
    batch: usize,
    token: Tracked<Spsc::consumer<T>>,
}

impl<T> Producer<T> {
    pub closed spec fn wf(&self) -> bool {
        &&& self.inv()
        &&& self.unpublished < self.batch
    }

    closed spec fn inv(&self) -> bool {
        &&& self.queue.wf()
        &&& self.token@.instance_id() == self.queue.instance@.id()
        &&& self.token@.value().wtail == self.wtail as nat
        &&& self.token@.value().seen_head == self.cached_head as nat
        &&& !self.token@.value().busy
        &&& (self.wtail as int) < self.queue.buffer@.len()
        &&& 1 <= self.batch
    }

    pub closed spec fn id(&self) -> InstanceId {
        self.token@.instance_id()
    }

    /// Ghost: every value pushed so far (published or still pending), in order.
    pub closed spec fn sent(&self) -> Seq<T> {
        self.token@.value().sent + self.token@.value().pending
    }

    /// Make all written values visible to the consumer (one atomic store).
    pub fn flush(&mut self)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).id() == old(self).id(),
            final(self).sent() == old(self).sent(),
    {
        self.publish();
    }

    fn publish(&mut self)
        requires
            old(self).inv(),
        ensures
            final(self).inv(),
            final(self).id() == old(self).id(),
            final(self).sent() == old(self).sent(),
            final(self).queue == old(self).queue,
            final(self).wtail == old(self).wtail,
            final(self).cached_head == old(self).cached_head,
            final(self).batch == old(self).batch,
            final(self).unpublished == 0,
    {
        let queue = &*self.queue;
        let w = self.wtail;
        atomic_with_ghost!(&queue.tail => store(w as u64);
            ghost tail_token => {
                queue.instance.borrow().produce_publish(&mut tail_token, self.token.borrow_mut());
            }
        );
        self.unpublished = 0;
        proof {
            assert(self.sent() =~= old(self).sent());
        }
    }

    /// Non-blocking push. Returns the value back if the ring is full.
    pub fn try_push(&mut self, v: T) -> (r: Result<(), T>)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).id() == old(self).id(),
            match r {
                Ok(()) => final(self).sent() == old(self).sent().push(v),
                Err(back) => back == v && final(self).sent() == old(self).sent(),
            },
    {
        let len = self.queue.buffer.len();
        let next = if self.wtail + 1 == len { 0 } else { self.wtail + 1 };
        if next == self.cached_head {
            // Looks full from the cached view. Publish what we have (so the
            // consumer can make progress), then re-read the shared head.
            self.publish();
            let queue = &*self.queue;
            let head = atomic_with_ghost!(&queue.head => load();
                returning head;
                ghost head_token => {
                    queue.instance.borrow().produce_refresh(&head_token, self.token.borrow_mut());
                }
            );
            self.cached_head = head as usize;
            if next == self.cached_head {
                return Err(v);
            }
        }
        let queue = &*self.queue;
        let tracked mut perm = queue.instance.borrow().produce_start(self.token.borrow_mut());
        queue.buffer[self.wtail].put(Tracked(&mut perm), v);
        proof {
            queue.instance.borrow().produce_end(perm, perm, self.token.borrow_mut());
        }
        self.wtail = next;
        self.unpublished = self.unpublished + 1;
        proof {
            assert(self.sent() =~= old(self).sent().push(v));
        }
        if self.unpublished == self.batch {
            self.publish();
        }
        Ok(())
    }

    /// Blocking push: spins while the ring is full.
    pub fn push(&mut self, value: T)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).id() == old(self).id(),
            final(self).sent() == old(self).sent().push(value),
    {
        let mut v = value;
        loop
            invariant
                self.wf(),
                self.id() == old(self).id(),
                self.sent() == old(self).sent(),
                v == value,
        {
            match self.try_push(v) {
                Ok(()) => return,
                Err(back) => {
                    v = back;
                    cpu_relax();
                }
            }
        }
    }
}

impl<T> Consumer<T> {
    pub closed spec fn wf(&self) -> bool {
        &&& self.inv()
        &&& self.unreleased < self.batch
    }

    closed spec fn inv(&self) -> bool {
        &&& self.queue.wf()
        &&& self.token@.instance_id() == self.queue.instance@.id()
        &&& self.token@.value().rhead == self.rhead as nat
        &&& self.token@.value().seen_tail == self.cached_tail as nat
        &&& !self.token@.value().busy
        &&& (self.rhead as int) < self.queue.buffer@.len()
        &&& 1 <= self.batch
    }

    pub closed spec fn id(&self) -> InstanceId {
        self.token@.instance_id()
    }

    /// Ghost: every value popped so far, in order.
    pub closed spec fn recv(&self) -> Seq<T> {
        self.token@.value().recv
    }

    /// Hand all read slots back to the producer (one atomic store).
    pub fn release(&mut self)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).id() == old(self).id(),
            final(self).recv() == old(self).recv(),
    {
        self.release_inner();
    }

    fn release_inner(&mut self)
        requires
            old(self).inv(),
        ensures
            final(self).inv(),
            final(self).id() == old(self).id(),
            final(self).recv() == old(self).recv(),
            final(self).queue == old(self).queue,
            final(self).rhead == old(self).rhead,
            final(self).cached_tail == old(self).cached_tail,
            final(self).batch == old(self).batch,
            final(self).unreleased == 0,
    {
        let queue = &*self.queue;
        let r = self.rhead;
        atomic_with_ghost!(&queue.head => store(r as u64);
            ghost head_token => {
                queue.instance.borrow().consume_release(&mut head_token, self.token.borrow_mut());
            }
        );
        self.unreleased = 0;
    }

    /// Non-blocking pop. `None` if the ring is empty.
    pub fn try_pop(&mut self) -> (r: Option<T>)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).id() == old(self).id(),
            match r {
                Some(v) => final(self).recv() == old(self).recv().push(v),
                None => final(self).recv() == old(self).recv(),
            },
    {
        let len = self.queue.buffer.len();
        if self.rhead == self.cached_tail {
            // Looks empty: give back what we read, then re-read the shared tail.
            self.release_inner();
            let queue = &*self.queue;
            let tail = atomic_with_ghost!(&queue.tail => load();
                returning tail;
                ghost tail_token => {
                    queue.instance.borrow().consume_refresh(&tail_token, self.token.borrow_mut());
                }
            );
            self.cached_tail = tail as usize;
            if self.rhead == self.cached_tail {
                return None;
            }
        }
        let queue = &*self.queue;
        let next = if self.rhead + 1 == len { 0 } else { self.rhead + 1 };
        let tracked (_, Tracked(mut perm)) = queue.instance.borrow().consume_start(self.token.borrow_mut());
        let v = queue.buffer[self.rhead].take(Tracked(&mut perm));
        proof {
            queue.instance.borrow().consume_end(perm, perm, self.token.borrow_mut());
        }
        self.rhead = next;
        self.unreleased = self.unreleased + 1;
        if self.unreleased == self.batch {
            self.release_inner();
        }
        Some(v)
    }

    /// Blocking pop: spins while the ring is empty.
    pub fn pop(&mut self) -> (v: T)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).id() == old(self).id(),
            final(self).recv() == old(self).recv().push(v),
    {
        loop
            invariant
                self.wf(),
                self.id() == old(self).id(),
                self.recv() == old(self).recv(),
        {
            if let Some(v) = self.try_pop() {
                return v;
            }
            cpu_relax();
        }
    }
}

/// Create a ring with `cap` slots (holds up to `cap - 1` items). Each side
/// touches the shared atomics at most once per `batch` items in steady state.
pub fn channel<T>(cap: usize, batch: usize) -> (pc: (Producer<T>, Consumer<T>))
    requires
        cap > 1,
        batch >= 1,
    ensures
        pc.0.wf(),
        pc.1.wf(),
        pc.0.id() == pc.1.id(),
        pc.0.sent() == Seq::<T>::empty(),
        pc.1.recv() == Seq::<T>::empty(),
{
    let mut buffer: Vec<PCell<T>> = Vec::with_capacity(cap);
    let tracked mut perms = Map::<nat, PointsTo<T>>::tracked_empty();
    while buffer.len() < cap
        invariant
            forall|j: nat| j < buffer@.len() ==>
                #[trigger] perms.dom().contains(j)
                && buffer@[j as int].id() == perms[j].id()
                && perms[j].is_uninit(),
        decreases cap - buffer.len(),
    {
        let ghost i = buffer.len();
        let (cell, Tracked(perm)) = PCell::empty();
        buffer.push(cell);
        proof {
            perms.tracked_insert(i as nat, perm);
        }
        assert forall|j: nat| j < buffer@.len() implies
            #[trigger] perms.dom().contains(j)
            && buffer@[j as int].id() == perms[j].id()
            && perms[j].is_uninit() by {
            if j < i { assert(perms.dom().contains(j)); }
        }
    }
    let ghost cells = Seq::new(buffer@.len(), |i: int| buffer@[i].id());
    let tracked (
        Tracked(instance),
        Tracked(head_token),
        Tracked(tail_token),
        Tracked(producer_token),
        Tracked(consumer_token),
    ) = Spsc::Instance::initialize(cells, perms, perms);
    let tracked_inst: Tracked<Spsc::Instance<T>> = Tracked(instance.clone());
    let head = AtomicU64::new(Ghost(tracked_inst), 0, Tracked(head_token));
    let tail = AtomicU64::new(Ghost(tracked_inst), 0, Tracked(tail_token));
    let queue = Arc::new(Queue {
        buffer,
        instance: Tracked(instance),
        _pad0: [0; 8],
        head,
        _pad1: [0; 8],
        tail,
        _pad2: [0; 8],
    });
    let p = Producer {
        queue: queue.clone(),
        wtail: 0,
        cached_head: 0,
        unpublished: 0,
        batch,
        token: Tracked(producer_token),
    };
    let c = Consumer {
        queue,
        rhead: 0,
        cached_tail: 0,
        unreleased: 0,
        batch,
        token: Tracked(consumer_token),
    };
    proof {
        assert(p.sent() =~= Seq::<T>::empty());
    }
    (p, c)
}

/// Zero-cost proof step: given both ends of one queue (e.g. after joining the
/// threads that used them), conclude that everything received is a prefix of
/// everything sent.
pub fn fifo_lemma<T>(p: &Producer<T>, c: &Consumer<T>)
    requires
        p.wf(),
        c.wf(),
        p.id() == c.id(),
    ensures
        c.recv().is_prefix_of(p.sent()),
{
    proof {
        p.queue.instance.borrow().recv_is_prefix_of_sent(p.token.borrow(), c.token.borrow());
    }
}

/// Spin-wait hint (`pause`). Trusted: it has no effect on program state.
#[verifier::external_body]
#[inline(always)]
pub fn cpu_relax() {
    std::hint::spin_loop();
}

} // verus!
