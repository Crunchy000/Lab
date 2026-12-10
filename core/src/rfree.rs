//! Verified lock-free stack of remotely freed blocks.
//!
//! Every per-core heap arena (and every CPU's cache) has one of these. A CPU
//! that frees a block it does not own pushes the block here; the owner takes
//! the whole list back with one swap and returns the blocks to its arena.
//! Many pushers, one taker, no lock (a Treiber stack whose pop is "take all",
//! so it has no ABA problem: nothing is ever popped from the middle).
//!
//! The block itself holds the list node, `[next, tag]`. Writing that node is
//! only allowed with the block's ghost `PointsTo<Node>` permission, which
//! exists once. The pusher writes the node while it still holds the
//! permission and hands the permission to the stack in the same atomic step
//! as the compare-and-swap that publishes the block. The stack's invariant
//! keeps every published node's permission, with a ghost list of the
//! addresses in order. Verus proves:
//!
//! * a node is never written after it is published, and the taker only reads
//!   nodes it holds the permission for (no data race on the links);
//! * the published list is exactly the ghost list: each `next` points at the
//!   following block, the last at 0, with no address twice (no cycle), so the
//!   taker's walk visits every pushed block once and ends;
//! * a block pushed twice cannot be (its permission exists once), and a block
//!   at address 0 cannot be pushed.
//!
//! Trusted: the caller (`guest/rt.rs`) makes a block's permission when the
//! block is freed, which is where the allocator's own bookkeeping stands in
//! for the proof that nobody else is using the block.

#![allow(unused_imports, unused_braces)]

use vstd::atomic_ghost::*;
#[cfg(verus_keep_ghost)]
use vstd::modes::tracked_swap;
use vstd::prelude::*;
use vstd::simple_pptr::{PPtr, PointsTo};

verus! {

/// The list node a freed block holds: the next block, and the caller's tag
/// (`rt.rs` keeps the block's size and alignment there).
#[derive(Clone, Copy)]
pub struct Node {
    pub next: usize,
    pub tag: usize,
}

global size_of Node == 16;

/// The published list: each node's permission, and the addresses in order.
pub tracked struct Chain {
    pub tracked perms: Map<usize, PointsTo<Node>>,
    pub ghost list: Seq<usize>,
}

/// The block after the `i`th, or 0 after the last.
pub open spec fn next_of(list: Seq<usize>, i: int) -> usize {
    if i + 1 < list.len() { list[i + 1] } else { 0 }
}

/// `head` starts the list `list`, whose nodes `perms` holds, linked in order.
pub open spec fn chain_ok(head: usize, perms: Map<usize, PointsTo<Node>>, list: Seq<usize>) -> bool {
    &&& head == (if list.len() == 0 { 0usize } else { list[0] })
    &&& list.no_duplicates()
    &&& forall|i: int| 0 <= i < list.len() ==> {
            &&& #[trigger] list[i] != 0
            &&& perms.dom().contains(list[i])
            &&& perms[list[i]].addr() == list[i]
            &&& perms[list[i]].is_init()
            &&& perms[list[i]].value().next == next_of(list, i)
        }
}

impl Chain {
    pub proof fn empty() -> (tracked c: Chain)
        ensures chain_ok(0, c.perms, c.list), c.list.len() == 0,
    {
        Chain { perms: Map::tracked_empty(), list: Seq::empty() }
    }
}

struct_with_invariants!{
    /// The stack. Anyone may push; only the owner takes.
    pub struct Stack {
        head: AtomicUsize<_, Chain, _>,
    }

    pub closed spec fn wf(&self) -> bool {
        invariant on head is (v: usize, g: Chain) {
            chain_ok(v, g.perms, g.list)
        }
    }
}

impl Stack {
    pub const fn new() -> (s: Self)
        ensures s.wf(),
    {
        Stack { head: AtomicUsize::new(Ghost(()), 0, Tracked(Chain::empty())) }
    }

    /// Whether the stack looks empty (a hint: pushes may land at any time).
    pub fn is_empty(&self) -> bool
        requires self.wf(),
    {
        let h = atomic_with_ghost!(&self.head => load(); ghost g => { });
        h == 0
    }

    /// Publish the block at `p`, tagged `tag`. `perm` is the block's
    /// permission; it goes to the stack. Lock-free, not wait-free: a CAS
    /// fails only because another push succeeded.
    #[verifier::exec_allows_no_decreases_clause]
    pub fn push(&self, p: usize, tag: usize, Tracked(perm): Tracked<PointsTo<Node>>)
        requires
            self.wf(),
            perm.addr() == p,
    {
        proof { perm.is_nonnull(); }
        let tracked mut slot: Option<PointsTo<Node>> = Some(perm);
        let ptr = PPtr::<Node>::from_addr(p);
        let mut head = atomic_with_ghost!(&self.head => load(); ghost g => { });
        loop
            invariant
                self.wf(),
                p != 0,
                slot is Some,
                slot->0.addr() == p,
                ptr.addr() == p,
        {
            let tracked mut q = slot.tracked_take();
            assert(q.pptr() == ptr);
            ptr.write(Tracked(&mut q), Node { next: head, tag });
            proof { slot = Some(q); }
            let res = atomic_with_ghost!(&self.head => compare_exchange_weak(head, p);
                returning res;
                ghost g => {
                    if res is Ok {
                        let tracked mut q = slot.tracked_take();
                        if g.perms.dom().contains(p) {
                            q.is_distinct(g.perms.tracked_borrow(p));
                        }
                        let ghost old_list = g.list;
                        g.perms.tracked_insert(p, q);
                        g.list = seq![p] + old_list;
                        assert forall|i: int| 0 <= i < g.list.len() implies {
                            &&& #[trigger] g.list[i] != 0
                            &&& g.perms.dom().contains(g.list[i])
                            &&& g.perms[g.list[i]].addr() == g.list[i]
                            &&& g.perms[g.list[i]].is_init()
                            &&& g.perms[g.list[i]].value().next == next_of(g.list, i)
                        } by {
                            if i > 0 {
                                assert(g.list[i] == old_list[i - 1]);
                                assert(next_of(g.list, i) == next_of(old_list, i - 1));
                            }
                        }
                        assert(g.list.no_duplicates()) by {
                            assert forall|i: int, j: int|
                                0 <= i < g.list.len() && 0 <= j < g.list.len() && i != j
                                implies g.list[i] != g.list[j] by {
                                if i > 0 && j > 0 {
                                    assert(g.list[i] == old_list[i - 1]);
                                    assert(g.list[j] == old_list[j - 1]);
                                } else if i == 0 {
                                    assert(g.list[j] == old_list[j - 1]);
                                } else {
                                    assert(g.list[i] == old_list[i - 1]);
                                }
                            }
                        }
                    }
                }
            );
            match res {
                Ok(_) => return,
                Err(h) => head = h,
            }
        }
    }

    /// Take every published block, for the owner to walk.
    pub fn take_all(&self) -> (t: Taken)
        requires self.wf(),
        ensures t.wf(),
    {
        let tracked mut got = Chain::empty();
        let h = atomic_with_ghost!(&self.head => swap(0);
            returning h;
            ghost g => {
                tracked_swap(&mut got, &mut g);
            }
        );
        Taken { cur: h, chain: Tracked(got) }
    }
}

/// A list taken off a stack, walked by its owner.
pub struct Taken {
    cur: usize,
    chain: Tracked<Chain>,
}

impl Taken {
    pub closed spec fn wf(&self) -> bool {
        chain_ok(self.cur, self.chain@.perms, self.chain@.list)
    }

    /// The addresses still to come, in order.
    pub closed spec fn view(&self) -> Seq<usize> {
        self.chain@.list
    }

    /// The next block's address and tag, or `None` at the end. Each call
    /// shortens the list by one, so a walk ends.
    pub fn next(&mut self) -> (r: Option<(usize, usize)>)
        requires old(self).wf(),
        ensures
            final(self).wf(),
            old(self)@.len() == 0 ==> r is None && final(self)@ == old(self)@,
            old(self)@.len() > 0 ==> r is Some && r.unwrap().0 == old(self)@[0]
                && final(self)@ == old(self)@.drop_first(),
    {
        if self.cur == 0 {
            return None;
        }
        let p = self.cur;
        let ghost list = self.chain@.list;
        assert(list[0] != 0);
        let tracked perm = self.chain.borrow_mut().perms.tracked_remove(p);
        let n = PPtr::<Node>::from_addr(p).read(Tracked(&perm));
        self.cur = n.next;
        proof {
            self.chain.borrow_mut().list = list.drop_first();
            let ghost rest = list.drop_first();
            assert forall|i: int| 0 <= i < rest.len() implies {
                &&& #[trigger] rest[i] != 0
                &&& self.chain@.perms.dom().contains(rest[i])
                &&& self.chain@.perms[rest[i]].addr() == rest[i]
                &&& self.chain@.perms[rest[i]].is_init()
                &&& self.chain@.perms[rest[i]].value().next == next_of(rest, i)
            } by {
                assert(rest[i] == list[i + 1]);
                assert(list[i + 1] != list[0]);
                assert(next_of(rest, i) == next_of(list, i + 1));
            }
            assert(rest.no_duplicates()) by {
                assert forall|i: int, j: int|
                    0 <= i < rest.len() && 0 <= j < rest.len() && i != j
                    implies rest[i] != rest[j] by {
                    assert(rest[i] == list[i + 1]);
                    assert(rest[j] == list[j + 1]);
                }
            }
        }
        Some((p, n.tag))
    }
}

} // verus!
