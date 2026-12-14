//! The core's heap reserve: what keeps one container from stopping the
//! machine by using up the heap.
//!
//! The core's heap (`guest/rt.rs`) is split into one arena per container,
//! one for the core itself, and this reserve. Everything the core allocates
//! while it works for container `k` (a system call of `k`, or restarting it)
//! comes from `k`'s arena, so a container that fills or fragments its arena
//! hurts only itself. When `k`'s arena cannot serve an allocation in the
//! middle of a call, the allocation comes from `k`'s segment of the reserve
//! instead, the call finishes, and the core then ends `k` and restarts it
//! (`guest/core.rs`). A restart is allowed only once every block `k` took
//! from its segment has been freed, and an empty segment starts again from
//! its beginning.
//!
//! Proven here, for every sequence of calls:
//!
//! * **Segments never overlap.** Segment `s` hands out only addresses inside
//!   `[base + s * SEG, base + (s + 1) * SEG)`, each block inside it, aligned
//!   as asked, and never overlapping a block still live in that segment.
//! * **An empty segment has room for a whole call.** Once segment `s` is
//!   empty its whole `SEG` is free, and a block is refused exactly when it
//!   does not fit after what has been handed out since, at the next
//!   multiple of its alignment. So the allocations made from it until it is
//!   empty again succeed whenever their sizes, each with the padding its
//!   alignment can cost (one byte less than the alignment), add up to at
//!   most `SEG`. The padding counts: a byte and then a page-aligned page
//!   take two pages.
//!
//! So the core can run out of heap only if a single call of one container
//! allocates more than `SEG` (1 MiB) on top of what its own arena had left.
//! That every call stays under it is measured, not proven: the core records
//! the most any one call allocated (`rt::op_peak`), the tests print it and the
//! fuzz build fails if it ever goes over `SEG`. An allocation that may fail and is
//! taken from the container's arena alone (`rt::arena_only`: LOAD's image)
//! never reaches the reserve, so is not counted.
//!
//! Trusted: the arenas themselves (`guest/rt.rs`), and that the allocator
//! calls `free` once for each block it handed out of a segment.

#![allow(unused_imports)]

use vstd::prelude::*;

verus! {

/// One segment per container (16) and one for the core.
pub const SEGS: usize = 17;
/// Bytes per segment: the most one call may allocate from it.
pub const SEG: usize = 0x10_0000;

/// `x` rounded up to a multiple of `a`.
pub open spec fn round_up(x: int, a: int) -> int {
    if x % a == 0 { x } else { x + (a - x % a) }
}

/// Rounding `x` up to `a` adds less than `a` and gives a multiple of `a`.
proof fn lemma_round_up(x: int, a: int)
    requires
        0 <= x,
        0 < a,
    ensures
        x <= round_up(x, a) < x + a,
        round_up(x, a) % a == 0,
        x % a == 0 ==> round_up(x, a) == x,
        x % a != 0 ==> round_up(x, a) == x + (a - x % a),
{
    vstd::arithmetic::div_mod::lemma_fundamental_div_mod(x, a);
    vstd::arithmetic::div_mod::lemma_mod_bound(x, a);
    if x % a != 0 {
        let q = x / a;
        assert(round_up(x, a) == a * (q + 1)) by (nonlinear_arith)
            requires
                x == a * q + x % a,
                round_up(x, a) == x + (a - x % a),
        ;
        vstd::arithmetic::div_mod::lemma_mod_multiples_basic(q + 1, a);
        assert((q + 1) * a == a * (q + 1)) by (nonlinear_arith);
    }
}

pub struct Reserve {
    /// Bytes of segment `s` handed out since it was last empty (its next free offset).
    bump: [usize; SEGS],
    /// Blocks of segment `s` not yet freed.
    live: [usize; SEGS],
}

impl Reserve {
    pub closed spec fn wf(&self) -> bool {
        forall|s: int| 0 <= s < SEGS ==> {
            &&& #[trigger] self.bump[s] <= SEG
            &&& (self.live[s] == 0 ==> self.bump[s] == 0)
            &&& self.live[s] <= self.bump[s]
        }
    }

    /// Bytes of segment `s` handed out since it was last empty: every block
    /// still live in it lies below this offset.
    pub closed spec fn used(&self, s: int) -> int {
        self.bump[s] as int
    }

    pub closed spec fn blocks(&self, s: int) -> int {
        self.live[s] as int
    }

    pub const fn new() -> (r: Reserve)
        ensures
            r.wf(),
            forall|s: int| 0 <= s < SEGS ==> #[trigger] r.used(s) == 0 && r.blocks(s) == 0,
    {
        Reserve { bump: [0; SEGS], live: [0; SEGS] }
    }

    /// An empty segment has nothing handed out: its whole `SEG` is free.
    pub proof fn lemma_empty(&self, s: int)
        requires
            self.wf(),
            0 <= s < SEGS,
            self.blocks(s) == 0,
        ensures
            self.used(s) == 0,
    {
    }

    pub fn is_empty(&self, s: usize) -> (r: bool)
        requires
            self.wf(),
            s < SEGS,
        ensures
            r == (self.blocks(s as int) == 0),
    {
        self.live[s] == 0
    }

    /// A block of `size` (at least 1) bytes aligned to `align` from segment `s`: its offset
    /// in the segment. It lies after everything still live in the segment and
    /// inside it. None, changing nothing, exactly when it does not fit.
    pub fn alloc(&mut self, s: usize, size: usize, align: usize) -> (r: Option<usize>)
        requires
            old(self).wf(),
            s < SEGS,
            0 < size,
            0 < align <= SEG,
        ensures
            final(self).wf(),
            r is None <==> round_up(old(self).used(s as int), align as int) + size > SEG,
            r is None ==> *final(self) == *old(self),
            // Room for the block and the most padding its alignment can cost
            // (one byte less than the alignment) is always enough, and a
            // block never takes more than that: so the blocks of one call
            // are all served from an empty segment when these add up to `SEG`.
            old(self).used(s as int) + size + (align - 1) <= SEG ==> r is Some,
            r is Some ==> final(self).used(s as int) <= old(self).used(s as int) + size + (align - 1),
            r matches Some(off) ==> {
                &&& off as int == round_up(old(self).used(s as int), align as int)
                &&& off % align == 0
                &&& old(self).used(s as int) <= off
                &&& off + size <= SEG
                &&& final(self).used(s as int) == off + size
                &&& final(self).blocks(s as int) == old(self).blocks(s as int) + 1
                &&& forall|t: int| 0 <= t < SEGS && t != s ==> final(self).used(t) == old(self).used(t) && final(self).blocks(t) == old(self).blocks(t)
            },
    {
        let ghost old_self = *self;
        let b = self.bump[s];
        proof {
            let si = s as int;
            assert(self.bump[si] <= SEG);
            assert(self.live[si] <= self.bump[si]);
            assert(b <= SEG);
            lemma_round_up(b as int, align as int);
        }
        let pad = if b % align == 0 { 0 } else { align - b % align };
        proof {
            vstd::arithmetic::div_mod::lemma_mod_bound(b as int, align as int);
            assert(pad <= align);
            assert(pad as int == round_up(b as int, align as int) - b);
        }
        // b <= SEG and pad <= align <= SEG: no overflow.
        let off = b + pad;
        if off > SEG || size > SEG - off {
            return None;
        }
        self.bump[s] = off + size;
        self.live[s] = self.live[s] + 1;
        proof {
            assert forall|t: int| 0 <= t < SEGS implies {
                &&& #[trigger] self.bump[t] <= SEG
                &&& (self.live[t] == 0 ==> self.bump[t] == 0)
                &&& self.live[t] <= self.bump[t]
            } by {
                if t != s as int {
                    assert(self.bump[t] == old_self.bump[t] && self.live[t] == old_self.live[t]);
                }
            }
        }
        Some(off)
    }

    /// One block of segment `s` is freed. When none is left the segment is
    /// empty again and starts over from its beginning.
    pub fn free(&mut self, s: usize)
        requires
            old(self).wf(),
            s < SEGS,
        ensures
            final(self).wf(),
            old(self).blocks(s as int) > 0 ==> final(self).blocks(s as int) == old(self).blocks(s as int) - 1,
            final(self).blocks(s as int) == 0 ==> final(self).used(s as int) == 0,
            final(self).blocks(s as int) > 0 ==> final(self).used(s as int) == old(self).used(s as int),
            forall|t: int| 0 <= t < SEGS && t != s ==> final(self).used(t) == old(self).used(t) && final(self).blocks(t) == old(self).blocks(t),
    {
        if self.live[s] > 0 {
            self.live[s] = self.live[s] - 1;
            if self.live[s] == 0 {
                self.bump[s] = 0;
            }
        }
    }
}

/// Where offset `off` of segment `s` is, for a reserve starting at `base`:
/// inside segment `s`, so two segments never share an address.
pub fn seg_addr(base: usize, s: usize, off: usize, size: usize) -> (a: usize)
    requires
        base + SEGS * SEG <= usize::MAX,
        s < SEGS,
        off + size <= SEG,
    ensures
        a == base + s * SEG + off,
        base + s * SEG <= a,
        a + size <= base + (s + 1) * SEG,
{
    proof {
        assert((s + 1) * SEG <= SEGS * SEG) by (nonlinear_arith)
            requires
                s < SEGS,
        ;
        assert((s + 1) * SEG == s * SEG + SEG) by (nonlinear_arith);
    }
    base + s * SEG + off
}

/// The segment an address of the reserve is in, if it is in one.
pub fn seg_of(base: usize, a: usize) -> (r: Option<usize>)
    requires
        base + SEGS * SEG <= usize::MAX,
    ensures
        r matches Some(s) ==> s < SEGS && base + s * SEG <= a < base + (s + 1) * SEG,
        r is None ==> a < base || a >= base + SEGS * SEG,
{
    if a < base || a - base >= SEGS * SEG {
        return None;
    }
    let s = (a - base) / SEG;
    proof {
        let d = (a - base) as int;
        vstd::arithmetic::div_mod::lemma_fundamental_div_mod(d, SEG as int);
        vstd::arithmetic::div_mod::lemma_mod_bound(d, SEG as int);
        assert(s * SEG <= d < (s + 1) * SEG) by (nonlinear_arith)
            requires
                s == d / (SEG as int),
                d == SEG * (d / (SEG as int)) + d % (SEG as int),
                0 <= d % (SEG as int),
                d % (SEG as int) < SEG,
        ;
        assert(s < SEGS) by (nonlinear_arith)
            requires
                s * SEG <= d < SEGS * SEG,
        ;
    }
    Some(s)
}

} // verus!
