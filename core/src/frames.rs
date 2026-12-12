//! Verified page pool: 4 KiB frames of RAM, handed out one at a time.
//!
//! Until now every process held whole 64 MiB units for its whole life
//! (`chunks.rs`), so a machine ran at most as many processes as it had
//! units, and each one cost its full size even when it used a few pages.
//! Clones of a frozen template (a Python interpreter with its imports done)
//! need almost none of that: a run reads the template's pages and owns only
//! the pages it writes. Those pages come from here.
//!
//! A pool is a run of whole units that no process was given at boot
//! (`apart_from` is the boot check), split into frames. Each core has a
//! pool of its own, reached only by that core with no lock (as each
//! process's chunk table is), so allocating and freeing never wait for
//! another core.
//!
//! Proven here:
//!
//! * **One owner per frame.** Each frame is free or owned by exactly one
//!   process (`owner`); the free list holds exactly the free frames, each
//!   once (`wf`). `alloc` gives a free frame and changes no other frame;
//!   `free` gives back only a frame the caller owns; `reclaim` frees every
//!   frame of one owner and touches no one else's.
//! * **Frames are apart.** Two frames never share a byte, every frame lies
//!   inside the pool, and a pool `apart_from` the boot plan shares no byte
//!   with any process's units (`lemma_frames_apart`, `lemma_in_pool`,
//!   `apart_from`).
//! * **Zero on transfer, when asked.** `alloc_zeroed` hands a frame over
//!   only once its memory is all zeros. `alloc` hands one over with
//!   whatever its last owner left in it, for a caller that is about to
//!   overwrite all of it (a copy-on-write fault copies a whole page); that
//!   caller's proof is where the page is shown to be filled before anyone
//!   can read it.
//!
//! The model of memory is ghost, as in `chunks.rs`: `Ram::z[f]` says frame
//! `f` is all zeros, and the one trusted step is `Ram::zero` (a `memset` of
//! the frame's 4 KiB in the platform code, `crate::zero_phys`).

#![allow(unused_imports)]

use alloc::vec::Vec;
use vstd::prelude::*;
use crate::mmu::{APP_PHYS0, APP_SIZE, TOTAL_UNITS, PA_LIMIT, UNIT_PAGES};

verus! {

pub const FRAME: u64 = 4096;
/// The owner of a free frame. Every other value is a process (or clone
/// slot) number.
pub const FREE: u16 = 0xffff;
/// The most frames one pool may have: every unit of the machine.
pub const MAX_FRAMES: u64 = TOTAL_UNITS * UNIT_PAGES;

/// Physical memory, as far as the proofs need it: which frames of this pool
/// are all zeros.
pub struct Ram {
    pub z: Ghost<Seq<bool>>,
    /// The pool's first unit: where frame `f` is (`frame_pa`).
    pub first: Ghost<nat>,
}

impl Ram {
    /// Wipe frame `f`, whose 4 KiB are at physical `pa`. Trusted: the write
    /// itself is one `memset` in the platform code, which may refuse (and
    /// then writes nothing).
    #[verifier::external_body]
    pub fn zero(&mut self, f: u32, pa: u64) -> (ok: bool)
        requires
            pa == frame_pa(old(self).first@, f as nat),
        ensures
            final(self).first@ == old(self).first@,
            ok ==> final(self).z@ == old(self).z@.update(f as int, true),
            !ok ==> final(self).z@ == old(self).z@,
    {
        crate::zero_phys(pa, FRAME)
    }
}

/// One core's pool: the frames of the machine's units `[first, first + units)`.
pub struct Pool {
    first: u64,
    units: u64,
    /// Per frame: `FREE`, or the process that owns it.
    owner: Vec<u16>,
    /// Every free frame, each once, in no order: a stack.
    free: Vec<u32>,
    ram: Ram,
}

/// The physical address of frame `f` of a pool starting at machine unit `first`.
pub open spec fn frame_pa(first: nat, f: nat) -> nat {
    (crate::mmu::unit_pb(first) + f * FRAME) as nat
}

impl Pool {
    pub closed spec fn wf(self) -> bool {
        &&& 1 <= self.units
        &&& self.first + self.units <= TOTAL_UNITS
        &&& self.owner@.len() == self.units * UNIT_PAGES
        &&& self.owner@.len() <= MAX_FRAMES
        &&& self.ram.z@.len() == self.owner@.len()
        &&& self.ram.first@ == self.first
        &&& self.free@.no_duplicates()
        &&& forall|k: int| 0 <= k < self.free@.len() ==> (#[trigger] self.free@[k]) < self.owner@.len()
        // The free list is exactly the free frames.
        &&& forall|f: int| 0 <= f < self.owner@.len() ==>
                ((#[trigger] self.owner@[f] == FREE) <==> self.free@.contains(f as u32))
    }

    /// Frames in the pool.
    pub closed spec fn size(self) -> nat {
        self.owner@.len()
    }

    /// The pool's first machine unit.
    pub closed spec fn first_spec(self) -> nat {
        self.first as nat
    }

    /// The pool's units.
    pub closed spec fn units_spec(self) -> nat {
        self.units as nat
    }

    /// Who owns frame `f` (`FREE` for none).
    pub closed spec fn owner_spec(self, f: int) -> u16 {
        self.owner@[f]
    }

    /// Frame `f`'s memory is all zeros.
    pub closed spec fn zeroed(self, f: int) -> bool {
        self.ram.z@[f]
    }

    /// How many frames are free.
    pub closed spec fn free_spec(self) -> nat {
        self.free@.len()
    }

    /// The size is the units' pages, and a frame is free exactly when it is
    /// on the free list.
    pub proof fn lemma_size(self)
        requires
            self.wf(),
        ensures
            self.size() == self.units_spec() * UNIT_PAGES,
            1 <= self.units_spec(),
            self.first_spec() + self.units_spec() <= TOTAL_UNITS,
    {
    }

    /// A pool of the machine's units `[first, first + units)`, every frame
    /// free and none known to be zero (what is in memory at boot is
    /// unknown). `None` if that is no units, or past the machine's.
    pub fn new(first: u64, units: u64) -> (r: Option<Pool>)
        ensures
            r matches Some(p) ==> {
                &&& p.wf()
                &&& p.first_spec() == first
                &&& p.units_spec() == units
                &&& p.free_spec() == p.size()
                &&& forall|f: int| 0 <= f < p.size() ==> #[trigger] p.owner_spec(f) == FREE
            },
            r is None ==> units == 0 || first + units > TOTAL_UNITS,
    {
        if units == 0 || first > TOTAL_UNITS || units > TOTAL_UNITS - first {
            return None;
        }
        let n = units * UNIT_PAGES;
        assert(n <= MAX_FRAMES) by (nonlinear_arith)
            requires
                n == units * UNIT_PAGES,
                units <= TOTAL_UNITS,
        ;
        let mut owner: Vec<u16> = Vec::new();
        let mut free: Vec<u32> = Vec::new();
        let mut i: u64 = 0;
        while i < n
            invariant
                i <= n,
                n <= MAX_FRAMES,
                owner@.len() == i,
                free@.len() == i,
                forall|f: int| 0 <= f < i ==> #[trigger] owner@[f] == FREE,
                // Pushed in order, so the list holds 0 .. i - 1 at their own places.
                forall|k: int| 0 <= k < i ==> #[trigger] free@[k] == k as u32,
            decreases n - i,
        {
            owner.push(FREE);
            // Popped last-first, so frames are handed out from the top; any
            // order would do.
            free.push(i as u32);
            i = i + 1;
        }
        proof {
            assert(free@.no_duplicates()) by {
                assert forall|a: int, b: int| 0 <= a < free@.len() && 0 <= b < free@.len() && a != b
                    implies free@[a] != free@[b] by {
                    assert(free@[a] == a as u32 && free@[b] == b as u32);
                }
            }
            assert forall|f: int| 0 <= f < owner@.len() implies
                ((#[trigger] owner@[f] == FREE) <==> free@.contains(f as u32)) by {
                assert(free@[f] == f as u32);
            }
        }
        Some(Pool { first, units, owner, free, ram: Ram { z: Ghost(Seq::new(n as nat, |f: int| false)), first: Ghost(first as nat) } })
    }

    /// The pool's first machine unit.
    pub fn first_unit(&self) -> (r: u64)
        requires
            self.wf(),
        ensures
            r == self.first_spec(),
            r < TOTAL_UNITS,
    {
        self.first
    }

    /// Frames in the pool.
    pub fn frames(&self) -> (r: u64)
        requires
            self.wf(),
        ensures
            r == self.size(),
    {
        self.owner.len() as u64
    }

    /// How many frames are free.
    pub fn free_frames(&self) -> (r: u64)
        requires
            self.wf(),
        ensures
            r == self.free_spec(),
    {
        self.free.len() as u64
    }

    /// Who owns frame `f`: `FREE` for a free frame, and for a number that is
    /// not a frame of this pool.
    pub fn owner_of(&self, f: u32) -> (r: u16)
        requires
            self.wf(),
        ensures
            (f as int) < self.size() ==> r == self.owner_spec(f as int),
            (f as int) >= self.size() ==> r == FREE,
    {
        if (f as usize) < self.owner.len() {
            self.owner[f as usize]
        } else {
            FREE
        }
    }

    /// The physical address of frame `f`: page-aligned, inside the pool's
    /// units, below `PA_LIMIT`.
    pub fn pa_of(&self, f: u32) -> (r: u64)
        requires
            self.wf(),
            (f as int) < self.size(),
        ensures
            r == frame_pa(self.first_spec(), f as nat),
            r % FRAME == 0,
            crate::mmu::unit_pb(self.first_spec()) <= r,
            r + FRAME <= crate::mmu::unit_pb(self.first_spec() + self.units_spec()),
            r + FRAME <= PA_LIMIT,
    {
        proof {
            lemma_frame_pa(self.first as nat, self.units as nat, f as nat);
        }
        APP_PHYS0 + self.first * APP_SIZE + (f as u64) * FRAME
    }

    /// Take a free frame for `who`, with whatever its last owner left in it.
    /// `None` (nothing changes) only when no frame is free, or `who` is not
    /// an owner.
    pub fn alloc(&mut self, who: u16) -> (r: Option<u32>)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).first_spec() == old(self).first_spec(),
            final(self).units_spec() == old(self).units_spec(),
            final(self).size() == old(self).size(),
            r matches Some(f) ==> {
                &&& who != FREE
                &&& (f as int) < old(self).size()
                &&& old(self).owner_spec(f as int) == FREE
                &&& final(self).owner_spec(f as int) == who
                &&& final(self).free_spec() + 1 == old(self).free_spec()
                &&& forall|g: int| 0 <= g < old(self).size() && g != f as int ==>
                        #[trigger] final(self).owner_spec(g) == old(self).owner_spec(g)
                &&& forall|g: int| 0 <= g < old(self).size() ==>
                        #[trigger] final(self).zeroed(g) == old(self).zeroed(g)
            },
            r is None ==> *final(self) == *old(self),
            r is None && who != FREE ==> old(self).free_spec() == 0,
    {
        if who == FREE || self.free.len() == 0 {
            return None;
        }
        let ghost before = self.free@;
        let f = self.free.pop().unwrap();
        proof {
            let last = before.len() - 1;
            assert(before[last] == f);
            assert(self.free@ =~= before.drop_last());
            assert(!self.free@.contains(f)) by {
                if self.free@.contains(f) {
                    let k = choose|k: int| 0 <= k < self.free@.len() && self.free@[k] == f;
                    assert(before[k] == before[last]);
                }
            }
            assert(f < self.owner@.len());
            assert(before.contains(f));
        }
        self.owner.set(f as usize, who);
        proof {
            assert(self.free@.no_duplicates());
            assert forall|g: int| 0 <= g < self.owner@.len() implies
                ((#[trigger] self.owner@[g] == FREE) <==> self.free@.contains(g as u32)) by {
                if g != f as int {
                    assert(old(self).owner@[g] == self.owner@[g]);
                    if before.contains(g as u32) {
                        let k = choose|k: int| 0 <= k < before.len() && before[k] == g as u32;
                        assert(k != before.len() - 1);
                        assert(self.free@[k] == g as u32);
                    }
                    if self.free@.contains(g as u32) {
                        let k = choose|k: int| 0 <= k < self.free@.len() && self.free@[k] == g as u32;
                        assert(before[k] == g as u32);
                    }
                }
            }
        }
        Some(f)
    }

    /// Take a free frame for `who`, all zeros. `None` (nothing changes) when
    /// no frame is free, or the wipe is refused.
    pub fn alloc_zeroed(&mut self, who: u16) -> (r: Option<u32>)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).first_spec() == old(self).first_spec(),
            final(self).units_spec() == old(self).units_spec(),
            final(self).size() == old(self).size(),
            r matches Some(f) ==> {
                &&& (f as int) < old(self).size()
                &&& old(self).owner_spec(f as int) == FREE
                &&& final(self).owner_spec(f as int) == who
                &&& final(self).zeroed(f as int)
                &&& forall|g: int| 0 <= g < old(self).size() && g != f as int ==>
                        #[trigger] final(self).owner_spec(g) == old(self).owner_spec(g)
            },
            r is None ==> forall|g: int| 0 <= g < old(self).size() ==>
                #[trigger] final(self).owner_spec(g) == old(self).owner_spec(g),
    {
        let ghost start = *self;
        let f = match self.alloc(who) {
            Some(f) => f,
            None => return None,
        };
        let ghost after = *self;
        let pa = self.pa_of(f);
        let ghost mid = *self;
        if self.ram.zero(f, pa) {
            proof {
                assert(self.owner@ == mid.owner@);
                assert(self.ram.z@[f as int]);
                assert(self.wf());
                assert forall|g: int| 0 <= g < start.size() && g != f as int implies
                    #[trigger] self.owner_spec(g) == start.owner_spec(g) by {
                    assert(after.owner_spec(g) == start.owner_spec(g));
                }
            }
            Some(f)
        } else {
            // Give it back: nobody ever saw it.
            let ok = self.free(who, f);
            assert(ok);
            None
        }
    }

    /// `who` gives frame `f` back. Refused (false, nothing changes) unless
    /// `who` owns it.
    pub fn free(&mut self, who: u16, f: u32) -> (r: bool)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).first_spec() == old(self).first_spec(),
            final(self).units_spec() == old(self).units_spec(),
            final(self).size() == old(self).size(),
            r == ((f as int) < old(self).size() && who != FREE && old(self).owner_spec(f as int) == who),
            r ==> final(self).owner_spec(f as int) == FREE,
            r ==> final(self).free_spec() == old(self).free_spec() + 1,
            forall|g: int| 0 <= g < old(self).size() && (g != f as int || !r) ==>
                #[trigger] final(self).owner_spec(g) == old(self).owner_spec(g),
            forall|g: int| 0 <= g < old(self).size() ==>
                #[trigger] final(self).zeroed(g) == old(self).zeroed(g),
    {
        if who == FREE || (f as usize) >= self.owner.len() || self.owner[f as usize] != who {
            return false;
        }
        let ghost before = self.free@;
        proof {
            // Owned, so not on the list.
            assert(!before.contains(f));
        }
        self.owner.set(f as usize, FREE);
        self.free.push(f);
        proof {
            assert(self.free@ =~= before.push(f));
            assert(self.free@.no_duplicates()) by {
                assert forall|a: int, b: int| 0 <= a < self.free@.len() && 0 <= b < self.free@.len() && a != b
                    implies self.free@[a] != self.free@[b] by {
                    if a == before.len() as int {
                        assert(before[b] != f) by { if before[b] == f { assert(before.contains(f)); } }
                    } else if b == before.len() as int {
                        assert(before[a] != f) by { if before[a] == f { assert(before.contains(f)); } }
                    }
                }
            }
            assert forall|g: int| 0 <= g < self.owner@.len() implies
                ((#[trigger] self.owner@[g] == FREE) <==> self.free@.contains(g as u32)) by {
                if g == f as int {
                    assert(self.free@[before.len() as int] == f);
                } else {
                    assert(old(self).owner@[g] == self.owner@[g]);
                    if before.contains(g as u32) {
                        let k = choose|k: int| 0 <= k < before.len() && before[k] == g as u32;
                        assert(self.free@[k] == g as u32);
                    }
                    if self.free@.contains(g as u32) {
                        let k = choose|k: int| 0 <= k < self.free@.len() && self.free@[k] == g as u32;
                        assert(k != before.len() as int);
                        assert(before[k] == g as u32);
                    }
                }
            }
        }
        true
    }

    /// Everything `who` owns goes back: afterwards it owns no frame, and
    /// every other frame's owner is what it was. A pass over the whole pool,
    /// for when a process ends without its page map at hand (a crash in the
    /// middle of an update); the usual way back is `free`, page by page.
    pub fn reclaim(&mut self, who: u16)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).first_spec() == old(self).first_spec(),
            final(self).units_spec() == old(self).units_spec(),
            final(self).size() == old(self).size(),
            forall|g: int| 0 <= g < old(self).size() ==> #[trigger] final(self).owner_spec(g) ==
                (if old(self).owner_spec(g) == who { FREE } else { old(self).owner_spec(g) }),
    {
        let n = self.owner.len();
        let mut i: usize = 0;
        while i < n
            invariant
                i <= n,
                n == old(self).owner@.len(),
                self.wf(),
                self.first == old(self).first,
                self.units == old(self).units,
                self.owner@.len() == n,
                forall|g: int| 0 <= g < i ==> #[trigger] self.owner@[g] ==
                    (if old(self).owner@[g] == who { FREE } else { old(self).owner@[g] }),
                forall|g: int| i <= g < n ==> #[trigger] self.owner@[g] == old(self).owner@[g],
            decreases n - i,
        {
            if who != FREE && self.owner[i] == who {
                let ghost prev = *self;
                let ok = self.free(who, i as u32);
                assert(ok);
                proof {
                    assert forall|g: int| 0 <= g < n && g != i as int implies self.owner@[g] == prev.owner@[g] by {
                        assert(g != (i as u32) as int);
                        assert(self.owner_spec(g) == prev.owner_spec(g));
                    }
                    assert(self.owner@[i as int] == FREE) by {
                        assert(self.owner_spec((i as u32) as int) == FREE);
                    }
                    assert forall|g: int| 0 <= g < i + 1 implies #[trigger] self.owner@[g] ==
                        (if old(self).owner@[g] == who { FREE } else { old(self).owner@[g] }) by {
                        if g < i { assert(prev.owner@[g] == self.owner@[g]); }
                    }
                    assert forall|g: int| i + 1 <= g < n implies #[trigger] self.owner@[g] == old(self).owner@[g] by {
                        assert(prev.owner@[g] == self.owner@[g]);
                    }
                }
            }
            i = i + 1;
        }
    }
}

/// Frame `f` of a pool of `units` units at machine unit `first`.
proof fn lemma_frame_pa(first: nat, units: nat, f: nat)
    requires
        1 <= units,
        first + units <= TOTAL_UNITS,
        f < units * UNIT_PAGES,
    ensures
        frame_pa(first, f) % (FRAME as nat) == 0,
        crate::mmu::unit_pb(first) <= frame_pa(first, f),
        frame_pa(first, f) + FRAME <= crate::mmu::unit_pb(first + units),
        frame_pa(first, f) + FRAME <= PA_LIMIT,
        frame_pa(first, f) == APP_PHYS0 + first * APP_SIZE + f * FRAME,
{
    assert(f * FRAME + FRAME <= units * APP_SIZE) by (nonlinear_arith)
        requires
            f < units * UNIT_PAGES,
            UNIT_PAGES == 16384,
            APP_SIZE == 0x0400_0000,
            FRAME == 4096,
    ;
    assert(crate::mmu::unit_pb(first + units) == crate::mmu::unit_pb(first) + units * APP_SIZE) by (nonlinear_arith);
    assert(crate::mmu::unit_pb(TOTAL_UNITS as nat) <= PA_LIMIT);
    assert(crate::mmu::unit_pb(first + units) <= crate::mmu::unit_pb(TOTAL_UNITS as nat)) by (nonlinear_arith)
        requires
            first + units <= TOTAL_UNITS,
    ;
    assert((APP_PHYS0 + first * APP_SIZE + f * FRAME) % (FRAME as int) == 0) by (nonlinear_arith)
        requires
            APP_PHYS0 == 0x4800_0000,
            APP_SIZE == 0x0400_0000,
            FRAME == 4096,
    ;
}

/// **Frames are apart**: two frames of one pool share no byte.
pub proof fn lemma_frames_apart(first: nat, f: nat, g: nat)
    requires
        f != g,
    ensures
        frame_pa(first, f) + FRAME <= frame_pa(first, g) || frame_pa(first, g) + FRAME <= frame_pa(first, f),
{
    assert(frame_pa(first, f) + FRAME <= frame_pa(first, g) || frame_pa(first, g) + FRAME <= frame_pa(first, f))
        by (nonlinear_arith)
        requires
            f != g,
            FRAME == 4096,
    ;
}

/// Machine units `[fa, fa + na)` and `[fb, fb + nb)` share none.
pub open spec fn units_apart(fa: nat, na: nat, fb: nat, nb: nat) -> bool {
    fa + na <= fb || fb + nb <= fa
}

/// **A pool is nobody's memory**: the boot check that the pool's units
/// `[first, first + units)` are none of the units `plan` gives processes
/// (`(first unit, how many)` each) and none of the units of the other
/// pools in it. True only if every range is apart from the pool's.
pub fn apart_from(first: u64, units: u64, plan: &Vec<(u64, u64)>) -> (r: bool)
    ensures
        r ==> forall|k: int| 0 <= k < plan@.len() ==>
            #[trigger] units_apart(first as nat, units as nat, plan@[k].0 as nat, plan@[k].1 as nat),
{
    let mut k: usize = 0;
    while k < plan.len()
        invariant
            k <= plan@.len(),
            forall|j: int| 0 <= j < k ==>
                #[trigger] units_apart(first as nat, units as nat, plan@[j].0 as nat, plan@[j].1 as nat),
        decreases plan@.len() - k,
    {
        let (f, n) = plan[k];
        // In u128, so no sum can wrap.
        let a_before = (first as u128) + (units as u128) <= f as u128;
        let b_before = (f as u128) + (n as u128) <= first as u128;
        if !(a_before || b_before) {
            return false;
        }
        k = k + 1;
    }
    true
}

/// A frame of a pool apart from a process's units is outside every one of
/// them: so the frame is never memory the process's own window maps.
pub proof fn lemma_in_pool(first: nat, units: nat, f: nat, pf: nat, pn: nat, u: nat)
    requires
        1 <= units,
        first + units <= TOTAL_UNITS,
        f < units * UNIT_PAGES,
        units_apart(first, units, pf, pn),
        pf <= u < pf + pn,
    ensures
        frame_pa(first, f) + FRAME <= crate::mmu::unit_pb(u) || crate::mmu::unit_pb(u) + APP_SIZE <= frame_pa(first, f),
{
    lemma_frame_pa(first, units, f);
    if first + units <= pf {
        assert(crate::mmu::unit_pb(first + units) <= crate::mmu::unit_pb(u)) by (nonlinear_arith)
            requires first + units <= u;
    } else {
        assert(crate::mmu::unit_pb(u) + APP_SIZE <= crate::mmu::unit_pb(first)) by (nonlinear_arith)
            requires u + 1 <= first;
    }
}

} // verus!
