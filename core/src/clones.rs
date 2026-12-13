//! Verified clones of a frozen template: a clone's own pages come from the
//! page pool, are filled before they are mapped, and all go back when the
//! clone ends.
//!
//! A template is a process that set itself up (a Python interpreter with
//! its imports done) and then froze: it never runs again, and its units are
//! never written again. Each clone starts as `PageMap::clone_of` the
//! template's map: every page is the template's, read-only (`mmu::cpte`).
//! The first write to a page faults, and `cow` gives the clone a page of
//! its own: a free frame of its core's pool (`frames.rs`), filled with the
//! template's page, then mapped read-write. When the run ends, `discard`
//! gives every such frame back and puts the map back to the template's.
//!
//! Proven here, with `holds` the link between a clone's map and the pool:
//! every frame the map uses is a frame of the pool that the clone owns
//! there, no two pages share one, and the clone owns no other frame.
//!
//! * `spawn`, `cow` and `discard` keep `holds`. With `frames.rs` (one owner
//!   per frame) and `mmu::lemma_reach_c` (a clone writes only its own
//!   frames and never the template), no clone can reach another clone's
//!   pages, nor write the template.
//! * **Filled before mapped.** `cow` maps a frame only after `Fill::copy`
//!   has filled it with the template's page, so a run never sees what the
//!   frame's last owner (an earlier run, or another clone) left in it.
//! * **Nothing outlives a run.** After `discard` the clone owns no frame
//!   of the pool, every page is the template's again, and the permissions
//!   are the template's: the next run starts exactly where the template
//!   froze.
//!
//! Trusted: `Fill::copy` (it copies 4 KiB: the template's page, read
//! through the clone's own read-only mapping, into the new frame), and that
//! the core changes a clone's frames (`PageMap::set_own`) only through the
//! functions here.

#![allow(unused_imports)]

use crate::frames::{Pool, FREE};
use crate::mmu::{PageMap, NO_FRAME, MAX_GFRAMES, UNIT_PAGES, P_NONE};
use alloc::vec::Vec;
use vstd::prelude::*;

verus! {

/// The machine frame number of frame `f` of `pool`.
pub open spec fn gframe(pool: Pool, f: int) -> int {
    pool.first_spec() * UNIT_PAGES + f
}

/// Pool frame of machine frame `g` (meaningful when it is in the pool).
pub open spec fn pframe(pool: Pool, g: u32) -> int {
    g as int - pool.first_spec() * UNIT_PAGES
}

/// Machine frame `g` is a frame of `pool` owned by `me`.
pub open spec fn owned(pool: Pool, me: u16, g: u32) -> bool {
    &&& g != NO_FRAME
    &&& 0 <= pframe(pool, g) < pool.size()
    &&& pool.owner_spec(pframe(pool, g)) == me
}

/// The clone `me`'s map and its core's pool agree: each frame the map uses
/// is one `me` owns in the pool, no two pages use the same frame, and every
/// frame `me` owns is used by a page.
pub open spec fn holds(pm: PageMap, pool: Pool, me: u16) -> bool {
    &&& me != FREE
    &&& pm.wf()
    &&& pm.is_clone()
    &&& pool.wf()
    &&& forall|i: int| 0 <= i < pm.own@.len() && pm.own@[i] != NO_FRAME ==> #[trigger] owned(pool, me, pm.own@[i])
    &&& forall|i: int, j: int| 0 <= i < pm.own@.len() && 0 <= j < pm.own@.len() && i != j && pm.own@[i] != NO_FRAME
            ==> #[trigger] pm.own@[i] != #[trigger] pm.own@[j]
    &&& forall|f: int| 0 <= f < pool.size() && #[trigger] pool.owner_spec(f) == me ==>
            exists|i: int| 0 <= i < pm.own@.len() && pm.own@[i] as int == gframe(pool, f)
}

/// The platform's one trusted step: fill machine frame `g` with the 4 KiB
/// that page `i` of the current clone's window holds now (the template's
/// page, through the clone's read-only mapping of it).
pub struct Fill {
    /// The pages filled since the clone's run began, by page.
    pub filled: Ghost<Seq<bool>>,
}

impl Fill {
    /// The start of a run of a clone of `pages` pages: nothing filled yet.
    pub fn new(pages: u64) -> (f: Fill)
        ensures
            f.filled@ == Seq::new(pages as nat, |i: int| false),
    {
        Fill { filled: Ghost(Seq::new(pages as nat, |i: int| false)) }
    }

    #[verifier::external_body]
    pub fn copy(&mut self, i: u64, g: u32) -> (ok: bool)
        requires
            (g as u64) < MAX_GFRAMES,
            (i as int) < old(self).filled@.len(),
        ensures
            ok ==> final(self).filled@ == old(self).filled@.update(i as int, true),
            !ok ==> final(self).filled@ == old(self).filled@,
    {
        crate::cow_fill(i, g)
    }
}

/// A new clone `me` of the template whose map is `tpl`: every page the
/// template's, nothing of its own. `me` must own no frame of the pool (a
/// slot whose last run was discarded, or that never ran).
pub fn spawn(tpl: &PageMap, pool: &Pool, me: u16) -> (pm: PageMap)
    requires
        tpl.wf(),
        !tpl.is_clone(),
        pool.wf(),
        me != FREE,
        forall|f: int| 0 <= f < pool.size() ==> #[trigger] pool.owner_spec(f) != me,
    ensures
        holds(pm, *pool, me),
        pm.pbs@ == tpl.pbs@,
        pm.perm@ == tpl.perm@,
        forall|i: int| 0 <= i < pm.own@.len() ==> #[trigger] pm.own@[i] == NO_FRAME,
{
    tpl.clone_of()
}

/// A new clone `me` of a layer: a clone that set itself up further and
/// froze, whose map is `layer` (its own frames stay its own, never written
/// again). Every page is as the layer left it, read-only (`mmu::cpte`, the
/// map's `low`); nothing of its own. `me` must own no frame of the pool.
pub fn spawn_layer(layer: &PageMap, pool: &Pool, me: u16) -> (pm: PageMap)
    requires
        layer.wf(),
        layer.is_clone(),
        pool.wf(),
        me != FREE,
        forall|f: int| 0 <= f < pool.size() ==> #[trigger] pool.owner_spec(f) != me,
    ensures
        holds(pm, *pool, me),
        pm.pbs@ == layer.pbs@,
        pm.perm@ == layer.perm@,
        forall|i: int| 0 <= i < pm.own@.len() ==> #[trigger] pm.own@[i] == NO_FRAME,
        forall|i: int| 0 <= i < pm.pages() ==> #[trigger] pm.low@[i] == (if layer.own@[i] != NO_FRAME { layer.own@[i] } else { crate::mmu::lowf(layer.low@, i as u64) }),
{
    layer.layer_of()
}

/// The clone `me` wrote page `i`, which is still the template's: give it a
/// page of its own. A free frame of the pool, filled with the template's
/// page, then the map uses it (the caller installs `pm.pte_at(i)`). False,
/// and nothing changes, if the pool has no free frame or the copy fails
/// (the run then ends: out of memory).
pub fn cow(pm: &mut PageMap, pool: &mut Pool, me: u16, i: u64, fill: &mut Fill) -> (ok: bool)
    requires
        holds(*old(pm), *old(pool), me),
        (i as int) < old(pm).own@.len(),
        old(pm).own@[i as int] == NO_FRAME,
        old(fill).filled@.len() == old(pm).own@.len(),
    ensures
        holds(*final(pm), *final(pool), me),
        final(pm).pbs@ == old(pm).pbs@,
        final(pm).perm@ == old(pm).perm@,
        final(pm).low@ == old(pm).low@,
        final(fill).filled@.len() == old(fill).filled@.len(),
        ok ==> final(pm).own@ == old(pm).own@.update(i as int, final(pm).own@[i as int]),
        ok ==> final(pm).own@[i as int] != NO_FRAME && final(fill).filled@[i as int],
        !ok ==> final(pm).own@ == old(pm).own@,
        // No other owner's frame changed hands.
        forall|f: int| 0 <= f < old(pool).size() && old(pool).owner_spec(f) != FREE ==>
            #[trigger] final(pool).owner_spec(f) == old(pool).owner_spec(f),
        forall|f: int| 0 <= f < old(pool).size() && old(pool).owner_spec(f) == FREE && final(pool).owner_spec(f) != FREE ==>
            #[trigger] final(pool).owner_spec(f) == me,
        final(pool).size() == old(pool).size(),
        final(pool).first_spec() == old(pool).first_spec(),
{
    let ghost p0 = *pool;
    let f = match pool.alloc(me) {
        Some(f) => f,
        None => return false,
    };
    proof {
        p0.lemma_size();
        assert(p0.first_spec() + p0.units_spec() <= crate::mmu::TOTAL_UNITS);
        assert((p0.first_spec() + p0.units_spec()) * UNIT_PAGES <= MAX_GFRAMES) by (nonlinear_arith)
            requires
                p0.first_spec() + p0.units_spec() <= crate::mmu::TOTAL_UNITS,
                MAX_GFRAMES == crate::mmu::TOTAL_UNITS * UNIT_PAGES;
        assert(gframe(p0, f as int) < MAX_GFRAMES) by (nonlinear_arith)
            requires
                (f as int) < p0.units_spec() * UNIT_PAGES,
                (p0.first_spec() + p0.units_spec()) * UNIT_PAGES <= MAX_GFRAMES,
                gframe(p0, f as int) == p0.first_spec() * UNIT_PAGES + f;
    }
    let g = (pool.first_unit() * UNIT_PAGES + f as u64) as u32;
    assert(g as int == gframe(p0, f as int));
    if !fill.copy(i, g) {
        // Nobody saw it: back to the pool.
        let back = pool.free(me, f);
        assert(back);
        proof {
            assert forall|h: int| 0 <= h < pool.size() && #[trigger] pool.owner_spec(h) == me implies
                exists|k: int| 0 <= k < pm.own@.len() && pm.own@[k] as int == gframe(*pool, h) by {
                assert(h != f as int);
                assert(p0.owner_spec(h) == me);
            }
            assert forall|k: int| 0 <= k < pm.own@.len() && pm.own@[k] != NO_FRAME implies #[trigger] owned(*pool, me, pm.own@[k]) by {
                assert(owned(p0, me, pm.own@[k]));
                assert(pframe(p0, pm.own@[k]) != f as int);
            }
        }
        return false;
    }
    let ghost pm0 = *pm;
    pm.set_own(i, g);
    proof {
        // The new frame was free, so no other page used it.
        assert forall|k: int| 0 <= k < pm.own@.len() && pm.own@[k] != NO_FRAME implies #[trigger] owned(*pool, me, pm.own@[k]) by {
            if k != i as int {
                assert(owned(p0, me, pm0.own@[k]));
                assert(pframe(p0, pm0.own@[k]) != f as int);
            }
        }
        assert forall|a: int, b: int| 0 <= a < pm.own@.len() && 0 <= b < pm.own@.len() && a != b && pm.own@[a] != NO_FRAME
            implies #[trigger] pm.own@[a] != #[trigger] pm.own@[b] by {
            if a == i as int && pm0.own@[b] != NO_FRAME {
                assert(owned(p0, me, pm0.own@[b]));
            } else if b == i as int {
                assert(owned(p0, me, pm0.own@[a]));
            }
        }
        assert forall|h: int| 0 <= h < pool.size() && #[trigger] pool.owner_spec(h) == me implies
            exists|k: int| 0 <= k < pm.own@.len() && pm.own@[k] as int == gframe(*pool, h) by {
            if h == f as int {
                assert(pm.own@[i as int] as int == gframe(*pool, h));
            } else {
                assert(p0.owner_spec(h) == me);
                let k = choose|k: int| 0 <= k < pm0.own@.len() && pm0.own@[k] as int == gframe(p0, h);
                assert(k != i as int);
                assert(pm.own@[k] == pm0.own@[k]);
            }
        }
    }
    true
}

/// The clone `me`'s run ended: every frame of its own goes back to the
/// pool, and its map is the template's `tpl` again. Afterwards `me` owns
/// no frame of the pool, no other owner's frame has changed hands, and the
/// next `spawn` into this slot may begin.
pub fn discard(pm: &mut PageMap, pool: &mut Pool, me: u16, tpl: &PageMap)
    requires
        holds(*old(pm), *old(pool), me),
        tpl.wf(),
        tpl.pbs@ == old(pm).pbs@,
    ensures
        holds(*final(pm), *final(pool), me),
        final(pm).pbs@ == tpl.pbs@,
        final(pm).perm@ == tpl.perm@,
        final(pm).low@ == old(pm).low@,
        forall|i: int| 0 <= i < final(pm).own@.len() ==> #[trigger] final(pm).own@[i] == NO_FRAME,
        forall|f: int| 0 <= f < final(pool).size() ==> #[trigger] final(pool).owner_spec(f) != me,
        forall|f: int| 0 <= f < old(pool).size() && old(pool).owner_spec(f) != me ==>
            #[trigger] final(pool).owner_spec(f) == old(pool).owner_spec(f),
        final(pool).size() == old(pool).size(),
        final(pool).first_spec() == old(pool).first_spec(),
{
    let n = pm.n_pages();
    let first = pool.first_unit();
    let ghost p0 = *pool;
    let ghost pm0 = *pm;
    proof {
        p0.lemma_size();
    }
    let mut i: u64 = 0;
    while i < n
        invariant
            n == pm.pages(),
            n == pm0.pages(),
            i <= n,
            first == p0.first_spec(),
            pm.wf(),
            pm.is_clone(),
            pool.wf(),
            me != FREE,
            pm.pbs@ == pm0.pbs@,
            pm.perm@ == pm0.perm@,
            pm.low@ == pm0.low@,
            pm.own@.len() == pm0.own@.len(),
            pool.size() == p0.size(),
            pool.first_spec() == p0.first_spec(),
            holds(pm0, p0, me),
            forall|k: int| 0 <= k < i ==> #[trigger] pm.own@[k] == NO_FRAME,
            forall|k: int| i <= k < n ==> #[trigger] pm.own@[k] == pm0.own@[k],
            // A frame of `me` is still `me`'s exactly while a page not yet
            // passed uses it; nobody else's frame has moved.
            forall|f: int| 0 <= f < pool.size() && #[trigger] pool.owner_spec(f) == me ==>
                exists|k: int| i <= k < n && pm0.own@[k] as int == gframe(p0, f),
            forall|f: int| 0 <= f < pool.size() && p0.owner_spec(f) != me ==>
                #[trigger] pool.owner_spec(f) == p0.owner_spec(f),
            forall|k: int| i <= k < n && pm0.own@[k] != NO_FRAME ==> #[trigger] owned(*pool, me, pm0.own@[k]),
        decreases n - i,
    {
        let g = pm.own_at(i);
        if g != NO_FRAME {
            let ghost pb = *pool;
            proof {
                assert(owned(*pool, me, pm0.own@[i as int]));
            }
            let f = (g as u64 - first * UNIT_PAGES) as u32;
            let back = pool.free(me, f);
            assert(back);
            let ghost pmb = *pm;
            pm.set_own(i, NO_FRAME);
            proof {
                assert forall|h: int| 0 <= h < pool.size() && #[trigger] pool.owner_spec(h) == me implies
                    exists|k: int| i + 1 <= k < n && pm0.own@[k] as int == gframe(p0, h) by {
                    assert(h != f as int);
                    assert(pb.owner_spec(h) == me);
                    let k = choose|k: int| i <= k < n && pm0.own@[k] as int == gframe(p0, h);
                    if k == i as int {
                        assert(gframe(p0, h) == gframe(p0, f as int));
                    }
                }
                assert forall|k: int| i + 1 <= k < n && pm0.own@[k] != NO_FRAME implies #[trigger] owned(*pool, me, pm0.own@[k]) by {
                    assert(owned(pb, me, pm0.own@[k]));
                    assert(pm0.own@[k] != pm0.own@[i as int]);
                    assert(pframe(pb, pm0.own@[k]) != f as int);
                }
                assert forall|k: int| 0 <= k < i + 1 implies #[trigger] pm.own@[k] == NO_FRAME by {
                    if k < i { assert(pmb.own@[k] == NO_FRAME); }
                }
                assert forall|k: int| i + 1 <= k < n implies #[trigger] pm.own@[k] == pm0.own@[k] by {
                    assert(pmb.own@[k] == pm0.own@[k]);
                }
            }
        } else {
            proof {
                assert forall|h: int| 0 <= h < pool.size() && #[trigger] pool.owner_spec(h) == me implies
                    exists|k: int| i + 1 <= k < n && pm0.own@[k] as int == gframe(p0, h) by {
                    let k = choose|k: int| i <= k < n && pm0.own@[k] as int == gframe(p0, h);
                    if k == i as int {
                        assert(pm0.own@[k] == NO_FRAME);
                        assert(gframe(p0, h) < MAX_GFRAMES) by {
                            assert(pool.first_spec() + pool.units_spec() <= crate::mmu::TOTAL_UNITS) by { pool.lemma_size(); }
                            pool.lemma_size();
                            assert(h < pool.units_spec() * UNIT_PAGES);
                            assert(gframe(p0, h) < MAX_GFRAMES) by (nonlinear_arith)
                                requires
                                    h < pool.units_spec() * UNIT_PAGES,
                                    pool.first_spec() + pool.units_spec() <= crate::mmu::TOTAL_UNITS,
                                    gframe(p0, h) == pool.first_spec() * UNIT_PAGES + h,
                                    MAX_GFRAMES == crate::mmu::TOTAL_UNITS * UNIT_PAGES;
                        }
                    }
                }
            }
        }
        i = i + 1;
    }
    pm.reset_perm(tpl);
    proof {
        assert forall|f: int| 0 <= f < pool.size() implies #[trigger] pool.owner_spec(f) != me by {
            if pool.owner_spec(f) == me {
                let k = choose|k: int| n <= k < n && pm0.own@[k] as int == gframe(p0, f);
            }
        }
    }
}

} // verus!
