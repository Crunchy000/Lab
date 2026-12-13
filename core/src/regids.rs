//! Verified bookkeeping of the registry's layer ids (`guest/registry.rs`):
//! which tenant of the registry file each id holds, whether its layer is
//! waiting for a builder, being built, ready for runs, or being dropped,
//! how many runs of it are under way, and its generation.
//!
//! The ids `first..n` are the layers of registry tenants (`0..first` are
//! process slots and are never given out). The core takes an id for a
//! tenant on its first connection (`claim`), a builder builds its layer
//! (`start_build`, `built`), runners run it (`take`, `put_back`), and once
//! idle it is dropped (`drop_start`, `release`). Every call is made under
//! one lock (`registry::IDS`).
//!
//! Proven, for every sequence of calls:
//!
//! * an id holds a tenant exactly when it is not free, and no tenant holds
//!   two ids: a tenant's requests can only reach one layer, its own;
//! * a run starts (`take`) only on a ready layer, and is counted until it
//!   ends (`put_back`); a layer is dropped (`drop_start`) only with no run
//!   under way and none starts after; only a dropped layer, or one whose
//!   build failed, is freed (`release`);
//! * each `claim` gives the id a generation it never had, and the record
//!   of which tenant each (id, generation) was given to (`tenure`, ghost)
//!   only grows: so whoever saw an id at a generation, and sees that
//!   generation there again, sees the same tenant (a runner's page map is
//!   reused only for the tenant it was made from: `Core::respawn`).

#![allow(unused_imports)]

use alloc::vec::Vec;
use vstd::prelude::*;

verus! {

/// No tenant.
pub const NONE: u32 = 0xffff_ffff;
/// Free: no tenant.
pub const FREE: u8 = 0;
/// Waiting for a builder.
pub const QUEUED: u8 = 1;
/// A builder runs it.
pub const BUILDING: u8 = 2;
/// Frozen: runners may run it.
pub const READY: u8 = 3;
/// Being dropped: no run starts; `release` frees it.
pub const DROPPING: u8 = 4;

#[derive(Clone, Copy)]
pub struct Id {
    pub state: u8,
    /// The tenant's line in the registry file (`NONE`: free).
    pub entry: u32,
    /// Runs of its layer under way.
    pub refs: u32,
    /// Bumped by each `claim`.
    pub gen: u64,
}

pub struct Ids {
    ids: Vec<Id>,
    first: usize,
    n_entries: u32,
    /// Which tenant each (id, generation) was given to.
    tenure: Ghost<Map<(int, int), int>>,
}

pub open spec fn id_ok(d: Id, n_entries: u32) -> bool {
    &&& d.state <= DROPPING
    &&& (d.state == FREE) == (d.entry == NONE)
    &&& d.entry != NONE ==> d.entry < n_entries
    &&& d.refs > 0 ==> d.state == READY
}

impl Ids {
    pub closed spec fn s(&self) -> Seq<Id> {
        self.ids@
    }

    /// Which tenant each (id, generation) was given to.
    pub closed spec fn ten(&self) -> Map<(int, int), int> {
        self.tenure@
    }

    pub closed spec fn pfirst(&self) -> int {
        self.first as int
    }

    pub closed spec fn wf(&self) -> bool {
        &&& self.first <= self.ids@.len()
        &&& self.n_entries < NONE
        &&& forall|i: int| 0 <= i < self.ids@.len() ==> id_ok(#[trigger] self.ids@[i], self.n_entries)
        &&& forall|i: int| 0 <= i < self.first ==> #[trigger] self.ids@[i].state == FREE
        // No tenant holds two ids.
        &&& forall|i: int, j: int| 0 <= i < self.ids@.len() && 0 <= j < self.ids@.len() && i != j
            && #[trigger] self.ids@[i].entry != NONE ==> self.ids@[i].entry != #[trigger] self.ids@[j].entry
        // What it holds now is what it was given at its generation.
        &&& forall|i: int| 0 <= i < self.ids@.len() && #[trigger] self.ids@[i].entry != NONE ==>
            self.tenure@.contains_key((i, self.ids@[i].gen as int)) && self.tenure@[(i, self.ids@[i].gen as int)] == self.ids@[i].entry as int
        // Every generation given out is at most the id's current one.
        &&& forall|k: (int, int)| #[trigger] self.tenure@.contains_key(k) ==>
            0 <= k.0 < self.ids@.len() && k.1 <= self.ids@[k.0].gen
    }

    /// What `tenure` recorded stays: a later state's record extends this one's.
    pub open spec fn kept(&self, later: &Ids) -> bool {
        forall|k: (int, int)| #[trigger] self.ten().contains_key(k) ==>
            later.ten().contains_key(k) && later.ten()[k] == self.ten()[k]
    }

    /// `n` ids, the first `first` never given out, for a file of
    /// `n_entries` tenants.
    pub fn new(n: usize, first: usize, n_entries: u32) -> (r: Ids)
        requires
            first <= n,
            n_entries < NONE,
        ensures
            r.wf(),
            r.s().len() == n,
            r.pfirst() == first,
            forall|i: int| 0 <= i < n ==> #[trigger] r.s()[i].state == FREE,
    {
        let mut ids: Vec<Id> = Vec::new();
        let mut i: usize = 0;
        while i < n
            invariant
                i <= n,
                ids@.len() == i,
                forall|j: int| 0 <= j < i ==> #[trigger] ids@[j] == (Id { state: FREE, entry: NONE, refs: 0, gen: 0 }),
            decreases n - i,
        {
            ids.push(Id { state: FREE, entry: NONE, refs: 0, gen: 0 });
            i += 1;
        }
        Ids { ids, first, n_entries, tenure: Ghost(Map::empty()) }
    }

    /// Id `s`, if there is one.
    pub fn get(&self, s: usize) -> (r: Option<Id>)
        ensures
            r is Some <==> s < self.s().len(),
            r is Some ==> r->Some_0 == self.s()[s as int],
    {
        if s < self.ids.len() {
            Some(self.ids[s])
        } else {
            None
        }
    }

    /// The tenant id `s` holds.
    pub fn entry(&self, s: usize) -> (r: Option<u32>)
        requires
            self.wf(),
        ensures
            r is Some <==> s < self.s().len() && self.s()[s as int].entry != NONE,
            r matches Some(e) ==> e == self.s()[s as int].entry && e < NONE
                && self.ten()[(s as int, self.s()[s as int].gen as int)] == e as int,
    {
        if s < self.ids.len() && self.ids[s].entry != NONE {
            Some(self.ids[s].entry)
        } else {
            None
        }
    }

    /// The id tenant `e` holds.
    pub fn holder(&self, e: u32) -> (r: Option<usize>)
        requires
            self.wf(),
        ensures
            r matches Some(s) ==> s < self.s().len() && self.s()[s as int].entry == e && e != NONE,
            r is None ==> forall|i: int| 0 <= i < self.s().len() ==> #[trigger] self.s()[i].entry != e || e == NONE,
    {
        if e == NONE {
            return None;
        }
        let n = self.ids.len();
        let mut i: usize = 0;
        while i < n
            invariant
                n == self.ids@.len(),
                i <= n,
                e != NONE,
                forall|j: int| 0 <= j < i ==> #[trigger] self.ids@[j].entry != e,
            decreases n - i,
        {
            if self.ids[i].entry == e {
                return Some(i);
            }
            i += 1;
        }
        None
    }

    /// Is any id free?
    pub fn any_free(&self) -> (r: bool)
        requires
            self.wf(),
        ensures
            r <==> exists|i: int| self.pfirst() <= i < self.s().len() && #[trigger] self.s()[i].state == FREE,
    {
        let n = self.ids.len();
        let mut i: usize = self.first;
        while i < n
            invariant
                n == self.ids@.len(),
                self.first <= i <= n,
                forall|j: int| self.first <= j < i ==> #[trigger] self.ids@[j].state != FREE,
            decreases n - i,
        {
            if self.ids[i].state == FREE {
                assert(self.pfirst() <= i < self.s().len() && self.s()[i as int].state == FREE);
                return true;
            }
            i += 1;
        }
        false
    }

    /// The runs under way of the layers the tenant entries `of` hold,
    /// together.
    pub fn runs_of(&self, of: &[u32]) -> (r: u64)
    {
        let n = self.ids.len();
        let mut total: u64 = 0;
        let mut i: usize = 0;
        while i < n
            invariant
                n == self.ids@.len(),
                i <= n,
            decreases n - i,
        {
            let d = self.ids[i];
            let mut k: usize = 0;
            let mut hit = false;
            while k < of.len()
                invariant
                    k <= of.len(),
                decreases of.len() - k,
            {
                if of[k] == d.entry && d.entry != NONE {
                    hit = true;
                }
                k += 1;
            }
            if hit {
                total = total.saturating_add(d.refs as u64);
            }
            i += 1;
        }
        total
    }

    /// Give a free id to tenant `e`, at a generation it never had. `None` if
    /// `e` is not a tenant of the file, already holds an id, or none is free.
    pub fn claim(&mut self, e: u32) -> (r: Option<usize>)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).s().len() == old(self).s().len(),
            final(self).pfirst() == old(self).pfirst(),
            old(self).kept(final(self)),
            r is None ==> final(self).s() == old(self).s(),
            r matches Some(s) ==> {
                &&& old(self).pfirst() <= s < old(self).s().len()
                &&& old(self).s()[s as int].state == FREE
                &&& final(self).s()[s as int] == (Id { state: QUEUED, entry: e, refs: 0, gen: (old(self).s()[s as int].gen + 1) as u64 })
                &&& !old(self).ten().contains_key((s as int, final(self).s()[s as int].gen as int))
                &&& forall|i: int| 0 <= i < old(self).s().len() && i != s ==> #[trigger] final(self).s()[i] == old(self).s()[i]
                &&& forall|i: int| 0 <= i < old(self).s().len() && i != s ==> #[trigger] old(self).s()[i].entry != e
            },
    {
        if e >= self.n_entries || self.holder(e).is_some() {
            return None;
        }
        let i = match self.first_free() {
            Some(i) => i,
            None => return None,
        };
        let d = self.ids[i];
        {
            {
                let g = d.gen + 1;
                proof {
                    // Generations given out at `i` are at most its current one.
                    assert(!self.tenure@.contains_key((i as int, g as int))) by {
                        if self.tenure@.contains_key((i as int, g as int)) {
                            assert(g <= self.ids@[i as int].gen);
                        }
                    }
                }
                let ghost before = *self;
                self.ids.set(i, Id { state: QUEUED, entry: e, refs: 0, gen: g });
                self.tenure = Ghost(self.tenure@.insert((i as int, g as int), e as int));
                proof {
                    assert forall|k: (int, int)| #[trigger] before.tenure@.contains_key(k) implies
                        self.tenure@.contains_key(k) && self.tenure@[k] == before.tenure@[k] by {
                        if k == (i as int, g as int) {
                            assert(k.1 <= before.ids@[k.0].gen);
                        }
                    }
                    assert forall|x: int| 0 <= x < self.ids@.len() && #[trigger] self.ids@[x].entry != NONE implies
                        self.tenure@.contains_key((x, self.ids@[x].gen as int)) && self.tenure@[(x, self.ids@[x].gen as int)] == self.ids@[x].entry as int by {
                        if x != i {
                            assert(before.ids@[x] == self.ids@[x]);
                        }
                    }
                    assert forall|x: int, y: int| 0 <= x < self.ids@.len() && 0 <= y < self.ids@.len() && x != y
                        && #[trigger] self.ids@[x].entry != NONE implies self.ids@[x].entry != #[trigger] self.ids@[y].entry by {
                        if x != i && y != i {
                            assert(before.ids@[x] == self.ids@[x] && before.ids@[y] == self.ids@[y]);
                        } else if x == i {
                            assert(before.ids@[y] == self.ids@[y]);
                        } else {
                            assert(before.ids@[x] == self.ids@[x]);
                        }
                    }
                    assert forall|k: (int, int)| #[trigger] self.tenure@.contains_key(k) implies
                        0 <= k.0 < self.ids@.len() && k.1 <= self.ids@[k.0].gen by {
                        if k != (i as int, g as int) {
                            assert(before.tenure@.contains_key(k));
                        }
                    }
                }
                return Some(i);
            }
        }
    }

    /// The first id it may give out: free, its generation not the last.
    fn first_free(&self) -> (r: Option<usize>)
        requires
            self.wf(),
        ensures
            r matches Some(i) ==> self.first <= i < self.ids@.len() && self.ids@[i as int].state == FREE && self.ids@[i as int].gen < u64::MAX,
    {
        let n = self.ids.len();
        let mut i: usize = self.first;
        while i < n
            invariant
                n == self.ids@.len(),
                self.first <= i <= n,
            decreases n - i,
        {
            if self.ids[i].state == FREE && self.ids[i].gen < u64::MAX {
                return Some(i);
            }
            i += 1;
        }
        None
    }

    /// The first id waiting for a builder.
    fn first_queued(&self) -> (r: Option<usize>)
        ensures
            r matches Some(i) ==> i < self.ids@.len() && self.ids@[i as int].state == QUEUED,
    {
        let n = self.ids.len();
        let mut i: usize = 0;
        while i < n
            invariant
                n == self.ids@.len(),
                i <= n,
            decreases n - i,
        {
            if self.ids[i].state == QUEUED {
                return Some(i);
            }
            i += 1;
        }
        None
    }

    /// The first id waiting for a builder, now being built.
    pub fn start_build(&mut self) -> (r: Option<usize>)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).s().len() == old(self).s().len(),
            final(self).pfirst() == old(self).pfirst(),
            old(self).kept(final(self)),
            r is None ==> final(self).s() == old(self).s(),
            r matches Some(s) ==> s < old(self).s().len() && old(self).s()[s as int].state == QUEUED
                && final(self).s() == old(self).s().update(s as int, Id { state: BUILDING, ..old(self).s()[s as int] }),
    {
        let i = match self.first_queued() {
            Some(i) => i,
            None => return None,
        };
        proof {
            assert(id_ok(self.ids@[i as int], self.n_entries));
        }
        self.set_state(i, BUILDING);
        Some(i)
    }

    /// Id `s`'s state is `st` now; its tenant, runs and generation stay.
    fn set_state(&mut self, s: usize, st: u8)
        requires
            old(self).wf(),
            s < old(self).s().len(),
            old(self).s()[s as int].state != FREE,
            st != FREE && st <= DROPPING,
            old(self).s()[s as int].refs > 0 ==> st == READY,
        ensures
            final(self).wf(),
            final(self).ten() == old(self).ten(),
            final(self).pfirst() == old(self).pfirst(),
            final(self).s() == old(self).s().update(s as int, Id { state: st, ..old(self).s()[s as int] }),
    {
        let d = self.ids[s];
        let ghost before = *self;
        self.ids.set(s, Id { state: st, ..d });
        proof {
            assert(s >= self.first);
            assert forall|x: int| 0 <= x < self.ids@.len() && #[trigger] self.ids@[x].entry != NONE implies
                self.tenure@.contains_key((x, self.ids@[x].gen as int)) && self.tenure@[(x, self.ids@[x].gen as int)] == self.ids@[x].entry as int by {
                assert(before.ids@[x].entry == self.ids@[x].entry && before.ids@[x].gen == self.ids@[x].gen);
            }
            assert forall|x: int, y: int| 0 <= x < self.ids@.len() && 0 <= y < self.ids@.len() && x != y
                && #[trigger] self.ids@[x].entry != NONE implies self.ids@[x].entry != #[trigger] self.ids@[y].entry by {
                assert(before.ids@[x].entry == self.ids@[x].entry && before.ids@[y].entry == self.ids@[y].entry);
            }
            assert forall|k: (int, int)| #[trigger] self.tenure@.contains_key(k) implies
                0 <= k.0 < self.ids@.len() && k.1 <= self.ids@[k.0].gen by {
                assert(before.ids@[k.0].gen == self.ids@[k.0].gen);
            }
        }
    }

    /// Id `s`'s layer is built: runs may start. False (nothing changed)
    /// unless it was being built.
    pub fn built(&mut self, s: usize) -> (r: bool)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).pfirst() == old(self).pfirst(),
            old(self).kept(final(self)),
            r <==> s < old(self).s().len() && old(self).s()[s as int].state == BUILDING,
            r ==> final(self).s() == old(self).s().update(s as int, Id { state: READY, ..old(self).s()[s as int] }),
            !r ==> final(self).s() == old(self).s(),
    {
        if s < self.ids.len() && self.ids[s].state == BUILDING {
            self.set_state(s, READY);
            true
        } else {
            false
        }
    }

    /// A run of id `s`'s layer starts: its tenant and generation. `None`
    /// (nothing changed) unless the layer is ready.
    pub fn take(&mut self, s: usize) -> (r: Option<(u32, u64)>)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).pfirst() == old(self).pfirst(),
            old(self).kept(final(self)),
            r is None ==> final(self).s() == old(self).s(),
            r matches Some((e, g)) ==> {
                let d = old(self).s()[s as int];
                &&& s < old(self).s().len() && d.state == READY
                &&& e == d.entry && g == d.gen && e != NONE
                &&& final(self).ten()[(s as int, g as int)] == e as int
                &&& final(self).s() == old(self).s().update(s as int, Id { refs: (d.refs + 1) as u32, ..d })
            },
    {
        if s >= self.ids.len() {
            return None;
        }
        let d = self.ids[s];
        if d.state != READY || d.refs == u32::MAX {
            return None;
        }
        self.set_refs(s, d.refs + 1);
        Some((d.entry, d.gen))
    }

    /// Id `s`'s runs under way are `k` now.
    fn set_refs(&mut self, s: usize, k: u32)
        requires
            old(self).wf(),
            s < old(self).s().len(),
            k > 0 ==> old(self).s()[s as int].state == READY,
        ensures
            final(self).wf(),
            final(self).ten() == old(self).ten(),
            final(self).pfirst() == old(self).pfirst(),
            final(self).s() == old(self).s().update(s as int, Id { refs: k, ..old(self).s()[s as int] }),
    {
        let d = self.ids[s];
        let ghost before = *self;
        self.ids.set(s, Id { refs: k, ..d });
        proof {
            assert forall|x: int| 0 <= x < self.ids@.len() && #[trigger] self.ids@[x].entry != NONE implies
                self.tenure@.contains_key((x, self.ids@[x].gen as int)) && self.tenure@[(x, self.ids@[x].gen as int)] == self.ids@[x].entry as int by {
                assert(before.ids@[x].entry == self.ids@[x].entry && before.ids@[x].gen == self.ids@[x].gen);
            }
            assert forall|x: int, y: int| 0 <= x < self.ids@.len() && 0 <= y < self.ids@.len() && x != y
                && #[trigger] self.ids@[x].entry != NONE implies self.ids@[x].entry != #[trigger] self.ids@[y].entry by {
                assert(before.ids@[x].entry == self.ids@[x].entry && before.ids@[y].entry == self.ids@[y].entry);
            }
            assert forall|k: (int, int)| #[trigger] self.tenure@.contains_key(k) implies
                0 <= k.0 < self.ids@.len() && k.1 <= self.ids@[k.0].gen by {
                assert(before.ids@[k.0].gen == self.ids@[k.0].gen);
            }
            assert forall|x: int| 0 <= x < self.first implies #[trigger] self.ids@[x].state == FREE by {
                assert(before.ids@[x].state == self.ids@[x].state);
            }
        }
    }

    /// A run of id `s`'s layer ended. False (nothing changed) if none was
    /// under way.
    pub fn put_back(&mut self, s: usize) -> (r: bool)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).pfirst() == old(self).pfirst(),
            old(self).kept(final(self)),
            r <==> s < old(self).s().len() && old(self).s()[s as int].refs > 0,
            r ==> final(self).s() == old(self).s().update(s as int, Id { refs: (old(self).s()[s as int].refs - 1) as u32, ..old(self).s()[s as int] }),
            !r ==> final(self).s() == old(self).s(),
    {
        if s >= self.ids.len() || self.ids[s].refs == 0 {
            return false;
        }
        let k = self.ids[s].refs - 1;
        self.set_refs(s, k);
        true
    }

    /// Id `s`'s layer is dropped from now: no run starts. Only a ready
    /// layer with no run under way (`fail`: or one being built, whose build
    /// failed). False, and nothing changed, otherwise.
    pub fn drop_start(&mut self, s: usize, fail: bool) -> (r: bool)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).pfirst() == old(self).pfirst(),
            old(self).kept(final(self)),
            r <==> s < old(self).s().len() && old(self).s()[s as int].refs == 0
                && (old(self).s()[s as int].state == READY || (fail && old(self).s()[s as int].state == BUILDING)),
            r ==> final(self).s() == old(self).s().update(s as int, Id { state: DROPPING, ..old(self).s()[s as int] }),
            !r ==> final(self).s() == old(self).s(),
    {
        if s >= self.ids.len() {
            return false;
        }
        let d = self.ids[s];
        if d.refs != 0 || !(d.state == READY || (fail && d.state == BUILDING)) {
            return false;
        }
        self.set_state(s, DROPPING);
        true
    }

    /// Id `s`, dropped, is free. False (nothing changed) unless it was
    /// being dropped.
    pub fn release(&mut self, s: usize) -> (r: bool)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).pfirst() == old(self).pfirst(),
            final(self).ten() == old(self).ten(),
            old(self).kept(final(self)),
            r <==> s < old(self).s().len() && old(self).s()[s as int].state == DROPPING,
            r ==> final(self).s() == old(self).s().update(s as int, Id { state: FREE, entry: NONE, ..old(self).s()[s as int] }),
            !r ==> final(self).s() == old(self).s(),
    {
        if s >= self.ids.len() || self.ids[s].state != DROPPING {
            return false;
        }
        let d = self.ids[s];
        let ghost before = *self;
        self.ids.set(s, Id { state: FREE, entry: NONE, ..d });
        proof {
            assert forall|x: int| 0 <= x < self.ids@.len() && #[trigger] self.ids@[x].entry != NONE implies
                self.tenure@.contains_key((x, self.ids@[x].gen as int)) && self.tenure@[(x, self.ids@[x].gen as int)] == self.ids@[x].entry as int by {
                assert(before.ids@[x] == self.ids@[x]);
            }
            assert forall|x: int, y: int| 0 <= x < self.ids@.len() && 0 <= y < self.ids@.len() && x != y
                && #[trigger] self.ids@[x].entry != NONE implies self.ids@[x].entry != #[trigger] self.ids@[y].entry by {
                assert(before.ids@[x] == self.ids@[x]);
                if y != s {
                    assert(before.ids@[y] == self.ids@[y]);
                }
            }
            assert forall|k: (int, int)| #[trigger] self.tenure@.contains_key(k) implies
                0 <= k.0 < self.ids@.len() && k.1 <= self.ids@[k.0].gen by {
                assert(before.ids@[k.0].gen == self.ids@[k.0].gen);
            }
        }
        true
    }
}

} // verus!
