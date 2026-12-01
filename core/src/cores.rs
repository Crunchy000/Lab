//! Verified core ownership for SMP: which container may run on which CPU.
//!
//! A container owns whole cores exclusively (no CPU overcommit). The
//! scheduler may place a thread only on a core its container owns, and asks
//! this table before it does.
//!
//! Proven here:
//!
//! * One owner per core, by construction: a core is a slot that is empty or
//!   holds one container.
//! * `claim`: grants only a free core and touches no other slot, so one
//!   container can never take a core another container holds.
//! * `claim_any`: grants a free core, or nothing; never one already owned.
//! * `release_owner`: a container that ends holds no core afterwards and
//!   every other container's cores are untouched.
//! * `may_run`: true only for the container that owns the core.
//! * `claim_in`: grants the first free core in `[lo, hi)` (the cores that
//!   were actually started), or nothing; never one outside the range or one
//!   already owned.
//! * `owner`: the one container a core runs, as the table says.
//! * `holds_none`: true exactly when a container owns no core (such
//!   containers share the boot core).

#![allow(unused_imports)]

use alloc::vec::Vec;
use vstd::prelude::*;

verus! {

/// Enough for a 192-core host with room to spare.
pub const MAX_CORES: usize = 256;

pub struct CoreTable {
    pub e: Vec<Option<u8>>,
}

impl CoreTable {
    pub open spec fn wf(self) -> bool {
        self.e@.len() == MAX_CORES
    }

    /// `owner` holds `core`.
    pub open spec fn held(self, core: int, owner: u8) -> bool {
        0 <= core < self.e@.len() && self.e@[core] == Some(owner)
    }

    pub fn new() -> (t: CoreTable)
        ensures
            t.wf(),
            forall|c: int, o: u8| !t.held(c, o),
    {
        let mut e: Vec<Option<u8>> = Vec::new();
        let mut i = 0;
        while i < MAX_CORES
            invariant
                i <= MAX_CORES,
                e@.len() == i,
                forall|j: int| 0 <= j < i ==> e@[j] is None,
            decreases MAX_CORES - i,
        {
            e.push(None);
            i += 1;
        }
        CoreTable { e }
    }

    /// May a thread of `owner` run on `core`? Only if it owns it.
    pub fn may_run(&self, core: usize, owner: u8) -> (r: bool)
        requires
            self.wf(),
        ensures
            r == self.held(core as int, owner),
    {
        core < self.e.len() && self.e[core] == Some(owner)
    }

    /// `owner` asks for `core`. Granted only if it is free; nothing else changes.
    pub fn claim(&mut self, core: usize, owner: u8) -> (r: bool)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            r ==> final(self).held(core as int, owner),
            r ==> old(self).e@[core as int] is None,
            !r ==> final(self).e@ == old(self).e@,
            forall|c: int| c != core as int ==> final(self).e@[c] == old(self).e@[c],
    {
        if core >= self.e.len() || self.e[core].is_some() {
            return false;
        }
        self.e.set(core, Some(owner));
        true
    }

    /// Give `owner` any free core (the lowest). Never one that is owned.
    pub fn claim_any(&mut self, owner: u8) -> (r: Option<usize>)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            match r {
                Some(c) => c < MAX_CORES && final(self).held(c as int, owner)
                    && old(self).e@[c as int] is None
                    && (forall|k: int| k != c as int ==> final(self).e@[k] == old(self).e@[k]),
                None => final(self).e@ == old(self).e@
                    && forall|k: int| 0 <= k < MAX_CORES ==> old(self).e@[k] is Some,
            },
    {
        let mut i: usize = 0;
        while i < self.e.len()
            invariant
                i <= self.e@.len(),
                self.wf(),
                self.e@ == old(self).e@,
                forall|j: int| 0 <= j < i ==> self.e@[j] is Some,
            decreases self.e.len() - i,
        {
            if self.e[i].is_none() {
                self.e.set(i, Some(owner));
                return Some(i);
            }
            i += 1;
        }
        None
    }

    /// Give `owner` the first free core in `[lo, hi)`, or nothing.
    pub fn claim_in(&mut self, lo: usize, hi: usize, owner: u8) -> (r: Option<usize>)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            match r {
                Some(c) => lo <= c < hi && c < MAX_CORES && final(self).held(c as int, owner)
                    && old(self).e@[c as int] is None
                    && (forall|k: int| k != c as int ==> final(self).e@[k] == old(self).e@[k]),
                None => final(self).e@ == old(self).e@
                    && forall|k: int| lo <= k < hi && k < MAX_CORES ==> old(self).e@[k] is Some,
            },
    {
        let mut i: usize = lo;
        while i < hi && i < self.e.len()
            invariant
                lo <= i,
                self.wf(),
                self.e@ == old(self).e@,
                forall|j: int| lo <= j < i && j < MAX_CORES ==> self.e@[j] is Some,
            decreases self.e.len() - i,
        {
            if self.e[i].is_none() {
                let c = i;
                self.e.set(c, Some(owner));
                return Some(c);
            }
            i += 1;
        }
        None
    }

    /// Which container runs on `core`, if any.
    pub fn owner(&self, core: usize) -> (r: Option<u8>)
        requires
            self.wf(),
        ensures
            match r {
                Some(o) => self.held(core as int, o),
                None => forall|o: u8| !self.held(core as int, o),
            },
    {
        if core < self.e.len() { self.e[core] } else { None }
    }

    /// Does `owner` hold no core at all?
    pub fn holds_none(&self, owner: u8) -> (r: bool)
        requires
            self.wf(),
        ensures
            r == forall|c: int| !self.held(c, owner),
    {
        let mut i: usize = 0;
        while i < self.e.len()
            invariant
                i <= self.e@.len(),
                self.wf(),
                forall|j: int| 0 <= j < i ==> self.e@[j] != Some(owner),
            decreases self.e.len() - i,
        {
            if self.e[i] == Some(owner) {
                assert(self.held(i as int, owner));
                return false;
            }
            i += 1;
        }
        true
    }

    /// A container ended: every core it held is free, every other container's stays.
    pub fn release_owner(&mut self, owner: u8)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            forall|c: int| !final(self).held(c, owner),
            forall|c: int, o: u8| o != owner && old(self).held(c, o) ==> final(self).held(c, o),
            forall|c: int, o: u8| final(self).held(c, o) ==> old(self).held(c, o),
    {
        let mut i: usize = 0;
        while i < self.e.len()
            invariant
                i <= self.e@.len(),
                self.e@.len() == MAX_CORES,
                forall|j: int|
                    0 <= j < i ==> (self.e@[j] == old(self).e@[j] && self.e@[j] != Some(owner))
                        || (self.e@[j] is None && old(self).e@[j] == Some(owner)),
                forall|j: int| i <= j < MAX_CORES ==> self.e@[j] == old(self).e@[j],
                old(self).wf(),
            decreases self.e.len() - i,
        {
            if self.e[i] == Some(owner) {
                self.e.set(i, None);
            }
            i += 1;
        }
    }
}

} // verus!
