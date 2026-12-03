//! Verified task table: the per-task state of every task the core hosts,
//! on the arm core and in the browser alike.
//!
//! A task is named by an id the core hands out when it starts the task: the
//! slot it occupies and that slot's generation. Everything a task owns
//! (its handle table, streams, futures, files, budgets) lives inside its
//! slot's value, so the only way to reach it is through this table, with
//! the task's own id. The fields are private: the unverified glue can only
//! use the functions below.
//!
//! Proven, whatever ids the glue passes:
//!
//! * **Lookup is exact.** `get` and `get_mut` with an id find a task only if
//!   that id's slot is live and has that id's generation; then they find
//!   that slot and no other.
//! * **Frame.** Starting, ending or changing one task leaves every other
//!   slot exactly as it was: its state, whether it is live, its generation.
//!   So nothing done on behalf of task A changes task B.
//! * **Ids are never reused.** Ending a task raises its slot's generation,
//!   and no operation ever lowers one; a slot whose generation reaches the
//!   maximum is retired, never handed out again. So once a task has ended,
//!   its id names nothing, ever: a stale id cannot reach the task that took
//!   its slot afterwards.
//! * **Cap.** The table never holds more than `cap` slots; a full table
//!   refuses a new task and changes nothing.
//!
//! Trusted: `get_mut`, which hands out `&mut T` for one live slot (the body
//! is one `Vec::get_mut`; its contract says the other slots do not change).

#![allow(unused_imports)]

use alloc::vec::Vec;
use vstd::prelude::*;

verus! {

pub struct Tasks<T> {
    v: Vec<Option<T>>,
    g: Vec<u32>,
    cap: usize,
}

impl<T> Tasks<T> {
    pub closed spec fn wf(self) -> bool {
        &&& self.v@.len() == self.g@.len()
        &&& self.v@.len() <= self.cap
        // A live slot's generation is below the maximum (its end can raise it).
        &&& forall|i: int| 0 <= i < self.v@.len() && self.v@[i] is Some ==> self.g@[i] < u32::MAX
    }

    pub closed spec fn seq(self) -> Seq<Option<T>> {
        self.v@
    }

    pub closed spec fn gens(self) -> Seq<u32> {
        self.g@
    }

    pub closed spec fn cap_of(self) -> nat {
        self.cap as nat
    }

    /// Does the id `(idx, gen)` name a live task?
    pub open spec fn names(self, idx: u32, gen: u32) -> bool {
        &&& (idx as int) < self.seq().len()
        &&& self.seq()[idx as int] is Some
        &&& self.gens()[idx as int] == gen
    }

    /// Every slot other than `idx` is as it was in `old`.
    pub open spec fn others_unchanged(self, old: Self, idx: int) -> bool {
        &&& self.seq().len() >= old.seq().len()
        &&& forall|j: int| #![auto] 0 <= j < old.seq().len() && j != idx ==> self.seq()[j] == old.seq()[j] && self.gens()[j] == old.gens()[j]
    }

    /// No generation went down.
    pub open spec fn gens_grow(self, old: Self) -> bool {
        &&& self.gens().len() >= old.gens().len()
        &&& forall|j: int| #![auto] 0 <= j < old.gens().len() ==> self.gens()[j] >= old.gens()[j]
    }

    pub fn new(cap: usize) -> (t: Tasks<T>)
        ensures
            t.wf(),
            t.seq().len() == 0,
            t.cap_of() == cap,
    {
        Tasks { v: Vec::new(), g: Vec::new(), cap }
    }

    pub fn len(&self) -> (n: usize)
        requires
            self.wf(),
        ensures
            n == self.seq().len(),
    {
        self.v.len()
    }

    /// Start a task with state `x`: the lowest vacant slot that is not
    /// retired, or a new one below the cap. Returns its id `(slot,
    /// generation)`, or gives `x` back when the table is full.
    pub fn start(&mut self, x: T) -> (r: Result<(u32, u32), T>)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).cap_of() == old(self).cap_of(),
            final(self).gens_grow(*old(self)),
            match r {
                Ok((idx, gen)) => {
                    &&& final(self).names(idx, gen)
                    &&& (idx as int) < old(self).seq().len() ==> old(self).seq()[idx as int] is None
                    &&& final(self).others_unchanged(*old(self), idx as int)
                    &&& (idx as int) < old(self).gens().len() ==> gen == old(self).gens()[idx as int]
                },
                Err(_) => {
                    &&& final(self).seq() == old(self).seq()
                    &&& final(self).gens() == old(self).gens()
                },
            },
    {
        let n = self.v.len();
        let mut i: usize = 0;
        while i < n
            invariant
                n == self.v@.len(),
                n == self.g@.len(),
                i <= n,
                self.wf(),
            ensures
                i <= n,
                i < n ==> (self.v@[i as int] is None && self.g@[i as int] < u32::MAX),
            decreases n - i,
        {
            if self.v[i].is_none() && self.g[i] < u32::MAX {
                break;
            }
            i += 1;
        }
        if i < n {
            if i > u32::MAX as usize {
                return Err(x);
            }
            let gen = self.g[i];
            self.v.set(i, Some(x));
            Ok((i as u32, gen))
        } else if n < self.cap && n <= u32::MAX as usize {
            self.v.push(Some(x));
            self.g.push(0);
            Ok((n as u32, 0))
        } else {
            Err(x)
        }
    }

    /// The task `(idx, gen)`, if that id names a live task.
    pub fn get(&self, idx: u32, gen: u32) -> (r: Option<&T>)
        requires
            self.wf(),
        ensures
            r is Some <==> self.names(idx, gen),
            r is Some ==> self.seq()[idx as int] == Some(*r.unwrap()),
    {
        let i = idx as usize;
        if i < self.v.len() && self.g[i] == gen {
            match &self.v[i] {
                Some(x) => Some(x),
                None => None,
            }
        } else {
            None
        }
    }

    /// The task `(idx, gen)`, to be changed in place. Trusted: a `&mut T`
    /// into one slot changes that slot's state only, never whether any slot
    /// is live, any generation, or any other slot.
    #[verifier::external_body]
    pub fn get_mut(&mut self, idx: u32, gen: u32) -> (r: Option<&mut T>)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).cap_of() == old(self).cap_of(),
            final(self).seq().len() == old(self).seq().len(),
            final(self).gens() == old(self).gens(),
            forall|j: int| 0 <= j < old(self).seq().len() ==> (final(self).seq()[j] is Some) == (old(self).seq()[j] is Some),
            final(self).others_unchanged(*old(self), idx as int),
            r is Some <==> old(self).names(idx, gen),
    {
        let i = idx as usize;
        if i < self.g.len() && self.g[i] == gen {
            match self.v.get_mut(i) {
                Some(Some(x)) => Some(x),
                _ => None,
            }
        } else {
            None
        }
    }

    /// End the task `(idx, gen)`: its state is handed back and its slot's
    /// generation goes up, so the id never names anything again. Any other
    /// id changes nothing.
    pub fn end(&mut self, idx: u32, gen: u32) -> (r: Option<T>)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).cap_of() == old(self).cap_of(),
            final(self).seq().len() == old(self).seq().len(),
            final(self).gens_grow(*old(self)),
            final(self).others_unchanged(*old(self), idx as int),
            !final(self).names(idx, gen),
            r is Some <==> old(self).names(idx, gen),
            r is Some ==> (final(self).seq()[idx as int] is None && final(self).gens()[idx as int] == gen + 1),
            r is None ==> (final(self).seq() == old(self).seq() && final(self).gens() == old(self).gens()),
    {
        let i = idx as usize;
        if i < self.v.len() && self.g[i] == gen && self.v[i].is_some() {
            let mut out: Option<T> = None;
            self.v.set_and_swap(i, &mut out);
            self.g.set(i, gen + 1);
            out
        } else {
            None
        }
    }
}

/// Once ended, an id names nothing in any later state of the table: every
/// operation keeps generations from going down, and the ended slot's
/// generation is already above the id's.
pub proof fn lemma_ended_id_dead<T>(later: Tasks<T>, ended: Tasks<T>, idx: u32, gen: u32)
    requires
        (idx as int) < ended.gens().len(),
        ended.gens()[idx as int] > gen,
        later.gens_grow(ended),
    ensures
        !later.names(idx, gen),
{
}

} // verus!
