//! A verified table of slots with a hard cap, for every table the container
//! layer hands slots out of (descriptors, TCP sockets, UDP sockets).
//!
//! The fields are private and `Vec` is not exposed, so the unverified glue
//! cannot grow the table past its cap, overwrite a live entry, or hand out a
//! slot other than the lowest free one: the only ways in are the functions
//! below, which are proven. Previously every caller wrote the "find a free
//! slot, else check the cap and push" sequence itself.
//!
//! Proven: the table never holds more than `cap` slots; `insert` fills the
//! lowest vacant slot (or appends if none, and only below the cap) and never
//! touches any other slot; a full table refuses and changes nothing; `remove`
//! empties exactly one slot; `clear` empties the table. Trusted: `get_mut`,
//! which hands out `&mut T` for a live slot and so cannot change which slots
//! are live.
//!
//! A slot number comes from a process (a file descriptor), so every lookup
//! recomputes it after its bounds check with `nospec::index`: on a path the
//! processor only predicted, an out-of-range descriptor reads slot 0, not
//! memory past the table (Spectre variant 1).

#![allow(unused_imports)]

use alloc::vec::Vec;
use vstd::prelude::*;

verus! {

pub struct Slots<T> {
    v: Vec<Option<T>>,
    cap: usize,
}

impl<T> Slots<T> {
    /// Holds for every value the functions below can produce (the fields are
    /// private); each function assumes it and keeps it.
    pub closed spec fn wf(self) -> bool {
        self.v@.len() <= self.cap
    }

    pub closed spec fn seq(self) -> Seq<Option<T>> {
        self.v@
    }

    pub closed spec fn cap_of(self) -> nat {
        self.cap as nat
    }

    pub fn new(cap: usize) -> (s: Slots<T>)
        ensures
            s.wf(),
            s.seq().len() == 0,
            s.cap_of() == cap,
    {
        Slots { v: Vec::new(), cap }
    }

    pub fn len(&self) -> (n: usize)
        requires
            self.wf(),
        ensures
            n == self.seq().len(),
            n <= self.cap_of(),
    {
        self.v.len()
    }

    pub fn is_live(&self, i: usize) -> (r: bool)
        ensures
            r == (i < self.seq().len() && self.seq()[i as int] is Some),
    {
        if i < self.v.len() {
            let i = crate::nospec::index(i, self.v.len());
            match &self.v[i] {
                Some(_) => true,
                None => false,
            }
        } else {
            false
        }
    }

    pub fn get(&self, i: usize) -> (r: Option<&T>)
        ensures
            r is Some <==> (i < self.seq().len() && self.seq()[i as int] is Some),
            r is Some ==> self.seq()[i as int] == Some(*r.unwrap()),
    {
        if i < self.v.len() {
            let i = crate::nospec::index(i, self.v.len());
            match &self.v[i] {
                Some(x) => Some(x),
                None => None,
            }
        } else {
            None
        }
    }

    /// The live entry in slot `i`, to be changed in place. Trusted: a
    /// `&mut T` can change an entry but not whether the slot is live.
    #[verifier::external_body]
    pub fn get_mut(&mut self, i: usize) -> (r: Option<&mut T>)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).seq().len() == old(self).seq().len(),
            final(self).cap_of() == old(self).cap_of(),
            forall|j: int| 0 <= j < old(self).seq().len() ==> (final(self).seq()[j] is Some) == (old(self).seq()[j] is Some),
            r is Some <==> (i < old(self).seq().len() && old(self).seq()[i as int] is Some),
    {
        let n = self.v.len();
        if i < n {
            match self.v.get_mut(crate::nospec::index(i, n)) {
                Some(Some(x)) => Some(x),
                _ => None,
            }
        } else {
            None
        }
    }

    /// Put `x` in the lowest vacant slot, or append it if every slot is live
    /// and the table is below its cap. A full table gives `x` back.
    pub fn insert(&mut self, x: T) -> (r: Result<usize, T>)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).cap_of() == old(self).cap_of(),
            final(self).seq().len() <= final(self).cap_of(),
            match r {
                Ok(i) => {
                    &&& i < final(self).seq().len()
                    &&& (i < old(self).seq().len() ==> old(self).seq()[i as int] is None)
                    &&& (i >= old(self).seq().len() ==> i == old(self).seq().len() && old(self).seq().len() < old(self).cap_of())
                    &&& final(self).seq()[i as int] == Some(x)
                    &&& forall|j: int| 0 <= j < i ==> old(self).seq()[j] is Some
                    &&& forall|j: int| 0 <= j < old(self).seq().len() && j != i ==> final(self).seq()[j] == old(self).seq()[j]
                    &&& final(self).seq().len() == if i < old(self).seq().len() { old(self).seq().len() } else { old(self).seq().len() + 1 }
                },
                Err(_) => {
                    &&& final(self).seq() == old(self).seq()
                    &&& forall|j: int| 0 <= j < old(self).seq().len() ==> old(self).seq()[j] is Some
                    &&& old(self).seq().len() == old(self).cap_of()
                },
            },
    {
        let n = self.v.len();
        let mut i: usize = 0;
        while i < n
            invariant
                n == self.v@.len(),
                i <= n,
                self.v@.len() <= self.cap,
                forall|j: int| 0 <= j < i ==> self.v@[j] is Some,
            ensures
                i <= n,
                self.v@.len() == n,
                i < n ==> self.v@[i as int] is None,
                forall|j: int| 0 <= j < i ==> self.v@[j] is Some,
            decreases n - i,
        {
            if self.v[i].is_none() {
                break;
            }
            i += 1;
        }
        if i < n {
            self.v.set(i, Some(x));
            Ok(i)
        } else if n < self.cap {
            self.v.push(Some(x));
            Ok(n)
        } else {
            Err(x)
        }
    }

    /// Empty slot `i`, returning what was in it.
    pub fn remove(&mut self, i: usize) -> (r: Option<T>)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).cap_of() == old(self).cap_of(),
            final(self).seq().len() == old(self).seq().len(),
            i < old(self).seq().len() ==> final(self).seq()[i as int] is None,
            forall|j: int| 0 <= j < old(self).seq().len() && j != i ==> final(self).seq()[j] == old(self).seq()[j],
            r is Some <==> (i < old(self).seq().len() && old(self).seq()[i as int] is Some),
            r is Some ==> old(self).seq()[i as int] == r,
    {
        if i < self.v.len() {
            let i = crate::nospec::index(i, self.v.len());
            let mut out: Option<T> = None;
            self.v.set_and_swap(i, &mut out);
            out
        } else {
            None
        }
    }

    /// Put `x` in live slot `i`, giving back what was there; a slot not
    /// live is left as it was (and `x` dropped).
    pub fn replace(&mut self, i: usize, x: T) -> (r: Option<T>)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).cap_of() == old(self).cap_of(),
            r is Some <==> (i < old(self).seq().len() && old(self).seq()[i as int] is Some),
            r is Some ==> final(self).seq() == old(self).seq().update(i as int, Some(x)) && old(self).seq()[i as int] == r,
            r is None ==> final(self).seq() == old(self).seq(),
    {
        if i < self.v.len() {
            let i = crate::nospec::index(i, self.v.len());
            if self.v[i].is_none() {
                return None;
            }
            let mut cur: Option<T> = Some(x);
            self.v.set_and_swap(i, &mut cur);
            cur
        } else {
            None
        }
    }

    /// A table of exactly `v` (vacant slots `None`), with cap `cap`; `v`
    /// back if it is longer than `cap`.
    pub fn from_vec(v: Vec<Option<T>>, cap: usize) -> (r: Result<Slots<T>, Vec<Option<T>>>)
        ensures
            r is Ok ==> r->Ok_0.wf() && r->Ok_0.seq() == v@ && r->Ok_0.cap_of() == cap,
            r is Err <==> v@.len() > cap,
    {
        if v.len() <= cap {
            Ok(Slots { v, cap })
        } else {
            Err(v)
        }
    }

    pub fn clear(&mut self)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).cap_of() == old(self).cap_of(),
            final(self).seq().len() == 0,
    {
        self.v.clear();
    }
}

} // verus!
