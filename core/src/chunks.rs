//! Verified memory ownership: which 2 MiB chunks of RAM a container holds.
//!
//! Each container has a region of RAM, fixed at boot (its memory units, laid
//! out apart from every other container's). It holds the chunks of its
//! region exclusively (no memory overcommit, no lending). The core maps a
//! chunk into a container's address space only if that container's table
//! says it holds it; how the container carves up its chunks is its own
//! business, so fragmentation stays inside the container.
//!
//! Each container's table is its own, reached only by its home core with no
//! lock (`REGIONS` in `guest/core.rs`): a restart releases and wipes its
//! chunks without stopping any other core. (It was one table of every chunk
//! of a 4 TiB machine under `BKL`: several MiB, and a pass over all of it on
//! every restart.)
//!
//! Proven here:
//!
//! * **One owner per chunk.** A table holds only chunks of its own region
//!   (`held`), and the boot check `all_apart` accepts a layout only if no
//!   two regions share a chunk, so no chunk is ever held by two containers
//!   (`lemma_one_owner`).
//! * `claim`: grants only a free chunk of the region and touches no other.
//! * `release`: a container that ends holds no chunk afterwards.
//! * `may_map`: true only for a chunk the table holds.
//! * **Zero on transfer.** A chunk is handed to its container only when its
//!   memory is all zeros at that moment: `claim` wipes a chunk that is not
//!   known clean before granting it, and a released chunk is never known
//!   clean (its last run could have written anything). So a new run never
//!   sees what the previous one left behind.
//!
//! The model of memory is ghost: `Ram::z[c]` says chunk `c` is all zeros.
//! `Ram::zero` is the one trusted step (a `memset` of the chunk's 2 MiB),
//! and it is what makes `z[c]` true; nothing else can. Trusted in the glue:
//! that each container's table is made from the layout `all_apart` checked.

#![allow(unused_imports)]

use alloc::vec::Vec;
use vstd::prelude::*;

verus! {

/// 2 MiB chunks: 2^21 of them cover 4 TiB, enough for a 3 TB host.
pub const MAX_CHUNKS: usize = 1 << 21;
pub const CHUNK_BYTES: u64 = 2 << 20;

/// Physical memory, as far as the proofs need it: which chunks are all zeros.
pub struct Ram {
    pub z: Ghost<Seq<bool>>,
}

impl Ram {
    /// Wipe chunk `c` (its 2 MiB at physical `c * CHUNK_BYTES`). Trusted: the
    /// write itself is one `memset` in the platform code, which refuses (and
    /// writes nothing) unless the chunk lies inside one process's region.
    #[verifier::external_body]
    pub fn zero(&mut self, c: usize) -> (ok: bool)
        requires
            c < MAX_CHUNKS,
        ensures
            ok ==> final(self).z@ == old(self).z@.update(c as int, true),
            !ok ==> final(self).z@ == old(self).z@,
    {
        // c < 2^21 and CHUNK_BYTES = 2^21: the product cannot wrap.
        crate::zero_phys((c as u64).wrapping_mul(CHUNK_BYTES), CHUNK_BYTES)
    }
}

/// One container's chunks: the region `[first, first + n)`.
pub struct Region {
    first: usize,
    n: usize,
    /// Held by the container, per chunk of the region.
    held: Vec<bool>,
    /// Free and known to be all zeros (so no wipe is needed before granting it).
    clean: Vec<bool>,
    ram: Ram,
}

/// Regions `[fa, fa + na)` and `[fb, fb + nb)` share no chunk.
pub open spec fn apart(fa: int, na: int, fb: int, nb: int) -> bool {
    fa + na <= fb || fb + nb <= fa
}

impl Region {
    pub closed spec fn wf(self) -> bool {
        &&& self.first + self.n <= MAX_CHUNKS
        &&& self.held@.len() == self.n
        &&& self.clean@.len() == self.n
        &&& self.ram.z@.len() == MAX_CHUNKS
        // "clean" is never a lie: a free chunk marked clean is all zeros.
        &&& forall|i: int| 0 <= i < self.n && !self.held@[i] && self.clean@[i] ==> self.ram.z@[self.first + i]
        // A held chunk is never marked clean: its container may have written to it.
        &&& forall|i: int| 0 <= i < self.n && self.held@[i] ==> !self.clean@[i]
    }

    pub closed spec fn first_spec(self) -> int {
        self.first as int
    }

    pub closed spec fn n_spec(self) -> int {
        self.n as int
    }

    /// The container holds chunk `c`.
    pub closed spec fn held_spec(self, c: int) -> bool {
        self.first <= c < self.first + self.n && self.held@[c - self.first]
    }

    /// Chunk `c`'s memory is all zeros.
    pub closed spec fn zeroed(self, c: int) -> bool {
        0 <= c < self.ram.z@.len() && self.ram.z@[c]
    }

    /// A container's chunk is in its region.
    pub proof fn lemma_in_region(self, c: int)
        requires self.held_spec(c),
        ensures self.first_spec() <= c < self.first_spec() + self.n_spec(),
    {
    }

    /// Two containers whose regions are apart never hold the same chunk.
    pub proof fn lemma_one_owner(a: Region, b: Region, c: int)
        requires apart(a.first_spec(), a.n_spec(), b.first_spec(), b.n_spec()),
        ensures !(a.held_spec(c) && b.held_spec(c)),
    {
    }

    /// The table of region `[first, first + n)`, holding nothing. `None` if
    /// the region does not fit the machine's chunks.
    pub fn new(first: usize, n: usize) -> (r: Option<Region>)
        ensures
            r matches Some(t) ==> t.wf() && t.first_spec() == first && t.n_spec() == n
                && forall|c: int| !t.held_spec(c),
            r is None ==> first + n > MAX_CHUNKS,
    {
        if first > MAX_CHUNKS || n > MAX_CHUNKS - first {
            return None;
        }
        let mut held: Vec<bool> = Vec::new();
        let mut clean: Vec<bool> = Vec::new();
        let mut i = 0;
        while i < n
            invariant
                i <= n,
                held@.len() == i,
                clean@.len() == i,
                forall|j: int| 0 <= j < i ==> !held@[j],
                forall|j: int| 0 <= j < i ==> !clean@[j],
            decreases n - i,
        {
            held.push(false);
            clean.push(false); // what is in memory at boot is unknown
            i += 1;
        }
        Some(Region { first, n, held, clean, ram: Ram { z: Ghost(Seq::new(MAX_CHUNKS as nat, |i: int| false)) } })
    }

    /// May the container map `chunk`? Only if it holds it.
    pub fn may_map(&self, chunk: usize) -> (r: bool)
        requires
            self.wf(),
        ensures
            r == self.held_spec(chunk as int),
    {
        chunk >= self.first && chunk - self.first < self.n && self.held[chunk - self.first]
    }

    /// The container asks for `chunk`. Granted only if it is a free chunk of
    /// its region, and then only once its memory is all zeros; nothing else
    /// changes. If the wipe is refused, nothing changes and the answer is false.
    pub fn claim(&mut self, chunk: usize) -> (r: bool)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).first_spec() == old(self).first_spec(),
            final(self).n_spec() == old(self).n_spec(),
            r ==> final(self).held_spec(chunk as int),
            r ==> !old(self).held_spec(chunk as int),
            r ==> final(self).zeroed(chunk as int),
            forall|c: int| c != chunk as int ==> final(self).held_spec(c) == old(self).held_spec(c),
            !r ==> forall|c: int| final(self).held_spec(c) == old(self).held_spec(c),
    {
        if chunk < self.first || chunk - self.first >= self.n {
            return false;
        }
        let i = chunk - self.first;
        if self.held[i] {
            return false;
        }
        if !self.clean[i] && !self.ram.zero(chunk) {
            return false;
        }
        self.clean.set(i, false);
        self.held.set(i, true);
        true
    }

    /// The container ended: every chunk it held is free (and not known clean,
    /// so it is wiped before it is granted again).
    pub fn release(&mut self)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).first_spec() == old(self).first_spec(),
            final(self).n_spec() == old(self).n_spec(),
            forall|c: int| !final(self).held_spec(c),
    {
        let mut i: usize = 0;
        while i < self.n
            invariant
                i <= self.n,
                self.first == old(self).first,
                self.n == old(self).n,
                self.held@.len() == self.n,
                self.clean@ == old(self).clean@,
                self.ram.z@ == old(self).ram.z@,
                old(self).wf(),
                forall|j: int| 0 <= j < i ==> !self.held@[j],
                forall|j: int| i <= j < self.n ==> self.held@[j] == old(self).held@[j],
            decreases self.n - i,
        {
            // Held chunks are never marked clean (wf), so none becomes so.
            self.held.set(i, false);
            i += 1;
        }
    }
}

/// The boot layout: every container's region, as `(first, n)`. True only
/// if every region fits the machine's chunks and no two share a chunk.
pub fn all_apart(rs: &Vec<(usize, usize)>) -> (r: bool)
    ensures
        r ==> forall|i: int| 0 <= i < rs@.len() ==> rs@[i].0 + rs@[i].1 <= MAX_CHUNKS,
        r ==> forall|i: int, j: int| 0 <= i < rs@.len() && 0 <= j < rs@.len() && i != j ==>
            #[trigger] apart(rs@[i].0 as int, rs@[i].1 as int, rs@[j].0 as int, rs@[j].1 as int),
{
    let mut i: usize = 0;
    while i < rs.len()
        invariant
            i <= rs@.len(),
            forall|a: int| 0 <= a < i ==> rs@[a].0 + rs@[a].1 <= MAX_CHUNKS,
            forall|a: int, b: int| 0 <= a < i && 0 <= b < rs@.len() && a != b ==>
                #[trigger] apart(rs@[a].0 as int, rs@[a].1 as int, rs@[b].0 as int, rs@[b].1 as int),
        decreases rs@.len() - i,
    {
        let (fa, na) = rs[i];
        if fa > MAX_CHUNKS || na > MAX_CHUNKS - fa {
            return false;
        }
        let mut j: usize = 0;
        while j < rs.len()
            invariant
                i < rs@.len(),
                j <= rs@.len(),
                (fa, na) == rs@[i as int],
                fa + na <= MAX_CHUNKS,
                forall|b: int| 0 <= b < j && b != i ==>
                    #[trigger] apart(fa as int, na as int, rs@[b].0 as int, rs@[b].1 as int),
            decreases rs@.len() - j,
        {
            if j != i {
                let (fb, nb) = rs[j];
                // fa + na <= MAX_CHUNKS, so no sum below wraps unless fb + nb does.
                let a_before = fa + na <= fb;
                let b_before = fb <= fa && nb <= fa - fb;
                if !(a_before || b_before) {
                    return false;
                }
            }
            j += 1;
        }
        assert forall|a: int, b: int| 0 <= a < i + 1 && 0 <= b < rs@.len() && a != b implies
            #[trigger] apart(rs@[a].0 as int, rs@[a].1 as int, rs@[b].0 as int, rs@[b].1 as int) by {
            if a == i as int {
                assert(apart(fa as int, na as int, rs@[b].0 as int, rs@[b].1 as int));
            }
        }
        i += 1;
    }
    true
}

} // verus!
