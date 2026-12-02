//! Verified memory ownership: which container owns which 2 MiB chunk of RAM.
//!
//! A container reserves whole chunks at start and owns them exclusively (no
//! memory overcommit, no lending). The core maps a chunk into a container's
//! address space only if this table says the container owns it; how the
//! container carves up its own chunks is its own business, so fragmentation
//! stays inside the container.
//!
//! Proven here:
//!
//! * One owner per chunk, by construction: a chunk is a slot that is empty or
//!   holds one container.
//! * `claim`: grants only a free chunk and touches no other slot, so one
//!   container can never take a chunk another container holds.
//! * `claim_any`: grants a free chunk, or nothing; never one already owned.
//! * `release_owner`: a container that ends holds no chunk afterwards and
//!   every other container's chunks are untouched.
//! * `may_map`: true only for the container that owns the chunk.
//! * **Zero on transfer.** A chunk is handed to a container only when its
//!   memory is all zeros at that moment: `claim` and `claim_any` wipe a
//!   chunk that is not known clean before granting it, and a released chunk
//!   is never known clean (its last owner could have written anything). So a
//!   container never sees what the previous owner of a chunk left behind.
//!
//! The model of memory is ghost: `Ram::z[c]` says chunk `c` is all zeros.
//! `Ram::zero` is the one trusted step (a `memset` of the chunk's 2 MiB),
//! and it is what makes `z[c]` true; nothing else can.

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

pub struct ChunkTable {
    pub e: Vec<Option<u8>>,
    /// Free and known to be all zeros (so no wipe is needed before granting it).
    pub clean: Vec<bool>,
    pub ram: Ram,
}

impl ChunkTable {
    pub open spec fn wf(self) -> bool {
        &&& self.e@.len() == MAX_CHUNKS
        &&& self.clean@.len() == MAX_CHUNKS
        &&& self.ram.z@.len() == MAX_CHUNKS
        // "clean" is never a lie: a free chunk marked clean is all zeros.
        &&& forall|c: int| 0 <= c < MAX_CHUNKS && self.e@[c] is None && self.clean@[c] ==> self.ram.z@[c]
        // An owned chunk is never marked clean: its owner may have written to it.
        &&& forall|c: int| 0 <= c < MAX_CHUNKS && self.e@[c] is Some ==> !self.clean@[c]
    }

    /// `owner` holds `chunk`.
    pub open spec fn held(self, chunk: int, owner: u8) -> bool {
        0 <= chunk < self.e@.len() && self.e@[chunk] == Some(owner)
    }

    /// Chunk `c`'s memory is all zeros.
    pub open spec fn zeroed(self, c: int) -> bool {
        0 <= c < self.ram.z@.len() && self.ram.z@[c]
    }

    pub fn new() -> (t: ChunkTable)
        ensures
            t.wf(),
            forall|c: int, o: u8| !t.held(c, o),
    {
        let mut e: Vec<Option<u8>> = Vec::new();
        let mut clean: Vec<bool> = Vec::new();
        let mut i = 0;
        while i < MAX_CHUNKS
            invariant
                i <= MAX_CHUNKS,
                e@.len() == i,
                clean@.len() == i,
                forall|j: int| 0 <= j < i ==> e@[j] is None,
                forall|j: int| 0 <= j < i ==> !clean@[j],
            decreases MAX_CHUNKS - i,
        {
            e.push(None);
            clean.push(false); // what is in memory at boot is unknown
            i += 1;
        }
        ChunkTable { e, clean, ram: Ram { z: Ghost(Seq::new(MAX_CHUNKS as nat, |i: int| false)) } }
    }

    /// May `owner` map `chunk`? Only if it owns it.
    pub fn may_map(&self, chunk: usize, owner: u8) -> (r: bool)
        requires
            self.wf(),
        ensures
            r == self.held(chunk as int, owner),
    {
        chunk < self.e.len() && self.e[chunk] == Some(owner)
    }

    /// Hand the free chunk `c` to `owner`, wiping it first unless it is known
    /// clean. If the wipe is refused, nothing changes and the answer is false.
    fn grant(&mut self, c: usize, owner: u8) -> (ok: bool)
        requires
            old(self).wf(),
            c < MAX_CHUNKS,
            old(self).e@[c as int] is None,
        ensures
            final(self).wf(),
            ok ==> final(self).held(c as int, owner),
            ok ==> final(self).zeroed(c as int),
            !ok ==> final(self).e@ == old(self).e@,
            forall|k: int| k != c as int ==> final(self).e@[k] == old(self).e@[k],
            forall|k: int| k != c as int ==> final(self).clean@[k] == old(self).clean@[k],
            forall|k: int| k != c as int ==> final(self).ram.z@[k] == old(self).ram.z@[k],
    {
        if !self.clean[c] && !self.ram.zero(c) {
            return false;
        }
        self.clean.set(c, false);
        self.e.set(c, Some(owner));
        true
    }

    /// `owner` asks for `chunk`. Granted only if it is free, and then only
    /// once its memory is all zeros; nothing else changes hands.
    pub fn claim(&mut self, chunk: usize, owner: u8) -> (r: bool)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            r ==> final(self).held(chunk as int, owner),
            r ==> old(self).e@[chunk as int] is None,
            r ==> final(self).zeroed(chunk as int),
            !r ==> final(self).e@ == old(self).e@,
            forall|c: int| c != chunk as int ==> final(self).e@[c] == old(self).e@[c],
    {
        if chunk >= self.e.len() || self.e[chunk].is_some() {
            return false;
        }
        self.grant(chunk, owner)
    }

    /// Give `owner` any free chunk (the lowest), wiped. Never one that is
    /// owned. `None` when every chunk is owned, or the lowest free one could
    /// not be wiped.
    pub fn claim_any(&mut self, owner: u8) -> (r: Option<usize>)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            match r {
                Some(c) => c < MAX_CHUNKS && final(self).held(c as int, owner)
                    && old(self).e@[c as int] is None
                    && final(self).zeroed(c as int)
                    && (forall|k: int| k != c as int ==> final(self).e@[k] == old(self).e@[k]),
                None => final(self).e@ == old(self).e@,
            },
    {
        let mut i: usize = 0;
        while i < self.e.len()
            invariant
                i <= self.e@.len(),
                self.wf(),
                self.e@ == old(self).e@,
                self.clean@ == old(self).clean@,
                self.ram.z@ == old(self).ram.z@,
                forall|j: int| 0 <= j < i ==> self.e@[j] is Some,
            decreases self.e.len() - i,
        {
            if self.e[i].is_none() {
                if self.grant(i, owner) {
                    return Some(i);
                }
                return None;
            }
            i += 1;
        }
        None
    }

    /// A container ended: every chunk it held is free (and not known clean,
    /// so it is wiped before anyone gets it), every other container's stays.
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
                self.e@.len() == MAX_CHUNKS,
                self.clean@.len() == MAX_CHUNKS,
                self.ram.z@ == old(self).ram.z@,
                forall|j: int|
                    0 <= j < i ==> (self.e@[j] == old(self).e@[j] && self.e@[j] != Some(owner))
                        || (self.e@[j] is None && old(self).e@[j] == Some(owner)),
                self.clean@ == old(self).clean@,
                forall|j: int| i <= j < MAX_CHUNKS ==> self.e@[j] == old(self).e@[j],
                old(self).wf(),
            decreases self.e.len() - i,
        {
            if self.e[i] == Some(owner) {
                self.e.set(i, None); // owned chunks are never marked clean (wf)
            }
            i += 1;
        }
    }
}

} // verus!
