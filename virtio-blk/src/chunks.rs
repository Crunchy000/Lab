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

#![allow(unused_imports)]

use alloc::vec::Vec;
use vstd::prelude::*;

verus! {

/// 2 MiB chunks: 2^21 of them cover 4 TiB, enough for a 3 TB host.
pub const MAX_CHUNKS: usize = 1 << 21;
pub const CHUNK_BYTES: u64 = 2 << 20;

pub struct ChunkTable {
    pub e: Vec<Option<u8>>,
}

impl ChunkTable {
    pub open spec fn wf(self) -> bool {
        self.e@.len() == MAX_CHUNKS
    }

    /// `owner` holds `chunk`.
    pub open spec fn held(self, chunk: int, owner: u8) -> bool {
        0 <= chunk < self.e@.len() && self.e@[chunk] == Some(owner)
    }

    pub fn new() -> (t: ChunkTable)
        ensures
            t.wf(),
            forall|c: int, o: u8| !t.held(c, o),
    {
        let mut e: Vec<Option<u8>> = Vec::new();
        let mut i = 0;
        while i < MAX_CHUNKS
            invariant
                i <= MAX_CHUNKS,
                e@.len() == i,
                forall|j: int| 0 <= j < i ==> e@[j] is None,
            decreases MAX_CHUNKS - i,
        {
            e.push(None);
            i += 1;
        }
        ChunkTable { e }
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

    /// `owner` asks for `chunk`. Granted only if it is free; nothing else changes.
    pub fn claim(&mut self, chunk: usize, owner: u8) -> (r: bool)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            r ==> final(self).held(chunk as int, owner),
            r ==> old(self).e@[chunk as int] is None,
            !r ==> final(self).e@ == old(self).e@,
            forall|c: int| c != chunk as int ==> final(self).e@[c] == old(self).e@[c],
    {
        if chunk >= self.e.len() || self.e[chunk].is_some() {
            return false;
        }
        self.e.set(chunk, Some(owner));
        true
    }

    /// Give `owner` any free chunk (the lowest). Never one that is owned.
    pub fn claim_any(&mut self, owner: u8) -> (r: Option<usize>)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            match r {
                Some(c) => c < MAX_CHUNKS && final(self).held(c as int, owner)
                    && old(self).e@[c as int] is None
                    && (forall|k: int| k != c as int ==> final(self).e@[k] == old(self).e@[k]),
                None => final(self).e@ == old(self).e@
                    && forall|k: int| 0 <= k < MAX_CHUNKS ==> old(self).e@[k] is Some,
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

    /// A container ended: every chunk it held is free, every other container's stays.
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
                forall|j: int|
                    0 <= j < i ==> (self.e@[j] == old(self).e@[j] && self.e@[j] != Some(owner))
                        || (self.e@[j] is None && old(self).e@[j] == Some(owner)),
                forall|j: int| i <= j < MAX_CHUNKS ==> self.e@[j] == old(self).e@[j],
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
