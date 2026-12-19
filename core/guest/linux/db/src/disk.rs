//! The node's disk as a cache of chunks under each database's cache in
//! memory (`SQLSHARD.md`, "The local disk cache"): a raw region
//! (`region=`, `region_read` and `region_write`) cut into slots of one
//! chunk each, shared by every database the node serves.
//!
//! The map from a chunk's SHA-256 to its slot is in memory only, so the
//! cache starts empty at each boot and nothing on the disk is ever
//! believed: what a slot gives back is checked against the chunk's name by
//! `dbshard::table::Image` before it is used, and fetched from the store
//! again if it is wrong. A slot to reuse is found by CLOCK (each slot's
//! bit set when it is read or written, cleared as the hand passes).

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use dbshard::table::{Hash, Lower, CHUNK};

use crate::vfs::Lock;

/// A raw region of the disk, read and written at byte offsets.
pub trait Region: Send + Sync {
    /// Its size in bytes.
    fn size(&self) -> u64;
    /// `buf.len()` bytes at `off`, whole, or false.
    fn read(&self, off: u64, buf: &mut [u8]) -> bool;
    /// `buf` at `off`, whole, or false.
    fn write(&self, off: u64, buf: &[u8]) -> bool;
}

struct Slots {
    of: BTreeMap<Hash, u64>,
    held: Vec<Option<Hash>>,
    used: Vec<bool>,
    hand: usize,
    reads: u64,
    writes: u64,
    failed: u64,
}

pub struct Disk<R: Region> {
    r: R,
    s: Lock<Slots>,
}

impl<R: Region> Disk<R> {
    /// `r` as slots of one chunk (none if it holds less than one).
    pub fn new(r: R) -> Disk<R> {
        let n = (r.size() / CHUNK as u64) as usize;
        Disk { r, s: Lock::new(Slots { of: BTreeMap::new(), held: alloc::vec![None; n], used: alloc::vec![false; n], hand: 0, reads: 0, writes: 0, failed: 0 }) }
    }

    /// The region under it.
    pub fn region(&self) -> &R {
        &self.r
    }

    /// Slots in all, slots holding a chunk; chunks read, written, and
    /// region calls that failed.
    pub fn counts(&self) -> (usize, usize, u64, u64, u64) {
        self.s.with(|s| (s.held.len(), s.of.len(), s.reads, s.writes, s.failed))
    }
}

impl<R: Region> Lower for Disk<R> {
    fn get(&self, h: &Hash, out: &mut [u8]) -> bool {
        let Some(slot) = self.s.with(|s| {
            let slot = *s.of.get(h)?;
            s.used[slot as usize] = true;
            Some(slot)
        }) else {
            return false;
        };
        let ok = self.r.read(slot * CHUNK as u64, &mut out[..CHUNK]);
        self.s.with(|s| {
            if ok {
                s.reads += 1;
            } else {
                s.failed += 1;
                s.of.remove(h);
                s.held[slot as usize] = None;
            }
        });
        ok
    }

    fn put(&self, h: &Hash, b: &[u8]) {
        // A slot: the hand's next whose bit is clear (clearing the set
        // ones it passes), its chunk forgotten before it is overwritten.
        // While the write is under way the slot holds nothing.
        let Some(slot) = self.s.with(|s| {
            if s.held.is_empty() {
                return None;
            }
            // Held already: it came from the store again, so what the
            // slot holds was refused. Written again where it is.
            if let Some(&slot) = s.of.get(h) {
                return Some(slot);
            }
            loop {
                let i = s.hand;
                s.hand = (s.hand + 1) % s.held.len();
                if core::mem::take(&mut s.used[i]) {
                    continue;
                }
                if let Some(old) = s.held[i].take() {
                    s.of.remove(&old);
                }
                return Some(i as u64);
            }
        }) else {
            return;
        };
        let ok = b.len() == CHUNK && self.r.write(slot * CHUNK as u64, b);
        self.s.with(|s| {
            if ok {
                s.writes += 1;
                s.of.insert(*h, slot);
                s.held[slot as usize] = Some(*h);
                s.used[slot as usize] = true;
            } else {
                s.failed += 1;
                if s.held[slot as usize] == Some(*h) {
                    s.of.remove(h);
                    s.held[slot as usize] = None;
                }
            }
        });
    }
}
