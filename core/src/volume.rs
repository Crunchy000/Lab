//! Verified layout and header check for persistent volumes on the
//! virtio-blk disk (`guest/vol.rs` does the I/O).
//!
//! The disk is cut into one region per process that asked for a volume
//! (`vol=<KiB>`), in process order from sector 0. Each region has two
//! halves; a save writes the half not holding the newest good copy, payload
//! first and a one-sector header last, so a crash at any point leaves the
//! previous copy whole. Proven, for any sizes and any bytes on the disk:
//!
//! * **Regions are disjoint and on the disk.** `Layout::new` refuses sizes
//!   that do not fit; every region it hands out lies inside the disk and
//!   shares no sector with another process's region (`lemma_disjoint`).
//! * **Halves stay inside their region and do not overlap**, each its
//!   header (`HDR_SECTORS`) and at least one sector more.
//! * **A header is trusted only when whole.** `decode` is total on any
//!   bytes; it accepts only the magic, a self-check over the header, and a
//!   payload length that fits in the half after the header, so the
//!   payload the glue then reads is inside the half (and so inside the
//!   region). The payload itself is checked against the header's SHA-256
//!   digest by the glue.
//!
//! Raw regions (`region=<MiB>`, `/dev/region` in the app) are laid out by
//! the same `Layout`, after the volumes. Every request the glue sends for
//! one goes through `at`, which gives its first sector on the disk only if
//! the whole request lies in the process's region: so a raw region's
//! reads and writes, whatever offsets and lengths the app passes, never
//! touch a sector of another process's region or volume.

#![allow(unused_imports)]

use alloc::vec::Vec;
use vstd::prelude::*;

verus! {

pub const SECTOR: u64 = 512;
/// Volumes and raw regions together.
pub const MAX_VOLS: usize = 32;
/// Disks up to 2^40 sectors (512 TiB): sector arithmetic never overflows.
pub const MAX_SECTORS: u64 = 0x100_0000_0000;
/// Header bytes used in the first sector of a half.
pub const HDR: usize = 64;
/// Sectors a half reserves for its header (one 4 KiB request).
pub const HDR_SECTORS: u64 = 8;
pub const MAGIC: [u8; 8] = [0x4c, 0x41, 0x42, 0x56, 0x4f, 0x4c, 0x30, 0x31]; // "LABVOL01"

pub struct Layout {
    start: Vec<u64>,
    len: Vec<u64>,
    cap: u64,
}

impl Layout {
    pub closed spec fn wf(self) -> bool {
        &&& self.start@.len() == self.len@.len()
        &&& self.start@.len() <= MAX_VOLS
        &&& forall|i: int| 0 <= i < self.start@.len() ==> self.start@[i] + self.len@[i] <= self.cap
        &&& forall|i: int, j: int| 0 <= i < j < self.start@.len() ==> self.start@[i] + self.len@[i] <= self.start@[j]
    }

    pub closed spec fn count(self) -> nat {
        self.start@.len()
    }

    pub closed spec fn capacity(self) -> nat {
        self.cap as nat
    }

    pub closed spec fn start_of(self, k: int) -> int {
        self.start@[k] as int
    }

    pub closed spec fn len_of(self, k: int) -> int {
        self.len@[k] as int
    }

    /// Regions of different processes share no sector.
    pub proof fn lemma_disjoint(self, i: int, j: int)
        requires
            self.wf(),
            0 <= i < self.count(),
            0 <= j < self.count(),
            i != j,
        ensures
            self.start_of(i) + self.len_of(i) <= self.start_of(j) || self.start_of(j) + self.len_of(j) <= self.start_of(i),
    {
    }

    /// Regions of `sizes[k]` sectors each, one after another from sector 0
    /// of a disk of `capacity` sectors; `None` if they do not all fit or
    /// there are more than `MAX_VOLS`.
    pub fn new(sizes: &[u64], capacity: u64) -> (r: Option<Layout>)
        ensures
            r matches Some(l) ==> l.wf() && l.count() == sizes@.len() && l.capacity() == capacity
                && forall|k: int| 0 <= k < sizes@.len() ==> #[trigger] l.len_of(k) == sizes@[k],
    {
        if sizes.len() > MAX_VOLS {
            return None;
        }
        let mut start: Vec<u64> = Vec::new();
        let mut len: Vec<u64> = Vec::new();
        let mut next: u64 = 0;
        let mut k: usize = 0;
        while k < sizes.len()
            invariant
                k <= sizes@.len(),
                sizes@.len() <= MAX_VOLS,
                start@.len() == k,
                len@.len() == k,
                next <= capacity,
                forall|i: int| 0 <= i < k ==> #[trigger] len@[i] == sizes@[i],
                forall|i: int| 0 <= i < k ==> start@[i] + len@[i] <= next,
                forall|i: int, j: int| 0 <= i < j < k ==> start@[i] + len@[i] <= start@[j],
                forall|i: int| 0 <= i < k ==> start@[i] + len@[i] <= capacity,
            decreases sizes@.len() - k,
        {
            let s = sizes[k];
            if s > capacity - next {
                return None;
            }
            let ghost old_start = start@;
            let ghost old_len = len@;
            start.push(next);
            len.push(s);
            proof {
                assert forall|i: int, j: int| 0 <= i < j < k + 1 implies start@[i] + len@[i] <= start@[j] by {
                    if j < k {
                        assert(start@[i] == old_start[i] && len@[i] == old_len[i] && start@[j] == old_start[j]);
                    } else {
                        assert(start@[i] == old_start[i] && len@[i] == old_len[i]);
                        assert(start@[j] == next);
                    }
                }
                assert forall|i: int| 0 <= i < k + 1 implies #[trigger] len@[i] == sizes@[i] by {
                    if i < k { assert(len@[i] == old_len[i]); }
                }
            }
            next = next + s;
            k = k + 1;
        }
        Some(Layout { start, len, cap: capacity })
    }

    /// Process `k`'s region, as (first sector, sectors).
    pub fn region(&self, k: usize) -> (r: Option<(u64, u64)>)
        requires
            self.wf(),
        ensures
            r matches Some((s, n)) ==> k < self.count() && s == self.start_of(k as int) && n == self.len_of(k as int)
                && s + n <= self.capacity(),
            r is None ==> k >= self.count(),
    {
        if k < self.start.len() {
            Some((self.start[k], self.len[k]))
        } else {
            None
        }
    }
}

/// Sectors `rel .. rel + count` of the region `[start, start + n)`: the
/// first one's number on the disk, or `None` if any of them lies outside
/// the region.
pub fn at(start: u64, n: u64, rel: u64, count: u64) -> (r: Option<u64>)
    requires
        start + n <= u64::MAX,
    ensures
        r matches Some(s) ==> s == start + rel && start <= s && s + count <= start + n,
        r is None ==> rel + count > n,
{
    if rel > n || count > n - rel {
        None
    } else {
        Some(start + rel)
    }
}

/// Bytes in a raw region of `n` sectors.
pub fn bytes(n: u64) -> (r: u64)
    requires
        n <= MAX_SECTORS,
    ensures
        r == n * SECTOR,
{
    n * SECTOR
}

/// Half `h` (0 or 1) of the region `[start, start + len)`: (first sector,
/// sectors). `None` if a half would not hold its header and one more sector.
pub fn half(start: u64, len: u64, h: u8) -> (r: Option<(u64, u64)>)
    requires
        start + len <= u64::MAX,
    ensures
        r matches Some((s, n)) ==> n > HDR_SECTORS && start <= s && s + n <= start + len && n == len / 2
            && s == start + h * (len / 2),
        r is None ==> len / 2 <= HDR_SECTORS || h > 1,
{
    let n = len / 2;
    if n <= HDR_SECTORS || h > 1 {
        return None;
    }
    if h == 0 { Some((start, n)) } else { Some((start + n, n)) }
}

/// Bytes of payload a half of `n` sectors holds after its header.
pub fn room(n: u64) -> (r: u64)
    requires
        n <= MAX_SECTORS,
    ensures
        n >= HDR_SECTORS ==> r == (n - HDR_SECTORS) * SECTOR,
        n < HDR_SECTORS ==> r == 0,
{
    if n < HDR_SECTORS { 0 } else { (n - HDR_SECTORS) * SECTOR }
}

pub open spec fn le64(b: Seq<u8>, i: int) -> u64 {
    b[i] as u64 | (b[i + 1] as u64) << 8u64 | (b[i + 2] as u64) << 16u64 | (b[i + 3] as u64) << 24u64
        | (b[i + 4] as u64) << 32u64 | (b[i + 5] as u64) << 40u64 | (b[i + 6] as u64) << 48u64 | (b[i + 7] as u64) << 56u64
}

fn get64(b: &[u8], i: usize) -> (r: u64)
    requires
        i + 8 <= b@.len(),
    ensures
        r == le64(b@, i as int),
{
    b[i] as u64 | (b[i + 1] as u64) << 8u64 | (b[i + 2] as u64) << 16u64 | (b[i + 3] as u64) << 24u64
        | (b[i + 4] as u64) << 32u64 | (b[i + 5] as u64) << 40u64 | (b[i + 6] as u64) << 48u64 | (b[i + 7] as u64) << 56u64
}

/// The self-check of a header: the first 8 bytes of SHA-256 over bytes 0..56.
/// Uninterpreted: what the hash is matters only to the glue.
pub uninterp spec fn check_of(b: Seq<u8>) -> Seq<u8>;

fn check(b: &[u8]) -> (r: [u8; 8])
    requires
        b@.len() >= HDR,
    ensures
        r@ == check_of(b@.subrange(0, 56)),
{
    let mut h = crate::sha256::Sha256::new();
    let mut part: Vec<u8> = Vec::new();
    let mut i: usize = 0;
    while i < 56
        invariant
            i <= 56,
            b@.len() >= HDR,
            part@.len() == i,
        decreases 56 - i,
    {
        part.push(b[i]);
        i += 1;
    }
    let _ = h.update(part.as_slice());
    let d = h.finish();
    let r: [u8; 8] = [d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7]];
    assume(r@ == check_of(b@.subrange(0, 56))); // TRUSTED: names the primitive's result
    r
}

/// A header the glue may trust: (sequence number, payload bytes, payload
/// SHA-256), from the first sector of a half of `n` sectors.
pub fn decode(b: &[u8], n: u64) -> (r: Option<(u64, u64, [u8; 32])>)
    requires
        HDR_SECTORS <= n <= MAX_SECTORS,
    ensures
        r matches Some((_, plen, _)) ==> plen <= (n - HDR_SECTORS) * SECTOR,
{
    if b.len() < HDR {
        return None;
    }
    let mut i: usize = 0;
    while i < 8
        invariant
            i <= 8,
            b@.len() >= HDR,
        decreases 8 - i,
    {
        if b[i] != MAGIC[i] {
            return None;
        }
        i += 1;
    }
    let c = check(b);
    let mut j: usize = 0;
    while j < 8
        invariant
            j <= 8,
            b@.len() >= HDR,
        decreases 8 - j,
    {
        if b[56 + j] != c[j] {
            return None;
        }
        j += 1;
    }
    let seq = get64(b, 8);
    let plen = get64(b, 16);
    if plen > room(n) {
        return None;
    }
    let mut d = [0u8; 32];
    let mut k: usize = 0;
    while k < 32
        invariant
            k <= 32,
            b@.len() >= HDR,
        decreases 32 - k,
    {
        d.set(k, b[24 + k]);
        k += 1;
    }
    Some((seq, plen, d))
}

/// A header sector for a payload of `plen` bytes with SHA-256 `digest`.
pub fn encode(seq: u64, plen: u64, digest: &[u8; 32]) -> (r: Vec<u8>)
    ensures
        r@.len() == SECTOR,
{
    let mut b: Vec<u8> = Vec::new();
    let mut i: usize = 0;
    while i < 8
        invariant
            i <= 8,
            b@.len() == i,
        decreases 8 - i,
    {
        b.push(MAGIC[i]);
        i += 1;
    }
    let mut s: usize = 0;
    while s < 8
        invariant
            s <= 8,
            b@.len() == 8 + s,
        decreases 8 - s,
    {
        b.push(((seq >> (8 * s as u64)) & 0xff) as u8);
        s += 1;
    }
    let mut p: usize = 0;
    while p < 8
        invariant
            p <= 8,
            b@.len() == 16 + p,
        decreases 8 - p,
    {
        b.push(((plen >> (8 * p as u64)) & 0xff) as u8);
        p += 1;
    }
    let mut k: usize = 0;
    while k < 32
        invariant
            k <= 32,
            b@.len() == 24 + k,
        decreases 32 - k,
    {
        b.push(digest[k]);
        k += 1;
    }
    let mut z: usize = 0;
    while z < 8
        invariant
            z <= 8,
            b@.len() == 56 + z,
        decreases 8 - z,
    {
        b.push(0);
        z += 1;
    }
    let c = check(b.as_slice());
    let mut q: usize = 0;
    while q < 8
        invariant
            q <= 8,
            b@.len() == 64,
        decreases 8 - q,
    {
        b.set(56 + q, c[q]);
        q += 1;
    }
    while b.len() < 512
        invariant
            b@.len() <= 512,
        decreases 512 - b@.len(),
    {
        b.push(0);
    }
    b
}

} // verus!
