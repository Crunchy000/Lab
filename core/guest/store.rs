//! The layer store: registry layers (`registry.rs`) saved to a raw disk
//! region after their first build, so that a tenant whose layer was dropped
//! when idle comes back from the disk, not from running its set-up again.
//!
//! The runtime that holds the registry asks for it with `store=<MiB>`. The
//! region is no process's (`STORE_K`): no system call reaches it, and only
//! the core reads and writes it, under its lock.
//!
//! The disk is not trusted. A layer is written in groups of `GROUP` bytes,
//! and the SHA-256 digest of each group stays in the core's memory
//! (`Saved`), never on the disk. A load reads each group whole and checks it
//! against its digest before any of its bytes are used, so what a load gives
//! a tenant is byte for byte what its own build made, or nothing (the layer
//! is then built again). The digests live only as long as the boot: so does
//! what the store holds.
//!
//! A saved layer is a header then the pages of its own, in page order:
//!
//! * `LABLAYR1`, then u64 pages in the window;
//! * u32 length + the frozen thread's registers (`Ctx::saved`);
//! * u64 brk, u32 count + bits of the mmap area's reserved slots
//!   (`vmem::Mm::saved_state`);
//! * u32 length + its descriptors (`cap::Caps::saved`);
//! * u32 runs + (u8 permission, u32 pages) each: every page's permission;
//! * the bitmap of the pages of its own (one bit a page, in order);
//!
//! padded with zeros to 4 KiB, then 4 KiB for each page of its own.

use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};

/// The region's number in `vol` (`vol::init`'s `mib`): one past every id a
/// process, clone slot or layer has, so it is no process's region.
pub const STORE_K: usize = crate::registry::MAX_IDS;

/// The unit a layer is written, read and checked in.
pub const GROUP: u64 = 256 * 1024;

const PAGE: u64 = 4096;
const MAGIC: &[u8; 8] = b"LABLAYR1";

/// A layer in the store: where its header ends and its bytes end, and the
/// digest of each `GROUP` of them.
pub struct Saved {
    pub hdr_len: u64,
    pub len: u64,
    pub sums: Vec<[u8; 32]>,
    /// Pages of its own.
    pub pages: u64,
}

/// The store: one slot of `slot` bytes for each registry entry, in order.
pub struct Store {
    pub slot: u64,
    pub saved: Vec<Option<Saved>>,
}

impl Store {
    /// A store of `bytes` for `entries` tenants (`None` if a slot would be
    /// under one group).
    pub fn new(bytes: u64, entries: usize) -> Option<Store> {
        let n = (entries as u64).max(1);
        let slot = (bytes / n) & !(PAGE - 1);
        if slot < GROUP {
            return None;
        }
        let mut saved = Vec::new();
        for _ in 0..entries {
            saved.push(None);
        }
        Some(Store { slot, saved })
    }

    /// Byte offset of entry `e`'s slot in the region.
    pub fn at(&self, e: usize) -> u64 {
        (e as u64).saturating_mul(self.slot)
    }
}

/// What a layer's header says.
pub struct Header {
    pub n_pages: u64,
    pub ctx: Vec<u8>,
    pub brk: u64,
    pub reserved: Vec<bool>,
    pub fds: Vec<u8>,
    /// Runs of (permission, pages), covering every page.
    pub perm: Vec<(u8, u64)>,
    /// The pages of its own, in order.
    pub own: Vec<u64>,
}

fn put_u32(v: &mut Vec<u8>, x: u32) {
    v.extend_from_slice(&x.to_le_bytes());
}

fn put_u64(v: &mut Vec<u8>, x: u64) {
    v.extend_from_slice(&x.to_le_bytes());
}

/// `b` with its length first (u32); `None` if it is longer than that holds.
fn put_bytes(v: &mut Vec<u8>, b: &[u8]) -> Option<()> {
    put_u32(v, u32::try_from(b.len()).ok()?);
    v.extend_from_slice(b);
    Some(())
}

/// A layer's header, padded to whole pages. `perm` is every page's
/// permission, `own` whether each page is its own (both `n_pages` long).
pub fn header(ctx: &[u8], brk: u64, reserved: &[bool], fds: &[u8], perm: &[u8], own: &[bool]) -> Option<Vec<u8>> {
    if perm.len() != own.len() {
        return None;
    }
    let mut v = Vec::new();
    v.extend_from_slice(MAGIC);
    put_u64(&mut v, perm.len() as u64);
    put_bytes(&mut v, ctx)?;
    put_u64(&mut v, brk);
    put_u32(&mut v, u32::try_from(reserved.len()).ok()?);
    v.extend_from_slice(&bits(reserved));
    put_bytes(&mut v, fds)?;
    let mut runs: Vec<(u8, u32)> = Vec::new();
    for &p in perm {
        match runs.last_mut() {
            Some((q, n)) if *q == p && *n < u32::MAX => *n = n.saturating_add(1),
            _ => runs.push((p, 1)),
        }
    }
    put_u32(&mut v, u32::try_from(runs.len()).ok()?);
    for (p, n) in runs {
        v.push(p);
        put_u32(&mut v, n);
    }
    v.extend_from_slice(&bits(own));
    let padded = (v.len() as u64).div_ceil(PAGE).saturating_mul(PAGE);
    v.resize(usize::try_from(padded).ok()?, 0);
    Some(v)
}

/// One bit for each of `b`, low bit first.
fn bits(b: &[bool]) -> Vec<u8> {
    let mut v = vec![0u8; b.len().div_ceil(8)];
    for (i, &x) in (0..b.len()).zip(b) {
        if let Some(byte) = v.get_mut(i / 8) {
            if x {
                *byte |= 1 << (i % 8);
            }
        }
    }
    v
}

/// The bit `i` of `bits`.
fn bit(bits: &[u8], i: usize) -> Option<bool> {
    Some(bits.get(i / 8)? & (1 << (i % 8)) != 0)
}

struct Reader<'a> {
    b: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let end = self.at.checked_add(n)?;
        let s = self.b.get(self.at..end)?;
        self.at = end;
        Some(s)
    }
    fn u8(&mut self) -> Option<u8> {
        self.take(1)?.first().copied()
    }
    fn u32(&mut self) -> Option<u32> {
        Some(u32::from_le_bytes(self.take(4)?.try_into().ok()?))
    }
    fn u64(&mut self) -> Option<u64> {
        Some(u64::from_le_bytes(self.take(8)?.try_into().ok()?))
    }
    fn bytes(&mut self) -> Option<&'a [u8]> {
        let n = self.u32()? as usize;
        self.take(n)
    }
}

/// Read a header back. `None` if it is not one for a window of `n_pages`
/// pages (every permission at most `max_perm`, runs covering every page,
/// nothing past its bitmap but zeros).
pub fn parse(b: &[u8], n_pages: u64, max_perm: u8) -> Option<Header> {
    let mut r = Reader { b, at: 0 };
    if r.take(8)? != MAGIC || r.u64()? != n_pages {
        return None;
    }
    let n = usize::try_from(n_pages).ok()?;
    let ctx = r.bytes()?.to_vec();
    let brk = r.u64()?;
    let nres = r.u32()? as usize;
    let rbits = r.take(nres.div_ceil(8))?;
    let mut reserved = Vec::new();
    for i in 0..nres {
        reserved.push(bit(rbits, i)?);
    }
    let fds = r.bytes()?.to_vec();
    let nruns = r.u32()? as usize;
    let mut perm = Vec::new();
    let mut covered = 0u64;
    for _ in 0..nruns {
        let p = r.u8()?;
        let len = r.u32()? as u64;
        if p > max_perm || len == 0 {
            return None;
        }
        covered = covered.checked_add(len)?;
        perm.push((p, len));
    }
    if covered != n_pages {
        return None;
    }
    let obits = r.take(n.div_ceil(8))?;
    let mut own = Vec::new();
    for i in 0..n {
        if bit(obits, i)? {
            own.push(i as u64);
        }
    }
    if r.b.get(r.at..)?.iter().any(|&x| x != 0) {
        return None;
    }
    Some(Header { n_pages, ctx, brk, reserved, fds, perm, own })
}

/// Bytes `[g * GROUP, ...)` of a layer `len` long: how many there are in
/// group `g`.
pub fn group_len(len: u64, g: u64) -> u64 {
    len.saturating_sub(g.saturating_mul(GROUP)).min(GROUP)
}

/// Groups in a layer `len` long.
pub fn groups(len: u64) -> u64 {
    len.div_ceil(GROUP)
}

/// SHA-256 of `b`: the CPU's instructions once `sha_setup` has checked
/// them, else the verified `sha256.rs`.
pub fn digest(b: &[u8]) -> [u8; 32] {
    if HW.load(Ordering::Relaxed) {
        if let Some(d) = crate::arch::sha256(b) {
            return d;
        }
    }
    soft(b)
}

fn soft(b: &[u8]) -> [u8; 32] {
    let mut h = crate::sha256::Sha256::new();
    // A group is far under SHA-256's limit.
    let _ = h.update(b);
    h.finish()
}

/// The CPU's SHA-256 instructions agreed with the verified code at boot.
static HW: AtomicBool = AtomicBool::new(false);

/// At boot, with a layer store: use the CPU's SHA-256 instructions if it
/// has them and they give the verified implementation's digest for every
/// length from 0 to 200 bytes (each way the padding can fall) and for a
/// whole group. What the boot log says.
pub fn sha_setup() -> &'static str {
    let mut b = vec![0u8; GROUP as usize];
    let mut x = 0x9e37_79b9u32;
    for v in b.iter_mut() {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        *v = x as u8;
    }
    let lens = (0..=200usize).chain(core::iter::once(b.len()));
    let mut ok = false;
    for n in lens {
        let Some(part) = b.get(..n) else { return "the verified SHA-256 (no test data)" };
        match crate::arch::sha256(part) {
            None => return "the verified SHA-256 (the CPU has no SHA-256 instructions)",
            Some(d) if d == soft(part) => ok = true,
            Some(_) => return "the verified SHA-256 (the CPU's SHA-256 instructions disagreed with it, so are not used)",
        }
    }
    HW.store(ok, Ordering::Relaxed);
    "the CPU's SHA-256 instructions, which gave the verified SHA-256's digest for every length from 0 to 200 bytes and a 256 KiB group"
}
