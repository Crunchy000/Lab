//! Verified reading of a saved layer's header (the layer store,
//! `guest/store.rs`, which writes it). The store checks every group of a
//! layer against its SHA-256 digest, kept only in the core's memory, before
//! any byte of it is used, so what this reads is what the core wrote; this
//! is the second line: whatever the bytes, what it gives back is a header
//! the core can apply to a window of `n_pages` pages as it is.
//!
//! Proven, for every input: it never reads outside `b`; and a header it
//! gives back is for exactly `n_pages` pages, its permission runs each
//! non-empty and at most `max_perm` (so never writable and executable,
//! with `max_perm` the read-execute one) and covering exactly `n_pages`
//! pages, its own pages strictly increasing (none twice) and each inside
//! the window; and nothing but zeros follows its bitmap.
//!
//! The layout (`store::header` writes it):
//!
//! * `LABLAYR1`, then u64 pages in the window;
//! * u32 length + the frozen thread's registers;
//! * u64 brk, u32 count + bits of the mmap area's reserved slots;
//! * u32 length + its descriptors;
//! * u32 runs + (u8 permission, u32 pages) each;
//! * the bitmap of the pages of its own (one bit a page, low bit first);
//!
//! padded with zeros.

#![allow(unused_imports)]

use alloc::vec::Vec;
use vstd::prelude::*;

verus! {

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

/// Pages the runs `s` cover.
pub open spec fn covered(s: Seq<(u8, u64)>) -> int
    decreases s.len(),
{
    if s.len() == 0 {
        0
    } else {
        covered(s.drop_last()) + s.last().1
    }
}

/// What every header `parse` gives back is.
pub open spec fn fits(h: Header, n_pages: u64, max_perm: u8) -> bool {
    &&& h.n_pages == n_pages
    &&& forall|i: int| 0 <= i < h.perm@.len() ==> #[trigger] h.perm@[i].0 <= max_perm && h.perm@[i].1 > 0
    &&& covered(h.perm@) == n_pages
    &&& forall|i: int| 0 <= i < h.own@.len() ==> #[trigger] h.own@[i] < n_pages
    &&& forall|i: int, j: int| 0 <= i < j < h.own@.len() ==> h.own@[i] < h.own@[j]
}

fn rd_u8(b: &[u8], at: usize) -> (r: Option<(u8, usize)>)
    ensures
        r is Some ==> at < b@.len() && r->Some_0.1 == at + 1 && r->Some_0.0 == b@[at as int],
{
    if at < b.len() {
        Some((b[at], at + 1))
    } else {
        None
    }
}

/// `n` little-endian bytes from `at` (n at most 8).
fn rd_le(b: &[u8], at: usize, n: usize) -> (r: Option<(u64, usize)>)
    requires
        n <= 8,
    ensures
        r is Some ==> r->Some_0.1 <= b@.len() && r->Some_0.1 == at + n,
{
    if at > b.len() || n > b.len() - at {
        return None;
    }
    let end = at + n;
    let mut v: u64 = 0;
    let mut k: usize = 0;
    while k < n
        invariant
            n <= 8,
            end == at + n,
            end <= b@.len(),
            k <= n,
        decreases n - k,
    {
        v = v | ((b[at + k] as u64) << ((8 * k) as u64));
        k += 1;
    }
    Some((v, end))
}

/// A u32 length, then that many bytes.
fn rd_bytes(b: &[u8], at: usize) -> (r: Option<(Vec<u8>, usize)>)
    ensures
        r is Some ==> r->Some_0.1 <= b@.len() && r->Some_0.1 >= at,
{
    let (n, at) = rd_le(b, at, 4)?;
    if n > (b.len() - at) as u64 {
        return None;
    }
    let n = n as usize;
    let end = at + n;
    let mut out: Vec<u8> = Vec::new();
    let mut i: usize = 0;
    while i < n
        invariant
            end == at + n,
            end <= b@.len(),
            i <= n,
        decreases n - i,
    {
        out.push(b[at + i]);
        i += 1;
    }
    Some((out, end))
}

/// Bytes for `n` bits.
fn bytes_for(n: usize) -> (r: usize)
    ensures
        r as int == (n as int + 7) / 8,
{
    n / 8 + if n % 8 != 0 { 1 } else { 0 }
}

/// Bit `i` of the bitmap at `b[at..]`, `n` bits long, `i < n`, the bitmap
/// inside `b`.
fn bit(b: &[u8], at: usize, n: usize, i: usize) -> bool
    requires
        i < n,
        at + (n as int + 7) / 8 <= b@.len(),
{
    assert(i / 8 < (n as int + 7) / 8) by (nonlinear_arith)
        requires i < n;
    let byte = b[at + i / 8];
    (byte >> ((i % 8) as u8)) & 1 == 1
}

/// Read a header back. `None` if it is not one for a window of `n_pages`
/// pages (every permission at most `max_perm`, runs covering every page,
/// nothing past its bitmap but zeros).
pub fn parse(b: &[u8], n_pages: u64, max_perm: u8) -> (r: Option<Header>)
    ensures
        r is Some ==> fits(r->Some_0, n_pages, max_perm),
{
    // The magic, and the window's size.
    let magic: [u8; 8] = [76, 65, 66, 76, 65, 89, 82, 49]; // LABLAYR1
    if b.len() < 16 {
        return None;
    }
    let mut k: usize = 0;
    while k < 8
        invariant
            b@.len() >= 16,
            k <= 8,
        decreases 8 - k,
    {
        if b[k] != magic[k] {
            return None;
        }
        k += 1;
    }
    let (np, at) = rd_le(b, 8, 8)?;
    if np != n_pages || n_pages > usize::MAX as u64 {
        return None;
    }
    let n = n_pages as usize;
    let (ctx, at) = rd_bytes(b, at)?;
    let (brk, at) = rd_le(b, at, 8)?;
    // The reserved slots' bits.
    let (nres, at) = rd_le(b, at, 4)?;
    let nres = nres as usize;
    let rlen = bytes_for(nres);
    if rlen > b.len() - at {
        return None;
    }
    let mut reserved: Vec<bool> = Vec::new();
    let mut i: usize = 0;
    while i < nres
        invariant
            at + (nres as int + 7) / 8 <= b@.len(),
            i <= nres,
        decreases nres - i,
    {
        reserved.push(bit(b, at, nres, i));
        i += 1;
    }
    let at = at + rlen;
    let (fds, at) = rd_bytes(b, at)?;
    // The permission runs.
    let (nruns, mut at) = rd_le(b, at, 4)?;
    let mut perm: Vec<(u8, u64)> = Vec::new();
    let mut total: u64 = 0;
    let mut j: u64 = 0;
    while j < nruns
        invariant
            at <= b@.len(),
            total == covered(perm@),
            forall|q: int| 0 <= q < perm@.len() ==> #[trigger] perm@[q].0 <= max_perm && perm@[q].1 > 0,
        decreases nruns - j,
    {
        let (p, a1) = rd_u8(b, at)?;
        let (len, a2) = rd_le(b, a1, 4)?;
        at = a2;
        if p > max_perm || len == 0 || len > u64::MAX - total {
            return None;
        }
        let ghost before = perm@;
        perm.push((p, len));
        assert(perm@.drop_last() =~= before);
        total = total + len;
        j += 1;
    }
    if total != n_pages {
        return None;
    }
    // The pages of its own.
    let olen = bytes_for(n);
    if olen > b.len() - at {
        return None;
    }
    let mut own: Vec<u64> = Vec::new();
    let mut i: usize = 0;
    while i < n
        invariant
            n == n_pages,
            at + (n as int + 7) / 8 <= b@.len(),
            i <= n,
            forall|q: int| 0 <= q < own@.len() ==> #[trigger] own@[q] < i,
            forall|q: int, w: int| 0 <= q < w < own@.len() ==> own@[q] < own@[w],
        decreases n - i,
    {
        if bit(b, at, n, i) {
            own.push(i as u64);
        }
        i += 1;
    }
    // Nothing after it but the padding's zeros.
    let mut z = at + olen;
    while z < b.len()
        invariant
            z <= b@.len(),
        decreases b@.len() - z,
    {
        if b[z] != 0 {
            return None;
        }
        z += 1;
    }
    Some(Header { n_pages, ctx, brk, reserved, fds, perm, own })
}

} // verus!
