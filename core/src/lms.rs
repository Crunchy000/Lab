//! Hash-based signature verification: HSS/LMS with SHA-256 (RFC 8554,
//! NIST SP 800-208), the check behind signed bundles (`bundle.rs`).
//!
//! Post-quantum: its security rests only on SHA-256 (second-preimage and
//! related properties), not on any number-theoretic or lattice problem.
//!
//! Verified here, for every public key, message and signature: no index is
//! out of bounds, no arithmetic overflows, nothing panics, and every loop
//! ends (at most 8 levels, 25 path nodes, 265 chains of at most 255 steps:
//! no rejection sampling, no input-dependent loop counts beyond those
//! bounds). Every length is checked exactly before it is used, and anything
//! malformed is refused. That it computes RFC 8554's verification is not
//! proven: it is checked against the RFC's own test vectors and against an
//! independent implementation (`hbs-lms`) in `tools/bundle` (`cargo test`).
//!
//! Supported: SHA-256 with n = m = 32, every LM-OTS type (W1, W2, W4, W8)
//! and every LMS height (5, 10, 15, 20, 25), and 1 to 8 HSS levels.

#![allow(unused_imports)]

use crate::sha256::Sha256;
use vstd::prelude::*;

verus! {

pub const N: usize = 32;
/// An LMS public key: type, LM-OTS type, I (16 bytes), T[1] (32 bytes).
pub const LMS_PK: usize = 56;
/// An HSS public key: L, then the top-level LMS public key.
pub const HSS_PK: usize = 60;
pub const MAX_LEVELS: u32 = 8;

const D_PBLC: u16 = 0x8080;
const D_MESG: u16 = 0x8181;
const D_LEAF: u16 = 0x8282;
const D_INTR: u16 = 0x8383;

fn rd32(b: &[u8], at: usize) -> (r: u32)
    requires
        at + 4 <= b@.len(),
{
    ((b[at] as u32) << 24u32) | ((b[at + 1] as u32) << 16u32) | ((b[at + 2] as u32) << 8u32) | (b[at + 3] as u32)
}

/// LM-OTS parameters for a type: (w, p, ls) of RFC 8554, Table 1.
fn ots_params(t: u32) -> (r: Option<(usize, usize, u32)>)
    ensures
        r matches Some((w, p, ls)) ==> (w == 1 || w == 2 || w == 4 || w == 8) && 1 <= p <= 265 && ls <= 7,
{
    if t == 1 {
        Some((1, 265, 7))
    } else if t == 2 {
        Some((2, 133, 6))
    } else if t == 3 {
        Some((4, 67, 4))
    } else if t == 4 {
        Some((8, 34, 0))
    } else {
        None
    }
}

/// LMS tree height for a type (RFC 8554, Table 2).
fn lms_height(t: u32) -> (r: Option<(usize, u32)>)
    ensures
        r matches Some((h, leaves)) ==> 5 <= h <= 25 && 32 <= leaves <= 0x200_0000,
{
    if t == 5 {
        Some((5, 0x20))
    } else if t == 6 {
        Some((10, 0x400))
    } else if t == 7 {
        Some((15, 0x8000))
    } else if t == 8 {
        Some((20, 0x10_0000))
    } else if t == 9 {
        Some((25, 0x200_0000))
    } else {
        None
    }
}

/// The length of the LMS signature at `b[at..]`, read from its own types,
/// if those are known and it fits in `b[at .. end]`.
fn lms_sig_len(b: &[u8], at: usize, end: usize) -> (r: Option<usize>)
    requires
        at <= end <= b@.len(),
    ensures
        r matches Some(len) ==> at + len <= end && len >= 8 + N,
{
    if end - at < 8 {
        return None;
    }
    let Some((_w, p, _ls)) = ots_params(rd32(b, at + 4)) else { return None };
    let ots_len = 4 + N + p * N;
    if end - at - 4 < ots_len + 4 {
        return None;
    }
    let Some((h, _leaves)) = lms_height(rd32(b, at + 4 + ots_len)) else { return None };
    let len = 4 + ots_len + 4 + h * N;
    if len > end - at {
        return None;
    }
    Some(len)
}

/// Absorb `b[from .. from + len]`.
fn absorb(s: &mut Sha256, b: &[u8], from: usize, len: usize) -> (r: bool)
    requires
        old(s).wf(),
        from + len <= b@.len() <= usize::MAX,
    ensures
        final(s).wf(),
{
    let mut ok = true;
    let mut i: usize = 0;
    while i < len
        invariant
            s.wf(),
            i <= len,
            from + len <= b@.len() <= usize::MAX,
        decreases len - i,
    {
        // In chunks, so that a long message is not one byte at a time.
        let mut chunk = [0u8; 64];
        let mut k: usize = 0;
        while k < 64 && i + k < len
            invariant
                k <= 64,
                i + k <= len,
                from + len <= b@.len() <= usize::MAX,
            decreases 64 - k,
        {
            chunk[k] = b[from + i + k];
            k += 1;
        }
        if k == 64 {
            ok = s.update(&chunk) && ok;
        } else {
            let mut j: usize = 0;
            while j < k
                invariant
                    s.wf(),
                    j <= k <= 64,
                decreases k - j,
            {
                ok = s.update_u8(chunk[j]) && ok;
                j += 1;
            }
        }
        i += k;
        if k == 0 {
            return false; // unreachable: k >= 1 while i < len
        }
    }
    ok
}

fn absorb_arr(s: &mut Sha256, a: &[u8; 32]) -> (r: bool)
    requires
        old(s).wf(),
    ensures
        final(s).wf(),
{
    s.update(a)
}

fn copy32(b: &[u8], at: usize) -> (r: [u8; 32])
    requires
        at + 32 <= b@.len() <= usize::MAX,
{
    let mut out = [0u8; 32];
    let mut i: usize = 0;
    while i < 32
        invariant
            i <= 32,
            at + 32 <= b@.len() <= usize::MAX,
        decreases 32 - i,
    {
        out[i] = b[at + i];
        i += 1;
    }
    out
}

fn eq32(a: &[u8; 32], b: &[u8], at: usize) -> (r: bool)
    requires
        at + 32 <= b@.len() <= usize::MAX,
{
    let mut d: u8 = 0;
    let mut i: usize = 0;
    while i < 32
        invariant
            i <= 32,
            at + 32 <= b@.len() <= usize::MAX,
        decreases 32 - i,
    {
        d = d | (a[i] ^ b[at + i]);
        i += 1;
    }
    d == 0
}

/// Algorithm 4b: the LM-OTS public key candidate for the one-time
/// signature at `sig[at .. at + 4 + N + p*N]` over `msg[m_at .. m_at + m_len]`.
fn ots_candidate(
    id: &[u8; 16],
    q: u32,
    sig: &[u8],
    at: usize,
    w: usize,
    p: usize,
    ls: u32,
    msg: &[u8],
    m_at: usize,
    m_len: usize,
) -> (r: Option<[u8; 32]>)
    requires
        w == 1 || w == 2 || w == 4 || w == 8,
        1 <= p <= 265,
        ls <= 7,
        at + 4 + N + p * N <= sig@.len() <= usize::MAX,
        m_at + m_len <= msg@.len() <= usize::MAX,
{
    // Q = H(I || u32str(q) || u16str(D_MESG) || C || message)
    let mut s = Sha256::new();
    let mut ok = s.update(id) && s.update_u32(q) && s.update_u16(D_MESG);
    ok = absorb(&mut s, sig, at + 4, N) && ok;
    ok = absorb(&mut s, msg, m_at, m_len) && ok;
    let qh = s.finish();
    // Q || Cksm(Q)
    let mut qc = [0u8; 34];
    let mut i: usize = 0;
    while i < 32
        invariant
            i <= 32,
        decreases 32 - i,
    {
        qc[i] = qh[i];
        i += 1;
    }
    let maxd: u32 = if w == 1 { 1 } else if w == 2 { 3 } else if w == 4 { 15 } else { 255 };
    let mut sum: u32 = 0;
    let mut bit: usize = 0;
    let mut k: usize = 0;
    while bit + w <= 256
        invariant
            1 <= w <= 8,
            bit <= 256,
            k <= 256,
            maxd < 256,
            sum <= 255 * k,
            k <= bit,
        decreases 256 - bit,
    {
        let byte = bit / 8;
        let sh = bit % 8;
        if byte >= 32 || sh + w > 8 {
            return None; // w divides 8 for every type, so never
        }
        let x = (qc[byte] as u32) >> ((8 - sh - w) as u32);
        let c = x & maxd;
        assert(c <= maxd) by (bit_vector)
            requires c == x & maxd;
        sum = sum + (maxd - c);
        bit = bit + w;
        k = k + 1;
    }
    let ck = sum << ls;
    qc[32] = (ck >> 8u32) as u8;
    qc[33] = ck as u8;
    // The chains, and their ends into Kc = H(I || u32str(q) || u16str(D_PBLC) || z[0] || ... || z[p-1]).
    let mut kc = Sha256::new();
    ok = kc.update(id) && kc.update_u32(q) && kc.update_u16(D_PBLC) && ok;
    let mut i: usize = 0;
    let mut bit: usize = 0;
    while i < p
        invariant
            1 <= w <= 8,
            1 <= p <= 265,
            i <= p,
            bit <= 8 * i,
            maxd < 256,
            at + 4 + N + p * N <= sig@.len() <= usize::MAX,
            kc.wf(),
        decreases p - i,
    {
        let byte = bit / 8;
        let sh = bit % 8;
        if byte >= 34 || sh + w > 8 {
            return None; // p * w <= 272 for every type, so never
        }
        let x = (qc[byte] as u32) >> ((8 - sh - w) as u32);
        let a = x & maxd;
        assert(a <= maxd) by (bit_vector)
            requires a == x & maxd;
        assert(at + 4 + N + i * N + N <= at + 4 + N + p * N) by (nonlinear_arith)
            requires i < p;
        let mut tmp = copy32(sig, at + 4 + N + i * N);
        let mut j: u32 = a;
        while j < maxd
            invariant
                maxd < 256,
                j <= maxd,
                i < 265,
            decreases maxd - j,
        {
            let mut s = Sha256::new();
            ok = s.update(id) && s.update_u32(q) && s.update_u16(i as u16) && s.update_u8(j as u8) && absorb_arr(&mut s, &tmp) && ok;
            tmp = s.finish();
            j += 1;
        }
        ok = absorb_arr(&mut kc, &tmp) && ok;
        bit = bit + w;
        i += 1;
    }
    if ok { Some(kc.finish()) } else { None }
}

/// Algorithm 6a/6b: is `sig[at .. at + len]` a valid LMS signature of
/// `msg[m_at .. m_at + m_len]` under the LMS public key `pk[pk_at .. pk_at + 56]`?
pub fn lms_verify(
    pk: &[u8],
    pk_at: usize,
    sig: &[u8],
    at: usize,
    len: usize,
    msg: &[u8],
    m_at: usize,
    m_len: usize,
) -> bool
    requires
        pk_at + LMS_PK <= pk@.len() <= usize::MAX,
        at + len <= sig@.len() <= usize::MAX,
        m_at + m_len <= msg@.len() <= usize::MAX,
{
    let lms_type = rd32(pk, pk_at);
    let ots_type = rd32(pk, pk_at + 4);
    let mut id = [0u8; 16];
    let mut k: usize = 0;
    while k < 16
        invariant
            k <= 16,
            pk_at + LMS_PK <= pk@.len() <= usize::MAX,
        decreases 16 - k,
    {
        id[k] = pk[pk_at + 8 + k];
        k += 1;
    }
    let Some((h, leaves)) = lms_height(lms_type) else { return false };
    let Some((w, p, ls)) = ots_params(ots_type) else { return false };
    let ots_len = 4 + N + p * N;
    // The signature: q, the LM-OTS signature, the LMS type, h path nodes. Exactly.
    if len != 4 + ots_len + 4 + h * N {
        return false;
    }
    let q = rd32(sig, at);
    if rd32(sig, at + 4) != ots_type || rd32(sig, at + 4 + ots_len) != lms_type {
        return false;
    }
    if q >= leaves {
        return false;
    }
    let Some(kc) = ots_candidate(&id, q, sig, at + 4, w, p, ls, msg, m_at, m_len) else { return false };
    let mut node: u32 = leaves + q;
    let mut s = Sha256::new();
    let mut ok = s.update(&id) && s.update_u32(node) && s.update_u16(D_LEAF) && absorb_arr(&mut s, &kc);
    let mut tmp = s.finish();
    let path = at + 4 + ots_len + 4;
    let mut i: usize = 0;
    while i < h
        invariant
            i <= h <= 25,
            path + h * N <= sig@.len() <= usize::MAX,
            node < 0x400_0000,
        decreases h - i,
    {
        assert(path + i * N + N <= path + h * N) by (nonlinear_arith)
            requires i < h;
        let mut s = Sha256::new();
        ok = s.update(&id) && s.update_u32(node / 2) && s.update_u16(D_INTR) && ok;
        if node % 2 == 1 {
            ok = absorb(&mut s, sig, path + i * N, N) && absorb_arr(&mut s, &tmp) && ok;
        } else {
            ok = absorb_arr(&mut s, &tmp) && absorb(&mut s, sig, path + i * N, N) && ok;
        }
        tmp = s.finish();
        node = node / 2;
        i += 1;
    }
    ok && eq32(&tmp, pk, pk_at + 24)
}

/// RFC 8554 section 6.3: is `sig[s_at .. s_at + s_len]` a valid HSS
/// signature of `msg[m_at .. m_at + m_len]` under the HSS public key `pk`
/// (exactly 60 bytes)? Total: any bytes in, `false` for anything malformed,
/// including a signature with bytes left over.
pub fn hss_verify(pk: &[u8], sig: &[u8], s_at: usize, s_len: usize, msg: &[u8], m_at: usize, m_len: usize) -> bool
    requires
        s_at + s_len <= sig@.len() <= usize::MAX,
        m_at + m_len <= msg@.len() <= usize::MAX,
{
    if pk.len() != HSS_PK || s_len < 4 {
        return false;
    }
    let end = s_at + s_len;
    let levels = rd32(pk, 0);
    let nspk = rd32(sig, s_at);
    if levels == 0 || levels > MAX_LEVELS || nspk != levels - 1 {
        return false;
    }
    // The current level's public key: `key[key_at .. key_at + 56]`, first
    // the top one in `pk`, then each signed one inside `sig`.
    let mut in_sig = false;
    let mut key_at: usize = 4;
    let mut at: usize = s_at + 4;
    let mut i: u32 = 0;
    while i < nspk
        invariant
            i <= nspk < MAX_LEVELS,
            at <= end <= sig@.len() <= usize::MAX,
            pk@.len() == HSS_PK,
            m_at + m_len <= msg@.len() <= usize::MAX,
            !in_sig ==> key_at == 4,
            in_sig ==> key_at + LMS_PK <= at,
        decreases nspk - i,
    {
        let Some(len) = lms_sig_len(sig, at, end) else { return false };
        if end - at - len < LMS_PK {
            return false;
        }
        let next = at + len;
        let good = if in_sig {
            lms_verify(sig, key_at, sig, at, len, sig, next, LMS_PK)
        } else {
            lms_verify(pk, key_at, sig, at, len, sig, next, LMS_PK)
        };
        if !good {
            return false;
        }
        in_sig = true;
        key_at = next;
        at = next + LMS_PK;
        i += 1;
    }
    let len = end - at;
    if in_sig {
        lms_verify(sig, key_at, sig, at, len, msg, m_at, m_len)
    } else {
        lms_verify(pk, key_at, sig, at, len, msg, m_at, m_len)
    }
}

} // verus!
