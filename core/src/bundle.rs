//! Verified admission of signed task bundles: the core's check of a package
//! handed to it before it runs anything from that package.
//!
//! A bundle is a task binary plus a manifest (version, memory, ports),
//! signed offline by the release key with ML-DSA-87 (FIPS 204, the
//! post-quantum lattice signature at NIST's highest level, category 5). The core pins the public
//! half of that key; `admit` takes the raw bytes of a bundle, from wherever
//! they came, and either refuses them or returns the manifest and where the
//! binary lies. Nothing about the bytes is trusted: they may be truncated,
//! oversized, crafted to overflow a length, or signed by someone else.
//!
//! Wire format (all integers little-endian):
//!
//! ```text
//!   0   8  magic "LABPKG01"
//!   8   8  version            (u64; for a rollback counter, not checked here)
//!  16   4  heap_kib           (u32; the task's share of the core's heap)
//!  20   2  nports             (u16; at most MAX_PORTS)
//!  22   2  flags              (u16; must be 0)
//!  24   4  payload_len        (u32)
//!  28   4  reserved           (u32; must be 0)
//!  32  2n  ports              (u16 each, strictly increasing)
//!   .   p  payload            (the task's ELF image)
//!   .  4627  ML-DSA-87 signature over every byte before it (context CONTEXT)
//! ```
//!
//! Bytes after the signature are ignored (a staged image slot is larger than
//! the bundle in it); they are never signed and never used.
//!
//! Proven, for every byte string, key and limits:
//!
//! * **Total.** `admit` never reads outside the bytes, never overflows and
//!   never panics, whatever the header claims.
//! * **Exact.** `admit` accepts the bytes *if and only if* they are
//!   `admissible`: well formed, every manifest value inside the core's
//!   limits, and the signature valid for the pinned key over exactly the
//!   signed prefix (header, manifest and payload). One flipped bit in any
//!   signed byte, a different key, or a signature over a different message
//!   is refused, as far as ML-DSA itself refuses it.
//! * **What is returned is what was signed.** The version, heap and ports in
//!   the result are the values decoded from the signed bytes, and the
//!   payload range is exactly the signed payload, inside the bytes.
//!
//! Trusted (`sig_verify`): the signature check itself, a call to Cryspen's
//! `libcrux-ml-dsa` (`crate::mldsa_verify`), whose arithmetic, NTT and
//! encoding are verified in hax/F*, outside this repo. Its contract only says
//! it returns `sig_ok`, an uninterpreted predicate: the proofs hold for *any*
//! behaviour of the primitive and say nothing about whether ML-DSA is
//! unforgeable. That rests on the algorithm, the implementation and their
//! reviews. Because the proofs never look inside it, swapping the primitive
//! changes only `SIG`, `KEY` and the one trusted call.

#![allow(unused_imports)]

use alloc::vec::Vec;
use vstd::prelude::*;

verus! {

pub const HDR: usize = 32;
/// ML-DSA-87 signature and public key sizes (FIPS 204, Table 2).
pub const SIG: usize = 4627;
pub const KEY: usize = 2592;
pub const MAX_PORTS: usize = 16;
pub const MAGIC: [u8; 8] = [0x4c, 0x41, 0x42, 0x50, 0x4b, 0x47, 0x30, 0x31]; // "LABPKG01"

// ------------------------------------------------------------ the primitive --

/// ML-DSA-87 (FIPS 204, Algorithm 3, context `CONTEXT`) accepts `sig` as a
/// signature of `msg` under the encoded public key `pk`.
/// Uninterpreted: nothing is assumed about it.
pub uninterp spec fn sig_ok(pk: Seq<u8>, msg: Seq<u8>, sig: Seq<u8>) -> bool;

/// TRUSTED: is `b[sig_at .. sig_at + SIG]` a valid signature of `b[.. n]`
/// under `pk`? The body only slices and calls the library.
#[verifier::external_body]
fn sig_verify(pk: &[u8; KEY], b: &[u8], n: usize, sig_at: usize) -> (r: bool)
    requires
        n <= sig_at,
        sig_at + SIG <= b@.len(),
    ensures
        r == sig_ok(pk@, b@.subrange(0, n as int), b@.subrange(sig_at as int, sig_at + SIG)),
{
    let sig: &[u8; SIG] = match b[sig_at..sig_at + SIG].try_into() {
        Ok(s) => s,
        Err(_) => return false,
    };
    crate::mldsa_verify(pk, &b[..n], sig)
}

// ------------------------------------------------------------------- spec --

pub open spec fn u16_at(b: Seq<u8>, i: int) -> int {
    b[i] as int + b[i + 1] as int * 0x100
}

pub open spec fn u32_at(b: Seq<u8>, i: int) -> int {
    b[i] as int + b[i + 1] as int * 0x100 + b[i + 2] as int * 0x1_0000 + b[i + 3] as int * 0x100_0000
}

pub open spec fn u64_at(b: Seq<u8>, i: int) -> int {
    u32_at(b, i) + u32_at(b, i + 4) * 0x1_0000_0000
}

pub open spec fn nports(b: Seq<u8>) -> int { u16_at(b, 20) }
pub open spec fn plen(b: Seq<u8>) -> int { u32_at(b, 24) }
pub open spec fn payload_at(b: Seq<u8>) -> int { HDR + 2 * nports(b) }
/// Length of the signed part: header, ports and payload.
pub open spec fn signed_len(b: Seq<u8>) -> int { payload_at(b) + plen(b) }
pub open spec fn port(b: Seq<u8>, i: int) -> int { u16_at(b, HDR + 2 * i) }

pub open spec fn well_formed(b: Seq<u8>) -> bool {
    &&& b.len() >= HDR
    &&& forall|i: int| 0 <= i < 8 ==> #[trigger] b[i] == MAGIC[i]
    &&& u16_at(b, 22) == 0
    &&& u32_at(b, 28) == 0
    &&& nports(b) <= MAX_PORTS
    &&& signed_len(b) + SIG <= b.len()
}

/// What the core will grant a bundled task, at most.
#[derive(Clone, Copy)]
pub struct Limits {
    pub max_heap_kib: u32,
    pub max_payload: u32,
    /// The ports a bundle may ask for: `port_lo ..= port_hi`.
    pub port_lo: u16,
    pub port_hi: u16,
}

pub open spec fn within(b: Seq<u8>, lim: Limits) -> bool {
    &&& 0 < u32_at(b, 16) <= lim.max_heap_kib
    &&& 0 < plen(b) <= lim.max_payload
    &&& forall|i: int| 0 <= i < nports(b) ==> lim.port_lo <= #[trigger] port(b, i) <= lim.port_hi
    &&& forall|i: int| #![trigger port(b, i), port(b, i + 1)] 0 <= i < nports(b) - 1 ==> port(b, i) < port(b, i + 1)
}

pub open spec fn signed(b: Seq<u8>) -> Seq<u8> { b.subrange(0, signed_len(b)) }
pub open spec fn signature(b: Seq<u8>) -> Seq<u8> { b.subrange(signed_len(b), signed_len(b) + SIG) }

/// The bytes are a bundle the core will run: well formed, inside the limits,
/// and signed by `key`.
pub open spec fn admissible(b: Seq<u8>, key: Seq<u8>, lim: Limits) -> bool {
    &&& well_formed(b)
    &&& within(b, lim)
    &&& sig_ok(key, signed(b), signature(b))
}

// ------------------------------------------------------------------- exec --

pub struct Admitted {
    pub version: u64,
    pub heap_kib: u32,
    /// The only ports the task may bind, strictly increasing.
    pub ports: Vec<u16>,
    /// The task's binary is `b[payload_at .. payload_at + payload_len]`.
    pub payload_at: usize,
    pub payload_len: usize,
}

#[derive(Debug)]
pub enum Reject {
    /// Too short, wrong magic, nonzero reserved fields, too many ports, or
    /// lengths that do not fit in the bytes.
    Malformed,
    /// The signature is not the pinned key's signature of these bytes.
    BadSignature,
    /// Signed, but asks for more than the core grants.
    OverLimits,
}

fn rd16(b: &[u8], i: usize) -> (r: u16)
    requires
        i + 2 <= b@.len(),
    ensures
        r as int == u16_at(b@, i as int),
{
    (b[i] as u16) + (b[i + 1] as u16) * 0x100
}

fn rd32(b: &[u8], i: usize) -> (r: u32)
    requires
        i + 4 <= b@.len(),
    ensures
        r as int == u32_at(b@, i as int),
{
    (b[i] as u32) + (b[i + 1] as u32) * 0x100 + (b[i + 2] as u32) * 0x1_0000 + (b[i + 3] as u32) * 0x100_0000
}

fn rd64(b: &[u8], i: usize) -> (r: u64)
    requires
        i <= HDR,
        i + 8 <= b@.len(),
    ensures
        r as int == u64_at(b@, i as int),
{
    (rd32(b, i) as u64) + (rd32(b, i + 4) as u64) * 0x1_0000_0000
}

/// Check a bundle and, if the core may run it, say what it was granted.
pub fn admit(b: &[u8], key: &[u8; KEY], lim: Limits) -> (r: Result<Admitted, Reject>)
    ensures
        r is Ok <==> admissible(b@, key@, lim),
        r matches Ok(a) ==> {
            &&& a.version as int == u64_at(b@, 8)
            &&& a.heap_kib as int == u32_at(b@, 16)
            &&& a.ports@.len() == nports(b@)
            &&& forall|i: int| 0 <= i < a.ports@.len() ==> a.ports@[i] as int == #[trigger] port(b@, i)
            &&& a.payload_at as int == payload_at(b@)
            &&& a.payload_len as int == plen(b@)
            &&& a.payload_at + a.payload_len + SIG <= b@.len()
        },
{
    // ---- structure: only lengths, so that the signature check knows its message
    if b.len() < HDR {
        return Err(Reject::Malformed);
    }
    let mut i: usize = 0;
    while i < 8
        invariant
            i <= 8,
            b@.len() >= HDR,
            forall|j: int| 0 <= j < i ==> b@[j] == MAGIC[j],
        decreases 8 - i,
    {
        if b[i] != MAGIC[i] {
            return Err(Reject::Malformed);
        }
        i += 1;
    }
    let n = rd16(b, 20) as usize;
    let p = rd32(b, 24) as usize;
    if rd16(b, 22) != 0 || rd32(b, 28) != 0 || n > MAX_PORTS {
        return Err(Reject::Malformed);
    }
    // No overflow: n <= 16, p < 2^32, and usize is 64 bits on every target.
    assert(p <= u32::MAX);
    let at = HDR + 2 * n;
    if p > b.len() || at > b.len() - p || SIG > b.len() - p - at {
        return Err(Reject::Malformed);
    }
    let signed_len = at + p;
    assert(well_formed(b@));

    // ---- the signature, over everything before it
    if !sig_verify(key, b, signed_len, signed_len) {
        return Err(Reject::BadSignature);
    }

    // ---- the manifest: authentic now, but still checked against the limits
    let heap_kib = rd32(b, 16);
    if heap_kib == 0 || heap_kib > lim.max_heap_kib || p == 0 || p > lim.max_payload as usize {
        return Err(Reject::OverLimits);
    }
    let mut ports: Vec<u16> = Vec::new();
    let mut k: usize = 0;
    while k < n
        invariant
            k <= n,
            n as int == nports(b@),
            n <= MAX_PORTS,
            at as int == payload_at(b@),
            at <= b@.len(),
            ports@.len() == k,
            forall|j: int| 0 <= j < k ==> ports@[j] as int == #[trigger] port(b@, j),
            forall|j: int| 0 <= j < k ==> lim.port_lo <= #[trigger] port(b@, j) <= lim.port_hi,
            forall|j: int| #![trigger port(b@, j), port(b@, j + 1)] 0 <= j < k - 1 ==> port(b@, j) < port(b@, j + 1),
        decreases n - k,
    {
        let q = rd16(b, HDR + 2 * k);
        if q < lim.port_lo || q > lim.port_hi {
            assert(!within(b@, lim)) by { assert(port(b@, k as int) == q); }
            return Err(Reject::OverLimits);
        }
        if k > 0 && q <= ports[k - 1] {
            assert(!within(b@, lim)) by {
                let i = k - 1;
                assert(port(b@, i + 1) == q);
                assert(port(b@, i) == ports@[i]);
            }
            return Err(Reject::OverLimits);
        }
        ports.push(q);
        k += 1;
    }
    Ok(Admitted { version: rd64(b, 8), heap_kib, ports, payload_at: at, payload_len: p })
}

} // verus!

/// The FIPS 204 context string every bundle signature is made under, so a
/// release-key signature for anything else is never a bundle signature.
pub const CONTEXT: &[u8] = b"lab-core task bundle v1";
