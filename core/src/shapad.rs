//! Verified padding for the CPU's SHA-256 instructions (`arch::sha256`,
//! used by the layer store, `guest/store.rs`). The instructions compress
//! whole 64-byte blocks; what is fed to them is the message's whole blocks
//! as they are, then `tail`: the last part block, padded as FIPS 180-4
//! section 5.1.1 says (`padding`).
//!
//! Proven: the message's whole blocks followed by `tail` are exactly the
//! message followed by its padding (`padded`), a whole number of blocks,
//! for every length. What stays trusted is the compression (the CPU's
//! instructions, `sha256_blocks`), which the store checks against the
//! verified `sha256.rs` at boot before it uses them (`store::sha_setup`).

#![allow(unused_imports)]

use alloc::vec::Vec;
use vstd::prelude::*;

verus! {

/// The 8 bytes of `v`, most significant first.
pub open spec fn be64(v: u64) -> Seq<u8> {
    Seq::new(8, |i: int| ((v >> ((56 - 8 * i) as u64)) & 0xff) as u8)
}

/// Zero bytes after 0x80 so that the message, 0x80, these and the 8 length
/// bytes are a whole number of 64-byte blocks (the least that does).
pub open spec fn zeros(len: nat) -> nat {
    let r = (len + 1) % 64;
    if r <= 56 { (56 - r) as nat } else { (120 - r) as nat }
}

/// FIPS 180-4 5.1.1: what follows a message of `len` bytes.
pub open spec fn padding(len: nat) -> Seq<u8> {
    seq![0x80u8] + Seq::new(zeros(len), |i: int| 0u8) + be64(((len * 8) % 0x1_0000_0000_0000_0000) as u64)
}

pub open spec fn padded(m: Seq<u8>) -> Seq<u8> {
    m + padding(m.len())
}

/// Where `data`'s whole 64-byte blocks end, and the rest of it padded: one
/// or two blocks.
pub fn tail(data: &[u8]) -> (r: (usize, Vec<u8>))
    ensures
        r.0 <= data@.len(),
        r.0 % 64 == 0,
        r.1@.len() == 64 || r.1@.len() == 128,
        data@.subrange(0, r.0 as int) + r.1@ == padded(data@),
{
    let len = data.len();
    let full = len - len % 64;
    let rest = len - full;
    let mut t: Vec<u8> = Vec::new();
    let mut i: usize = full;
    while i < len
        invariant
            full <= i <= len,
            len == data@.len(),
            t@ == data@.subrange(full as int, i as int),
        decreases len - i,
    {
        t.push(data[i]);
        proof {
            assert(data@.subrange(full as int, (i + 1) as int) == data@.subrange(full as int, i as int).push(data@[i as int]));
        }
        i += 1;
    }
    t.push(0x80);
    let n: usize = if rest < 56 { 64 } else { 128 };
    let z = n - 8 - rest - 1;
    proof {
        assert(rest == len % 64);
        assert((len + 1) % 64 == (rest + 1) % 64) by (nonlinear_arith)
            requires rest == len % 64;
        if rest < 56 {
            assert((rest + 1) % 64 == rest + 1);
        } else if rest < 63 {
            assert((rest + 1) % 64 == rest + 1);
        } else {
            assert((rest + 1) % 64 == 0);
        }
        assert(z == zeros(len as nat));
    }
    let ghost before = t@;
    let mut k: usize = 0;
    while k < z
        invariant
            k <= z,
            t@ == before + Seq::new(k as nat, |j: int| 0u8),
        decreases z - k,
    {
        t.push(0);
        proof {
            assert(before + Seq::new((k + 1) as nat, |j: int| 0u8) == (before + Seq::new(k as nat, |j: int| 0u8)).push(0u8));
        }
        k += 1;
    }
    let bits: u64 = (len as u64).wrapping_mul(8);
    proof {
        assert(bits == ((len * 8) % 0x1_0000_0000_0000_0000) as u64) by (nonlinear_arith)
            requires bits == (len as u64).wrapping_mul(8), len <= u64::MAX;
    }
    let ghost mid = t@;
    let mut b: usize = 0;
    while b < 8
        invariant
            b <= 8,
            t@ == mid + be64(bits).subrange(0, b as int),
        decreases 8 - b,
    {
        let sh: u64 = 56 - 8 * (b as u64);
        t.push(((bits >> sh) & 0xff) as u8);
        proof {
            assert(be64(bits)[b as int] == ((bits >> sh) & 0xff) as u8);
            assert(be64(bits).subrange(0, (b + 1) as int) == be64(bits).subrange(0, b as int).push(be64(bits)[b as int]));
        }
        b += 1;
    }
    proof {
        assert(be64(bits).subrange(0, 8) == be64(bits));
        assert(t@ == data@.subrange(full as int, len as int) + padding(len as nat));
        assert(data@.subrange(0, full as int) + data@.subrange(full as int, len as int) == data@);
        assert(t@.len() == n);
    }
    (full, t)
}

/// This padding is `sha256.rs`'s, so the CPU's instructions on `tail` and
/// the message's whole blocks compute `sha256::digest` exactly when they
/// compress as FIPS 180-4 says.
pub proof fn same_padding(len: nat)
    ensures
        padding(len) == crate::sha256::padding(len),
{
    let v = ((len * 8) % 0x1_0000_0000_0000_0000) as u64;
    assert forall|i: int| 0 <= i < 8 implies #[trigger] be64(v)[i] == crate::sha256::be64(v)[i] by {
        let s = (56 - 8 * i) as u64;
        assert(((v >> s) & 0xff) as u8 == (v >> s) as u8) by (bit_vector);
    }
    assert(be64(v) =~= crate::sha256::be64(v));
    assert(padding(len) =~= crate::sha256::padding(len));
}

} // verus!
