//! SHA-256 (FIPS 180-4), for the hash-based signature check (`lms.rs`), the
//! layer store's digests (`guest/store.rs`) and signed bundles.
//!
//! Proven: for every message, absorbed in any pieces, `finish` gives
//! `digest(m)`, FIPS 180-4's SHA-256 of it, written out below from the
//! standard: the message padded (5.1.1), split into 64-byte blocks (5.2.1),
//! each block's message schedule (6.2.2 step 1) and 64 rounds (steps 2-4)
//! from the initial hash value (5.3.3), and the digest's bytes. Also: no
//! index is out of bounds, no arithmetic overflows (the round arithmetic is
//! addition modulo 2^32, as the standard says), nothing panics, every loop
//! ends. The spec's constants are this file's `K` and `H0`, which the NIST
//! example vectors and the `sha2` crate check (`cargo test`, the fuzz
//! target `sha256`); the spec is not checked against another machine-read
//! copy of the standard.

#![allow(unused_imports)]

use vstd::prelude::*;

verus! {

pub const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

pub const H0: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

// ---- FIPS 180-4, as a specification.

/// Addition modulo 2^32.
#[verifier::opaque]
pub open spec fn add(a: u32, b: u32) -> u32 {
    ((a as int + b as int) % 0x1_0000_0000) as u32
}

/// ROTR^n (3.2), for 0 < n < 32.
#[verifier::opaque]
pub open spec fn rotr(x: u32, n: u32) -> u32 {
    (x >> n) | (x << ((32 - n) as u32))
}

/// 4.1.2.
#[verifier::opaque]
pub open spec fn ch(x: u32, y: u32, z: u32) -> u32 {
    (x & y) ^ (!x & z)
}

#[verifier::opaque]
pub open spec fn maj(x: u32, y: u32, z: u32) -> u32 {
    (x & y) ^ (x & z) ^ (y & z)
}

#[verifier::opaque]
pub open spec fn bsig0(x: u32) -> u32 {
    rotr(x, 2) ^ rotr(x, 13) ^ rotr(x, 22)
}

#[verifier::opaque]
pub open spec fn bsig1(x: u32) -> u32 {
    rotr(x, 6) ^ rotr(x, 11) ^ rotr(x, 25)
}

#[verifier::opaque]
pub open spec fn ssig0(x: u32) -> u32 {
    rotr(x, 7) ^ rotr(x, 18) ^ (x >> 3u32)
}

#[verifier::opaque]
pub open spec fn ssig1(x: u32) -> u32 {
    rotr(x, 17) ^ rotr(x, 19) ^ (x >> 10u32)
}

/// Word `t` of a 64-byte block, big-endian (5.2.1).
#[verifier::opaque]
pub open spec fn word(b: Seq<u8>, t: int) -> u32 {
    ((b[4 * t] as u32) << 24u32) | ((b[4 * t + 1] as u32) << 16u32) | ((b[4 * t + 2] as u32) << 8u32) | (b[4 * t + 3] as u32)
}

/// The message schedule W_t of block `b` (6.2.2, step 1).
#[verifier::opaque]
pub open spec fn sched(b: Seq<u8>, t: nat) -> u32
    decreases t,
{
    if t < 16 {
        word(b, t as int)
    } else {
        add(add(add(sched(b, (t - 16) as nat), ssig0(sched(b, (t - 15) as nat))), sched(b, (t - 7) as nat)), ssig1(sched(b, (t - 2) as nat)))
    }
}

/// One round (step 3), on the working variables a..h.
#[verifier::opaque]
pub open spec fn round(s: Seq<u32>, k: u32, w: u32) -> Seq<u32> {
    let t1 = add(add(add(add(s[7], bsig1(s[4])), ch(s[4], s[5], s[6])), k), w);
    let t2 = add(bsig0(s[0]), maj(s[0], s[1], s[2]));
    seq![add(t1, t2), s[0], s[1], s[2], add(s[3], t1), s[4], s[5], s[6]]
}

/// The working variables after `t` rounds of block `b` from hash value `h`.
#[verifier::opaque]
pub open spec fn rounds(h: Seq<u32>, b: Seq<u8>, t: nat) -> Seq<u32>
    decreases t,
{
    if t == 0 {
        h
    } else {
        round(rounds(h, b, (t - 1) as nat), K@[t - 1], sched(b, (t - 1) as nat))
    }
}

/// The hash value after block `b` (step 4).
pub open spec fn compress(h: Seq<u32>, b: Seq<u8>) -> Seq<u32> {
    let s = rounds(h, b, 64);
    seq![add(h[0], s[0]), add(h[1], s[1]), add(h[2], s[2]), add(h[3], s[3]), add(h[4], s[4]), add(h[5], s[5]), add(h[6], s[6]), add(h[7], s[7])]
}

/// The hash value after the 64-byte blocks of `m` (a whole number of them).
#[verifier::opaque]
pub open spec fn hash(m: Seq<u8>) -> Seq<u32>
    decreases m.len(),
{
    if m.len() < 64 {
        H0@
    } else {
        compress(hash(m.subrange(0, m.len() - 64)), m.subrange(m.len() - 64, m.len() as int))
    }
}

/// The 8 bytes of `v`, most significant first.
pub open spec fn be64(v: u64) -> Seq<u8> {
    Seq::new(8, |i: int| (v >> ((56 - 8 * i) as u64)) as u8)
}

/// Zero bytes after 0x80 so that the message, 0x80, these and the length
/// are a whole number of blocks, the fewest that do.
pub open spec fn zeros(len: nat) -> nat {
    let r = (len + 1) % 64;
    if r <= 56 { (56 - r) as nat } else { (120 - r) as nat }
}

/// 5.1.1: a message of `len` bytes is followed by these.
pub open spec fn padding(len: nat) -> Seq<u8> {
    seq![0x80u8] + Seq::new(zeros(len), |i: int| 0u8) + be64(((len * 8) % 0x1_0000_0000_0000_0000) as u64)
}

/// The digest's bytes: H_0..H_7, big-endian.
pub open spec fn out_bytes(h: Seq<u32>) -> Seq<u8> {
    Seq::new(32, |i: int| {
        let v = h[i / 4];
        let k = i % 4;
        if k == 0 { (v >> 24u32) as u8 } else if k == 1 { (v >> 16u32) as u8 } else if k == 2 { (v >> 8u32) as u8 } else { v as u8 }
    })
}

/// SHA-256 of `m`.
pub open spec fn digest(m: Seq<u8>) -> Seq<u8> {
    out_bytes(hash(m + padding(m.len())))
}

/// One more block on a message is one more compression.
proof fn hash_block(m: Seq<u8>, b: Seq<u8>)
    requires
        b.len() == 64,
    ensures
        hash(m + b) == compress(hash(m), b),
{
    reveal_with_fuel(hash, 1);
    let mb = m + b;
    assert(mb.subrange(0, mb.len() - 64) =~= m);
    assert(mb.subrange(mb.len() - 64, mb.len() as int) =~= b);
}

// ---- The implementation.

fn wadd(a: u32, b: u32) -> (r: u32)
    ensures
        r == add(a, b),
{
    reveal(add);
    a.wrapping_add(b)
}

/// One round.
fn step(s: &[u32; 8], k: u32, w: u32) -> (r: [u32; 8])
    ensures
        r@ == round(s@, k, w),
{
    reveal(round);
    let t1 = wadd(wadd(wadd(wadd(s[7], e_bsig1(s[4])), e_ch(s[4], s[5], s[6])), k), w);
    let t2 = wadd(e_bsig0(s[0]), e_maj(s[0], s[1], s[2]));
    let r = [wadd(t1, t2), s[0], s[1], s[2], wadd(s[3], t1), s[4], s[5], s[6]];
    assert(r@ =~= round(s@, k, w));
    r
}

fn e_bsig0(x: u32) -> (r: u32)
    ensures
        r == bsig0(x),
{
    reveal(bsig0);
    reveal(rotr);
    x.rotate_right(2) ^ x.rotate_right(13) ^ x.rotate_right(22)
}

fn e_bsig1(x: u32) -> (r: u32)
    ensures
        r == bsig1(x),
{
    reveal(bsig1);
    reveal(rotr);
    x.rotate_right(6) ^ x.rotate_right(11) ^ x.rotate_right(25)
}

fn e_ssig0(x: u32) -> (r: u32)
    ensures
        r == ssig0(x),
{
    reveal(ssig0);
    reveal(rotr);
    x.rotate_right(7) ^ x.rotate_right(18) ^ (x >> 3u32)
}

fn e_ssig1(x: u32) -> (r: u32)
    ensures
        r == ssig1(x),
{
    reveal(ssig1);
    reveal(rotr);
    y_rot(x)
}

fn y_rot(y: u32) -> (r: u32)
    ensures
        r == rotr(y, 17) ^ rotr(y, 19) ^ (y >> 10u32),
{
    reveal(rotr);
    y.rotate_right(17) ^ y.rotate_right(19) ^ (y >> 10u32)
}

fn e_ch(x: u32, y: u32, z: u32) -> (r: u32)
    ensures
        r == ch(x, y, z),
{
    reveal(ch);
    (x & y) ^ (!x & z)
}

fn e_maj(x: u32, y: u32, z: u32) -> (r: u32)
    ensures
        r == maj(x, y, z),
{
    reveal(maj);
    (x & y) ^ (x & z) ^ (y & z)
}

fn e_word(b: &[u8; 64], t: usize) -> (r: u32)
    requires
        t < 16,
    ensures
        r == word(b@, t as int),
{
    reveal(word);
    let i = 4 * t;
    ((b[i] as u32) << 24u32) | ((b[i + 1] as u32) << 16u32) | ((b[i + 2] as u32) << 8u32) | (b[i + 3] as u32)
}

/// An incremental SHA-256. `len` counts bytes absorbed so far; a message of
/// 2^61 bytes or more (beyond what SHA-256 defines) is refused by `update`.
pub struct Sha256 {
    h: [u32; 8],
    buf: [u8; 64],
    fill: usize,
    len: u64,
    /// Every byte absorbed so far.
    msg: Ghost<Seq<u8>>,
}

impl Sha256 {
    /// The bytes absorbed so far.
    pub closed spec fn message(self) -> Seq<u8> {
        self.msg@
    }

    pub closed spec fn wf(self) -> bool {
        let m = self.msg@;
        &&& self.fill < 64
        &&& self.len < 0x2000_0000_0000_0000
        &&& m.len() == self.len
        &&& self.fill == self.len % 64
        &&& self.buf@.subrange(0, self.fill as int) == m.subrange(m.len() - self.fill, m.len() as int)
        &&& self.h@ == hash(m.subrange(0, m.len() - self.fill))
    }

    pub fn new() -> (s: Sha256)
        ensures
            s.wf(),
            s.message() == Seq::<u8>::empty(),
    {
        let s = Sha256 { h: H0, buf: [0u8; 64], fill: 0, len: 0, msg: Ghost(Seq::empty()) };
        proof {
            reveal_with_fuel(hash, 1);
            assert(s.buf@.subrange(0, 0) =~= Seq::<u8>::empty());
            assert(s.msg@.subrange(0, 0) =~= Seq::<u8>::empty());
        }
        s
    }

    /// One 64-byte block, `self.buf`, into the state.
    fn compress(&mut self)
        ensures
            final(self).fill == old(self).fill,
            final(self).len == old(self).len,
            final(self).buf == old(self).buf,
            final(self).msg == old(self).msg,
            final(self).h@ == compress(old(self).h@, old(self).buf@),
    {
        let ghost b = self.buf@;
        let mut w = [0u32; 64];
        let mut t: usize = 0;
        while t < 16
            invariant
                t <= 16,
                b == self.buf@,
                forall|j: int| 0 <= j < t ==> #[trigger] w@[j] == sched(b, j as nat),
            decreases 16 - t,
        {
            w[t] = e_word(&self.buf, t);
            proof {
                reveal_with_fuel(sched, 1);
            }
            t += 1;
        }
        while t < 64
            invariant
                16 <= t <= 64,
                forall|j: int| 0 <= j < t ==> #[trigger] w@[j] == sched(b, j as nat),
            decreases 64 - t,
        {
            let x = w[t - 15];
            let y = w[t - 2];
            let s0 = e_ssig0(x);
            let s1 = e_ssig1(y);
            w[t] = wadd(wadd(wadd(w[t - 16], s0), w[t - 7]), s1);
            proof {
                reveal_with_fuel(sched, 1);
                assert(w@[t as int] == sched(b, t as nat));
            }
            t += 1;
        }
        let ghost h0 = self.h@;
        let mut st: [u32; 8] = self.h;
        proof {
            reveal_with_fuel(rounds, 1);
        }
        let mut t: usize = 0;
        while t < 64
            invariant
                t <= 64,
                h0 == self.h@,
                b == self.buf@,
                forall|j: int| 0 <= j < 64 ==> #[trigger] w@[j] == sched(b, j as nat),
                st@ == rounds(h0, b, t as nat),
            decreases 64 - t,
        {
            st = step(&st, K[t], w[t]);
            proof {
                reveal_with_fuel(rounds, 1);
                assert(K[t as int] == K@[t as int]);
            }
            t += 1;
        }
        let mut i: usize = 0;
        while i < 8
            invariant
                i <= 8,
                st@ == rounds(h0, b, 64),
                forall|j: int| 0 <= j < i ==> #[trigger] self.h@[j] == add(h0[j], st@[j]),
                forall|j: int| i <= j < 8 ==> #[trigger] self.h@[j] == h0[j],
                self.buf@ == b,
            decreases 8 - i,
        {
            self.h[i] = wadd(self.h[i], st[i]);
            i += 1;
        }
        proof {
            assert(self.h@ =~= compress(h0, b));
        }
    }

    /// Absorb `data`. False (and nothing absorbed) if the message would pass
    /// SHA-256's length limit.
    pub fn update(&mut self, data: &[u8]) -> (r: bool)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            r ==> final(self).message() == old(self).message() + data@,
            !r ==> final(self).message() == old(self).message(),
    {
        if data.len() as u64 >= 0x2000_0000_0000_0000 - self.len {
            return false;
        }
        let ghost m0 = self.msg@;
        let mut i: usize = 0;
        while i < data.len()
            invariant
                self.len == m0.len(),
                self.len < 0x2000_0000_0000_0000,
                m0.len() + data@.len() < 0x2000_0000_0000_0000,
                i <= data@.len(),
                self.fill < 64,
                ({
                    let m = m0 + data@.subrange(0, i as int);
                    &&& self.fill == m.len() % 64
                    &&& self.buf@.subrange(0, self.fill as int) == m.subrange(m.len() - self.fill, m.len() as int)
                    &&& self.h@ == hash(m.subrange(0, m.len() - self.fill))
                }),
            decreases data@.len() - i,
        {
            let ghost m = m0 + data@.subrange(0, i as int);
            let ghost m1 = m0 + data@.subrange(0, i + 1);
            proof {
                assert(m1 =~= m.push(data@[i as int]));
            }
            let ghost bf = self.buf@;
            self.buf[self.fill] = data[i];
            self.fill = self.fill + 1;
            proof {
                assert(self.buf@.subrange(0, self.fill as int) =~= bf.subrange(0, (self.fill - 1) as int).push(data@[i as int]));
                assert(m1.subrange(m1.len() - self.fill, m1.len() as int) =~= m.subrange(m.len() - (self.fill - 1), m.len() as int).push(data@[i as int]));
                assert(m1.subrange(0, m1.len() - self.fill) =~= m.subrange(0, m.len() - (self.fill - 1)));
            }
            if self.fill == 64 {
                proof {
                    assert(self.buf@.subrange(0, 64) =~= self.buf@);
                    let pre = m1.subrange(0, m1.len() - 64);
                    hash_block(pre, self.buf@);
                    assert(pre + self.buf@ =~= m1.subrange(0, m1.len() as int));
                }
                self.compress();
                self.fill = 0;
                proof {
                    assert(self.buf@.subrange(0, 0) =~= m1.subrange(m1.len() as int, m1.len() as int));
                }
            }
            i += 1;
        }
        self.len = self.len + data.len() as u64;
        self.msg = Ghost(m0 + data@);
        proof {
            assert(data@.subrange(0, data@.len() as int) =~= data@);
        }
        true
    }

    pub fn update_u8(&mut self, x: u8) -> (r: bool)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            r ==> final(self).message() == old(self).message() + seq![x],
            !r ==> final(self).message() == old(self).message(),
    {
        let b = [x];
        proof {
            assert(b@ =~= seq![x]);
        }
        self.update(&b)
    }

    pub fn update_u16(&mut self, x: u16) -> (r: bool)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            r ==> final(self).message() == old(self).message() + seq![(x >> 8u16) as u8, x as u8],
            !r ==> final(self).message() == old(self).message(),
    {
        let b = [(x >> 8u16) as u8, x as u8];
        proof {
            assert(b@ =~= seq![(x >> 8u16) as u8, x as u8]);
        }
        self.update(&b)
    }

    pub fn update_u32(&mut self, x: u32) -> (r: bool)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            r ==> final(self).message() == old(self).message() + seq![(x >> 24u32) as u8, (x >> 16u32) as u8, (x >> 8u32) as u8, x as u8],
            !r ==> final(self).message() == old(self).message(),
    {
        let b = [(x >> 24u32) as u8, (x >> 16u32) as u8, (x >> 8u32) as u8, x as u8];
        proof {
            assert(b@ =~= seq![(x >> 24u32) as u8, (x >> 16u32) as u8, (x >> 8u32) as u8, x as u8]);
        }
        self.update(&b)
    }

    /// The digest: SHA-256 of every byte absorbed.
    pub fn finish(mut self) -> (r: [u8; 32])
        requires
            self.wf(),
        ensures
            r@ == digest(self.message()),
    {
        let ghost m = self.msg@;
        let ghost len = m.len();
        let ghost base = m.subrange(0, len - self.fill);
        let ghost rest = m.subrange(len - self.fill, len as int);
        let ghost pad = padding(len);
        let ghost tail = rest + pad;
        proof {
            assert(base + tail =~= m + pad);
            assert(self.buf@.subrange(0, self.fill as int) == rest);
        }
        let bits = self.len.wrapping_mul(8);
        proof {
            assert(bits == ((len * 8) % 0x1_0000_0000_0000_0000) as u64) by (nonlinear_arith)
                requires bits == self.len.wrapping_mul(8), self.len < 0x2000_0000_0000_0000, len == self.len;
        }
        let f0 = self.fill;
        let ghost z = zeros(len);
        proof {
            assert(f0 == len % 64);
            assert((len + 1) % 64 == (f0 + 1) % 64) by (nonlinear_arith)
                requires f0 == len % 64;
            if f0 < 63 {
                assert((f0 + 1) % 64 == f0 + 1);
            } else {
                assert((f0 + 1) % 64 == 0);
            }
            // The tail is one block, or two.
            assert(tail.len() == f0 + 1 + z + 8);
            assert(f0 < 56 ==> tail.len() == 64);
            assert(f0 >= 56 ==> tail.len() == 128);
            assert(forall|j: int| 0 <= j < f0 ==> #[trigger] tail[j] == rest[j]);
            assert(tail[f0 as int] == 0x80u8);
            assert(forall|j: int| f0 + 1 <= j < f0 + 1 + z ==> #[trigger] tail[j] == 0u8);
            assert(forall|j: int| 0 <= j < 8 ==> #[trigger] tail[f0 + 1 + z + j] == be64(bits)[j]);
        }
        let ghost hb = hash(base);
        self.buf[self.fill] = 0x80;
        self.fill = self.fill + 1;
        let ghost mut done: Seq<u8> = Seq::empty();
        if self.fill > 56 {
            while self.fill < 64
                invariant
                    f0 + 1 <= self.fill <= 64,
                    f0 >= 56,
                    tail.len() == 128,
                    f0 + 1 + z + 8 == tail.len(),
                    forall|j: int| f0 + 1 <= j < f0 + 1 + z ==> #[trigger] tail[j] == 0u8,
                    forall|j: int| 0 <= j < 8 ==> #[trigger] tail[f0 + 1 + z + j] == be64(bits)[j],
                    self.h@ == hb,
                    forall|j: int| 0 <= j < self.fill ==> #[trigger] self.buf@[j] == tail[j],
                decreases 64 - self.fill,
            {
                proof {
                    assert(tail[self.fill as int] == 0u8);
                }
                self.buf[self.fill] = 0;
                self.fill = self.fill + 1;
            }
            proof {
                assert(self.buf@ =~= tail.subrange(0, 64));
                hash_block(base, tail.subrange(0, 64));
            }
            self.compress();
            self.fill = 0;
            proof {
                done = tail.subrange(0, 64);
            }
        }
        let ghost off: int = done.len() as int;
        proof {
            assert(self.h@ == hash(base + done)) by {
                if done.len() == 0 {
                    assert(base + done =~= base);
                }
            }
            assert(off == 0 || off == 64);
            assert(f0 < 56 ==> off == 0 && self.fill == f0 + 1);
            assert(f0 >= 56 ==> off == 64 && self.fill == 0);
            assert(forall|j: int| 0 <= j < self.fill ==> #[trigger] self.buf@[j] == tail[off + j]);
        }
        while self.fill < 56
            invariant
                self.fill <= 56,
                off == 0 || off == 64,
                tail.len() == off + 64,
                f0 < 64,
                off == 64 ==> f0 >= 56,
                off == 0 ==> f0 < 56 && self.fill >= f0 + 1,
                f0 + 1 + z + 8 == tail.len(),
                forall|j: int| f0 + 1 <= j < f0 + 1 + z ==> #[trigger] tail[j] == 0u8,
                forall|j: int| 0 <= j < 8 ==> #[trigger] tail[f0 + 1 + z + j] == be64(bits)[j],
                self.h@ == hash(base + done),
                done.len() == off,
                forall|j: int| 0 <= j < self.fill ==> #[trigger] self.buf@[j] == tail[off + j],
            decreases 56 - self.fill,
        {
            proof {
                let x = off + self.fill as int;
                assert(f0 + 1 <= x);
                assert(x < f0 + 1 + z);
                assert(tail[x] == 0u8);
            }
            self.buf[self.fill] = 0;
            self.fill = self.fill + 1;
        }
        let mut k: usize = 0;
        while k < 8
            invariant
                k <= 8,
                self.fill == 56,
                off == 0 || off == 64,
                tail.len() == off + 64,
                f0 + 1 + z + 8 == tail.len(),
                forall|j: int| f0 + 1 <= j < f0 + 1 + z ==> #[trigger] tail[j] == 0u8,
                forall|j: int| 0 <= j < 8 ==> #[trigger] tail[f0 + 1 + z + j] == be64(bits)[j],

                self.h@ == hash(base + done),
                done.len() == off,
                forall|j: int| 0 <= j < 56 + k ==> #[trigger] self.buf@[j] == tail[off + j],
            decreases 8 - k,
        {
            self.buf[56 + k] = (bits >> (56 - 8 * k) as u64) as u8;
            proof {
                assert(tail[off + 56 + k] == be64(bits)[k as int]);
            }
            k += 1;
        }
        proof {
            assert(self.buf@ =~= tail.subrange(off, off + 64));
            hash_block(base + done, tail.subrange(off, off + 64));
            assert((base + done) + tail.subrange(off, off + 64) =~= base + tail);
        }
        self.compress();
        let mut out = [0u8; 32];
        let mut j: usize = 0;
        while j < 8
            invariant
                j <= 8,
                forall|i: int| 0 <= i < 4 * j ==> #[trigger] out@[i] == out_bytes(self.h@)[i],
            decreases 8 - j,
        {
            let v = self.h[j];
            out[4 * j] = (v >> 24u32) as u8;
            out[4 * j + 1] = (v >> 16u32) as u8;
            out[4 * j + 2] = (v >> 8u32) as u8;
            out[4 * j + 3] = v as u8;
            proof {
                let jj = j as int;
                assert((4 * jj) / 4 == jj && (4 * jj) % 4 == 0) by (nonlinear_arith);
                assert((4 * jj + 1) / 4 == jj && (4 * jj + 1) % 4 == 1) by (nonlinear_arith);
                assert((4 * jj + 2) / 4 == jj && (4 * jj + 2) % 4 == 2) by (nonlinear_arith);
                assert((4 * jj + 3) / 4 == jj && (4 * jj + 3) % 4 == 3) by (nonlinear_arith);
                assert(v == self.h@[jj]);
            }
            j += 1;
        }
        proof {
            assert(out@ =~= out_bytes(self.h@));
        }
        out
    }
}

} // verus!
