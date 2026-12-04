//! SHA-256 (FIPS 180-4), for the hash-based signature check (`lms.rs`).
//!
//! Verified here: for every input, no index is out of bounds, no arithmetic
//! overflows (the round arithmetic is `wrapping_add`, as the standard says),
//! nothing panics, and every loop ends. That it computes SHA-256 is not
//! proven: it is checked against the NIST example vectors and against the
//! `sha2` crate on random inputs (`tools/bundle`, `cargo test`).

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

/// An incremental SHA-256. `len` counts bytes absorbed so far; a message of
/// 2^61 bytes or more (beyond what SHA-256 defines) is refused by `update`.
pub struct Sha256 {
    h: [u32; 8],
    buf: [u8; 64],
    fill: usize,
    len: u64,
}

impl Sha256 {
    pub closed spec fn wf(self) -> bool {
        &&& self.fill < 64
        &&& self.len < 0x2000_0000_0000_0000
    }

    pub fn new() -> (s: Sha256)
        ensures
            s.wf(),
    {
        Sha256 { h: H0, buf: [0u8; 64], fill: 0, len: 0 }
    }

    /// One 64-byte block, `self.buf`, into the state.
    fn compress(&mut self)
        ensures
            final(self).fill == old(self).fill,
            final(self).len == old(self).len,
    {
        let mut w = [0u32; 64];
        let mut t: usize = 0;
        while t < 16
            invariant
                t <= 16,
            decreases 16 - t,
        {
            let i = 4 * t;
            w[t] = ((self.buf[i] as u32) << 24) | ((self.buf[i + 1] as u32) << 16) | ((self.buf[i + 2] as u32) << 8)
                | (self.buf[i + 3] as u32);
            t += 1;
        }
        while t < 64
            invariant
                16 <= t <= 64,
            decreases 64 - t,
        {
            let x = w[t - 15];
            let y = w[t - 2];
            let s0 = x.rotate_right(7) ^ x.rotate_right(18) ^ (x >> 3u32);
            let s1 = y.rotate_right(17) ^ y.rotate_right(19) ^ (y >> 10u32);
            w[t] = w[t - 16].wrapping_add(s0).wrapping_add(w[t - 7]).wrapping_add(s1);
            t += 1;
        }
        let mut a = self.h[0];
        let mut b = self.h[1];
        let mut c = self.h[2];
        let mut d = self.h[3];
        let mut e = self.h[4];
        let mut f = self.h[5];
        let mut g = self.h[6];
        let mut hh = self.h[7];
        let mut t: usize = 0;
        while t < 64
            invariant
                t <= 64,
            decreases 64 - t,
        {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ (!e & g);
            let t1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[t]).wrapping_add(w[t]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
            t += 1;
        }
        self.h[0] = self.h[0].wrapping_add(a);
        self.h[1] = self.h[1].wrapping_add(b);
        self.h[2] = self.h[2].wrapping_add(c);
        self.h[3] = self.h[3].wrapping_add(d);
        self.h[4] = self.h[4].wrapping_add(e);
        self.h[5] = self.h[5].wrapping_add(f);
        self.h[6] = self.h[6].wrapping_add(g);
        self.h[7] = self.h[7].wrapping_add(hh);
    }

    /// Absorb `data`. False (and nothing absorbed) if the message would pass
    /// SHA-256's length limit.
    pub fn update(&mut self, data: &[u8]) -> (r: bool)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
    {
        if data.len() as u64 >= 0x2000_0000_0000_0000 - self.len {
            return false;
        }
        self.len = self.len + data.len() as u64;
        let mut i: usize = 0;
        while i < data.len()
            invariant
                self.wf(),
                i <= data@.len(),
            decreases data@.len() - i,
        {
            self.buf[self.fill] = data[i];
            self.fill = self.fill + 1;
            if self.fill == 64 {
                self.compress();
                self.fill = 0;
            }
            i += 1;
        }
        true
    }

    pub fn update_u8(&mut self, x: u8) -> (r: bool)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
    {
        self.update(&[x])
    }

    pub fn update_u16(&mut self, x: u16) -> (r: bool)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
    {
        self.update(&[(x >> 8u16) as u8, x as u8])
    }

    pub fn update_u32(&mut self, x: u32) -> (r: bool)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
    {
        self.update(&[(x >> 24u32) as u8, (x >> 16u32) as u8, (x >> 8u32) as u8, x as u8])
    }

    /// The digest. (Padding: 0x80, zeros, the bit length, big-endian.)
    pub fn finish(mut self) -> (r: [u8; 32])
        requires
            self.wf(),
    {
        let bits = self.len.wrapping_mul(8);
        self.buf[self.fill] = 0x80;
        self.fill = self.fill + 1;
        if self.fill > 56 {
            while self.fill < 64
                invariant
                    self.fill <= 64,
                decreases 64 - self.fill,
            {
                self.buf[self.fill] = 0;
                self.fill = self.fill + 1;
            }
            self.compress();
            self.fill = 0;
        }
        while self.fill < 56
            invariant
                self.fill <= 56,
            decreases 56 - self.fill,
        {
            self.buf[self.fill] = 0;
            self.fill = self.fill + 1;
        }
        let mut k: usize = 0;
        while k < 8
            invariant
                k <= 8,
            decreases 8 - k,
        {
            self.buf[56 + k] = (bits >> (56 - 8 * k) as u64) as u8;
            k += 1;
        }
        self.compress();
        let mut out = [0u8; 32];
        let mut j: usize = 0;
        while j < 8
            invariant
                j <= 8,
            decreases 8 - j,
        {
            let v = self.h[j];
            out[4 * j] = (v >> 24u32) as u8;
            out[4 * j + 1] = (v >> 16u32) as u8;
            out[4 * j + 2] = (v >> 8u32) as u8;
            out[4 * j + 3] = v as u8;
            j += 1;
        }
        out
    }
}

} // verus!
