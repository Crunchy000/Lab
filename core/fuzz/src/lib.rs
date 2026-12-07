//! The core's pure verified modules, compiled for the host exactly as the
//! guest compiles them (plain rustc, ghost code erased), for the fuzz
//! targets in `fuzz_targets/`, plus a byte reader for structured inputs.

#![allow(unused_imports, unused_variables, dead_code, unused_parens, unused_braces)]

extern crate alloc;

#[path = "../../src/files.rs"]
pub mod files;
#[path = "../../src/pages.rs"]
pub mod pages;
#[path = "../../src/ip.rs"]
pub mod ip;
#[path = "../../src/mmu.rs"]
pub mod mmu;
#[path = "../../src/netd_msg.rs"]
pub mod netd_msg;
#[path = "../../src/policy.rs"]
pub mod policy;
#[path = "../../src/stage2.rs"]
pub mod stage2;
#[path = "../../src/slots.rs"]
pub mod slots;
#[path = "../../src/threads.rs"]
pub mod threads;
#[path = "../../src/udp.rs"]
pub mod udp;

/// Reads fuzz input as a sequence of small numbers; zeros once it runs out.
pub struct Input<'a>(pub &'a [u8]);

impl<'a> Input<'a> {
    pub fn u8(&mut self) -> u8 {
        match self.0.split_first() {
            Some((&b, rest)) => {
                self.0 = rest;
                b
            }
            None => 0,
        }
    }
    pub fn u16(&mut self) -> u16 {
        u16::from_le_bytes([self.u8(), self.u8()])
    }
    pub fn u64(&mut self) -> u64 {
        (0..8).fold(0, |a, i| a | (self.u8() as u64) << (8 * i))
    }
    pub fn below(&mut self, n: usize) -> usize {
        if n == 0 { 0 } else { self.u16() as usize % n }
    }
    pub fn bool(&mut self) -> bool {
        self.u8() & 1 == 1
    }
    pub fn bytes(&mut self, n: usize) -> &'a [u8] {
        let n = n.min(self.0.len());
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        a
    }
    pub fn rest(&mut self) -> &'a [u8] {
        self.bytes(self.0.len())
    }
    pub fn done(&self) -> bool {
        self.0.is_empty()
    }
}

/// RFC 1071 Internet checksum over `b` (odd length padded with a zero byte),
/// folded: a header or packet is valid when this is 0xffff.
pub fn csum(init: u32, b: &[u8]) -> u16 {
    let mut s = init;
    for c in b.chunks(2) {
        s += u16::from_be_bytes([c[0], *c.get(1).unwrap_or(&0)]) as u32;
        s = (s & 0xffff) + (s >> 16);
    }
    s as u16
}

pub fn be16(b: &[u8], i: usize) -> u16 {
    u16::from_be_bytes([b[i], b[i + 1]])
}
