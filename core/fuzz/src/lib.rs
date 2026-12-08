//! The core's modules, compiled for the host exactly as the guest compiles
//! them (plain rustc, ghost code erased), for the fuzz targets in
//! `fuzz_targets/`, plus a byte reader for structured inputs. Every module
//! the deployed core links (`guest/core.rs`) is here, and `edge.rs` (the
//! edge proxy's routing, at EL0).

#![allow(unused_imports, unused_variables, dead_code, unused_parens, unused_braces, deprecated)]

extern crate alloc;

#[path = "../../src/abi.rs"]
pub mod abi;
#[path = "../../src/blk.rs"]
pub mod blk;
#[path = "../../src/bundle.rs"]
pub mod bundle;
#[path = "../../src/chunks.rs"]
pub mod chunks;
#[path = "../../src/edge.rs"]
pub mod edge;
#[path = "../../src/elf.rs"]
pub mod elf;
/// The reference HSS/LMS verifier and a signer (lms and bundle targets).
pub mod rfc8554;
#[path = "../../src/fdt.rs"]
pub mod fdt;
#[path = "../../src/ena.rs"]
pub mod ena;
#[path = "../../src/envelope.rs"]
pub mod envelope;
#[path = "../../src/files.rs"]
pub mod files;
#[path = "../../src/heap.rs"]
pub mod heap;
#[path = "../../src/hw.rs"]
pub mod hw;
#[path = "../../src/ip.rs"]
pub mod ip;
#[path = "../../src/lms.rs"]
pub mod lms;
#[path = "../../src/mmu.rs"]
pub mod mmu;
#[path = "../../src/net.rs"]
pub mod net;
#[path = "../../src/netd_msg.rs"]
pub mod netd_msg;
#[path = "../../src/netown.rs"]
pub mod netown;
#[path = "../../src/nvme.rs"]
pub mod nvme;
#[path = "../../src/pages.rs"]
pub mod pages;
#[path = "../../src/policy.rs"]
pub mod policy;
#[path = "../../src/rng.rs"]
pub mod rng;
#[path = "../../src/ramlog.rs"]
pub mod ramlog;
#[path = "../../src/sha256.rs"]
pub mod sha256;
#[path = "../../src/slots.rs"]
pub mod slots;
#[path = "../../src/stage2.rs"]
pub mod stage2;
#[path = "../../src/sys.rs"]
pub mod sys;
#[path = "../../src/threads.rs"]
pub mod threads;
#[path = "../../src/udp.rs"]
pub mod udp;
#[path = "../../src/uring.rs"]
pub mod uring;
#[path = "../../src/vdev.rs"]
pub mod vdev;
#[path = "../../src/virtq.rs"]
pub mod virtq;
#[path = "../../src/vmem.rs"]
pub mod vmem;
#[path = "../../src/volume.rs"]
pub mod volume;

/// What the modules ask of the machine: the physical memory `chunks.rs`
/// wipes (`zero_phys`), and the memory of the process the core is serving,
/// which `sys.rs` and a VM's devices (`vdev.rs`) read and write once they
/// have checked an address. The unit tests' model (`../unit`), per thread:
/// a target can see every wipe and every access (`take_wipes`,
/// `take_touched`) and put bytes in the process's memory (`poke`).
#[path = "../../unit/src/machine.rs"]
pub mod machine;
pub use machine::zero_phys;

/// The machine under the drivers (`hw.rs`, `virtq.rs`, `blk.rs`, `net.rs`,
/// `rng.rs`, `nvme.rs`, `ena.rs`): the unit tests' model, with devices
/// written from their specifications that check every access the driver
/// makes and can be made to misbehave. `hw.rs`'s `Bus` reaches it here
/// because `build.rs` sets `cfg(model)`. It asks for `support`'s random
/// numbers and the base-archive window's size (`vfs`).
#[path = "../../unit/src"]
mod unit_src {
    pub mod device;
}
pub use unit_src::device;
#[path = "../../unit/src/support.rs"]
pub mod support;
#[allow(unused_imports, dead_code)]
#[path = "../../guest/vfs.rs"]
pub mod vfs;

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
    /// Up to `max - 1` bytes, the count read first.
    pub fn some(&mut self, max: usize) -> &'a [u8] {
        let n = self.below(max);
        self.bytes(n)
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
