//! Verified virtio-blk driver, tested against QEMU's virtio-blk device.
//!
//! * `hw.rs`    TRUSTED: typed access to device memory and registers, with specs.
//! * `virtq.rs` verified split virtqueue (lock-free rings shared with the device).
//! * `blk.rs`   verified virtio-blk protocol: init sequence and request format.
//! * `scenario.rs` unverified device test, shared by the host and the VM guest.
//! * `test.rs`  host test harness over QEMU's qtest port (this binary's `main`).
//! * `guest/`   the same driver built as a bare-metal aarch64 VM guest.

#![allow(unused_imports)]

extern crate alloc;

pub mod blk;
pub mod bundle;
pub mod hw;
pub mod ip;
pub mod mmu;
pub mod net;
pub mod policy;
pub mod netown;
pub mod files;
pub mod pages;
pub mod heap;
pub mod slots;
pub mod tasks;
pub mod threads;
pub mod uring;
pub mod chunks;
pub mod netd_msg;
pub mod rng;
pub mod scenario;
pub mod sys;
pub mod udp;
pub mod test;
pub mod virtq;
pub mod vmem;
pub mod abi;

/// The chunk table's one trusted write (`chunks::Ram::zero`). The host test
/// binary never hands out memory chunks, so it refuses every wipe.
pub fn zero_phys(_pa: u64, _len: u64) -> bool {
    false
}

/// The bundle check's one trusted call (`bundle::sig_verify`). The host
/// test binary links no crypto and admits no bundles, so it refuses every
/// signature; the guest core calls the `ml-dsa` crate (`guest/core.rs`).
pub fn mldsa_verify(_pk: &[u8; bundle::KEY], _msg: &[u8], _sig: &[u8; bundle::SIG]) -> bool {
    false
}

fn main() {
    test::run();
}
