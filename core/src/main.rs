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
pub mod sha256;
pub mod lms;
pub mod elf;
pub mod envelope;
pub mod hw;
pub mod ip;
pub mod mmu;
pub mod stage2;
pub mod vdev;
pub mod net;
pub mod nvme;
pub mod ena;
pub mod policy;
pub mod edge;
pub mod netown;
pub mod files;
pub mod volume;
pub mod pages;
pub mod heap;
pub mod slots;
pub mod tasks;
pub mod threads;
pub mod uring;
pub mod chunks;
pub mod netd_msg;
pub mod rng;
pub mod ramlog;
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

/// App memory (`sys.rs`) and a VM's RAM (`vdev.rs`): only the guest has
/// them, and this binary runs no process and no VM.
pub mod machine {
    use alloc::vec::Vec;

    pub fn raw_read(_addr: u64, _len: usize) -> Vec<u8> {
        unreachable!("app memory exists only in the guest")
    }

    pub fn raw_write(_addr: u64, _src: &[u8]) {
        unreachable!("app memory exists only in the guest")
    }

    pub fn raw_zero(_addr: u64, _len: usize) {
        unreachable!("app memory exists only in the guest")
    }
}

fn main() {
    test::run();
}
