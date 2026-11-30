//! Verified virtio-blk driver, tested against QEMU's virtio-blk device.
//!
//! * `hw.rs`    TRUSTED: typed access to device memory and registers, with specs.
//! * `virtq.rs` verified split virtqueue (lock-free rings shared with the device).
//! * `blk.rs`   verified virtio-blk protocol: init sequence and request format.
//! * `test.rs`  unverified test harness (this binary's `main`).

#![allow(unused_imports)]

pub mod blk;
pub mod hw;
pub mod test;
pub mod virtq;

fn main() {
    test::run();
}
