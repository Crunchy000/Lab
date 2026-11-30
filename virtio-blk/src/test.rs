//! Host test harness: runs the shared scenario (`scenario.rs`) against QEMU's
//! virtio-blk device over qtest, then checks the disk image from the host.
//! Unverified; nothing here is trusted by the proofs.

use crate::hw::*;
use crate::scenario::{pattern, DISK_SECTORS};
use std::time::Instant;

pub fn run() {
    let qemu = std::env::var("QEMU").unwrap_or_else(|_| "qemu-system-aarch64".into());
    let dir = std::env::temp_dir().join(format!("virtio-blk-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let disk = dir.join("disk.img");
    let initial: Vec<u8> = (0..DISK_SECTORS * 512).map(|o| pattern(0xA5, o)).collect();
    std::fs::write(&disk, &initial).unwrap();

    let mut bus = Bus::launch(&qemu, disk.to_str().unwrap(), dir.join("qtest.sock").to_str().unwrap());
    let mut alloc = DmaAlloc::guest_ram();
    let t0 = Instant::now();
    crate::scenario::run(&mut bus, &mut alloc, &mut |s: &str| println!("{s}"));
    println!("      ({:.1?})", t0.elapsed());
    bus.quit();

    let want: Vec<u8> = (0..DISK_SECTORS * 512).map(|o| pattern(0x3C, o)).collect();
    assert!(std::fs::read(&disk).unwrap() == want, "host disk image differs from what the driver wrote");
    println!("ok    host-side disk image matches");
    let _ = std::fs::remove_dir_all(&dir);
    println!("all QEMU tests passed");
}
