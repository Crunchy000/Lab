//! The verified virtio-blk driver running as a bare-metal VM guest: aarch64
//! (QEMU `-M virt`, virtio-pci, PL011 UART, semihosting or PSCI exit) or
//! x86-64 (QEMU `-M q35`, virtio-pci, COM1, `isa-debug-exit`).
//!
//! It runs the same device test as the host harness (`../src/scenario.rs`),
//! but here every register and ring access is a real load or store from the
//! guest CPU (`hw.rs`, `target_os = "none"`). `arch/aarch64.rs` or
//! `arch/x86_64.rs` holds the boot, console and exit glue.
//!
//! Unverified runtime glue: boot code, heap, console, exit, panic handler.

#![no_std]
#![no_main]
#![allow(unused_imports, unused_variables, dead_code)]

extern crate alloc;

#[path = "../src/blk.rs"]
pub mod blk;
#[path = "../src/hw.rs"]
pub mod hw;
#[path = "../src/scenario.rs"]
pub mod scenario;
#[path = "../src/virtq.rs"]
pub mod virtq;

#[cfg_attr(target_arch = "aarch64", path = "arch/aarch64.rs")]
#[cfg_attr(target_arch = "x86_64", path = "arch/x86_64.rs")]
mod arch;
#[macro_use]
mod rt;

// ------------------------------------------------------------------ main ----

#[no_mangle]
extern "C" fn guest_main() -> ! {
    println!("guest: verified virtio-blk driver, running inside the VM");
    let mut bus = unsafe { hw::Bus::guest() };
    let mut alloc = hw::DmaAlloc::guest_ram();
    scenario::run(&mut bus, &mut alloc, &mut |s: &str| {
        println!("{s}");
    });
    println!("guest: all tests passed");
    arch::exit(0)
}
