//! The verified virtio-blk driver running as a bare-metal VM guest:
//!
//! * aarch64: QEMU `-M virt`, virtio-mmio, PL011 UART, semihosting exit
//! * x86_64:  QEMU `-M microvm`, virtio-mmio, COM1 UART, isa-debug-exit
//!
//! It runs the same device test as the host harness (`../src/scenario.rs`),
//! but here every register and ring access is a real load or store from the
//! guest CPU (`hw.rs`, `target_os = "none"`). The driver code is identical on
//! both architectures; `arch/` holds the only per-architecture glue (boot,
//! console, exit) and `hw.rs` the barriers and the machine's addresses.
//!
//! Unverified runtime glue: boot code, heap, console, exit, panic handler.

#![no_std]
#![no_main]
#![allow(unused_imports)]

extern crate alloc;

#[path = "../src/blk.rs"]
pub mod blk;
#[path = "../src/hw.rs"]
pub mod hw;
#[path = "../src/scenario.rs"]
pub mod scenario;
#[path = "../src/virtq.rs"]
pub mod virtq;

use core::alloc::{GlobalAlloc, Layout};
use core::fmt::Write;
use core::sync::atomic::{AtomicUsize, Ordering};

#[cfg_attr(target_arch = "aarch64", path = "arch/aarch64.rs")]
#[cfg_attr(target_arch = "x86_64", path = "arch/x86_64.rs")]
mod arch;

// ------------------------------------------------------------------ heap ----

/// Bump allocator over `arch::HEAP` that also reclaims the most
/// recent allocation when it is freed (enough for this test's patterns).
struct Bump {
    next: AtomicUsize,
}

const HEAP_START: usize = arch::HEAP.0;
const HEAP_END: usize = arch::HEAP.1;

unsafe impl GlobalAlloc for Bump {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        let mut cur = self.next.load(Ordering::Relaxed);
        if cur == 0 {
            cur = HEAP_START;
        }
        let start = (cur + l.align() - 1) & !(l.align() - 1);
        let end = start + l.size();
        if end > HEAP_END {
            return core::ptr::null_mut();
        }
        self.next.store(end, Ordering::Relaxed);
        start as *mut u8
    }

    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        if p as usize + l.size() == self.next.load(Ordering::Relaxed) {
            self.next.store(p as usize, Ordering::Relaxed);
        }
    }
}

#[global_allocator]
static HEAP: Bump = Bump { next: AtomicUsize::new(0) };

// ------------------------------------------------------------ console -----

struct Uart;

impl Write for Uart {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        s.bytes().for_each(arch::putc);
        Ok(())
    }
}

#[panic_handler]
fn panic(info: &core::panic::PanicInfo) -> ! {
    let _ = writeln!(Uart, "FAIL  guest panicked: {info}");
    arch::exit(1)
}

// ------------------------------------------------------------------ main ----

#[no_mangle]
extern "C" fn guest_main() -> ! {
    let _ = writeln!(Uart, "guest: verified virtio-blk driver, running inside the VM");
    let mut bus = unsafe { hw::Bus::guest() };
    let mut alloc = hw::DmaAlloc::guest_ram();
    scenario::run(&mut bus, &mut alloc, &mut |s: &str| {
        let _ = writeln!(Uart, "{s}");
    });
    let _ = writeln!(Uart, "guest: all tests passed");
    arch::exit(0)
}
