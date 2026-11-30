//! The kernel binary. It has no `unsafe` and no `#[no_mangle]`: the loader
//! finds the entry point through the `ENTRY` static below, whose value
//! `tools/mkimage.py` reads out of the linked image.
#![no_std]
#![no_main]
#![forbid(unsafe_code)]

use core::panic::PanicInfo;

/// Called by the loader at EL1 with the MMU and caches on, FP enabled,
/// bss zeroed and `sp` at `__stack_top`.
extern "C" fn start(dtb: usize, periph: usize, board: usize) -> ! {
    unikernel::main(unikernel::BootArgs { dtb, periph, board })
}

#[used]
static ENTRY: extern "C" fn(usize, usize, usize) -> ! = start;

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    unikernel::panic(info)
}
