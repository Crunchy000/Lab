//! aarch64 `-M virt` glue: boot, PL011 UART, semihosting exit.

// ------------------------------------------------------------------ boot ----

core::arch::global_asm!(
    r#"
    .section .text.boot, "ax"
    .global _start
_start:
    // QEMU starts every vCPU here; park all but CPU 0.
    mrs     x1, mpidr_el1
    and     x1, x1, #0xff
    cbnz    x1, 2f
    // Allow FP/SIMD at EL1 (compiled code may use it for copies).
    mov     x1, #(3 << 20)
    msr     cpacr_el1, x1
    isb
    ldr     x1, =__stack_top
    mov     sp, x1
    ldr     x1, =__bss_start
    ldr     x2, =__bss_end
1:  cmp     x1, x2
    b.hs    3f
    str     xzr, [x1], #8
    b       1b
3:  bl      guest_main
2:  wfe
    b       2b
"#
);

/// Who is running, for the panic message.
pub const WHO: &str = "guest";

/// 0x4700_0000..0x4800_0000 is kept free for the app image that QEMU
/// stages there for the isolation core (`core.rs`).
pub const HEAP: (usize, usize) = (0x4200_0000, 0x4700_0000);

pub fn putc(b: u8) {
    let dr = 0x0900_0000 as *mut u32; // PL011 data register
    let fr = 0x0900_0018 as *const u32; // flags: bit 5 = TX FIFO full
    unsafe {
        while core::ptr::read_volatile(fr) & (1 << 5) != 0 {}
        core::ptr::write_volatile(dr, b as u32);
    }
}

/// Arm semihosting SYS_EXIT (AArch64 form: x1 points at a two-word block).
pub fn exit(code: u64) -> ! {
    let block: [u64; 2] = [0x20026, code]; // ADP_Stopped_ApplicationExit
    unsafe {
        core::arch::asm!("hlt #0xf000", in("x0") 0x18u64, in("x1") &block as *const _ as u64);
    }
    loop {
        core::hint::spin_loop();
    }
}

/// Microseconds since boot, from the generic timer's virtual counter.
pub fn now_us() -> u64 {
    let (cnt, frq): (u64, u64);
    unsafe {
        core::arch::asm!("isb; mrs {}, cntvct_el0", out(reg) cnt, options(nomem, nostack));
        core::arch::asm!("mrs {}, cntfrq_el0", out(reg) frq, options(nomem, nostack));
    }
    (cnt as u128 * 1_000_000 / frq as u128) as u64
}

pub fn timer_init() -> alloc::string::String {
    let frq: u64;
    unsafe { core::arch::asm!("mrs {}, cntfrq_el0", out(reg) frq, options(nomem, nostack)) };
    alloc::format!("generic timer at {} MHz", frq / 1_000_000)
}
