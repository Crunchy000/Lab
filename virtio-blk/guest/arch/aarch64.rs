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

// ------------------------------------------------------------------ SMP ----

/// Stacks for the secondary cores (core 0 uses `__stack_top`).
pub const MAX_CORES: usize = 8;
const SEC_STACK: usize = 16 * 1024;
#[no_mangle]
static mut SEC_STACKS: [[u8; SEC_STACK]; MAX_CORES] = [[0; SEC_STACK]; MAX_CORES];
/// Set by each secondary core when it reaches Rust, to tell core 0.
pub static CORE_UP: [core::sync::atomic::AtomicBool; MAX_CORES] = [const { core::sync::atomic::AtomicBool::new(false) }; MAX_CORES];

core::arch::global_asm!(
    r#"
    .section .text.boot, "ax"
    .global _secondary
_secondary:
    // PSCI CPU_ON enters here with the MMU off and x0 = the context id we
    // passed: 0, or the page table (TTBR0) to turn the MMU on with before
    // touching any memory, with the same MAIR/TCR/SCTLR settings as core 0.
    mov     x19, x0
    mrs     x20, mpidr_el1
    and     x20, x20, #0xff
    msr     tpidr_el1, x20       // this core's number, for per-core state
    mov     x1, #(3 << 20)
    msr     cpacr_el1, x1
    isb
    cbz     x19, 2f
    mov     x1, #0xff00          // attr0 Device-nGnRnE, attr1 Normal write-back
    msr     mair_el1, x1
    ldr     x1, =0x803520        // 4 GiB VA, 4K granule, inner-shareable WB walks, EPD1
    msr     tcr_el1, x1
    msr     ttbr0_el1, x19
    dsb     ish
    tlbi    vmalle1
    dsb     ish
    isb
    mrs     x1, sctlr_el1
    orr     x1, x1, #1           // M
    orr     x1, x1, #(1 << 2)    // C
    orr     x1, x1, #(1 << 12)   // I
    bic     x1, x1, #(1 << 19)   // WXN off (policy set per page)
    bic     x1, x1, #(1 << 1)    // A off
    msr     sctlr_el1, x1
    isb
2:  ldr     x1, =SEC_STACKS
    add     x2, x20, #1
    lsl     x2, x2, #14          // (n + 1) * 16 KiB: the top of this core's stack
    add     sp, x1, x2
    mov     x0, x20
    bl      secondary_main
1:  wfe
    b       1b
"#
);

/// Where a started secondary goes once core 0 releases it (0: park forever).
static SECONDARY_ENTRY: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

#[no_mangle]
extern "C" fn secondary_main(n: u64) -> ! {
    use core::sync::atomic::Ordering::SeqCst;
    if (n as usize) < MAX_CORES {
        CORE_UP[n as usize].store(true, SeqCst);
    }
    loop {
        let f = SECONDARY_ENTRY.load(SeqCst);
        if f != 0 && (n as usize) < MAX_CORES {
            let f: extern "C" fn(usize) -> ! = unsafe { core::mem::transmute(f) };
            f(n as usize)
        }
        core::hint::spin_loop();
    }
}

/// Send every parked secondary to `f(core number)`.
pub fn release_secondaries(f: extern "C" fn(usize) -> !) {
    SECONDARY_ENTRY.store(f as usize, core::sync::atomic::Ordering::SeqCst);
    unsafe { core::arch::asm!("dsb ish", "sev") };
}

/// This core's number (0 for the boot core).
pub fn core_id() -> usize {
    let t: u64;
    unsafe { core::arch::asm!("mrs {}, tpidr_el1", out(reg) t, options(nomem, nostack)) };
    t as usize
}

extern "C" {
    fn _secondary();
}

/// PSCI CPU_ON (SMC64 function id 0xC4000003) over the hvc conduit QEMU's
/// `virt` machine uses for a guest booted without firmware at EL1.
/// Returns the PSCI status (0 = success).
pub fn cpu_on(n: u64, ttbr: u64) -> i64 {
    let r: i64;
    unsafe {
        core::arch::asm!(
            "hvc #0",
            inout("x0") 0xC400_0003u64 as i64 => r,
            in("x1") n,                       // target MPIDR (Aff0 = core number on virt)
            in("x2") _secondary as usize as u64,
            in("x3") ttbr,                    // context id: handed back in x0
            options(nostack),
        );
    }
    r
}

/// Start cores `1..n` and wait (bounded) until each says it is running.
/// With `ttbr` non-zero each turns its MMU on with that table first.
/// Returns how many are up, counting core 0; they are always `0..up`.
pub fn start_secondaries(n: usize, ttbr: u64) -> usize {
    let n = n.min(MAX_CORES);
    unsafe { core::arch::asm!("msr tpidr_el1, xzr") }; // core 0
    let mut up = 1;
    for c in 1..n {
        if up != c || cpu_on(c as u64, ttbr) != 0 {
            continue;
        }
        let t0 = now_us();
        while !CORE_UP[c].load(core::sync::atomic::Ordering::SeqCst) && now_us() - t0 < 200_000 {
            core::hint::spin_loop();
        }
        if CORE_UP[c].load(core::sync::atomic::Ordering::SeqCst) {
            up += 1;
        }
    }
    up
}

/// Who is running, for the panic message.
pub const WHO: &str = "guest";

/// 0x4700_0000..0x4800_0000 is kept free for the app image that QEMU
/// stages there for the isolation core (`core.rs`).
pub const HEAP: (usize, usize) = (0x4200_0000, 0x4600_0000);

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
