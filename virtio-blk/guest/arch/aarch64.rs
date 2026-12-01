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
    // PSCI CPU_ON enters here with the MMU off, x0 = the context id we passed (the core number).
    mov     x19, x0
    mov     x1, #(3 << 20)
    msr     cpacr_el1, x1
    isb
    ldr     x1, =SEC_STACKS
    add     x2, x19, #1
    lsl     x2, x2, #14          // (n + 1) * 16 KiB: the top of this core's stack
    add     sp, x1, x2
    mov     x0, x19
    bl      secondary_main
1:  wfe
    b       1b
"#
);

#[no_mangle]
extern "C" fn secondary_main(n: u64) -> ! {
    if (n as usize) < MAX_CORES {
        CORE_UP[n as usize].store(true, core::sync::atomic::Ordering::SeqCst);
    }
    loop {
        unsafe { core::arch::asm!("wfe") };
    }
}

extern "C" {
    fn _secondary();
}

/// PSCI CPU_ON (SMC64 function id 0xC4000003) over the hvc conduit QEMU's
/// `virt` machine uses for a guest booted without firmware at EL1.
/// Returns the PSCI status (0 = success).
pub fn cpu_on(n: u64) -> i64 {
    let r: i64;
    unsafe {
        core::arch::asm!(
            "hvc #0",
            inout("x0") 0xC400_0003u64 as i64 => r,
            in("x1") n,                       // target MPIDR (Aff0 = core number on virt)
            in("x2") _secondary as usize as u64,
            in("x3") n,                       // context id: handed back in x0
            options(nostack),
        );
    }
    r
}

/// Start cores `1..n` and wait (bounded) until each says it is running.
/// Returns how many are up, counting core 0.
pub fn start_secondaries(n: usize) -> usize {
    let n = n.min(MAX_CORES);
    let mut up = 1;
    for c in 1..n {
        if cpu_on(c as u64) != 0 {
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
