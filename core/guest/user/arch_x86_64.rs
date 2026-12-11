//! The app's "architecture": ring 3 on x86-64, with the verified core's
//! syscalls in place of hardware. The app has no device access at all.
//! (`arch.rs` is the same for aarch64.)

core::arch::global_asm!(
    r#"
    .section .text.boot, "ax"
    .global _start
_start:
    // The core sets rsp and loads (and zeroes) every segment.
    and     rsp, -16
    call    app_main
1:  jmp     1b
"#
);

/// The core's own syscalls: `syscall` with bit 63 of rax set and the
/// number in the rest of it, arguments in rdi, rsi and rdx, result in
/// rax. (Without that bit it is the Linux ABI.)
pub mod nr {
    pub const EXIT: u64 = 0;
    pub const WRITE: u64 = 1;
    pub const RECV: u64 = 2;
    pub const SEND: u64 = 3;
    pub const INFO: u64 = 4;
    /// The rate of the time stamp counter, in kHz (x86-64 only: the
    /// counter does not say its own rate, as Arm's generic timer does).
    pub const TSC_KHZ: u64 = 5;
}

/// Returned for a pointer or length the core refused.
pub const EFAULT: u64 = u64::MAX;

#[inline(always)]
pub fn syscall(n: u64, a0: u64, a1: u64, a2: u64) -> u64 {
    let r: u64;
    unsafe {
        // `syscall` itself overwrites rcx and r11; the core keeps every
        // other register.
        core::arch::asm!("syscall", inlateout("rax") n | 1 << 63 => r, in("rdi") a0, in("rsi") a1, in("rdx") a2,
                         lateout("rcx") _, lateout("r11") _, options(nostack));
    }
    r
}

/// Who is running, for the panic message.
pub const WHO: &str = "app";
/// Where the app runs, for its status page.
pub const LEVEL: &str = "ring 3";

/// App heap: inside the app region, above the image and the stack
/// (see link-app.ld and `core.rs`).
pub const HEAP: (usize, usize) = (0x4900_0000, 0x4be0_0000);

pub fn putc(b: u8) {
    syscall(nr::WRITE, &b as *const u8 as u64, 1, 0);
}

pub fn exit(code: u64) -> ! {
    syscall(nr::EXIT, code, 0, 0);
    loop {}
}

static TSC_KHZ: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// The core leaves the time stamp counter readable in ring 3, and says
/// what its rate is (asked once).
pub fn now_us() -> u64 {
    use core::sync::atomic::Ordering::Relaxed;
    let mut khz = TSC_KHZ.load(Relaxed);
    if khz == 0 {
        khz = match syscall(nr::TSC_KHZ, 0, 0, 0) {
            0 | EFAULT => 1_000_000,
            k => k,
        };
        TSC_KHZ.store(khz, Relaxed);
    }
    let (lo, hi): (u32, u32);
    unsafe { core::arch::asm!("lfence", "rdtsc", out("eax") lo, out("edx") hi, options(nomem, nostack)) };
    (((hi as u64) << 32 | lo as u64) as u128 * 1000 / khz as u128) as u64
}

pub fn timer_init() -> alloc::string::String {
    "time stamp counter, read in ring 3".into()
}

/// For `/hang`: set the direction flag, which ring 3 may. The core's own
/// copies and fills (`rep movs`, `rep stos`) would run backwards, over
/// its own memory, if an interrupt brought the flag in with it; the entry
/// code clears it (`trap_user`, asm/x86_user.S). Compiled code expects it
/// clear, so the app must not go on from here: it only spins.
pub fn before_hang() {
    unsafe { core::arch::asm!("std", options(nomem, nostack)) };
}

/// An instruction for the core alone: turn interrupts off. In ring 3 it
/// is a general protection fault (`/attack-privileged`, `server.rs`).
pub fn privileged() {
    unsafe { core::arch::asm!("cli", options(nomem, nostack)) };
}
