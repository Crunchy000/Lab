//! The app's "architecture": EL0 on aarch64, with the verified core's
//! syscalls in place of hardware. The app has no device access at all.

core::arch::global_asm!(
    r#"
    .section .text.boot, "ax"
    .global _start
_start:
    // The core sets sp_el0 and loads (and zeroes) every segment.
    bl      app_main
1:  b       1b
"#
);

/// The core's own syscalls: `svc #1`, number in x8, arguments in x0..x2,
/// result in x0. (`svc #0` is the Linux ABI.)
pub mod nr {
    pub const EXIT: u64 = 0;
    pub const WRITE: u64 = 1;
    pub const RECV: u64 = 2;
    pub const SEND: u64 = 3;
    pub const INFO: u64 = 4;
}

/// Returned for a pointer or length the core refused.
pub const EFAULT: u64 = u64::MAX;

#[inline(always)]
pub fn syscall(n: u64, a0: u64, a1: u64, a2: u64) -> u64 {
    let r: u64;
    unsafe {
        core::arch::asm!("svc #1", inlateout("x0") a0 => r, in("x1") a1, in("x2") a2, in("x8") n,
                         clobber_abi("C"));
    }
    r
}

/// App heap: inside the app region, above the image and the stack
/// (see link-app.ld and `core.rs`).
/// Who is running, for the panic message.
pub const WHO: &str = "app";
/// Where the app runs, for its status page.
pub const LEVEL: &str = "EL0";

pub const HEAP: (usize, usize) = (0x4900_0000, 0x4be0_0000);

pub fn putc(b: u8) {
    syscall(nr::WRITE, &b as *const u8 as u64, 1, 0);
}

pub fn exit(code: u64) -> ! {
    syscall(nr::EXIT, code, 0, 0);
    loop {}
}

/// The core sets CNTKCTL_EL1.EL0VCTEN, so EL0 can read the virtual counter.
pub fn now_us() -> u64 {
    let (cnt, frq): (u64, u64);
    unsafe {
        core::arch::asm!("isb; mrs {}, cntvct_el0", out(reg) cnt, options(nomem, nostack));
        core::arch::asm!("mrs {}, cntfrq_el0", out(reg) frq, options(nomem, nostack));
    }
    (cnt as u128 * 1_000_000 / frq as u128) as u64
}

pub fn timer_init() -> alloc::string::String {
    "generic timer, read at EL0".into()
}

/// For `/hang`: nothing to do here. No flag an EL0 program can set
/// changes how the core's own code runs (the processor gives EL1 its own
/// PSTATE at an exception).
pub fn before_hang() {}

/// An instruction for the core alone: read a system register of EL1. At
/// EL0 it is an undefined instruction (`/attack-privileged`, `server.rs`).
pub fn privileged() {
    unsafe { core::arch::asm!("mrs {}, sctlr_el1", out(reg) _, options(nomem, nostack)) };
}
