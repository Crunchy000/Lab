//! aarch64 glue for QEMU `-M virt` and, with the feature `pi5`, a bare
//! Raspberry Pi 5 (`pi5/README.md`): boot, PL011 UART, exit (semihosting
//! under QEMU's emulation, PSCI under KVM and on the Pi), clock, cache
//! maintenance, the Pi's watchdog.

// -------------------------------------------------------------- platform ----

/// What differs between the machines, as the assembly sees it: whether
/// this is the Pi 5 build, where the device gigabyte is in physical
/// memory (`mmu::DEV_PA`), and the level-1 entry for the last gigabyte
/// (`mmu::DEV2_BLOCK`); `tests/mmu_asm_proof.py` checks `BOOT_L1` against
/// both.
#[cfg(not(feature = "pi5"))]
macro_rules! plat_asm {
    () => {
        ".set PI5, 0\n.set DEV_PA, 0x0\n.set DEV2_BLOCK, 0x00600000c0000401\n"
    };
}
#[cfg(feature = "pi5")]
macro_rules! plat_asm {
    () => {
        ".set PI5, 1\n.set DEV_PA, 0x1040000000\n.set DEV2_BLOCK, 0x0060001000000401\n"
    };
}

/// The PL011 the console is on: QEMU's at 0x0900_0000; on a Pi 5 the debug
/// UART (UART10, the 3-pin connector between the HDMI ports), physical
/// 0x10_7d00_1000, which the device gigabyte puts at 0x3d00_1000.
#[cfg(not(feature = "pi5"))]
const UART: usize = 0x0900_0000;
#[cfg(feature = "pi5")]
const UART: usize = 0x3d00_1000;

/// Which machine this build is for, for the boot banner.
#[cfg(not(feature = "pi5"))]
pub const MACHINE: &str = "QEMU -M virt";
#[cfg(feature = "pi5")]
pub const MACHINE: &str = "Raspberry Pi 5 (BCM2712), bare metal";

// ------------------------------------------------------------------ boot ----

core::arch::global_asm!(concat!(plat_asm!(), include_str!("../asm/boot.S")));
core::arch::global_asm!(include_str!("../asm/el2.S"));
#[cfg(feature = "pi5")]
core::arch::global_asm!(include_str!("../asm/pi5.S"));

/// Whether this core runs at EL2 (with VHE, `asm/el2.S`) rather than EL1.
pub fn at_el2() -> bool {
    let el: u64;
    unsafe { core::arch::asm!("mrs {}, CurrentEL", out(reg) el, options(nomem, nostack)) };
    el >> 2 & 3 == 2
}

/// The core's two per-core timers. The nap is the EL1 physical timer (PPI
/// 30) at either level. The tick is the EL1 virtual timer (PPI 27) at EL1;
/// at EL2 that timer belongs to the guest a core is running (it goes with
/// the vCPU, `vm.rs`), so the tick is the EL2 physical timer (PPI 26)
/// there. At EL2 with VHE the `cntp_*_el0` names reach the EL2 physical
/// timer, and the EL1 ones are reached by their `_el02` names. TVAL is a
/// signed 32-bit count of ticks from now.
pub fn tick_irq() -> usize {
    if at_el2() { 26 } else { 27 }
}
pub fn vtimer_start(tval: u64) {
    unsafe {
        if at_el2() {
            core::arch::asm!("msr cntp_tval_el0, {}", "msr cntp_ctl_el0, {}", "isb", in(reg) tval, in(reg) 1u64); // CNTHP_TVAL_EL2, CNTHP_CTL_EL2
        } else {
            core::arch::asm!("msr cntv_tval_el0, {}", "msr cntv_ctl_el0, {}", "isb", in(reg) tval, in(reg) 1u64);
        }
    }
}
pub fn vtimer_stop() {
    unsafe {
        if at_el2() {
            core::arch::asm!("msr cntp_ctl_el0, xzr", "isb");
        } else {
            core::arch::asm!("msr cntv_ctl_el0, xzr", "isb");
        }
    }
}
pub fn ptimer_start(tval: u64) {
    unsafe {
        if at_el2() {
            core::arch::asm!("msr S3_5_C14_C2_0, {}", "msr S3_5_C14_C2_1, {}", "isb", in(reg) tval, in(reg) 1u64); // CNTP_TVAL_EL02, CNTP_CTL_EL02
        } else {
            core::arch::asm!("msr cntp_tval_el0, {}", "msr cntp_ctl_el0, {}", "isb", in(reg) tval, in(reg) 1u64);
        }
    }
}
pub fn ptimer_stop() {
    unsafe {
        if at_el2() {
            core::arch::asm!("msr S3_5_C14_C2_1, xzr", "isb");
        } else {
            core::arch::asm!("msr cntp_ctl_el0, xzr", "isb");
        }
    }
}

/// A PSCI call: over HVC at EL1 (QEMU and KVM provide PSCI as the
/// hypervisor), over SMC at EL2 (no hypervisor above; QEMU's emulation or
/// the firmware answers).
fn psci(fid: u64, a1: u64, a2: u64, a3: u64) -> i64 {
    let r: i64;
    unsafe {
        if at_el2() {
            core::arch::asm!("smc #0", inout("x0") fid as i64 => r, in("x1") a1, in("x2") a2, in("x3") a3, options(nostack));
        } else {
            core::arch::asm!("hvc #0", inout("x0") fid as i64 => r, in("x1") a1, in("x2") a2, in("x3") a3, options(nostack));
        }
    }
    r
}

// ------------------------------------------------------------------ SMP ----

pub const MAX_CORES: usize = 64;
const SEC_STACK: usize = 16 * 1024;
/// Stacks for the secondary cores (core 0 uses `__stack_top`), 16 KiB each.
///
/// Aligned to 16 bytes, as AArch64 code takes its stack pointer to be
/// (AAPCS64): compiled code picks stack slots with bit operations on SP that
/// are right only then. A plain array of bytes has no alignment, so where
/// it was linked decided whether every core but the first ran on a stack 8
/// bytes off, and for a while it did. Wiping an odd-numbered process's
/// memory at its restart then went to the wrong address, and the core
/// faulted (`guest/hostile.sh`, the `crash` case, on four cores). QEMU does
/// not check the alignment; hardware with `SCTLR_EL1.SA` set does.
#[repr(C, align(16))]
struct SecStacks([[u8; SEC_STACK]; MAX_CORES]);
#[no_mangle]
static mut SEC_STACKS: SecStacks = SecStacks([[0; SEC_STACK]; MAX_CORES]);
// `_secondary` (asm/secondary.S) puts core n's stack pointer (n + 1) << 14
// bytes after `SEC_STACKS`: aligned if the start and the size of a stack are.
const _: () = assert!(SEC_STACK == 1 << 14 && core::mem::align_of::<SecStacks>() == 16);
/// Set by each secondary core when it reaches Rust, to tell core 0.
pub static CORE_UP: [core::sync::atomic::AtomicBool; MAX_CORES] = [const { core::sync::atomic::AtomicBool::new(false) }; MAX_CORES];

core::arch::global_asm!(include_str!("../asm/secondary.S"));

core::arch::global_asm!(include_str!("../asm/mmu.S"));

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

/// This core's number (0 for the boot core): always below `MAX_CORES`
/// (`secondary_main` runs no Rust on a core numbered higher; the mask is
/// the identity on every core number in use, and tells the compiler so).
pub fn core_id() -> usize {
    let t: u64;
    unsafe { core::arch::asm!("mrs {}, tpidr_el1", out(reg) t, options(nomem, nostack)) };
    t as usize & (MAX_CORES - 1)
}
const _: () = assert!(MAX_CORES.is_power_of_two());

extern "C" {
    fn _secondary();
}

/// The MPIDRs core `n` may have: where this core's MPIDR.MT is set (the
/// cores are numbered by Aff1, as the Pi 5's Cortex-A76s and Graviton's
/// Neoverse cores are: 0x8100_0n00), Aff1 = n; otherwise Aff0 = n (a
/// hypervisor that numbers its vCPUs by Aff0 alone), or, from 16 on, Aff1 =
/// n / 16 and Aff0 = n % 16 (QEMU's GICv3 machines: clusters of 16).
/// `_start` and `_secondary` number a core from its MPIDR so that either
/// gives back `n`: Aff1 if MT, else Aff1 * 16 + Aff0.
fn mpidr_of(n: u64) -> [Option<u64>; 2] {
    let m: u64;
    unsafe { core::arch::asm!("mrs {}, mpidr_el1", out(reg) m, options(nomem, nostack)) };
    let n = n & 0xff;
    if m & (1 << 24) != 0 {
        [Some(n << 8), None]
    } else {
        [Some(n), (n >= 16).then_some((n >> 4) << 8 | (n & 0xf))]
    }
}

/// PSCI CPU_ON (SMC64 function id 0xC4000003): core `n` starts at
/// `_secondary` with the context id `ttbr` in x0. Returns the PSCI status
/// (0 = success) of the last MPIDR tried: one that names no core
/// (INVALID_PARAMETERS, -2) moves on to the next `mpidr_of` gives.
pub fn cpu_on(n: u64, ttbr: u64) -> i64 {
    let mut r = -2;
    for m in mpidr_of(n).into_iter().flatten() {
        r = psci(0xC400_0003, m, _secondary as *const () as usize as u64, ttbr);
        if r != -2 {
            break;
        }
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
        while !CORE_UP[c].load(core::sync::atomic::Ordering::SeqCst) && now_us().saturating_sub(t0) < 200_000 {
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

/// The console's UART: a PL011 at `UART` until `console_init` reads the
/// firmware's choice (the ACPI SPCR, on a machine booted through UEFI).
/// `CON_KIND`: 0 a PL011, 1 a 16550 with byte registers, 2 a 16550 with
/// 32-bit registers 4 bytes apart.
static CON_KIND: core::sync::atomic::AtomicU8 = core::sync::atomic::AtomicU8::new(0);
static CON_BASE: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(UART);

/// How long `putc` waits for room in the UART before it drops the byte, in
/// polls of its status register: a UART that never says it has room (none
/// there, or a wrong address) costs a slow console, not a hung machine.
const UART_POLLS: u32 = 1_000_000;

/// Take the console from the firmware's SPCR, when the core was booted
/// through UEFI; before any other output. Says what it chose, for the
/// boot log (None: the fixed PL011 at `UART`).
#[cfg(not(feature = "pi5"))]
pub fn console_init() -> Option<alloc::string::String> {
    use core::sync::atomic::Ordering::Relaxed;
    let u = crate::hw::Acpi::from_blob(crate::hw::boot_blob())?.console()?;
    let (kind, what) = match (u.kind, u.wide) {
        (crate::hw::UartKind::Pl011, _) => (0, "PL011"),
        (crate::hw::UartKind::Ns16550, false) => (1, "16550 (byte registers)"),
        (crate::hw::UartKind::Ns16550, true) => (2, "16550 (32-bit registers)"),
    };
    // Let the old UART finish before output moves to the new one.
    flush();
    CON_BASE.store(u.base as usize, Relaxed);
    CON_KIND.store(kind, Relaxed);
    let baud = if u.baud == 0 { alloc::string::String::from("as the firmware left it") } else { alloc::format!("{} baud", u.baud) };
    Some(alloc::format!("{what} at {:#x}, {baud}, from the ACPI SPCR", u.base))
}
#[cfg(feature = "pi5")]
pub fn console_init() -> Option<alloc::string::String> {
    None
}

pub fn putc(b: u8) {
    use core::sync::atomic::Ordering::Relaxed;
    #[cfg(feature = "pi5")]
    conlog::push(b);
    let base = CON_BASE.load(Relaxed);
    unsafe {
        match CON_KIND.load(Relaxed) {
            0 => {
                // PL011: data register at 0; flags at 0x18, bit 5 = TX FIFO full.
                let mut n = 0u32;
                while crate::hw::mmio::r32(base.wrapping_add(0x18)) & (1 << 5) != 0 && n < UART_POLLS {
                    n = n.wrapping_add(1);
                }
                crate::hw::mmio::w32(base, b as u32);
            }
            k => {
                // 16550: transmit holding register 0, line status 5 (bit
                // 5: room for a byte), registers 1 or 4 bytes apart.
                let lsr = base.wrapping_add(if k == 2 { 5 * 4 } else { 5 });
                let mut n = 0u32;
                loop {
                    let st = if k == 2 { crate::hw::mmio::r32(lsr) } else { crate::hw::mmio::r8(lsr) as u32 };
                    if st & (1 << 5) != 0 || n >= UART_POLLS {
                        break;
                    }
                    n = n.wrapping_add(1);
                }
                if k == 2 {
                    crate::hw::mmio::w32(base, b as u32);
                } else {
                    crate::hw::mmio::w8(base, b);
                }
            }
        }
    }
}

/// Wait (bounded) until the console's UART has sent every byte: PL011
/// FR.BUSY clear, 16550 LSR.TEMT set.
pub fn flush() {
    use core::sync::atomic::Ordering::Relaxed;
    let base = CON_BASE.load(Relaxed);
    let mut n = 0u32;
    unsafe {
        loop {
            let done = match CON_KIND.load(Relaxed) {
                0 => crate::hw::mmio::r32(base.wrapping_add(0x18)) & (1 << 3) == 0,
                2 => crate::hw::mmio::r32(base.wrapping_add(5 * 4)) & (1 << 6) != 0,
                _ => crate::hw::mmio::r8(base.wrapping_add(5)) & (1 << 6) != 0,
            };
            if done || n >= UART_POLLS {
                break;
            }
            n = n.wrapping_add(1);
        }
    }
}

/// On a Pi 5, everything `putc` prints, kept for `sd.rs` to write to the SD
/// card at exit (the newest `CAP` bytes): a run needs no serial cable.
#[cfg(feature = "pi5")]
pub mod conlog {
    use core::sync::atomic::{AtomicU64, AtomicU8, Ordering};

    pub const CAP: usize = 512 * 1024;
    static BUF: [AtomicU8; CAP] = [const { AtomicU8::new(0) }; CAP];
    /// Bytes ever pushed; byte `n` is at `BUF[n % CAP]`.
    static POS: AtomicU64 = AtomicU64::new(0);

    pub fn push(b: u8) {
        let n = POS.fetch_add(1, Ordering::Relaxed);
        if let Some(c) = BUF.get((n % CAP as u64) as usize) {
            c.store(b, Ordering::Relaxed);
        }
    }

    /// The bytes kept, and how many older ones were overwritten.
    pub fn len() -> (u64, u64) {
        let n = POS.load(Ordering::Acquire);
        let kept = n.min(CAP as u64);
        (kept, n - kept)
    }

    /// Copy kept bytes from `off` (0: the oldest kept), at most `avail`,
    /// into `out`; the rest of `out` stays as it is.
    pub fn read(off: u64, out: &mut [u8], avail: u64) {
        let n = POS.load(Ordering::Acquire);
        let kept = n.min(CAP as u64);
        let first = n - kept;
        for (i, o) in out.iter_mut().enumerate() {
            let k = off.saturating_add(i as u64);
            if i as u64 >= avail || k >= kept {
                break;
            }
            if let Some(c) = BUF.get((first.wrapping_add(k) % CAP as u64) as usize) {
                *o = c.load(Ordering::Relaxed);
            }
        }
    }
}

/// What `exit` calls on a Pi 5 once it has printed `=== exit <code>`
/// (`core.rs` sets it: the log into RAM, `ramlog_glue`), as a `fn(u64)`
/// address; 0 for none.
#[cfg(feature = "pi5")]
static EXIT_HOOK: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

#[cfg(feature = "pi5")]
pub fn set_exit_hook(f: fn(u64)) {
    EXIT_HOOK.store(f as usize, core::sync::atomic::Ordering::Release);
}

// -------------------------------------------------------------- watchdog ----

/// The Pi 5's watchdog: the power manager (`brcm,bcm2712-pm`, physical
/// 0x10_7d20_0000, so 0x3d20_0000 here), with the BCM2835 layout Linux's
/// `bcm2835_wdt` drives: PM_RSTC (+0x1c) arms a full reset when PM_WDOG
/// (+0x24) counts down to 0, in 1/65536 s, at most 0xf_ffff (16 s). Every
/// write carries the password 0x5a in the top byte.
#[cfg(feature = "pi5")]
mod wdog {
    const PM: usize = 0x3d20_0000;
    const RSTC: usize = PM + 0x1c;
    const WDOG: usize = PM + 0x24;
    const PASSWORD: u32 = 0x5a00_0000;
    const WRCFG_CLR: u32 = 0xffff_ffcf;
    const WRCFG_FULL_RESET: u32 = 0x20;
    /// The time a kick buys: 15 s (`SECS << 16` ticks).
    const TICKS: u32 = 15 << 16;
    const _: () = assert!(TICKS <= 0xf_ffff);

    pub fn kick() {
        unsafe {
            crate::hw::mmio::w32(WDOG, PASSWORD | TICKS);
            let r = crate::hw::mmio::r32(RSTC);
            crate::hw::mmio::w32(RSTC, PASSWORD | (r & WRCFG_CLR) | WRCFG_FULL_RESET);
        }
    }
}

/// Start the watchdog, or put off its reset by another 15 s: on a Pi 5, a
/// core that stops making progress (no core takes a timer tick for 15 s)
/// resets the board, which boots Linux again (`pi5/README.md`). The tick
/// (`tick_arm`, `core.rs`) kicks it. Elsewhere it does nothing: QEMU's
/// `timeout` and the test scripts see a hung guest.
pub fn wdog_kick() {
    #[cfg(feature = "pi5")]
    wdog::kick();
}

/// QEMU's firmware configuration device on `-M virt` (data at +0, the
/// big-endian 16-bit selector at +8).
const FW_CFG: usize = 0x0902_0000;
/// The fw_cfg file whose presence asks for the PSCI exit: `kvm/qemu` (the
/// QEMU wrapper for KVM) adds it with `-fw_cfg name=opt/lab/psci-exit,...`.
const PSCI_EXIT_FILE: &[u8] = b"opt/lab/psci-exit";

/// Does the host ask for the PSCI exit? Looks the file up in fw_cfg's
/// directory (selector 0x19: a big-endian count, then 64-byte entries:
/// size, selector, reserved, a 56-byte NUL-padded name). Byte reads only,
/// each one plain load (`hw::mmio`).
#[cfg(feature = "pi5")]
fn psci_exit_wanted() -> bool {
    true // a Pi has no semihosting and no fw_cfg: always PSCI
}
#[cfg(not(feature = "pi5"))]
fn psci_exit_wanted() -> bool {
    use crate::hw::mmio;
    // Not QEMU (AWS Graviton): no fw_cfg to ask, and no semihosting.
    if !crate::hw::on_qemu() {
        return true;
    }
    unsafe {
        mmio::w16(FW_CFG + 8, 0u16.to_be()); // signature
        let sig = [0u8; 4].map(|_| mmio::r8(FW_CFG));
        if &sig != b"QEMU" {
            return false;
        }
        mmio::w16(FW_CFG + 8, 0x19u16.to_be()); // file directory
        let n = u32::from_be_bytes([0u8; 4].map(|_| mmio::r8(FW_CFG)));
        for _ in 0..n.min(256) {
            let mut e = [0u8; 64];
            for b in e.iter_mut() {
                *b = mmio::r8(FW_CFG);
            }
            let name = &e[8..];
            if name.starts_with(PSCI_EXIT_FILE) && name.get(PSCI_EXIT_FILE.len()) == Some(&0) {
                return true;
            }
        }
    }
    false
}

/// Stop the machine with `code` as QEMU's exit status.
///
/// On a Pi 5: the `=== exit <code>` line below, the exit hook (the console
/// log, that line included, into RAM for Linux), then PSCI SYSTEM_RESET.
///
/// Under QEMU's emulation (TCG) with `-semihosting-config enable=on`: Arm
/// semihosting SYS_EXIT. Under KVM there is no semihosting (the `hlt` is an
/// undefined instruction in the guest), so the wrapper adds the fw_cfg file
/// `PSCI_EXIT_FILE`, and the guest prints `=== exit <code>` on the console,
/// then powers off with PSCI SYSTEM_OFF; the wrapper turns that line back
/// into the status.
pub fn exit(code: u64) -> ! {
    if psci_exit_wanted() {
        // No allocation (this may be the way out of an allocation failure),
        // and no panic site: the digits least significant first.
        let mut digits = [0u8; 20];
        let (mut n, mut len) = (code, 0usize);
        loop {
            if let Some(d) = digits.get_mut(len) {
                *d = b'0' + (n % 10) as u8;
            }
            len = len.wrapping_add(1);
            n /= 10;
            if n == 0 || len >= digits.len() {
                break;
            }
        }
        for &b in b"\n=== exit " {
            putc(b);
        }
        for &d in digits.iter().take(len).rev() {
            putc(d);
        }
        putc(b'\n');
        // On a Pi 5: the log into RAM for Linux (`ramlog_glue`), now that it
        // ends with the `=== exit` line `pi5/check.sh` looks for.
        #[cfg(feature = "pi5")]
        {
            let f = EXIT_HOOK.swap(0, core::sync::atomic::Ordering::AcqRel);
            if f != 0 {
                // SAFETY: only `set_exit_hook` stores here, a `fn(u64)`.
                let f: fn(u64) = unsafe { core::mem::transmute::<usize, fn(u64)>(f) };
                f(code);
            }
        }
        // Wait until the last byte has left the UART.
        flush();
        if cfg!(feature = "pi5") {
            // On a Pi the next boot is Linux again (a tryboot is for one
            // boot only): reset rather than wait for hands on the power.
            psci(0x8400_0009, 0, 0, 0); // SYSTEM_RESET
        }
        psci(0x8400_0008, 0, 0, 0); // SYSTEM_OFF
    } else {
        let block: [u64; 2] = [0x20026, code]; // ADP_Stopped_ApplicationExit
        unsafe {
            core::arch::asm!("hlt #0xf000", in("x0") 0x18u64, in("x1") &block as *const _ as u64);
        }
    }
    loop {
        core::hint::spin_loop();
    }
}

/// Clean `[va, va + len)` from the data cache to the point of unification,
/// where instruction fetches look: for code just written through the data
/// cache, before `ic ialluis`. Every page of it must be mapped. Under QEMU's
/// emulation this does nothing; on hardware whose CTR_EL0.IDC is 0 (a
/// write-back L1 data cache the instruction side does not snoop), skipping
/// it can run stale instructions.
pub fn clean_dcache(va: u64, len: u64) {
    let ctr: u64;
    unsafe { core::arch::asm!("mrs {}, ctr_el0", out(reg) ctr, options(nomem, nostack)) };
    if ctr & (1 << 28) != 0 {
        return; // IDC: data to instruction coherence needs no clean
    }
    let line = 4u64 << ((ctr >> 16) & 0xf); // DminLine: log2 of words
    let mut a = va & !(line - 1);
    let end = va.saturating_add(len);
    while a < end {
        unsafe { core::arch::asm!("dc cvau, {}", in(reg) a, options(nostack)) };
        a = a.saturating_add(line);
    }
    unsafe { core::arch::asm!("dsb ish", options(nostack)) };
}

/// What turns a count of the generic timer into microseconds without a
/// division: `floor(10^6 * 2^64 / CNTFRQ_EL0)`, so that microseconds are the
/// high 64 bits of `count * US_MULT`. 0 until first asked for, and for a
/// timer of 1 MHz or slower (the value would not fit): then every reading
/// divides instead.
static US_MULT: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// The generic timer's frequency. Set by firmware (QEMU: 62.5 MHz); never
/// 0, but say so.
fn timer_hz() -> u64 {
    let frq: u64;
    unsafe { core::arch::asm!("mrs {}, cntfrq_el0", out(reg) frq, options(nomem, nostack)) };
    frq.max(1)
}

/// `US_MULT`, worked out the first time (the frequency never changes, so
/// every core that gets here first stores the same value).
fn us_mult() -> u64 {
    let m = US_MULT.load(core::sync::atomic::Ordering::Relaxed);
    if m != 0 {
        return m;
    }
    let frq = timer_hz();
    if frq <= 1_000_000 {
        return 0;
    }
    // frq > 10^6, so the quotient is below 2^64.
    let m = ((1_000_000u128 << 64) / frq as u128) as u64;
    US_MULT.store(m, core::sync::atomic::Ordering::Relaxed);
    m
}

/// Microseconds for a count of the generic timer. The same count always
/// gives the same answer, and a later count never a smaller one (at most
/// one microsecond under the exact quotient, since `US_MULT` is rounded
/// down).
pub fn count_us(cnt: u64) -> u64 {
    match us_mult() {
        0 => (cnt as u128 * 1_000_000 / timer_hz() as u128) as u64,
        m => ((cnt as u128 * m as u128) >> 64) as u64,
    }
}

/// The generic timer's virtual counter, raw (finer than `now_us`).
pub fn ticks() -> u64 {
    let cnt: u64;
    unsafe { core::arch::asm!("isb; mrs {}, cntvct_el0", out(reg) cnt, options(nomem, nostack)) };
    cnt
}

/// Nanoseconds for a count of the generic timer (a measure, not a clock).
pub fn ticks_ns(cnt: u64) -> u64 {
    (cnt as u128 * 1_000_000_000 / timer_hz() as u128) as u64
}

/// Microseconds since boot, from the generic timer's virtual counter.
pub fn now_us() -> u64 {
    let cnt: u64;
    unsafe { core::arch::asm!("isb; mrs {}, cntvct_el0", out(reg) cnt, options(nomem, nostack)) };
    count_us(cnt)
}

/// Microseconds from the Unix epoch to boot, from QEMU's PL031 real-time
/// clock (`-M virt` has one at 0x0901_0000, set from the host's clock in
/// UTC unless `-rtc` says otherwise); 0 until `rtc_init`, and if there is
/// none.
static BOOT_EPOCH_US: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// Read the real-time clock once, at boot: its whole seconds, less the time
/// since boot. Returns the seconds read (0: no clock).
#[cfg(feature = "pi5")]
pub fn rtc_init() -> u64 {
    0 // the Pi 5's real-time clock is the PMIC's, behind the firmware: not read
}
#[cfg(not(feature = "pi5"))]
pub fn rtc_init() -> u64 {
    // PL031: RTCDR (offset 0) is seconds since the epoch; the peripheral ID
    // at 0xfe0 reads 0x31 for a PL031, so a missing device is not taken for
    // the clock.
    if !crate::hw::on_qemu() {
        return 0; // only QEMU's machine has its PL031 here
    }
    let base = 0x0901_0000usize;
    let id = unsafe { crate::hw::mmio::r32(base + 0xfe0) } & 0xff;
    if id != 0x31 {
        return 0;
    }
    let secs = unsafe { crate::hw::mmio::r32(base) } as u64;
    let at = secs.saturating_mul(1_000_000).saturating_sub(now_us());
    BOOT_EPOCH_US.store(at, core::sync::atomic::Ordering::Relaxed);
    secs
}

/// Microseconds since the Unix epoch (since boot if there is no real-time
/// clock).
pub fn wall_us() -> u64 {
    BOOT_EPOCH_US.load(core::sync::atomic::Ordering::Relaxed).saturating_add(now_us())
}

/// What a process's own clock (the vDSO, `vdso.rs`) needs to tell the time
/// exactly as `now_us` and `wall_us` do: `US_MULT` and the boot's
/// microseconds since the epoch. None for a timer of 1 MHz or slower,
/// which divides instead: every clock read is then a system call.
pub fn clock_params() -> Option<(u64, u64)> {
    match us_mult() {
        0 => None,
        m => Some((m, BOOT_EPOCH_US.load(core::sync::atomic::Ordering::Relaxed))),
    }
}

/// Tell the thread about to run when it is next due to make a system call
/// (microseconds since boot): TPIDRRO_EL0, which EL0 reads and cannot
/// write. The vDSO's clock makes the system call from then on (`vdso.rs`).
pub fn set_checkin(us: u64) {
    unsafe { core::arch::asm!("msr tpidrro_el0, {}", in(reg) us, options(nomem, nostack)) };
}

pub fn timer_init() -> alloc::string::String {
    let frq: u64;
    unsafe { core::arch::asm!("mrs {}, cntfrq_el0", out(reg) frq, options(nomem, nostack)) };
    alloc::format!("generic timer at {} MHz", frq / 1_000_000)
}
