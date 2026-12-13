//! aarch64 glue for QEMU `-M virt`: boot, PL011 UART, exit (semihosting
//! under QEMU's emulation, PSCI under KVM), clock, cache maintenance.

/// The PL011 the console is on: QEMU's at 0x0900_0000.
const UART: usize = 0x0900_0000;

/// Which machine this build is for, for the boot banner.
pub const MACHINE: &str = "QEMU -M virt";
/// The clock `rtc_init` reads, for the boot log.
pub const RTC: &str = "PL031 real-time clock";
/// Where a program runs, and how the other cores are started, for the log.
pub const USER: &str = "EL0";
/// What `uname` calls this architecture.
pub const UNAME: &str = "aarch64";
pub const CPU_ON: &str = "PSCI CPU_ON";

// ------------------------------------------------------------------ boot ----

core::arch::global_asm!(include_str!("../asm/boot.S"));

/// The core's two per-core timers: the tick is the EL1 virtual timer (PPI
/// 27), the nap the EL1 physical timer (PPI 30). TVAL is a signed 32-bit
/// count of ticks from now.
pub const TICK_IRQ: usize = 27;
pub const NAP_IRQ: usize = 30;
/// Software interrupt one core sends another to end its nap early.
pub const WAKE_SGI: usize = 0;

/// Sleep until an interrupt this core would take is pending (WFI). The
/// interrupt stays pending.
pub fn wait_for_interrupt() {
    unsafe { core::arch::asm!("dsb sy", "wfi") };
}

/// Whether an interrupt is pending at this core (ISR_EL1.I).
pub fn irq_pending() -> bool {
    let isr: u64;
    unsafe { core::arch::asm!("mrs {}, isr_el1", out(reg) isr, options(nomem, nostack)) };
    isr & (1 << 7) != 0
}

pub fn vtimer_start(tval: u64) {
    unsafe {
        core::arch::asm!("msr cntv_tval_el0, {}", "msr cntv_ctl_el0, {}", "isb", in(reg) tval, in(reg) 1u64);
    }
}
pub fn vtimer_stop() {
    unsafe {
        core::arch::asm!("msr cntv_ctl_el0, xzr", "isb");
    }
}
pub fn ptimer_start(tval: u64) {
    unsafe {
        core::arch::asm!("msr cntp_tval_el0, {}", "msr cntp_ctl_el0, {}", "isb", in(reg) tval, in(reg) 1u64);
    }
}
pub fn ptimer_stop() {
    unsafe {
        core::arch::asm!("msr cntp_ctl_el0, xzr", "isb");
    }
}

/// A PSCI call, over HVC: the hypervisor the core runs under (KVM, or
/// QEMU's emulation) answers.
fn psci(fid: u64, a1: u64, a2: u64, a3: u64) -> i64 {
    let r: i64;
    unsafe {
        core::arch::asm!("hvc #0", inout("x0") fid as i64 => r, in("x1") a1, in("x2") a2, in("x3") a3, options(nostack));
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
/// cores are numbered by Aff1, as a Cortex-A76's and Graviton's Neoverse
/// cores are: 0x8100_0n00), Aff1 = n; otherwise Aff0 = n (a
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
/// A byte has been written to the console (so there may be some to flush).
static CON_USED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
static CON_BASE: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(UART);

/// How long `putc` waits for room in the UART before it drops the byte, in
/// polls of its status register: a UART that never says it has room (none
/// there, or a wrong address) costs a slow console, not a hung machine.
const UART_POLLS: u32 = 1_000_000;

/// Take the console from the firmware's SPCR, when the core was booted
/// through UEFI; before any other output. Says what it chose, for the
/// boot log (None: the fixed PL011 at `UART`).
pub fn console_init() -> Option<alloc::string::String> {
    use core::sync::atomic::Ordering::Relaxed;
    let u = crate::hw::Acpi::from_blob(crate::hw::boot_blob())?.console()?;
    let (kind, what) = match (u.kind, u.wide) {
        (crate::hw::UartKind::Pl011, _) => (0, "PL011"),
        (crate::hw::UartKind::Ns16550, false) => (1, "16550 (byte registers)"),
        (crate::hw::UartKind::Ns16550, true) => (2, "16550 (32-bit registers)"),
    };
    // Let the old UART finish before output moves to the new one, if
    // anything was written to it. QEMU's PL011, where output starts, is
    // not on an AWS instance: each read of it there takes about 74 us, and
    // a flush that waits its full bound for a BUSY bit that reads as set
    // cost the first native boots 74 s before the core's first line.
    if CON_USED.load(Relaxed) {
        flush();
    }
    CON_BASE.store(u.base as usize, Relaxed);
    CON_KIND.store(kind, Relaxed);
    let baud = if u.baud == 0 { alloc::string::String::from("as the firmware left it") } else { alloc::format!("{} baud", u.baud) };
    Some(alloc::format!("{what} at {:#x}, {baud}, from the ACPI SPCR", u.base))
}

/// Wait (bounded) for room in the UART, then write `b`: how every byte
/// went out before the console was buffered (`con_buffer`).
fn putc_wait(b: u8) {
    let mut n = 0u32;
    while !uart_room() && n < UART_POLLS {
        n = n.wrapping_add(1);
    }
    uart_put(b);
}

/// The UART has room for a byte: PL011 FR.TXFF clear (flags at 0x18, bit
/// 5), 16550 LSR.THRE set (line status 5, bit 5; registers 1 or 4 bytes
/// apart).
fn uart_room() -> bool {
    use core::sync::atomic::Ordering::Relaxed;
    let base = CON_BASE.load(Relaxed);
    unsafe {
        match CON_KIND.load(Relaxed) {
            0 => crate::hw::mmio::r32(base.wrapping_add(0x18)) & (1 << 5) == 0,
            2 => crate::hw::mmio::r32(base.wrapping_add(5 * 4)) & (1 << 5) != 0,
            _ => crate::hw::mmio::r8(base.wrapping_add(5)) & (1 << 5) != 0,
        }
    }
}

fn uart_put(b: u8) {
    use core::sync::atomic::Ordering::Relaxed;
    let base = CON_BASE.load(Relaxed);
    unsafe {
        match CON_KIND.load(Relaxed) {
            0 | 2 => crate::hw::mmio::w32(base, b as u32),
            _ => crate::hw::mmio::w8(base, b),
        }
    }
}

// ------------------------------------------------- the console's buffer --
// An instance's UART is a 16550 at 115200 baud: about 87 us a byte, and a
// core that waited for each one held everything else back meanwhile. On a
// one-vCPU node the core printing lockstats' five lines (about 600 bytes)
// left the network card unread for 200 ms, longer than its ring holds
// under load. Once the core is up (`con_buffer`), every byte goes into
// this ring, which is emptied, a few bytes at a time and as far as the
// UART takes them without waiting, whenever a core looks for work or at
// the card (`con_drain`). Only a full ring waits for the UART, as every
// byte did before; `flush` and `exit` send it all.

const CON_RING: usize = 1 << 16;
struct ConRing(core::cell::UnsafeCell<[u8; CON_RING]>);
// Safety: only touched under `CON_LOCK` (or by the one core on its way
// out, `con_lock` giving up).
unsafe impl Sync for ConRing {}
static RING: ConRing = ConRing(core::cell::UnsafeCell::new([0; CON_RING]));
/// Bytes ever put in the ring, and ever sent from it (wrapping counts; the
/// slot of count `n` is `n % CON_RING`).
static CON_HEAD: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);
static CON_TAIL: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);
static CON_LOCK: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
static CON_BUFFERED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Buffer the console from now on (the core, once it is up).
pub fn con_buffer(on: bool) {
    CON_BUFFERED.store(on, core::sync::atomic::Ordering::Release);
}

fn con_try_lock() -> bool {
    use core::sync::atomic::Ordering::{Acquire, Relaxed};
    CON_LOCK.compare_exchange(false, true, Acquire, Relaxed).is_ok()
}

/// Take the ring's lock, waiting a bounded time: a core that stopped while
/// it held it (a fault on the way out) must not silence the others, so
/// after the bound this goes on without it (false: not taken).
fn con_lock() -> bool {
    let mut n = 0u32;
    while !con_try_lock() {
        if n >= UART_POLLS {
            return false;
        }
        n = n.wrapping_add(1);
        core::hint::spin_loop();
    }
    true
}

fn con_unlock(taken: bool) {
    if taken {
        CON_LOCK.store(false, core::sync::atomic::Ordering::Release);
    }
}

/// The most bytes one `con_drain` sends: each costs two UART register
/// accesses (traps, on an instance), and the caller is a core on its way
/// to look at the network card. Drained every millisecond or so, this is
/// still faster than 115200 baud.
const DRAIN_MAX: usize = 32;

/// Send what the ring holds while the UART takes it without waiting, at
/// most `DRAIN_MAX` bytes (with the lock); whether bytes remain.
fn drain_locked() -> bool {
    use core::sync::atomic::Ordering::Relaxed;
    let head = CON_HEAD.load(Relaxed);
    let mut tail = CON_TAIL.load(Relaxed);
    let stop = tail.wrapping_add(DRAIN_MAX);
    while tail != head && tail != stop && uart_room() {
        // Safety: under the lock; the index is reduced into the ring.
        let b = unsafe { (*RING.0.get())[tail % CON_RING] };
        uart_put(b);
        tail = tail.wrapping_add(1);
    }
    CON_TAIL.store(tail, Relaxed);
    tail != head
}

/// Send what the ring holds, as far as the UART takes it without waiting;
/// whether bytes remain (then the caller should look again soon). Never
/// waits: if another core has the ring, it is that core's to send.
pub fn con_drain() -> bool {
    use core::sync::atomic::Ordering::Relaxed;
    if CON_HEAD.load(Relaxed) == CON_TAIL.load(Relaxed) {
        return false;
    }
    if !con_try_lock() {
        return true;
    }
    let left = drain_locked();
    con_unlock(true);
    left
}

/// Send everything the ring holds, waiting for the UART.
fn con_send_all() {
    use core::sync::atomic::Ordering::Relaxed;
    let taken = con_lock();
    let head = CON_HEAD.load(Relaxed);
    let mut tail = CON_TAIL.load(Relaxed);
    while tail != head {
        // Safety: as in `drain_locked`.
        putc_wait(unsafe { (*RING.0.get())[tail % CON_RING] });
        tail = tail.wrapping_add(1);
    }
    CON_TAIL.store(tail, Relaxed);
    con_unlock(taken);
}

pub fn putc(b: u8) {
    use core::sync::atomic::Ordering::{Acquire, Relaxed};
    CON_USED.store(true, Relaxed);
    if !CON_BUFFERED.load(Acquire) {
        putc_wait(b);
        return;
    }
    // Into the ring only, not touching the UART: on an instance each of its
    // register accesses is a trap to the hypervisor, tens of microseconds,
    // and looking at its status after every byte made lockstats' 600 bytes
    // hold the core for 31 ms. The ring is sent from `con_drain`.
    let taken = con_lock();
    let head = CON_HEAD.load(Relaxed);
    let tail = CON_TAIL.load(Relaxed);
    if head.wrapping_sub(tail) >= CON_RING {
        // Full: the oldest byte goes out first, waiting for the UART.
        // Safety: as in `drain_locked`.
        putc_wait(unsafe { (*RING.0.get())[tail % CON_RING] });
        CON_TAIL.store(tail.wrapping_add(1), Relaxed);
    }
    // Safety: under the lock (or on the way out); reduced into the ring.
    unsafe { (*RING.0.get())[head % CON_RING] = b };
    CON_HEAD.store(head.wrapping_add(1), Relaxed);
    con_unlock(taken);
}

/// Wait (bounded) until the console's UART has sent every byte: PL011
/// FR.BUSY clear, 16550 LSR.TEMT set.
pub fn flush() {
    use core::sync::atomic::Ordering::Relaxed;
    con_send_all();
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
        // Wait until the last byte has left the UART.
        flush();
        psci(0x8400_0008, 0, 0, 0); // SYSTEM_OFF
    } else {
        con_send_all();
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
pub fn timer_hz() -> u64 {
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

/// The CPU's own random number generator, if it has one (FEAT_RNG:
/// ID_AA64ISAR0_EL1.RNDR, bits 63:60, is 1 or more; Graviton3 and later).
pub fn cpu_rng() -> Option<&'static str> {
    let isar0: u64;
    unsafe { core::arch::asm!("mrs {}, id_aa64isar0_el1", out(reg) isar0, options(nomem, nostack, preserves_flags)) };
    (isar0 >> 60 != 0).then_some("RNDR")
}

/// The CPU's SHA-256 instructions (FEAT_SHA256: ID_AA64ISAR0_EL1.SHA2,
/// bits 15:12, is 1 or more; every Cortex-A76 and Neoverse core).
pub fn cpu_sha256() -> bool {
    let isar0: u64;
    unsafe { core::arch::asm!("mrs {}, id_aa64isar0_el1", out(reg) isar0, options(nomem, nostack, preserves_flags)) };
    (isar0 >> 12) & 0xf != 0
}

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

/// SHA-256 of `data` with the CPU's instructions: `None` if it has none.
/// Trusted (the instructions, and the padding here); `store::sha_setup`
/// checks it against the verified `sha256.rs` at boot before it is used.
pub fn sha256(data: &[u8]) -> Option<[u8; 32]> {
    if !cpu_sha256() {
        return None;
    }
    let mut h: [u32; 8] = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];
    let full = data.len() - data.len() % 64;
    let (body, rest) = data.split_at(full);
    // The last block or two: the rest, 0x80, zeros, the length in bits.
    let mut tail = [0u8; 128];
    for (d, s) in tail.iter_mut().zip(rest) {
        *d = *s;
    }
    if let Some(b) = tail.get_mut(rest.len()) {
        *b = 0x80;
    }
    let n = if rest.len() < 56 { 64 } else { 128 };
    let bits = (data.len() as u64).wrapping_mul(8).to_be_bytes();
    for (d, s) in tail.iter_mut().skip(n - 8).zip(bits.iter()) {
        *d = *s;
    }
    // SAFETY: the CPU has the instructions (checked above); each call is
    // given whole 64-byte blocks.
    unsafe {
        sha256_blocks(&mut h, body);
        sha256_blocks(&mut h, tail.get(..n).unwrap_or(&[]));
    }
    let mut out = [0u8; 32];
    for (o, w) in out.chunks_exact_mut(4).zip(h.iter()) {
        o.copy_from_slice(&w.to_be_bytes());
    }
    Some(out)
}

/// Compress each whole 64-byte block of `blocks` into `h` (a trailing part
/// block is ignored).
#[target_feature(enable = "sha2")]
unsafe fn sha256_blocks(h: &mut [u32; 8], blocks: &[u8]) {
    use core::arch::aarch64::*;
    let mut abcd = vld1q_u32(h.as_ptr());
    let mut efgh = vld1q_u32(h.as_ptr().add(4));
    for blk in blocks.chunks_exact(64) {
        let (abcd0, efgh0) = (abcd, efgh);
        let p = blk.as_ptr();
        let mut m = [
            vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(p))),
            vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(p.add(16)))),
            vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(p.add(32)))),
            vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(p.add(48)))),
        ];
        for (i, k) in (0..16usize).zip(SHA256_K.chunks_exact(4)) {
            let w = m[i % 4];
            let wk = vaddq_u32(w, vld1q_u32(k.as_ptr()));
            let a = abcd;
            abcd = vsha256hq_u32(abcd, efgh, wk);
            efgh = vsha256h2q_u32(efgh, a, wk);
            if i < 12 {
                // The schedule's next four words, in place of these.
                m[i % 4] = vsha256su1q_u32(vsha256su0q_u32(w, m[(i + 1) % 4]), m[(i + 2) % 4], m[(i + 3) % 4]);
            }
        }
        abcd = vaddq_u32(abcd, abcd0);
        efgh = vaddq_u32(efgh, efgh0);
    }
    vst1q_u32(h.as_mut_ptr(), abcd);
    vst1q_u32(h.as_mut_ptr().add(4), efgh);
}

/// 64 random bits from RNDR (only once `cpu_rng` said there is one): `None`
/// if it had none this time (it sets Z then; the next try may have some).
pub fn cpu_random() -> Option<u64> {
    let (v, ok): (u64, u64);
    // RNDR is s3_3_c2_c4_0; NZCV is 0b0000 on success, 0b0100 on failure.
    unsafe { core::arch::asm!("mrs {v}, s3_3_c2_c4_0", "cset {ok}, ne", v = out(reg) v, ok = out(reg) ok, options(nomem, nostack)) };
    (ok != 0).then_some(v)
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

/// For `/hang` (`server.rs`): nothing.
pub fn before_hang() {}

/// An instruction for the core alone: read a system register of EL1. Here, at
/// EL1, it is allowed; at EL0 it is an undefined instruction (`/attack-privileged`, `server.rs`).
pub fn privileged() {
    unsafe { core::arch::asm!("mrs {}, sctlr_el1", out(reg) _, options(nomem, nostack)) };
}
