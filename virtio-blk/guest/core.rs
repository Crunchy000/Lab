//! The isolation core (aarch64 `-M virt`): a small EL1 kernel that owns the
//! virtio-net device, the page tables and the interrupt controller, and runs
//! one or more programs (the picoserve app `app.rs`, or Linux-ABI programs
//! such as a tokio server) unprivileged at EL0, each in its own address space.
//!
//!   verified:   mmu.rs (page tables: a process reaches only its own region,
//!               and no process can reach another's or the core's),
//!               sys.rs (every app pointer and length checked),
//!               net.rs + virtq.rs (the device and its rings)
//!               cores.rs (which process may run on which core)
//!   unverified: this file (boot, exception vectors, syscall dispatch,
//!               restart, watchdog, the lock), phy.rs (frame copies)
//!
//! SMP: every started secondary core turns its MMU on and is given one
//! process of its own (verified `cores::claim_in`); it runs only that
//! process (checked with `may_run` before each entry to EL0), with that
//! process's tables, its own timer tick and watchdog. Processes left over
//! share core 0. All state the cores share (device, network stack, sockets,
//! filesystem, process records) is behind one lock, `BKL`, held only while a
//! core is in the core, never while a process runs at EL0.
//!
//! The app shares no memory with the core: frames are copied across the
//! RECV and SEND syscalls. When the app panics, touches memory outside its
//! region, executes something illegal, or stops making syscalls for 3 s
//! (watchdog on the virtual timer), the core reloads it from the pristine
//! image QEMU staged (0x4700_0000 for process 0, then one slot per extra
//! process) and starts it again. The device, its rings, the core and the
//! other processes carry on. `exit(0)` from a process (GET /quit) ends it;
//! when every process has exited the machine powers off with success.

#![no_std]
#![no_main]
#![allow(unused_imports, unused_variables, dead_code)]

extern crate alloc;

#[path = "../src/chunks.rs"]
pub mod chunks;
#[path = "../src/cores.rs"]
pub mod cores;
#[path = "../src/hw.rs"]
pub mod hw;
#[path = "../src/mmu.rs"]
pub mod mmu;
#[path = "../src/net.rs"]
pub mod net;
#[path = "../src/netd_msg.rs"]
pub mod netd_msg;
#[path = "../src/policy.rs"]
pub mod policy;
#[path = "../src/rng.rs"]
pub mod rng;
#[path = "../src/sys.rs"]
pub mod sys;
#[path = "../src/ip.rs"]
pub mod ip;
#[path = "../src/udp.rs"]
pub mod udp;
#[path = "../src/virtq.rs"]
pub mod virtq;

#[path = "arch/aarch64.rs"]
mod arch;
#[macro_use]
mod rt;
mod phy;
mod entropy;
mod netstack;
mod sock;
mod vfs;
mod linux;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicUsize, Ordering};

/// Where QEMU stages the app's ELF image (`-device loader,force-raw=on`).
const APP_IMAGE: usize = 0x4700_0000;
/// Process `k`'s image is at `APP_IMAGE + k * APP_IMAGE_STRIDE`.
const APP_IMAGE_STRIDE: usize = 0x0040_0000;
const APP_IMAGE_MAX: usize = APP_IMAGE_STRIDE;
/// Process `k`'s command line (NUL-terminated text) is at `CMDLINE + k * 0x1000`.
const CMDLINE: usize = 0x46ff_0000;
const MAX_PROCS: usize = mmu::MAX_PROCS as usize;
/// CPU time at EL0 without a syscall before a process counts as hung.
const WATCHDOG_US: u64 = 3_000_000;
/// Scheduler tick: also the preemption slice (10 ms).
const TICK_HZ: u64 = 100;

// ------------------------------------------------- EL0 entry and traps ---

/// The app's registers while it is not running.
#[repr(C, align(16))]
struct Ctx {
    x: [u64; 31],
    sp: u64,
    elr: u64,
    spsr: u64,
    fpcr: u64,
    fpsr: u64,
    q: [u128; 32],
}

/// `run_user` returns this instead of an ESR when an IRQ ended the run.
const IRQ: u64 = u64::MAX;

extern "C" {
    /// Enter the app with `ctx` and return when it traps: the ESR for a
    /// synchronous exception (syscall or fault), or `IRQ`.
    fn run_user(ctx: *mut Ctx) -> u64;
    static vectors: u8;
}

core::arch::global_asm!(
    r#"
    .section .text
    .global run_user
run_user:
    sub     sp, sp, #176
    stp     x19, x20, [sp, #0]
    stp     x21, x22, [sp, #16]
    stp     x23, x24, [sp, #32]
    stp     x25, x26, [sp, #48]
    stp     x27, x28, [sp, #64]
    stp     x29, x30, [sp, #80]
    stp     d8, d9, [sp, #96]
    stp     d10, d11, [sp, #112]
    stp     d12, d13, [sp, #128]
    stp     d14, d15, [sp, #144]
    str     x0, [sp, #160]
    ldr     x1, [x0, #248]
    msr     sp_el0, x1
    ldr     x1, [x0, #256]
    msr     elr_el1, x1
    ldr     x1, [x0, #264]
    msr     spsr_el1, x1
    ldr     x1, [x0, #272]
    msr     fpcr, x1
    ldr     x1, [x0, #280]
    msr     fpsr, x1
    add     x1, x0, #288
    ldp     q0, q1, [x1, #0]
    ldp     q2, q3, [x1, #32]
    ldp     q4, q5, [x1, #64]
    ldp     q6, q7, [x1, #96]
    ldp     q8, q9, [x1, #128]
    ldp     q10, q11, [x1, #160]
    ldp     q12, q13, [x1, #192]
    ldp     q14, q15, [x1, #224]
    ldp     q16, q17, [x1, #256]
    ldp     q18, q19, [x1, #288]
    ldp     q20, q21, [x1, #320]
    ldp     q22, q23, [x1, #352]
    ldp     q24, q25, [x1, #384]
    ldp     q26, q27, [x1, #416]
    ldp     q28, q29, [x1, #448]
    ldp     q30, q31, [x1, #480]
    ldp     x2, x3, [x0, #16]
    ldp     x4, x5, [x0, #32]
    ldp     x6, x7, [x0, #48]
    ldp     x8, x9, [x0, #64]
    ldp     x10, x11, [x0, #80]
    ldp     x12, x13, [x0, #96]
    ldp     x14, x15, [x0, #112]
    ldp     x16, x17, [x0, #128]
    ldp     x18, x19, [x0, #144]
    ldp     x20, x21, [x0, #160]
    ldp     x22, x23, [x0, #176]
    ldp     x24, x25, [x0, #192]
    ldp     x26, x27, [x0, #208]
    ldp     x28, x29, [x0, #224]
    ldr     x30, [x0, #240]
    ldp     x0, x1, [x0, #0]
    eret

    // Save the app's registers into the Ctx whose address run_user left at
    // [sp, #160] (SP_EL1 is still run_user's frame), then return from
    // run_user with x0 = ESR or IRQ.
    .macro SAVE_APP
    stp     x0, x1, [sp, #-16]!
    ldr     x0, [sp, #176]
    stp     x2, x3, [x0, #16]
    stp     x4, x5, [x0, #32]
    stp     x6, x7, [x0, #48]
    stp     x8, x9, [x0, #64]
    stp     x10, x11, [x0, #80]
    stp     x12, x13, [x0, #96]
    stp     x14, x15, [x0, #112]
    stp     x16, x17, [x0, #128]
    stp     x18, x19, [x0, #144]
    stp     x20, x21, [x0, #160]
    stp     x22, x23, [x0, #176]
    stp     x24, x25, [x0, #192]
    stp     x26, x27, [x0, #208]
    stp     x28, x29, [x0, #224]
    str     x30, [x0, #240]
    ldp     x2, x3, [sp], #16
    stp     x2, x3, [x0, #0]
    mrs     x1, sp_el0
    str     x1, [x0, #248]
    mrs     x1, elr_el1
    str     x1, [x0, #256]
    mrs     x1, spsr_el1
    str     x1, [x0, #264]
    mrs     x1, fpcr
    str     x1, [x0, #272]
    mrs     x1, fpsr
    str     x1, [x0, #280]
    add     x1, x0, #288
    stp     q0, q1, [x1, #0]
    stp     q2, q3, [x1, #32]
    stp     q4, q5, [x1, #64]
    stp     q6, q7, [x1, #96]
    stp     q8, q9, [x1, #128]
    stp     q10, q11, [x1, #160]
    stp     q12, q13, [x1, #192]
    stp     q14, q15, [x1, #224]
    stp     q16, q17, [x1, #256]
    stp     q18, q19, [x1, #288]
    stp     q20, q21, [x1, #320]
    stp     q22, q23, [x1, #352]
    stp     q24, q25, [x1, #384]
    stp     q26, q27, [x1, #416]
    stp     q28, q29, [x1, #448]
    stp     q30, q31, [x1, #480]
    .endm

trap_sync:
    SAVE_APP
    mrs     x0, esr_el1
    b       back_to_core
trap_irq:
    SAVE_APP
    mov     x0, #-1
back_to_core:
    ldp     d8, d9, [sp, #96]
    ldp     d10, d11, [sp, #112]
    ldp     d12, d13, [sp, #128]
    ldp     d14, d15, [sp, #144]
    ldp     x19, x20, [sp, #0]
    ldp     x21, x22, [sp, #16]
    ldp     x23, x24, [sp, #32]
    ldp     x25, x26, [sp, #48]
    ldp     x27, x28, [sp, #64]
    ldp     x29, x30, [sp, #80]
    add     sp, sp, #176
    ret

core_trap:
    mrs     x0, esr_el1
    mrs     x1, elr_el1
    mrs     x2, far_el1
    bl      core_fault

    // VBAR_EL1: 16 entries of 0x80 bytes.
    .balign 2048
    .global vectors
vectors:
    .balign 0x80
    b       core_trap   // current EL, SP_EL0: sync
    .balign 0x80
    b       core_trap   //   irq
    .balign 0x80
    b       core_trap   //   fiq
    .balign 0x80
    b       core_trap   //   serror
    .balign 0x80
    b       core_trap   // current EL, SP_ELx: sync (a bug in the core)
    .balign 0x80
    b       core_trap   //   irq (masked in the core)
    .balign 0x80
    b       core_trap
    .balign 0x80
    b       core_trap
    .balign 0x80
    b       trap_sync   // lower EL, AArch64: sync (syscall or app fault)
    .balign 0x80
    b       trap_irq    //   irq (watchdog tick)
    .balign 0x80
    b       core_trap
    .balign 0x80
    b       core_trap
    .balign 0x80
    b       core_trap   // lower EL, AArch32
    .balign 0x80
    b       core_trap
    .balign 0x80
    b       core_trap
    .balign 0x80
    b       core_trap
"#
);

#[no_mangle]
extern "C" fn core_fault(esr: u64, elr: u64, far: u64) -> ! {
    println!("FAIL  core fault: ESR {esr:#x} at {elr:#x}, address {far:#x}");
    arch::exit(1)
}

// --------------------------------------------------------- MMU (trusted) --

#[repr(C, align(4096))]
struct Table([u64; 512]);

/// One set of tables per process: level 1, level 2, and the 32 level-3
/// tables of its app window (one per 2 MiB, contiguous).
static mut L1: [Table; MAX_PROCS] = [const { Table([0; 512]) }; MAX_PROCS];
static mut L2: [Table; MAX_PROCS] = [const { Table([0; 512]) }; MAX_PROCS];
static mut L3: [[Table; mmu::L3_TABLES as usize]; MAX_PROCS] =
    [const { [const { Table([0; 512]) }; mmu::L3_TABLES as usize] }; MAX_PROCS];
/// Each process's page map (verified: it keeps the level-3 descriptors in
/// step with the page permissions). Touched only by the core that process
/// runs on, or by core 0 before the other cores are released.
static mut PMS: [Option<mmu::PageMap>; MAX_PROCS] = [const { None }; MAX_PROCS];
/// The address space each core has installed (`usize::MAX`: none yet).
static ACTIVE: [AtomicUsize; arch::MAX_CORES] = [const { AtomicUsize::new(usize::MAX) }; arch::MAX_CORES];

fn l1_addr(k: usize) -> u64 {
    unsafe { core::ptr::addr_of!(L1[k]) as u64 }
}

fn l3_addr(k: usize) -> u64 {
    unsafe { core::ptr::addr_of!(L3[k]) as u64 }
}

/// Process `k`'s page map.
fn pm_of(k: usize) -> &'static mut mmu::PageMap {
    unsafe { (*core::ptr::addr_of_mut!(PMS[k])).as_mut().unwrap() }
}

/// The page map of the process whose address space this core has installed:
/// what every syscall's pointer is checked against.
pub fn cur_pm() -> &'static mmu::PageMap {
    pm_of(ACTIVE[arch::core_id()].load(Ordering::Relaxed))
}

/// May the current process itself read (or write) all of `[addr, addr + len)`?
pub fn user_can(addr: u64, len: u64, write: bool) -> bool {
    cur_pm().range_ok(addr, len, write)
}

/// Copy process `k`'s level-3 descriptors for pages `[lo, hi)` from its page
/// map into the installed tables, then drop stale translations on every core.
/// Trusted: these are the tables the walk reads.
fn install(k: usize, lo: u64, hi: u64) {
    let pm = pm_of(k);
    unsafe {
        let t = core::ptr::addr_of_mut!(L3[k]) as *mut u64;
        for i in lo..hi {
            core::ptr::write_volatile(t.add(i as usize), pm.l3[i as usize]);
        }
        core::arch::asm!("dsb ishst");
        if hi - lo > 64 {
            core::arch::asm!("tlbi vmalle1is");
        } else {
            for i in lo..hi {
                let va = mmu::APP_START + i * 4096;
                core::arch::asm!("tlbi vaae1is, {}", in(reg) va >> 12);
            }
        }
        core::arch::asm!("dsb ish", "isb");
    }
}

/// Give the current process's pages `[addr, addr + len)` permission `perm`
/// (`P_NONE` unmaps them). Page-aligned and inside the window.
pub fn set_pages(addr: u64, len: u64, perm: u8) {
    assert!(addr % 4096 == 0 && len % 4096 == 0 && addr >= mmu::APP_START && len <= mmu::APP_END - addr && perm <= mmu::P_RX);
    let k = ACTIVE[arch::core_id()].load(Ordering::Relaxed);
    let (lo, hi) = ((addr - mmu::APP_START) / 4096, (addr + len - mmu::APP_START) / 4096);
    pm_of(k).set(lo, hi, perm);
    install(k, lo, hi);
}

/// The current process's permission for the page holding `addr` (in the window).
pub fn page_perm(addr: u64) -> u8 {
    cur_pm().get((addr - mmu::APP_START) / 4096)
}

/// Build process `k`'s tables with the verified `mmu::build` (its window
/// points at its own level-3 tables) and an empty page map: nothing of the
/// window is mapped until the loader says so.
fn build_tables(k: usize) {
    let l2_addr = unsafe { core::ptr::addr_of!(L2[k]) as u64 };
    let (l1, l2) = mmu::build(l2_addr, l3_addr(k));
    unsafe {
        let t1 = core::ptr::addr_of_mut!(L1[k]);
        let t2 = core::ptr::addr_of_mut!(L2[k]);
        (&mut (*t1).0)[..4].copy_from_slice(&l1);
        (&mut (*t2).0).copy_from_slice(&l2);
        *core::ptr::addr_of_mut!(PMS[k]) = Some(mmu::PageMap::new(mmu::proc_base(k as u64)));
    }
    install(k, 0, mmu::PAGES);
}

/// Before process `k`'s memory is wiped and its image loaded: map its whole
/// window read-write (the wipe and the loader reach it through the window).
fn open_window(k: usize) {
    pm_of(k).set(0, mmu::PAGES, mmu::P_RW);
    install(k, 0, mmu::PAGES);
}

/// Install the verified tables and turn the MMU on with process 0's tables.
/// Trusted: the hardware walk is what `mmu::walk` models, and these are the
/// tables TTBR0 points at.
fn mmu_on(nproc: usize) {
    for k in 0..nproc {
        build_tables(k);
    }
    unsafe {
        let mair: u64 = 0xff << 8; // attr0 Device-nGnRnE, attr1 Normal write-back
        let tcr: u64 = 32 | (1 << 8) | (1 << 10) | (3 << 12) | (1 << 23); // 4 GiB VA, 4K, EPD1
        core::arch::asm!(
            "msr mair_el1, {mair}",
            "msr tcr_el1, {tcr}",
            "msr ttbr0_el1, {ttbr}",
            "dsb ish",
            "tlbi vmalle1",
            "dsb ish",
            "isb",
            "mrs {t}, sctlr_el1",
            "orr {t}, {t}, #1",          // M
            "orr {t}, {t}, #(1 << 2)",   // C
            "orr {t}, {t}, #(1 << 12)",  // I
            "bic {t}, {t}, #(1 << 19)",  // WXN off (policy set per page)
            "bic {t}, {t}, #(1 << 1)",   // A off
            "msr sctlr_el1, {t}",
            "isb",
            mair = in(reg) mair, tcr = in(reg) tcr, ttbr = in(reg) l1_addr(0), t = out(reg) _,
        );
    }
    ACTIVE[0].store(0, Ordering::Relaxed);
}

/// The chunk table's one trusted write (`chunks::Ram::zero`): wipe physical
/// `[pa, pa + len)`, which must lie inside one process's region. The core's
/// own map does not reach process memory, so the write goes through the app
/// window with that process's tables, whose window maps exactly its region.
pub fn zero_phys(pa: u64, len: u64) {
    assert!(pa >= mmu::APP_PHYS0, "wipe below process memory");
    let j = ((pa - mmu::APP_PHYS0) / mmu::APP_SIZE) as usize;
    let pb = mmu::APP_PHYS0 + j as u64 * mmu::APP_SIZE;
    assert!(j < MAX_PROCS && pa + len <= pb + mmu::APP_SIZE, "wipe outside one process's region");
    let prev = ACTIVE[arch::core_id()].load(Ordering::Relaxed);
    activate(j);
    unsafe { core::ptr::write_bytes((mmu::APP_PHYS0 + (pa - pb)) as *mut u8, 0, len as usize) };
    if prev != usize::MAX {
        activate(prev);
    }
}

/// Process `k`'s memory region, as chunk numbers.
fn region_chunks(k: usize) -> core::ops::Range<usize> {
    let first = (mmu::APP_PHYS0 + k as u64 * mmu::APP_SIZE) / chunks::CHUNK_BYTES;
    first as usize..(first + mmu::APP_SIZE / chunks::CHUNK_BYTES) as usize
}

/// Give process `k` its region's chunks through the verified table, which
/// wipes each one that is not known clean before handing it over.
fn claim_region(t: &mut chunks::ChunkTable, k: usize) {
    for c in region_chunks(k) {
        assert!(t.claim(c, k as u8), "memory chunk {c} for process {k} is owned by someone else");
    }
}

/// Switch this core to process `k`'s address space. From here, every user
/// address this core touches (`sys::read_user` and friends) is `k`'s. Each
/// core has its own TTBR0 and TLB, so the flush is local.
fn activate(k: usize) {
    let me = &ACTIVE[arch::core_id()];
    if me.load(Ordering::Relaxed) == k {
        return;
    }
    unsafe {
        core::arch::asm!(
            "msr ttbr0_el1, {ttbr}",
            "isb",
            "tlbi vmalle1",
            "dsb ish",
            "isb",
            ttbr = in(reg) l1_addr(k),
        );
    }
    me.store(k, Ordering::Relaxed);
}

// ------------------------------------------------------ watchdog (GICv2) --

const GICD: usize = 0x0800_0000;
const GICC: usize = 0x0801_0000;
const VTIMER_IRQ: usize = 27;
/// EL1 physical timer: the short nap of an idle core.
const NAP_IRQ: usize = 30;
/// Software interrupt one core sends another to end its nap early.
const WAKE_SGI: usize = 0;
/// How long an idle core sleeps at most before it looks again.
const NAP_US: u64 = 500;

fn w32(a: usize, v: u32) {
    unsafe { core::ptr::write_volatile(a as *mut u32, v) }
}
fn r32(a: usize) -> u32 {
    unsafe { core::ptr::read_volatile(a as *const u32) }
}

fn tick_arm() {
    let frq: u64;
    unsafe {
        core::arch::asm!("mrs {}, cntfrq_el0", out(reg) frq);
        core::arch::asm!("msr cntv_tval_el0, {}", "msr cntv_ctl_el0, {}", "isb",
                         in(reg) frq / TICK_HZ, in(reg) 1u64);
    }
}

fn watchdog_init() {
    w32(GICD, 1); // distributor on
    gic_cpu_init();
}

/// This core's side of the GIC: PPI enables and priorities are banked per
/// core, as are the CPU interface and the virtual timer.
fn gic_cpu_init() {
    // Enable the tick (PPI 27), the nap timer (PPI 30) and the wake SGI.
    w32(GICD + 0x100, (1 << VTIMER_IRQ) | (1 << NAP_IRQ) | (1 << WAKE_SGI));
    for irq in [VTIMER_IRQ, NAP_IRQ, WAKE_SGI] {
        unsafe { core::ptr::write_volatile((GICD + 0x400 + irq) as *mut u8, 0x80) };
    }
    w32(GICC + 0x4, 0xff); // priority mask: let everything through
    w32(GICC, 1); // CPU interface on
    tick_arm();
}

fn irq_ack() {
    let iar = r32(GICC + 0xc);
    match (iar & 0x3ff) as usize {
        VTIMER_IRQ => tick_arm(),
        NAP_IRQ => unsafe { core::arch::asm!("msr cntp_ctl_el0, xzr", "isb") },
        _ => {}
    }
    w32(GICC + 0x10, iar);
}

/// Cores asleep in `nap`, to be woken when another core makes progress.
static NAPPING: [core::sync::atomic::AtomicBool; arch::MAX_CORES] =
    [const { core::sync::atomic::AtomicBool::new(false) }; arch::MAX_CORES];

/// Sleep (WFI, lock not held) until another core wakes us, or `NAP_US`
/// passes. The interrupt that ends the nap stays pending and is taken and
/// acknowledged on the next entry to EL0, like any tick.
fn nap(c: usize) {
    let frq: u64;
    unsafe {
        core::arch::asm!("mrs {}, cntfrq_el0", out(reg) frq);
        core::arch::asm!("msr cntp_tval_el0, {}", "msr cntp_ctl_el0, {}", "isb",
                         in(reg) frq * NAP_US / 1_000_000, in(reg) 1u64);
    }
    NAPPING[c].store(true, Ordering::SeqCst);
    unsafe { core::arch::asm!("dsb sy", "wfi") };
    NAPPING[c].store(false, Ordering::SeqCst);
}

/// Something changed in the shared state: wake every napping core but `c`.
fn wake_others(c: usize) {
    let mut targets = 0u32;
    for (i, n) in NAPPING.iter().enumerate() {
        if i != c && n.load(Ordering::SeqCst) {
            targets |= 1 << i;
        }
    }
    if targets != 0 {
        w32(GICD + 0xf00, (targets << 16) | WAKE_SGI as u32);
    }
}

// ------------------------------------------------------------ app image --

struct Seg {
    vaddr: u64,
    memsz: u64,
    off: usize,
    filesz: usize,
    /// ELF p_flags: X = 1, W = 2, R = 4.
    flags: u32,
}

/// Parse the staged ELF image (unverified, but each segment goes through
/// the verified `sys::load_segment`, which refuses anything outside the
/// app region).
struct Elf {
    entry: u64,
    /// Address of the program headers in memory (first PT_LOAD maps offset 0).
    phdr: u64,
    phent: u64,
    phnum: u64,
    image_end: u64,
}

fn image_base(k: usize) -> usize {
    APP_IMAGE + k * APP_IMAGE_STRIDE
}

/// Is there an ELF image staged for process `k`?
fn has_image(k: usize) -> bool {
    let img = unsafe { core::slice::from_raw_parts(image_base(k) as *const u8, 5) };
    &img[..4] == b"\x7fELF" && img[4] == 2
}

fn app_image(k: usize) -> (&'static [u8], Elf, Vec<Seg>) {
    let img = unsafe { core::slice::from_raw_parts(image_base(k) as *const u8, APP_IMAGE_MAX) };
    let u16_at = |o: usize| u16::from_le_bytes([img[o], img[o + 1]]) as usize;
    let u64_at = |o: usize| u64::from_le_bytes(img[o..o + 8].try_into().unwrap());
    assert!(&img[..4] == b"\x7fELF" && img[4] == 2, "no 64-bit ELF image staged for process {k}");
    let entry = u64_at(0x18);
    let (phoff, phsz, phnum) = (u64_at(0x20) as usize, u16_at(0x36), u16_at(0x38));
    let mut segs = Vec::new();
    let mut phdr = 0;
    let mut image_end = 0;
    for i in 0..phnum {
        let p = phoff + i * phsz;
        if u32::from_le_bytes(img[p..p + 4].try_into().unwrap()) != 1 {
            continue; // not PT_LOAD
        }
        let (off, vaddr, filesz, memsz) = (u64_at(p + 8), u64_at(p + 16), u64_at(p + 32), u64_at(p + 40));
        let flags = u32::from_le_bytes(img[p + 4..p + 8].try_into().unwrap());
        assert!(off.checked_add(filesz).is_some_and(|e| e <= APP_IMAGE_MAX as u64), "segment outside the image");
        if off == 0 && phdr == 0 {
            phdr = vaddr + phoff as u64;
        }
        image_end = image_end.max(vaddr.saturating_add(memsz));
        segs.push(Seg { vaddr, memsz, off: off as usize, filesz: filesz as usize, flags });
    }
    (img, Elf { entry, phdr, phent: phsz as u64, phnum: phnum as u64, image_end }, segs)
}

/// Process `k`'s argv and, if given, the TCP ports it may bind
/// (`net=8080,8081` as the first word). Staged text, NUL-terminated.
fn cmdline(k: usize) -> (Vec<String>, Option<Vec<u16>>) {
    let raw = unsafe { core::slice::from_raw_parts((CMDLINE + k * 0x1000) as *const u8, 512) };
    let end = raw.iter().position(|&c| c == 0).unwrap_or(0);
    let text = core::str::from_utf8(&raw[..end]).unwrap_or("");
    let mut words: Vec<String> = text.split_whitespace().map(String::from).collect();
    let mut ports = None;
    if words.first().is_some_and(|w| w.starts_with("net=")) {
        let w = words.remove(0);
        ports = Some(w[4..].split(',').filter_map(|p| p.parse().ok()).collect());
    }
    if words.is_empty() {
        words.push(String::from("app"));
    }
    (words, ports)
}

/// Load process `k` (its address space must be the active one) and give it a
/// fresh run: image, stack, brk and mmap state, empty overlay, no sockets.
fn load_app(k: usize) -> (Ctx, linux::Proc) {
    let (img, elf, segs) = app_image(k);
    // The window is open read-write here (`open_window`): place the segments.
    for s in &segs {
        let ok = sys::load_segment(crate::cur_pm(), s.vaddr, s.memsz, &img[s.off..s.off + s.filesz]);
        assert!(ok, "app segment at {:#x} is outside the app region", s.vaddr);
    }
    // Then give every page its final permission: each segment's pages as its
    // flags say (a page two segments share gets the union, which must not be
    // writable and executable), the stack read-write, everything else unmapped.
    let mut want = alloc::vec![mmu::P_NONE; mmu::PAGES as usize];
    for s in &segs {
        let p = match (s.flags & 2 != 0, s.flags & 1 != 0) {
            (true, true) => panic!("process {k}: segment at {:#x} is writable and executable (W^X)", s.vaddr),
            (true, false) => mmu::P_RW,
            (false, true) => mmu::P_RX,
            (false, false) => mmu::P_R,
        };
        let lo = (s.vaddr - mmu::APP_START) / 4096;
        let hi = (s.vaddr + s.memsz - mmu::APP_START + 4095) / 4096;
        for i in lo..hi {
            let w = &mut want[i as usize];
            *w = match (*w, p) {
                (mmu::P_NONE, p) => p,
                (a, b) if a == b => a,
                (mmu::P_R, b) | (b, mmu::P_R) => b,
                _ => panic!("process {k}: page {:#x} would be writable and executable (W^X)", mmu::APP_START + i * 4096),
            };
        }
    }
    let pm = pm_of(k);
    let mut i = 0u64;
    while i < mmu::PAGES {
        let p = want[i as usize];
        let mut j = i + 1;
        while j < mmu::PAGES && want[j as usize] == p {
            j += 1;
        }
        pm.set(i, j, p);
        i = j;
    }
    let (slo, shi) = ((linux::STACK_BOTTOM - mmu::APP_START) / 4096, (linux::STACK_TOP - mmu::APP_START) / 4096);
    pm.set(slo, shi, mmu::P_RW);
    install(k, 0, mmu::PAGES);
    // Inner-shareable: no core may run stale instructions from this region.
    unsafe { core::arch::asm!("dsb ish", "ic ialluis", "dsb ish", "isb") };
    let (args, ports) = cmdline(k);
    let mut proc = linux::Proc::new(elf.image_end, arch::now_us() ^ (k as u64) << 40, args, ports, k as u8);
    let sp = proc.initial_stack(elf.phdr, elf.phent, elf.phnum, elf.entry);
    (Ctx { x: [0; 31], sp, elr: elf.entry, spsr: 0, fpcr: 0, fpsr: 0, q: [0; 32] }, proc)
}

// ------------------------------------------------------------- syscalls --

mod nr {
    pub const EXIT: u64 = 0;
    pub const WRITE: u64 = 1;
    pub const RECV: u64 = 2;
    pub const SEND: u64 = 3;
    pub const INFO: u64 = 4;
}
const EFAULT: u64 = u64::MAX;

/// Each process's saved registers. Only the core the process runs on
/// touches its slot, so it lives outside the locked core state.
static mut CTXS: [Ctx; MAX_PROCS] =
    [const { Ctx { x: [0; 31], sp: 0, elr: 0, spsr: 0, fpcr: 0, fpsr: 0, q: [0; 32] } }; MAX_PROCS];

/// Process `k`'s registers. Called only by the core `k` runs on (or by
/// core 0 before the other cores are released).
fn ctx(k: usize) -> &'static mut Ctx {
    unsafe { &mut *core::ptr::addr_of_mut!(CTXS[k]) }
}

struct Process {
    proc: linux::Proc,
    restarts: u64,
    last_fault: String,
    /// Time at EL0 since the last syscall: the watchdog counts only the time
    /// the process actually ran, not time spent waiting for its turn.
    cpu_us: u64,
    slice_start: u64,
    done: bool,
}

/// Everything the cores share. Held only under `BKL`.
struct Core {
    /// The network stack on the device, if QEMU gave us one.
    net: Option<netstack::NetStack>,
    procs: Vec<Process>,
    /// Verified: which process owns which core. A process that owns no core
    /// runs on core 0, shared round-robin with the others like it.
    cores: cores::CoreTable,
    /// Verified: which process owns which 2 MiB of memory; a chunk is handed
    /// over only once wiped.
    chunks: chunks::ChunkTable,
}

/// The one lock over `SHARED`, the device, the network stack and the
/// filesystem: a core holds it whenever it is in the core (syscall,
/// fault, restart), and never while its process runs at EL0.
static BKL: rt::SpinLock = rt::SpinLock::new();
static mut SHARED: Option<Core> = None;

/// The shared state. The caller holds `BKL`.
fn shared() -> &'static mut Core {
    unsafe { (*core::ptr::addr_of_mut!(SHARED)).as_mut().unwrap() }
}

enum Next {
    Resume(u64),
    Exit(u64),
}

/// The core's own five calls (`svc #1`), for the native app.
fn native_syscall(net: &mut Option<netstack::NetStack>, p: &Process, n: u64, a: [u64; 3]) -> Next {
    Next::Resume(match n {
        nr::EXIT => return Next::Exit(a[0]),
        nr::WRITE => match sys::read_user(crate::cur_pm(), a[0], a[1].min(4096)) {
            Some(bytes) => {
                bytes.iter().copied().for_each(arch::putc);
                bytes.len() as u64
            }
            None => EFAULT,
        },
        nr::RECV | nr::SEND | nr::INFO if net.is_none() => EFAULT,
        nr::RECV if !user_can(a[0], a[1], true) => EFAULT,
        nr::RECV => match net.as_mut().unwrap().dev.recv_frame() {
            None => 0,
            Some(f) if sys::write_user(crate::cur_pm(), a[0], a[1], &f) => f.len() as u64,
            Some(_) => EFAULT, // dropped: the app's buffer is not app memory or too small
        },
        nr::SEND => match sys::read_user(crate::cur_pm(), a[0], a[1]) {
            Some(f) if net.as_mut().unwrap().dev.send_frame(&f) => 0,
            Some(_) => 1,
            None => EFAULT,
        },
        nr::INFO => {
            let mut info = [0u8; 88];
            let dev = &net.as_ref().unwrap().dev;
            info[..6].copy_from_slice(&dev.mac());
            info[8..16].copy_from_slice(&p.restarts.to_le_bytes());
            info[16..24].copy_from_slice(&dev.stats.device_faults.to_le_bytes());
            let msg = p.last_fault.as_bytes();
            let n = msg.len().min(63);
            info[24..24 + n].copy_from_slice(&msg[..n]);
            if sys::write_user(crate::cur_pm(), a[0], a[1], &info) { 0 } else { EFAULT }
        }
        _ => EFAULT,
    })
}

impl Core {
    /// "app" with one process, "app[k]" with several.
    fn tag(&self, k: usize) -> String {
        if self.procs[k].proc.is_netd {
            return String::from("netd");
        }
        if self.procs.iter().filter(|p| !p.proc.is_netd).count() == 1 { String::from("app") } else { format!("app[{k}]") }
    }

    /// Does process `k` run on core `c`? On a secondary, only the process the
    /// verified table says owns it; on core 0, every process that owns none.
    fn runs_on(&self, k: usize, c: usize) -> bool {
        if c == 0 { self.cores.holds_none(k as u8) } else { self.cores.owner(c) == Some(k as u8) }
    }

    /// The first live process for core `c`, looking from `from` round-robin.
    fn pick(&self, c: usize, from: usize) -> Option<usize> {
        let n = self.procs.len();
        (0..n).map(|i| (from + i) % n).find(|&j| !self.procs[j].done && self.runs_on(j, c))
    }

    /// Process `k` is gone: say why, reload it, start it again. Its sockets
    /// and files go back to the core first.
    fn restart(&mut self, k: usize, why: String) {
        let tag = self.tag(k);
        let p = &mut self.procs[k];
        p.restarts += 1;
        println!("core: {tag} {why}; restarting it (restart #{})", p.restarts);
        p.last_fault = why;
        p.proc.teardown(&mut self.net);
        activate(k);
        open_window(k);
        // Its memory goes back to the table and is handed over again, wiped:
        // the new run sees nothing the old one left behind.
        self.chunks.release_owner(k as u8);
        claim_region(&mut self.chunks, k);
        let (c, proc) = load_app(k);
        *ctx(k) = c;
        p.proc = proc;
        p.cpu_us = 0;
        if p.proc.is_netd {
            let serves = netd_serves(&p.proc);
            if let Some(n) = self.net.as_mut() {
                n.netd_start(k as u8, serves); // a fresh TCP server: replay its listeners
            }
        }
    }
}

/// The processes a TCP server serves: `netd for=0,1`; none given means all.
fn netd_serves(p: &linux::Proc) -> Vec<u8> {
    p.arg("for").map(|v| v.split(',').filter_map(|x| x.parse().ok()).collect()).unwrap_or_default()
}

fn describe(esr: u64, elr: u64) -> String {
    let far: u64;
    unsafe { core::arch::asm!("mrs {}, far_el1", out(reg) far) };
    match esr >> 26 {
        0x24 => format!("data abort at {far:#x} (pc {elr:#x})"),
        0x20 => format!("instruction abort at {far:#x}"),
        0x00 => format!("undefined instruction at {elr:#x}"),
        0x22 | 0x26 => format!("alignment fault at {elr:#x}"),
        ec => format!("exception class {ec:#x} at {elr:#x}"),
    }
}

// ----------------------------------------------------------------- main ---

#[no_mangle]
extern "C" fn guest_main() -> ! {
    println!("core: verified isolation core, running inside the VM");
    println!("ok    clock: {}", arch::timer_init());
    assert!(has_image(0), "no ELF image staged for process 0 at {APP_IMAGE:#x}");
    let nproc = (0..MAX_PROCS).take_while(|&k| has_image(k)).count();
    mmu_on(nproc);
    println!("ok    MMU on: verified page tables, one address space per process ({nproc}); each may touch only its own {:#x}-byte region, page by page as its page map says (4 KiB pages, W^X)", mmu::APP_SIZE);
    unsafe {
        core::arch::asm!("msr vbar_el1, {}", "isb", in(reg) &vectors as *const u8 as u64);
        core::arch::asm!("msr cntkctl_el1, {}", in(reg) 0b11u64); // EL0 may read the counters
    }
    let bus = unsafe { hw::Bus::guest() };
    let mut alloc = hw::DmaAlloc::guest_ram();
    let dev = match phy::VirtioNet::new(bus, &mut alloc) {
        Ok((d, what)) => {
            println!("ok    device up: {what} network device, owned by the core");
            Some(d)
        }
        Err(phy::Err::NoDevice) => {
            println!("core: no network device; native RECV/SEND/INFO will fail");
            None
        }
        Err(_) => panic!("virtio-net init failed"),
    };
    if entropy::init(&mut alloc) {
        println!("ok    entropy: virtio-rng, getrandom is seeded by the host");
    } else {
        println!("core: no virtio-rng device; getrandom is NOT cryptographically secure");
    }
    watchdog_init();
    println!("ok    scheduler: {TICK_HZ} Hz preemption, watchdog: a process must make a syscall every {} s of CPU time", WATCHDOG_US / 1_000_000);

    let ncores = arch::start_secondaries(arch::MAX_CORES, l1_addr(0));
    println!("ok    smp: {ncores} core(s) running (PSCI CPU_ON), each with its MMU on; secondaries wait for a process to own them");
    let mut net = dev.map(netstack::NetStack::new);
    if let Some(n) = net.as_mut() {
        assert!(n.handle_selftest(), "socket handle ownership self-test failed");
        println!("ok    handles: a socket handle works only for the process that opened it; a stale or foreign handle is a dead socket");
    }
    if net.is_some() {
        assert!(netstack::NetStack::udp_selftest(), "UDP self-test failed");
        println!("ok    udp: the core parses and builds UDP/IP with the verified code (self-test: every flipped bit refused)");
    }
    let mut core = Core { net, procs: Vec::new(), cores: cores::CoreTable::new(), chunks: chunks::ChunkTable::new() };
    for k in 0..nproc {
        activate(k);
        open_window(k);
        claim_region(&mut core.chunks, k);
        let (c, proc) = load_app(k);
        println!("ok    process {k} loaded at EL0, entry {:#x}", c.elr);
        *ctx(k) = c;
        let is_netd = proc.is_netd;
        core.procs.push(Process { proc, restarts: 0, last_fault: String::new(), cpu_us: 0, slice_start: 0, done: false });
        if is_netd {
            let serves = netd_serves(&core.procs[k].proc);
            if let Some(n) = core.net.as_mut() {
                n.netd_start(k as u8, serves);
                println!("ok    netd: process {k} is the TCP server; the core holds no TCP code, only the verified policy");
            }
        }
    }
    println!("ok    memory: each process's {} MiB came from the verified chunk table, wiped before it was handed over (again on every restart)", mmu::APP_SIZE >> 20);
    // Placement: each process gets a started secondary core of its own while
    // there are any; the rest share core 0.
    for k in 0..nproc {
        match core.cores.claim_in(1, ncores, k as u8) {
            Some(c) => println!("ok    smp: {} (process {k}) owns core {c}", core.tag(k)),
            None => println!("ok    smp: {} (process {k}) shares core 0", core.tag(k)),
        }
    }
    unsafe { *core::ptr::addr_of_mut!(SHARED) = Some(core) };
    BKL.lock();
    arch::release_secondaries(secondary);
    BKL.unlock();
    run(0)
}

/// A secondary core, released by core 0: its MMU is already on (with process
/// 0's tables, whose core half is the same in every process's tables).
extern "C" fn secondary(c: usize) -> ! {
    unsafe {
        core::arch::asm!("msr vbar_el1, {}", "isb", in(reg) &vectors as *const u8 as u64);
        core::arch::asm!("msr cntkctl_el1, {}", in(reg) 0b11u64);
    }
    gic_cpu_init();
    run(c)
}

/// Acknowledge whatever woke an idle core that has no process to enter
/// (with one, the pending interrupt is taken at EL0 instead).
fn irq_drain() {
    loop {
        let iar = r32(GICC + 0xc);
        if iar & 0x3ff >= 1020 {
            return; // spurious: nothing pending
        }
        match (iar & 0x3ff) as usize {
            VTIMER_IRQ => tick_arm(),
            NAP_IRQ => unsafe { core::arch::asm!("msr cntp_ctl_el0, xzr", "isb") },
            _ => {}
        }
        w32(GICC + 0x10, iar);
    }
}

/// Core `c`'s scheduler: run the processes placed on it, round robin, and
/// handle their traps under the lock.
fn run(c: usize) -> ! {
    BKL.lock();
    let mut cur = 0;
    let mut yielded = None;
    let mut seen = [false; MAX_PROCS];
    loop {
        let core = shared();
        let Some(k) = core.pick(c, cur) else {
            BKL.unlock();
            nap(c);
            irq_drain();
            BKL.lock();
            continue;
        };
        if yielded == Some(k) {
            // It would block and nothing else here can run: sleep until
            // another core makes progress (or a short nap ends), then retry.
            BKL.unlock();
            nap(c);
            BKL.lock();
        }
        yielded = None;
        cur = k;
        let core = shared();
        assert!(c == 0 || core.cores.may_run(c, k as u8), "core {c} about to run process {k}, which does not own it");
        activate(k);
        if c != 0 && !seen[k] {
            seen[k] = true;
            println!("ok    smp: core {c} runs {} (process {k}) at EL0 with its own page tables", core.tag(k));
        }
        core.procs[k].slice_start = arch::now_us();
        BKL.unlock();
        let esr = unsafe { run_user(ctx(k)) };
        BKL.lock();
        let core = shared();
        let now = arch::now_us();
        core.procs[k].cpu_us += now - core.procs[k].slice_start;
        if esr == IRQ {
            irq_ack();
            if core.procs[k].cpu_us > WATCHDOG_US {
                core.restart(k, format!("hung: no syscall for {} s", WATCHDOG_US / 1_000_000));
            }
            cur = k + 1; // preemption: round robin
            continue;
        }
        if esr >> 26 != 0x15 {
            let why = describe(esr, ctx(k).elr);
            core.restart(k, why);
            continue;
        }
        // The immediate of `svc` picks the ABI: #0 is Linux (what musl
        // emits), #1 is the core's own five calls.
        core.procs[k].cpu_us = 0;
        let x = ctx(k).x;
        let next = if esr & 0xffff == 0 {
            let Core { net, procs, .. } = &mut *core;
            let a = [x[0], x[1], x[2], x[3], x[4], x[5]];
            match procs[k].proc.syscall(net, x[8], a) {
                linux::Out::Ret(r) => Next::Resume(r as u64),
                linux::Out::Exit(c) => Next::Exit(c),
                linux::Out::Yield => {
                    // Would block: retry the same `svc` after the others have had a turn.
                    ctx(k).elr -= 4;
                    cur = k + 1;
                    yielded = Some(k);
                    continue;
                }
            }
        } else {
            let Core { net, procs, .. } = &mut *core;
            native_syscall(net, &procs[k], x[8], [x[0], x[1], x[2]])
        };
        wake_others(c);
        match next {
            Next::Resume(r) => ctx(k).x[0] = r,
            Next::Exit(0) => {
                let tag = core.tag(k);
                let r = core.procs[k].restarts;
                core.procs[k].done = true;
                core.cores.release_owner(k as u8);
                core.chunks.release_owner(k as u8);
                let Core { net, procs, .. } = &mut *core;
                procs[k].proc.teardown(net);
                if core.procs.iter().all(|p| p.done || p.proc.is_netd) {
                    let (i, o) = core.net.as_ref().map_or((0, 0), |n| (n.dev.stats.rx_frames, n.dev.stats.tx_frames));
                    println!("core: {tag} exited normally after {r} restarts; {i} frames in, {o} out; powering off");
                    arch::exit(0)
                }
                println!("core: {tag} exited normally after {r} restarts");
                cur = k + 1;
            }
            Next::Exit(code) => core.restart(k, format!("panicked (exit code {code})")),
        }
    }
}
