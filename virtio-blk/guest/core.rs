//! The isolation core (aarch64 `-M virt`): a small EL1 kernel that owns the
//! virtio-net device, the page tables and the interrupt controller, and runs
//! one or more programs (the picoserve app `app.rs`, or Linux-ABI programs
//! such as a tokio server) unprivileged at EL0, each in its own address space.
//!
//!   verified:   mmu.rs (page tables: a process reaches only its own region,
//!               and no process can reach another's or the core's),
//!               sys.rs (every app pointer and length checked),
//!               net.rs + virtq.rs (the device and its rings)
//!   unverified: this file (boot, exception vectors, syscall dispatch,
//!               restart, watchdog), phy.rs (frame copies)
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

/// One pair of tables per process.
static mut L1: [Table; MAX_PROCS] = [const { Table([0; 512]) }; MAX_PROCS];
static mut L2: [Table; MAX_PROCS] = [const { Table([0; 512]) }; MAX_PROCS];
static mut ACTIVE: usize = 0;

fn l1_addr(k: usize) -> u64 {
    unsafe { core::ptr::addr_of!(L1[k]) as u64 }
}

/// Build process `k`'s tables with the verified `mmu::build`: its window
/// maps its own physical region, nothing else.
fn build_tables(k: usize) {
    let l2_addr = unsafe { core::ptr::addr_of!(L2[k]) as u64 };
    let (l1, l2) = mmu::build(l2_addr, mmu::proc_base(k as u64));
    unsafe {
        let t1 = core::ptr::addr_of_mut!(L1[k]);
        let t2 = core::ptr::addr_of_mut!(L2[k]);
        (&mut (*t1).0)[..4].copy_from_slice(&l1);
        (&mut (*t2).0).copy_from_slice(&l2);
    }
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
        ACTIVE = 0;
    }
}

/// Switch to process `k`'s address space. From here, every user address the
/// core touches (`sys::read_user` and friends) is `k`'s.
fn activate(k: usize) {
    unsafe {
        if ACTIVE == k {
            return;
        }
        core::arch::asm!(
            "msr ttbr0_el1, {ttbr}",
            "isb",
            "tlbi vmalle1",
            "dsb ish",
            "isb",
            ttbr = in(reg) l1_addr(k),
        );
        ACTIVE = k;
    }
}

// ------------------------------------------------------ watchdog (GICv2) --

const GICD: usize = 0x0800_0000;
const GICC: usize = 0x0801_0000;
const VTIMER_IRQ: usize = 27;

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
    w32(GICD + 0x100, 1 << VTIMER_IRQ); // enable PPI 27 (virtual timer)
    unsafe { core::ptr::write_volatile((GICD + 0x400 + VTIMER_IRQ) as *mut u8, 0x80) };
    w32(GICC + 0x4, 0xff); // priority mask: let everything through
    w32(GICC, 1); // CPU interface on
    tick_arm();
}

fn irq_ack() {
    let iar = r32(GICC + 0xc);
    if (iar & 0x3ff) as usize == VTIMER_IRQ {
        tick_arm();
    }
    w32(GICC + 0x10, iar);
}

// ------------------------------------------------------------ app image --

struct Seg {
    vaddr: u64,
    memsz: u64,
    off: usize,
    filesz: usize,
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
        assert!(off.checked_add(filesz).is_some_and(|e| e <= APP_IMAGE_MAX as u64), "segment outside the image");
        if off == 0 && phdr == 0 {
            phdr = vaddr + phoff as u64;
        }
        image_end = image_end.max(vaddr.saturating_add(memsz));
        segs.push(Seg { vaddr, memsz, off: off as usize, filesz: filesz as usize });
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
    for s in &segs {
        let ok = sys::load_segment(s.vaddr, s.memsz, &img[s.off..s.off + s.filesz]);
        assert!(ok, "app segment at {:#x} is outside the app region", s.vaddr);
    }
    unsafe { core::arch::asm!("ic iallu", "dsb ish", "isb") };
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

struct Process {
    ctx: Ctx,
    proc: linux::Proc,
    restarts: u64,
    last_fault: String,
    /// Time at EL0 since the last syscall: the watchdog counts only the time
    /// the process actually ran, not time spent waiting for its turn.
    cpu_us: u64,
    slice_start: u64,
    done: bool,
}

struct Core {
    /// The network stack on the device, if QEMU gave us one.
    net: Option<netstack::NetStack>,
    procs: Vec<Process>,
    cur: usize,
}

enum Next {
    Resume(u64),
    Exit(u64),
}

/// The core's own five calls (`svc #1`), for the native app.
fn native_syscall(net: &mut Option<netstack::NetStack>, p: &Process, n: u64, a: [u64; 3]) -> Next {
    Next::Resume(match n {
        nr::EXIT => return Next::Exit(a[0]),
        nr::WRITE => match sys::read_user(a[0], a[1].min(4096)) {
            Some(bytes) => {
                bytes.iter().copied().for_each(arch::putc);
                bytes.len() as u64
            }
            None => EFAULT,
        },
        nr::RECV | nr::SEND | nr::INFO if net.is_none() => EFAULT,
        nr::RECV if !sys::user_range(a[0], a[1]) => EFAULT,
        nr::RECV => match net.as_mut().unwrap().dev.recv_frame() {
            None => 0,
            Some(f) if sys::write_user(a[0], a[1], &f) => f.len() as u64,
            Some(_) => EFAULT, // dropped: the app's buffer is not app memory or too small
        },
        nr::SEND => match sys::read_user(a[0], a[1]) {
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
            if sys::write_user(a[0], a[1], &info) { 0 } else { EFAULT }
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

    fn next_alive(&self, k: usize) -> usize {
        let n = self.procs.len();
        (1..=n).map(|i| (k + i) % n).find(|&j| !self.procs[j].done).unwrap_or(k)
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
        let (ctx, proc) = load_app(k);
        p.ctx = ctx;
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
    println!("ok    MMU on: verified page tables, one address space per process ({nproc}); each may touch only its own {:#x}-byte region", mmu::APP_SIZE);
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

    let cores = arch::start_secondaries(arch::MAX_CORES);
    println!("ok    smp: {cores} core(s) running (PSCI CPU_ON); secondaries park until the scheduler gives them a container");
    let mut net = dev.map(netstack::NetStack::new);
    if let Some(n) = net.as_mut() {
        assert!(n.handle_selftest(), "socket handle ownership self-test failed");
        println!("ok    handles: a socket handle works only for the process that opened it; a stale or foreign handle is a dead socket");
    }
    if net.is_some() {
        assert!(netstack::NetStack::udp_selftest(), "UDP self-test failed");
        println!("ok    udp: the core parses and builds UDP/IP with the verified code (self-test: every flipped bit refused)");
    }
    let mut core = Core { net, procs: Vec::new(), cur: 0 };
    for k in 0..nproc {
        activate(k);
        let (ctx, proc) = load_app(k);
        println!("ok    process {k} loaded at EL0, entry {:#x}", ctx.elr);
        let is_netd = proc.is_netd;
        core.procs.push(Process { ctx, proc, restarts: 0, last_fault: String::new(), cpu_us: 0, slice_start: 0, done: false });
        if is_netd {
            let serves = netd_serves(&core.procs[k].proc);
            if let Some(n) = core.net.as_mut() {
                n.netd_start(k as u8, serves);
                println!("ok    netd: process {k} is the TCP server; the core holds no TCP code, only the verified policy");
            }
        }
    }
    loop {
        let k = core.cur;
        activate(k);
        core.procs[k].slice_start = arch::now_us();
        let esr = unsafe { run_user(&mut core.procs[k].ctx) };
        let now = arch::now_us();
        core.procs[k].cpu_us += now - core.procs[k].slice_start;
        if esr == IRQ {
            irq_ack();
            if core.procs[k].cpu_us > WATCHDOG_US {
                core.restart(k, format!("hung: no syscall for {} s", WATCHDOG_US / 1_000_000));
            }
            core.cur = core.next_alive(k); // preemption: round robin
            continue;
        }
        if esr >> 26 != 0x15 {
            let why = describe(esr, core.procs[k].ctx.elr);
            core.restart(k, why);
            continue;
        }
        // The immediate of `svc` picks the ABI: #0 is Linux (what musl
        // emits), #1 is the core's own five calls.
        core.procs[k].cpu_us = 0;
        let next = if esr & 0xffff == 0 {
            let Core { net, procs, .. } = &mut core;
            let p = &mut procs[k];
            let x = &p.ctx.x;
            let a = [x[0], x[1], x[2], x[3], x[4], x[5]];
            match p.proc.syscall(net, x[8], a) {
                linux::Out::Ret(r) => Next::Resume(r as u64),
                linux::Out::Exit(c) => Next::Exit(c),
                linux::Out::Yield => {
                    // Would block: retry the same `svc` after the others have had a turn.
                    p.ctx.elr -= 4;
                    core.cur = core.next_alive(k);
                    continue;
                }
            }
        } else {
            let Core { net, procs, .. } = &mut core;
            let x = procs[k].ctx.x;
            native_syscall(net, &procs[k], x[8], [x[0], x[1], x[2]])
        };
        match next {
            Next::Resume(r) => core.procs[k].ctx.x[0] = r,
            Next::Exit(0) => {
                let tag = core.tag(k);
                let r = core.procs[k].restarts;
                core.procs[k].done = true;
                let Core { net, procs, .. } = &mut core;
                procs[k].proc.teardown(net);
                if core.procs.iter().all(|p| p.done || p.proc.is_netd) {
                    let (i, o) = core.net.as_ref().map_or((0, 0), |n| (n.dev.stats.rx_frames, n.dev.stats.tx_frames));
                    println!("core: {tag} exited normally after {r} restarts; {i} frames in, {o} out; powering off");
                    arch::exit(0)
                }
                println!("core: {tag} exited normally after {r} restarts");
                core.cur = core.next_alive(k);
            }
            Next::Exit(code) => core.restart(k, format!("panicked (exit code {code})")),
        }
    }
}
