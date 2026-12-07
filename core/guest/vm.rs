//! Virtual machines (step 2 of `hyp/README.md`): a process whose command
//! line says `vm=linux` is a VM. Its memory units are the guest's RAM, at
//! guest physical address (IPA) `RAM_IPA`, through a stage-2 table that
//! maps exactly those units and nothing else; its one thread is the
//! guest's vCPU, scheduled, preempted, charged and restarted like any other
//! thread. Its staged image is an arm64 Linux `Image` (with its initramfs
//! built in), copied into the guest's RAM with a device tree at each start.
//!
//! Only at EL2 (with VHE, `asm/el2.S`) and on a GICv3. Unverified glue for
//! now, like the rest of `core.rs`; what has to be proved is listed in
//! `hyp/README.md`. Written without panic sites (wrapping arithmetic,
//! `get`), as `tools/panic_audit.py` requires of everything after boot.
//!
//! What the guest gets:
//!
//! * a virtual GICv3: the hardware's virtual CPU interface (list
//!   registers), with the distributor and redistributor emulated on trap;
//!   its SGIs (ICC_SGI1R_EL1, trapped) to itself;
//! * its own EL1 virtual timer (PPI 27). When it fires while the guest
//!   runs, the physical interrupt ends the run; the core then masks the
//!   timer and hands the guest a virtual interrupt instead, until the guest
//!   has taken it;
//! * a 16550 UART (emulated, output only): each line is printed by the
//!   core as `vm<k>: <line>`;
//! * a virtio console (virtio-mmio, `Virtio`): what the guest writes to
//!   `hvc0` is printed as `vm<k> hvc0: <line>`;
//! * a virtio disk, if the process has a volume (`vol=<KiB>`): the guest's
//!   `vda` is the volume's whole region, raw, in 4 KiB blocks;
//! * a virtio network card, if the process has ports (`net=`): the guest is
//!   the process's TCP server, a `netd` that serves itself
//!   (`netstack.rs`), so the verified rules for one hold: it is handed only
//!   TCP for ports its process holds (and ARP replies), and what it sends
//!   goes on the wire only if it is ARP or TCP from such a port, with the
//!   core's own MAC and address;
//! * PSCI 1.0 over HVC; SYSTEM_OFF ends the process as `exit_group(0)`
//!   would;
//! * a command line: QEMU `virt`'s console settings plus each `vmarg=`
//!   word of the process's own.
//!
//! Anything else (an access outside its RAM and these devices, a system
//! register the core does not handle) ends the run as a fault, and the
//! core restarts the process as it restarts a crashing one.

use crate::{arch, gic, mmu, stage2, Ctx, IRQ, MAX_PROCS};
use alloc::boxed::Box;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicPtr, AtomicU32, Ordering};

macro_rules! rd {
    ($r:literal) => {{
        let v: u64;
        unsafe { core::arch::asm!(concat!("mrs {}, ", $r), out(reg) v, options(nomem, nostack)) };
        v
    }};
}
macro_rules! wr {
    ($r:literal, $v:expr) => {{
        let v: u64 = $v;
        unsafe { core::arch::asm!(concat!("msr ", $r, ", {}"), in(reg) v, options(nomem, nostack)) };
    }};
}

/// Where the guest's RAM starts (QEMU `virt`'s layout, which Linux knows).
pub use crate::stage2::RAM_IPA;
/// The kernel (2 MiB aligned, text_offset 0) and the device tree, as
/// offsets into the guest's RAM.
const KERNEL_OFF: u64 = 0x20_0000;
const DTB_OFF: u64 = 0x10_0000;
const DTB_MAX: usize = 0x1_0000;

const GICD: u64 = 0x0800_0000;
const GICD_LEN: u64 = 0x1_0000;
const GICR: u64 = 0x080a_0000;
/// One redistributor frame (RD and SGI pages) per vCPU, `MAX_VCPUS` of
/// them trapped; the device tree lists the guest's own.
const GICR_FRAME: u64 = 0x2_0000;
const GICR_LEN: u64 = GICR_FRAME * MAX_VCPUS as u64;
/// vCPUs a VM may have (`vcpus=`, default 1).
pub const MAX_VCPUS: usize = 4;
/// A vCPU slot with no thread: off.
const NONE: usize = usize::MAX;
const UART: u64 = 0x0900_0000;
const UART_LEN: u64 = 0x1000;
/// The guest's virtio-mmio devices: the console, the disk and the network
/// card (each if it has one), `VIRTIO_LEN` apart; their interrupts SPI 16,
/// 17 and 18, edge.
const VIRTIO: u64 = 0x0a00_0000;
const VIRTIO_LEN: u64 = 0x200;
const VIRTIO_IRQ: u32 = 48;

/// The guest's virtual timer.
const VTIMER: u32 = 27;

/// Process `k` is a VM (set once at boot, from its command line).
static IS_VM: [AtomicBool; MAX_PROCS] = [const { AtomicBool::new(false) }; MAX_PROCS];
static VCPU: [AtomicPtr<Vcpu>; MAX_PROCS] = [const { AtomicPtr::new(core::ptr::null_mut()) }; MAX_PROCS];
/// Each VM's lock: its devices, its virtual GIC and which threads are its
/// vCPUs (`Vcpu`) are changed only under it. Order: a VM's lock, then
/// `BKL` (its disk and network card) or `SCHED` (starting and kicking
/// vCPUs); nothing takes it while holding either.
static LOCK: [AtomicBool; MAX_PROCS] = [const { AtomicBool::new(false) }; MAX_PROCS];
/// Each VM's vCPUs' own state (`Cpu`), touched only by the thread that is
/// that vCPU, but for its `sgi_in`.
static CPUS: [[AtomicPtr<Cpu>; MAX_VCPUS]; MAX_PROCS] = [const { [const { AtomicPtr::new(core::ptr::null_mut()) }; MAX_VCPUS] }; MAX_PROCS];

pub fn is_vm(k: usize) -> bool {
    IS_VM.get(k).is_some_and(|v| v.load(Ordering::Relaxed))
}

/// At boot: mark process `k` a VM if its command line says so. Err if it
/// does but this machine cannot run one.
pub fn mark(k: usize, wanted: bool) -> Result<(), &'static str> {
    if !wanted {
        return Ok(());
    }
    if !arch::at_el2() {
        return Err("VMs need the core at EL2 with VHE (QEMU: virtualization=on and a CPU with VHE)");
    }
    if let Some(v) = IS_VM.get(k) {
        v.store(true, Ordering::Relaxed);
    }
    Ok(())
}

/// Does the staged image look like an arm64 Linux `Image`?
pub fn is_linux_image(img: &[u8]) -> bool {
    img.get(56..60) == Some(b"ARM\x64")
}

// ------------------------------------------------------------- vCPU ----

#[repr(C, align(4096))]
struct Table([u64; 512]);

/// The guest's EL1 system registers while it is not running, in the order
/// `save_el1` and `load_el1` move them.
const N_EL1: usize = 21;

/// One vCPU's own state while it is not running: its thread's, alone.
struct Cpu {
    el1: [u64; N_EL1],
    lr: [u64; 4],
    vmcr: u64,
    ap0: u64,
    ap1: u64,
    /// CNTV_CTL as the guest last wrote it, and what the core put in the
    /// hardware (the guest's, or masked while its interrupt is in a list
    /// register).
    tctl: u64,
    tctl_hw: u64,
    tcval: u64,
    /// SGIs and PPIs waiting for a list register.
    pend: u32,
    /// SGIs other vCPUs sent it, taken into `pend` at its next entry.
    sgi_in: AtomicU32,
}

impl Cpu {
    const fn new() -> Cpu {
        Cpu { el1: [0; N_EL1], lr: [0; 4], vmcr: 0, ap0: 0, ap1: 0, tctl: 0, tctl_hw: 0, tcval: 0, pend: 0, sgi_in: AtomicU32::new(0) }
    }

    /// As at reset: MMU and caches off, nothing pending.
    fn reset(&mut self) {
        *self = Cpu::new();
        self.el1[0] = 0x30d0_0800; // SCTLR_EL1: RES1 bits, MMU and caches off
    }
}

/// Process `k`'s vCPU `n`, if it was made.
fn cpu(k: usize, n: usize) -> Option<&'static mut Cpu> {
    let p = CPUS.get(k)?.get(n)?.load(Ordering::Acquire);
    if p.is_null() {
        None
    } else {
        Some(unsafe { &mut *p })
    }
}

/// A VM: what its vCPUs share. Reached through `lock` while it runs.
struct Vcpu {
    /// SPIs (INTID 32 + bit) waiting for vCPU 0, which takes them all.
    spi: u64,
    /// Each vCPU's redistributor: its SGIs' and PPIs' enables, groups and
    /// priorities (bank 0 of a `VGic`).
    rd: [VGic; MAX_VCPUS],
    /// How many vCPUs, and the thread that is each (`NONE`: off).
    ncpu: usize,
    thread: [usize; MAX_VCPUS],
    /// The guest's RAM, as the core reaches it (through the process's
    /// window): how many bytes.
    ram: u64,
    console: Virtio,
    /// The guest's disk, if its process has a volume (`vol=`).
    blk: Option<Virtio>,
    /// The guest's network card, if its process has ports (`net=`).
    net: Option<Virtio>,
    /// When the network card's receive queue was last filled (µs).
    rx_at: u64,
    vgic: VGic,
    uart: Uart,
    s2_l1: Box<Table>,
    s2_l2: Box<Table>,
    vmid: u64,
    k: usize,
}

/// Process `k`'s vCPU, made on its first start (charged to its heap share,
/// like everything its start allocates) and reset on each later one.
fn vcpu(k: usize) -> Option<&'static mut Vcpu> {
    let p = VCPU.get(k)?.load(Ordering::Acquire);
    if p.is_null() {
        None
    } else {
        Some(unsafe { &mut *p })
    }
}

fn new_vcpu(k: usize) -> Option<&'static mut Vcpu> {
    if let Some(v) = vcpu(k) {
        return Some(v);
    }
    let v = Box::new(Vcpu {
        spi: 0,
        rd: [const { VGic::new() }; MAX_VCPUS],
        ncpu: 1,
        thread: [NONE; MAX_VCPUS],
        ram: 0,
        console: Virtio::new(DEV_CONSOLE),
        blk: None,
        net: None,
        rx_at: 0,
        vgic: VGic::new(),
        uart: Uart::new(),
        s2_l1: Box::new(Table([0; 512])),
        s2_l2: Box::new(Table([0; 512])),
        vmid: (k as u64).wrapping_add(1) & 0xff,
        k,
    });
    let p = Box::into_raw(v);
    VCPU.get(k)?.store(p, Ordering::Release);
    Some(unsafe { &mut *p })
}

/// VM `k`, under its lock (released when the guard goes).
struct Locked(&'static mut Vcpu, usize);

impl core::ops::Deref for Locked {
    type Target = Vcpu;
    fn deref(&self) -> &Vcpu {
        self.0
    }
}

impl core::ops::DerefMut for Locked {
    fn deref_mut(&mut self) -> &mut Vcpu {
        self.0
    }
}

impl Drop for Locked {
    fn drop(&mut self) {
        if let Some(l) = LOCK.get(self.1) {
            l.store(false, Ordering::Release);
        }
    }
}

fn lock(k: usize) -> Option<Locked> {
    let l = LOCK.get(k)?;
    while l.compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed).is_err() {
        core::hint::spin_loop();
    }
    match vcpu(k) {
        Some(v) => Some(Locked(v, k)),
        None => {
            l.store(false, Ordering::Release);
            None
        }
    }
}

// -------------------------------------------------------------- start ---

/// Start (or restart) VM `k`: its window is open read-write over its whole
/// RAM (`open_window`), `ram` bytes, on its units `pbs` (its page map's). Copies the kernel from
/// the staged image, writes the device tree, builds the stage-2 table and
/// resets the vCPU. Returns the vCPU's first registers.
pub fn load(k: usize, img: &[u8], window: u64, pbs: &Vec<u64>, ram: u64) -> Option<Ctx> {
    if !gic::is_v3() {
        println!("core: process {k}: VMs need a GICv3 (QEMU: gic-version=3)");
        return None;
    }
    // The kernel's own size (header: image_size at 16), or the staged
    // bytes if it says nothing; never past the slot or the guest's RAM.
    let hdr = |o: usize| -> u64 { u64::from_le_bytes(img.get(o..o.wrapping_add(8)).and_then(|b| b.try_into().ok()).unwrap_or([0; 8])) };
    let size = match hdr(16) {
        0 => img.len() as u64,
        n => n.min(img.len() as u64),
    };
    if hdr(8) != 0 || size > ram.saturating_sub(KERNEL_OFF) {
        return None; // text_offset other than 0, or too big for its RAM
    }
    let dst = unsafe { core::slice::from_raw_parts_mut(window.wrapping_add(KERNEL_OFF) as *mut u8, size as usize) };
    copy(dst, img.get(..size as usize)?);
    let dtb = unsafe { core::slice::from_raw_parts_mut(window.wrapping_add(DTB_OFF) as *mut u8, DTB_MAX) };
    let ncpu = crate::cmd_word(k, "vcpus=").and_then(|w| w.parse::<usize>().ok()).unwrap_or(1).clamp(1, MAX_VCPUS);
    let n = device_tree(k, dtb, ram, ncpu)?;
    // The guest starts with its MMU and caches off: what was written here
    // through the core's caches must be in memory (the point of coherency).
    clean_to_poc(window.wrapping_add(DTB_OFF), n as u64);
    clean_to_poc(window.wrapping_add(KERNEL_OFF), size);

    // Every vCPU's state, made on the first start (charged to its heap
    // share) and reset on each; vCPU 0 starts, the others wait for CPU_ON.
    for n in 0..ncpu {
        let slot = CPUS.get(k)?.get(n)?;
        if slot.load(Ordering::Acquire).is_null() {
            slot.store(Box::into_raw(Box::new(Cpu::new())), Ordering::Release);
        }
        cpu(k, n)?.reset();
    }
    // Its threads of any last run are gone: nothing else touches it now.
    let v = new_vcpu(k)?;
    v.spi = 0;
    v.rd = [const { VGic::new() }; MAX_VCPUS];
    v.ncpu = ncpu;
    v.thread = [NONE; MAX_VCPUS];
    v.ram = ram;
    v.console = Virtio::new(DEV_CONSOLE);
    v.blk = crate::vol::raw_sectors(k).map(Virtio::blk);
    // Its MAC is set when the core gives it its ports (`start_net`).
    v.net = has_net(k).then(|| Virtio::new(DEV_NET));
    v.vgic = VGic::new();
    v.uart = Uart::new();
    // Stage 2: IPA RAM_IPA.. in 2 MiB blocks onto the guest's own units,
    // nothing else, exactly as the verified `stage2::build` makes it
    // (`stage2::lemma_confined`: every IPA faults or lands at the same
    // offset in the unit that backs it). The core's memory is identity
    // mapped, so the level-2 table's address is its physical address.
    let l2 = &*v.s2_l2 as *const Table as u64;
    if !stage2::may_build(l2, pbs) || ram != (pbs.len() as u64).wrapping_mul(mmu::APP_SIZE) {
        return None;
    }
    let (t1, t2) = stage2::build(l2, pbs);
    v.s2_l1.0 = [0; 512];
    v.s2_l2.0 = [0; 512];
    for (d, e) in v.s2_l1.0.iter_mut().zip(t1) {
        *d = e;
    }
    for (d, e) in v.s2_l2.0.iter_mut().zip(t2) {
        *d = e;
    }
    // The tables, visible to the walker; and nothing this VMID's last run
    // left in any TLB (its old stage-1 and stage-2 entries).
    unsafe {
        core::arch::asm!("dsb ishst");
        core::arch::asm!("msr vttbr_el2, {}", "isb", "tlbi vmalls12e1is", "dsb ish", "isb", in(reg) vttbr(v));
    }
    let mut c = Ctx { x: [0; 31], sp: 0, elr: RAM_IPA.wrapping_add(KERNEL_OFF), spsr: 0x3c5, fpcr: 0, fpsr: 0, q: [0; 32], tpidr: 0 };
    c.x[0] = RAM_IPA.wrapping_add(DTB_OFF);
    Some(c)
}

fn vttbr(v: &Vcpu) -> u64 {
    (&*v.s2_l1 as *const Table as u64) | v.vmid << 48
}

/// `dst[i] = src[i]` for every `i` both have (`copy_from_slice` without
/// its length check, which would be a panic site).
fn copy(dst: &mut [u8], src: &[u8]) {
    for (d, s) in dst.iter_mut().zip(src) {
        *d = *s;
    }
}

/// `dc cvac` over `[va, va + len)`.
fn clean_to_poc(va: u64, len: u64) {
    let ctr: u64;
    unsafe { core::arch::asm!("mrs {}, ctr_el0", out(reg) ctr, options(nomem, nostack)) };
    let line = 4u64.wrapping_shl(((ctr >> 16) & 0xf) as u32).max(4);
    let mut a = va & !(line.wrapping_sub(1));
    let end = va.saturating_add(len);
    while a < end {
        unsafe { core::arch::asm!("dc cvac, {}", in(reg) a, options(nostack)) };
        a = a.saturating_add(line);
    }
    unsafe { core::arch::asm!("dsb sy", options(nostack)) };
}

// ---------------------------------------------------------------- run ---

extern "C" {
    fn run_vcpu(ctx: *mut Ctx) -> u64;
}

/// HCR_EL2 while a guest runs: E2H, RW, TSC (trap SMC), AMO, IMO, FMO
/// (physical interrupts to EL2, virtual ones to the guest), VM (stage 2).
/// And while the core runs: E2H, TGE, RW (`asm/el2.S`).
const HCR_GUEST: u64 = 1 << 34 | 1 << 31 | 1 << 19 | 1 << 5 | 1 << 4 | 1 << 3 | 1;
const HCR_HOST: u64 = 1 << 34 | 1 << 31 | 1 << 27;
/// VTCR_EL2: what `stage2::walk` models (`stage2::lemma_vtcr`).
use crate::stage2::VTCR;
/// CNTHCTL_EL2 (E2H layout): EL0 reads both counters (the core's
/// processes, `cntkctl_el1` at boot); and for the guest, EL1 reads the
/// physical counter but not the physical timer (the core's nap timer).
const CNTHCTL_HOST: u64 = 0b11;
const CNTHCTL_GUEST: u64 = 0b11 | 1 << 10;

/// Run VM `k`'s vCPU until something only the scheduler can handle: an
/// interrupt that is not the guest's own (`IRQ`: preemption, a device, a
/// wake), a fault (its ESR, not an SVC: the process is restarted), or
/// SYSTEM_OFF (an SVC with `exit_group(0)` in its registers).
pub fn run(k: usize, i: usize, ctx: &mut Ctx) -> u64 {
    // Which vCPU thread `i` is: the one recorded for it (CPU_ON records it
    // under the lock before the thread can run), or vCPU 0 for the VM's
    // first thread.
    let (n, vttbr) = {
        let Some(mut g) = lock(k) else { return 0 };
        let n = match g.thread.iter().position(|&t| t == i) {
            Some(n) => n,
            None if g.thread.first() == Some(&NONE) => {
                if let Some(t) = g.thread.first_mut() {
                    *t = i;
                }
                0
            }
            None => return 0,
        };
        (n, vttbr(&g))
    };
    let Some(c) = cpu(k, n) else { return 0 };
    loop {
        // Only EL1h, EL1t or EL0t, AArch64: never EL2.
        let mode = ctx.spsr & 0x1f;
        if !matches!(mode, 0x5 | 0x4 | 0x0) {
            return 0;
        }
        {
            let Some(mut g) = lock(k) else { return 0 };
            // Frames for the guest's ports: into its receive queue, at most
            // every millisecond (each takes the core's lock), on vCPU 0.
            if n == 0 && g.net.is_some() {
                let now = arch::now_us();
                if now.wrapping_sub(g.rx_at) >= 1000 {
                    g.rx_at = now;
                    net_rx(&mut g);
                }
            }
            deliver(&mut g, c, n);
        }
        let host_tpidr = enter(c, vttbr, n);
        let esr = unsafe { run_vcpu(ctx as *mut Ctx) };
        leave(c, host_tpidr);
        if esr == IRQ {
            // The guest's own timer: masked now (`leave`); handed to the
            // guest on the next entry. Anything else is the scheduler's.
            let hppi: u64;
            unsafe { core::arch::asm!("mrs {}, S3_0_C12_C12_2", out(reg) hppi) }; // ICC_HPPIR1_EL1
            if (hppi & 0xff_ffff) as u32 == VTIMER {
                let iar = gic::ack();
                gic::eoi(iar);
                continue;
            }
            return IRQ;
        }
        let Some(mut g) = lock(k) else { return 0 };
        let mut kick = 0u32; // vCPUs to interrupt, once the lock is dropped
        match esr >> 26 {
            0x16 => {
                // HVC (ELR is past it already): PSCI.
                match psci(&mut g, k, n, ctx) {
                    Psci::Go => {}
                    Psci::SystemOff => {
                        ctx.x[8] = 94; // exit_group
                        ctx.x[0] = 0;
                        return 0x15 << 26;
                    }
                    Psci::CpuOff => {
                        ctx.x[8] = 93; // exit: this thread
                        ctx.x[0] = 0;
                        return 0x15 << 26;
                    }
                }
            }
            0x17 => {
                ctx.x[0] = u64::MAX; // SMC: NOT_SUPPORTED
                ctx.elr = ctx.elr.wrapping_add(4);
            }
            0x24 if mmio(&mut g, n, ctx, esr, &mut kick) => ctx.elr = ctx.elr.wrapping_add(4),
            0x24 | 0x20 => {
                let ipa = (rd!("hpfar_el2") & 0xff_ffff_fff0).wrapping_shl(8) | (rd!("far_el1") & 0xfff);
                println!("core: vm{k}: an access at IPA {ipa:#x}, which it was not given (pc {:#x}): stopped", ctx.elr);
                return esr;
            }
            0x18 if sysreg(&mut g, k, n, c, ctx, esr, &mut kick) => ctx.elr = ctx.elr.wrapping_add(4),
            0x01 => ctx.elr = ctx.elr.wrapping_add(4), // WFI/WFE, if trapped
            _ => return esr,
        }
        let threads = g.thread;
        drop(g);
        for (t, &j) in threads.iter().enumerate() {
            if kick & 1u32.wrapping_shl(t as u32) != 0 && j != NONE {
                crate::kick_thread(j);
            }
        }
    }
}

/// Put the guest's state in the hardware. Returns the core's TPIDR_EL1
/// (its core number), which the guest's replaces until `leave`.
fn enter(v: &mut Cpu, vttbr: u64, n: usize) -> u64 {
    let host_tpidr = rd!("tpidr_el1");
    let e = v.el1;
    // The EL1 registers by their _EL12 names (VHE).
    wr!("S3_5_C1_C0_0", e[0]); // SCTLR_EL12
    wr!("S3_5_C1_C0_2", e[1]); // CPACR_EL12
    wr!("S3_5_C2_C0_0", e[2]); // TTBR0_EL12
    wr!("S3_5_C2_C0_1", e[3]); // TTBR1_EL12
    wr!("S3_5_C2_C0_2", e[4]); // TCR_EL12
    wr!("S3_5_C5_C1_0", e[5]); // AFSR0_EL12
    wr!("S3_5_C5_C1_1", e[6]); // AFSR1_EL12
    wr!("S3_5_C5_C2_0", e[7]); // ESR_EL12
    wr!("S3_5_C6_C0_0", e[8]); // FAR_EL12
    wr!("S3_5_C10_C2_0", e[9]); // MAIR_EL12
    wr!("S3_5_C10_C3_0", e[10]); // AMAIR_EL12
    wr!("S3_5_C12_C0_0", e[11]); // VBAR_EL12
    wr!("S3_5_C13_C0_1", e[12]); // CONTEXTIDR_EL12
    wr!("S3_5_C14_C1_0", e[13]); // CNTKCTL_EL12
    wr!("S3_5_C4_C0_1", e[14]); // ELR_EL12
    wr!("S3_5_C4_C0_0", e[15]); // SPSR_EL12
    // Not renamed by VHE: the EL1 registers themselves.
    wr!("sp_el1", e[16]);
    wr!("tpidr_el1", e[17]);
    wr!("par_el1", e[18]);
    wr!("csselr_el1", e[19]);
    wr!("tpidrro_el0", e[20]);
    // The timer: the guest's own, masked while its interrupt waits in a
    // list register (`deliver`, just before).
    wr!("S3_5_C14_C3_2", v.tcval); // CNTV_CVAL_EL02
    wr!("S3_5_C14_C3_1", v.tctl_hw); // CNTV_CTL_EL02
    // The virtual CPU interface.
    wr!("S3_4_C12_C12_0", v.lr[0]);
    wr!("S3_4_C12_C12_1", v.lr[1]);
    wr!("S3_4_C12_C12_2", v.lr[2]);
    wr!("S3_4_C12_C12_3", v.lr[3]);
    wr!("S3_4_C12_C8_0", v.ap0); // ICH_AP0R0_EL2
    wr!("S3_4_C12_C9_0", v.ap1); // ICH_AP1R0_EL2
    wr!("S3_4_C12_C11_7", v.vmcr); // ICH_VMCR_EL2
    wr!("S3_4_C12_C11_0", 1); // ICH_HCR_EL2.En
    // Stage 2 and identity: vCPU n is affinity 0.0.0.n.
    wr!("vtcr_el2", VTCR);
    wr!("vttbr_el2", vttbr);
    wr!("vpidr_el2", rd!("midr_el1"));
    wr!("vmpidr_el2", 0x8000_0000 | (n as u64 & 0xff));
    wr!("cnthctl_el2", CNTHCTL_GUEST);
    wr!("hcr_el2", HCR_GUEST);
    unsafe { core::arch::asm!("isb", options(nomem, nostack)) };
    host_tpidr
}

fn leave(v: &mut Cpu, host_tpidr: u64) {
    wr!("hcr_el2", HCR_HOST);
    wr!("cnthctl_el2", CNTHCTL_HOST);
    unsafe { core::arch::asm!("isb", options(nomem, nostack)) };
    let e = &mut v.el1;
    e[0] = rd!("S3_5_C1_C0_0");
    e[1] = rd!("S3_5_C1_C0_2");
    e[2] = rd!("S3_5_C2_C0_0");
    e[3] = rd!("S3_5_C2_C0_1");
    e[4] = rd!("S3_5_C2_C0_2");
    e[5] = rd!("S3_5_C5_C1_0");
    e[6] = rd!("S3_5_C5_C1_1");
    e[7] = rd!("S3_5_C5_C2_0");
    e[8] = rd!("S3_5_C6_C0_0");
    e[9] = rd!("S3_5_C10_C2_0");
    e[10] = rd!("S3_5_C10_C3_0");
    e[11] = rd!("S3_5_C12_C0_0");
    e[12] = rd!("S3_5_C13_C0_1");
    e[13] = rd!("S3_5_C14_C1_0");
    e[14] = rd!("S3_5_C4_C0_1");
    e[15] = rd!("S3_5_C4_C0_0");
    e[16] = rd!("sp_el1");
    e[17] = rd!("tpidr_el1");
    e[18] = rd!("par_el1");
    e[19] = rd!("csselr_el1");
    e[20] = rd!("tpidrro_el0");
    wr!("tpidr_el1", host_tpidr);
    wr!("tpidrro_el0", 0);
    // The timer: what the guest wrote, if it wrote; then masked, so that it
    // never interrupts the core or another guest.
    let hw = rd!("S3_5_C14_C3_1") & 0b11; // ENABLE, IMASK (ISTATUS is read-only)
    if hw != v.tctl_hw & 0b11 {
        v.tctl = hw;
    }
    v.tcval = rd!("S3_5_C14_C3_2");
    wr!("S3_5_C14_C3_1", hw | 0b10);
    v.lr = [rd!("S3_4_C12_C12_0"), rd!("S3_4_C12_C12_1"), rd!("S3_4_C12_C12_2"), rd!("S3_4_C12_C12_3")];
    v.ap0 = rd!("S3_4_C12_C8_0");
    v.ap1 = rd!("S3_4_C12_C9_0");
    v.vmcr = rd!("S3_4_C12_C11_7");
    wr!("S3_4_C12_C11_0", 0);
    unsafe { core::arch::asm!("isb", options(nomem, nostack)) };
}

/// How many list registers the hardware has (at most the four saved).
fn n_lr() -> usize {
    ((rd!("S3_4_C12_C11_1") & 0x1f) as usize).wrapping_add(1).min(4) // ICH_VTR_EL2
}

/// vCPU `n`'s timer level and the interrupts waiting for it (its SGIs and
/// PPIs; the SPIs too, on vCPU 0), into free list registers.
fn deliver(v: &mut Vcpu, c: &mut Cpu, n: usize) {
    // Is the guest's timer interrupt asserted (enabled, not masked by the
    // guest, compare value reached)?
    let now = rd!("cntvct_el0");
    let fired = c.tctl & 0b11 == 0b01 && now >= c.tcval;
    let in_lr = |c: &Cpu, id: u32| c.lr.iter().take(n_lr()).any(|&l| l >> 62 != 0 && (l & 0xffff_ffff) as u32 == id);
    c.pend |= c.sgi_in.swap(0, Ordering::AcqRel);
    if fired && !in_lr(c, VTIMER) {
        c.pend |= 1u32 << VTIMER;
    }
    let Some(rd) = v.rd.get(n) else { return };
    for id in 0..LINES as u32 {
        let (waiting, gic) = if id < 32 { (c.pend & 1u32.wrapping_shl(id) != 0, rd) } else { (n == 0 && v.spi & 1u64.wrapping_shl(id.wrapping_sub(32)) != 0, &v.vgic) };
        if !waiting || !gic.enabled(id) || in_lr(c, id) {
            continue;
        }
        let prio = gic.prio(id) as u64;
        let Some(slot) = c.lr.iter_mut().take(n_lr()).find(|l| **l >> 62 == 0) else { break };
        // Pending, group 1, its priority, its INTID (no HW link: the core
        // keeps the physical side, the timer masked meanwhile).
        *slot = 1u64 << 62 | 1 << 60 | prio << 48 | id as u64;
        if id < 32 {
            c.pend &= !1u32.wrapping_shl(id);
        } else {
            v.spi &= !1u64.wrapping_shl(id.wrapping_sub(32));
        }
    }
    // Masked in the hardware while its interrupt is in a list register.
    c.tctl_hw = if in_lr(c, VTIMER) { c.tctl | 0b10 } else { c.tctl };
}

// --------------------------------------------------------------- PSCI ---

enum Psci {
    /// Back to the guest, with the answer in x0.
    Go,
    /// SYSTEM_OFF or SYSTEM_RESET: the VM ends.
    SystemOff,
    /// CPU_OFF: this vCPU's thread ends.
    CpuOff,
}

/// PSCI 1.0 (DEN0022) for vCPU `n` of VM `k`.
fn psci(v: &mut Vcpu, k: usize, n: usize, ctx: &mut Ctx) -> Psci {
    const VERSION: u32 = 0x8400_0000;
    const CPU_OFF: u32 = 0x8400_0002;
    const CPU_ON: u32 = 0xc400_0003;
    const AFFINITY_INFO: u32 = 0xc400_0004;
    const MIGRATE_INFO_TYPE: u32 = 0x8400_0006;
    const SYSTEM_OFF: u32 = 0x8400_0008;
    const SYSTEM_RESET: u32 = 0x8400_0009;
    const FEATURES: u32 = 0x8400_000a;
    const NOT_SUPPORTED: u64 = -1i64 as u64;
    const INVALID_PARAMETERS: u64 = -2i64 as u64;
    const ALREADY_ON: u64 = -4i64 as u64;
    const INTERNAL_FAILURE: u64 = -6i64 as u64;
    // A vCPU by its MPIDR: affinity 0.0.0.t, t below the VM's count.
    let target = |mpidr: u64| -> Option<usize> { (mpidr & 0xff_00ff_ff00 == 0 && ((mpidr & 0xff) as usize) < v.ncpu).then_some((mpidr & 0xff) as usize) };
    ctx.x[0] = match ctx.x[0] as u32 {
        VERSION => 0x1_0000,
        FEATURES => match ctx.x[1] as u32 {
            VERSION | CPU_OFF | CPU_ON | AFFINITY_INFO | MIGRATE_INFO_TYPE | SYSTEM_OFF | SYSTEM_RESET | FEATURES => 0,
            _ => NOT_SUPPORTED,
        },
        MIGRATE_INFO_TYPE => 2,
        SYSTEM_OFF | SYSTEM_RESET => return Psci::SystemOff,
        CPU_OFF => {
            if let Some(t) = v.thread.get_mut(n) {
                *t = NONE;
            }
            return Psci::CpuOff;
        }
        AFFINITY_INFO => match target(ctx.x[1]) {
            Some(t) if ctx.x[2] == 0 => (v.thread.get(t) == Some(&NONE)) as u64, // 0 on, 1 off
            _ => INVALID_PARAMETERS,
        },
        CPU_ON => match target(ctx.x[1]) {
            None => INVALID_PARAMETERS,
            Some(t) if v.thread.get(t) != Some(&NONE) => ALREADY_ON,
            Some(t) => match cpu(k, t) {
                None => INTERNAL_FAILURE,
                Some(c) => {
                    // Off, so no thread touches it: reset it, then its
                    // thread, recorded before the lock goes (`run`).
                    c.reset();
                    let mut first = Ctx { x: [0; 31], sp: 0, elr: ctx.x[2], spsr: 0x3c5, fpcr: 0, fpsr: 0, q: [0; 32], tpidr: 0 };
                    first.x[0] = ctx.x[3];
                    match crate::spawn_vcpu(k, first) {
                        Some(j) => {
                            if let Some(s) = v.thread.get_mut(t) {
                                *s = j;
                            }
                            0
                        }
                        None => INTERNAL_FAILURE, // its container's thread slots are all in use
                    }
                }
            },
        },
        _ => NOT_SUPPORTED,
    };
    Psci::Go
}

// ----------------------------------------------------- system registers --

/// A trapped system register access (ESR EC 0x18) by vCPU `n`. Only the
/// SGI registers are handled: a write sends the SGI to each vCPU it names
/// (to the others: into their `sgi_in`, and they are kicked).
fn sysreg(v: &mut Vcpu, k: usize, n: usize, c: &mut Cpu, ctx: &mut Ctx, esr: u64, kick: &mut u32) -> bool {
    let iss = esr & 0x1ff_ffff;
    let read = iss & 1 != 0;
    let rt = ((iss >> 5) & 0x1f) as usize;
    let (op0, op2, op1, crn, crm) = ((iss >> 20) & 3, (iss >> 17) & 7, (iss >> 14) & 7, (iss >> 10) & 0xf, (iss >> 1) & 0xf);
    // ICC_SGI1R_EL1, ICC_ASGI1R_EL1, ICC_SGI0R_EL1: 3, 0, c12, c11, {5, 6, 7}.
    if read || op0 != 3 || op1 != 0 || crn != 12 || crm != 11 || !(5..=7).contains(&op2) {
        return false;
    }
    let val = if rt == 31 { 0 } else { ctx.x.get(rt).copied().unwrap_or(0) };
    let id = ((val >> 24) & 0xf) as u32;
    let all = (1u32.wrapping_shl(v.ncpu as u32)).wrapping_sub(1);
    // IRM: every vCPU but the sender. Else the target list, if the rest of
    // the affinity (Aff1-3, RS) names our only cluster.
    let targets = if val >> 40 & 1 != 0 {
        all & !1u32.wrapping_shl(n as u32)
    } else if val & 0x00ff_f0ff_00ff_0000 == 0 {
        (val & 0xffff) as u32 & all
    } else {
        0
    };
    for t in 0..v.ncpu {
        if targets & 1u32.wrapping_shl(t as u32) == 0 {
            continue;
        }
        if t == n {
            c.pend |= 1u32.wrapping_shl(id);
        } else if v.thread.get(t).is_some_and(|&j| j != NONE) {
            if let Some(o) = cpu(k, t) {
                o.sgi_in.fetch_or(1u32.wrapping_shl(id), Ordering::AcqRel);
                *kick |= 1u32.wrapping_shl(t as u32);
            }
        }
    }
    true
}

// --------------------------------------------------------------- MMIO ---

/// A guest access with no stage-2 mapping (ESR EC 0x24): the GIC or the
/// UART, emulated. False for anything else, or one the syndrome does not
/// describe (no ISV).
fn mmio(v: &mut Vcpu, n: usize, ctx: &mut Ctx, esr: u64, kick: &mut u32) -> bool {
    let iss = esr & 0x1ff_ffff;
    if iss & 1 << 24 == 0 {
        return false;
    }
    let ipa = (rd!("hpfar_el2") & 0xff_ffff_fff0).wrapping_shl(8) | (rd!("far_el1") & 0xfff);
    let size = 1u32.wrapping_shl(((iss >> 22) & 3) as u32);
    let srt = ((iss >> 16) & 0x1f) as usize;
    let write = iss & 1 << 6 != 0;
    let mask = if size == 8 { u64::MAX } else { 1u64.wrapping_shl(size.wrapping_mul(8)).wrapping_sub(1) };
    let val = if srt == 31 { 0 } else { ctx.x.get(srt).copied().unwrap_or(0) & mask };
    let w = write.then_some(val);
    let r = if (GICD..GICD.wrapping_add(GICD_LEN)).contains(&ipa) {
        v.vgic.dist(ipa.wrapping_sub(GICD), w, size)
    } else if (GICR..GICR.wrapping_add(GICR_LEN)).contains(&ipa) {
        // vCPU f's frame (any vCPU may read another's), or nothing.
        let off = ipa.wrapping_sub(GICR);
        let f = (off / GICR_FRAME) as usize;
        let last = f.wrapping_add(1) == v.ncpu;
        match v.rd.get_mut(f) {
            Some(rd) if f < v.ncpu => rd.redist(off % GICR_FRAME, w, size, f, last),
            _ => 0,
        }
    } else if (UART..UART.wrapping_add(UART_LEN)).contains(&ipa) {
        v.uart.access(v.k, ipa.wrapping_sub(UART), w)
    } else if (VIRTIO..VIRTIO.wrapping_add(3 * VIRTIO_LEN)).contains(&ipa) {
        let mem = Gmem { ram: v.ram };
        let off = ipa.wrapping_sub(VIRTIO);
        let i = off / VIRTIO_LEN;
        let dev = match i {
            0 => Some(&mut v.console),
            1 => v.blk.as_mut(),
            _ => v.net.as_mut(),
        };
        match dev {
            Some(dev) => {
                let (r, raise) = dev.access(v.k, &mem, off % VIRTIO_LEN, w);
                if raise {
                    v.spi |= 1u64.wrapping_shl(VIRTIO_IRQ.wrapping_sub(32).wrapping_add(i as u32));
                    if n != 0 {
                        *kick |= 1; // SPIs go to vCPU 0
                    }
                }
                // The guest gave the card receive buffers: fill them now.
                if i == 2 && write && off % VIRTIO_LEN == 0x50 && val == 0 {
                    net_rx(v);
                }
                r
            }
            // No such device: the slot reads as DeviceID 0 (none).
            None => match (off % VIRTIO_LEN, write) {
                (0, false) => 0x7472_6976,
                (4, false) => 2,
                _ => 0,
            },
        }
    } else {
        return false;
    };
    if !write && srt != 31 {
        if let Some(x) = ctx.x.get_mut(srt) {
            *x = r & mask;
        }
    }
    true
}

// ---------------------------------------------------------------- GIC ---

/// INTIDs the virtual distributor has: SGIs, PPIs and 64 SPIs.
const LINES: usize = 96;

/// The guest's distributor and redistributor (IHI 0069), as a model: what
/// it writes is kept and read back, and decides which interrupts it may be
/// handed (`enabled`) and at which priority. Nothing reaches the physical
/// controller.
struct VGic {
    ctlr: u32,
    enabled: [u32; 3],
    group: [u32; 3],
    prio: [u8; LINES],
    cfg: [u32; 6],
    router: [u64; LINES],
}

impl VGic {
    const fn new() -> VGic {
        VGic { ctlr: 0, enabled: [0; 3], group: [0; 3], prio: [0; LINES], cfg: [0; 6], router: [0; LINES] }
    }

    fn enabled(&self, id: u32) -> bool {
        self.enabled.get((id / 32) as usize).is_some_and(|w| w & 1u32.wrapping_shl(id % 32) != 0)
    }

    fn prio(&self, id: u32) -> u8 {
        self.prio.get(id as usize).copied().unwrap_or(0xa0)
    }

    fn dist(&mut self, off: u64, write: Option<u64>, size: u32) -> u64 {
        let w = write.unwrap_or(0);
        let off = off as usize;
        match off {
            // CTLR: ARE and the group enables; DS reads as one; RWP clear.
            0x0000 => {
                if write.is_some() {
                    self.ctlr = w as u32 & 0x13;
                }
                (self.ctlr | 1 << 6) as u64
            }
            0x0004 => 2 | 9 << 19, // TYPER: 96 INTIDs, 10 ID bits, no LPIs
            0x0008 => 0x43b,       // IIDR
            0x0080..0x008c => self.bits(Bits::Group, off.wrapping_sub(0x80) / 4, write, false),
            0x0100..0x010c => self.bits(Bits::Enable, off.wrapping_sub(0x100) / 4, write, false),
            0x0180..0x018c => self.bits(Bits::Enable, off.wrapping_sub(0x180) / 4, write, true),
            0x0400..0x0460 => self.bytes(off.wrapping_sub(0x400), write, size),
            0x0c00..0x0c18 => self.cfg_reg(off.wrapping_sub(0xc00) / 4, write),
            0x6100..0x6400 => match self.router.get_mut(off.wrapping_sub(0x6000) / 8) {
                Some(r) => {
                    if write.is_some() {
                        *r = w & 0xff_00ff_ffff;
                    }
                    *r
                }
                None => 0,
            },
            0xffe8 => 0x3b, // PIDR2: GICv3
            _ => 0,
        }
    }

    /// Redistributor frame of vCPU `n` (`last`: the VM's last).
    fn redist(&mut self, off: u64, write: Option<u64>, size: u32, n: usize, last: bool) -> u64 {
        const SGI: usize = 0x1_0000;
        let off = off as usize;
        match off {
            0x0000 => 0,                                         // CTLR
            0x0004 => 0x43b,                                     // IIDR
            // TYPER: affinity 0.0.0.n, processor n, Last.
            0x0008 => (n as u64 & 0xff) << 32 | (n as u64 & 0xffff) << 8 | (last as u64) << 4,
            0x0014 => 0,                                         // WAKER: awake
            0xffe8 => 0x3b,                                      // PIDR2
            o if o == SGI + 0x080 => self.bits(Bits::Group, 0, write, false),
            o if o == SGI + 0x100 => self.bits(Bits::Enable, 0, write, false),
            o if o == SGI + 0x180 => self.bits(Bits::Enable, 0, write, true),
            o if (SGI + 0x400..SGI + 0x420).contains(&o) => self.bytes(o.wrapping_sub(SGI + 0x400), write, size),
            o if o == SGI + 0xc00 || o == SGI + 0xc04 => self.cfg_reg(o.wrapping_sub(SGI + 0xc00) / 4, write),
            _ => 0,
        }
    }

    fn bits(&mut self, r: Bits, i: usize, write: Option<u64>, clear: bool) -> u64 {
        let reg = match r {
            Bits::Group => self.group.get_mut(i),
            Bits::Enable => self.enabled.get_mut(i),
        };
        let Some(reg) = reg else { return 0 };
        if let Some(w) = write {
            let w = w as u32;
            *reg = match r {
                Bits::Group => w,
                Bits::Enable if clear => *reg & !w,
                Bits::Enable => *reg | w,
            };
        }
        *reg as u64
    }

    fn bytes(&mut self, at: usize, write: Option<u64>, size: u32) -> u64 {
        let mut v = 0u64;
        for k in 0..(size as usize).min(8) {
            if let Some(b) = self.prio.get_mut(at.wrapping_add(k)) {
                if let Some(w) = write {
                    *b = w.wrapping_shr((8 * k) as u32) as u8;
                }
                v |= (*b as u64).wrapping_shl((8 * k) as u32);
            }
        }
        v
    }

    fn cfg_reg(&mut self, i: usize, write: Option<u64>) -> u64 {
        match self.cfg.get_mut(i) {
            Some(c) => {
                if let Some(w) = write {
                    *c = w as u32;
                }
                *c as u64
            }
            None => 0,
        }
    }
}

#[derive(Clone, Copy)]
enum Bits {
    Group,
    Enable,
}

// --------------------------------------------------------------- UART ---

/// A 16550 seen through 32-bit registers 4 bytes apart (`reg-shift = 2`),
/// output only and polled (no interrupt in the device tree): the
/// transmitter is always empty, nothing is ever received. Lines go to the
/// core's console as `vm<k>: <line>`.
struct Uart {
    ier: u8,
    lcr: u8,
    mcr: u8,
    scr: u8,
    dll: u8,
    dlm: u8,
    line: [u8; 200],
    len: usize,
}

impl Uart {
    const fn new() -> Uart {
        Uart { ier: 0, lcr: 0, mcr: 0, scr: 0, dll: 0, dlm: 0, line: [0; 200], len: 0 }
    }

    fn access(&mut self, k: usize, off: u64, write: Option<u64>) -> u64 {
        let dlab = self.lcr & 0x80 != 0;
        let w = write.map(|w| w as u8);
        match (off / 4, w) {
            (0, Some(b)) if dlab => self.dll = b,
            (0, Some(b)) => self.put(k, b),
            (0, None) if dlab => return self.dll as u64,
            (0, None) => return 0,
            (1, Some(b)) if dlab => self.dlm = b,
            (1, Some(b)) => self.ier = b & 0x0f,
            (1, None) if dlab => return self.dlm as u64,
            (1, None) => return self.ier as u64,
            // IIR: FIFOs on; a transmitter-empty interrupt if enabled.
            (2, None) => return if self.ier & 0x02 != 0 { 0xc2 } else { 0xc1 },
            (3, Some(b)) => self.lcr = b,
            (3, None) => return self.lcr as u64,
            (4, Some(b)) => self.mcr = b,
            (4, None) => return self.mcr as u64,
            (5, None) => return 0x60, // LSR: THRE, TEMT
            (6, None) => return 0xb0, // MSR: DCD, DSR, CTS
            (7, Some(b)) => self.scr = b,
            (7, None) => return self.scr as u64,
            _ => {}
        }
        0
    }

    fn put(&mut self, k: usize, b: u8) {
        if b == b'\n' || self.len >= self.line.len() {
            let text = self.line.get(..self.len).unwrap_or(&[]);
            let text = core::str::from_utf8(text).unwrap_or("(not UTF-8)");
            println!("vm{k}: {}", text.trim_end_matches('\r'));
            self.len = 0;
            if b == b'\n' {
                return;
            }
        }
        if let Some(c) = self.line.get_mut(self.len) {
            *c = b;
            self.len = self.len.wrapping_add(1);
        }
    }
}

// -------------------------------------------------------- device tree ---

/// The guest's device tree, into `out`: its length, None if it did not
/// fit. Written here rather than copied, so it names exactly what the
/// guest is given.
fn device_tree(k: usize, out: &mut [u8], ram: u64, ncpu: usize) -> Option<usize> {
    let mut args = alloc::string::String::from("console=ttyS0 earlycon=uart8250,mmio32,0x9000000 rdinit=/init");
    for w in crate::cmd_words(k, "vmarg=") {
        args.push(' ');
        args.push_str(&w);
    }
    let mut f = Fdt::new();
    let hi = |x: u64| (x >> 32) as u32;
    let lo = |x: u64| x as u32;
    f.begin("");
    f.strs("compatible", &["linux,dummy-virt"]);
    f.cells("#address-cells", &[2]);
    f.cells("#size-cells", &[2]);
    f.cells("interrupt-parent", &[1]);
    f.begin("chosen");
    f.strs("bootargs", &[args.as_str()]);
    f.strs("stdout-path", &["/serial@9000000"]);
    f.end();
    f.begin("memory@40000000");
    f.strs("device_type", &["memory"]);
    f.cells("reg", &[hi(RAM_IPA), lo(RAM_IPA), hi(ram), lo(ram)]);
    f.end();
    f.begin("cpus");
    f.cells("#address-cells", &[1]);
    f.cells("#size-cells", &[0]);
    for n in 0..ncpu {
        f.begin(&alloc::format!("cpu@{n}"));
        f.strs("device_type", &["cpu"]);
        f.strs("compatible", &["arm,armv8"]);
        f.cells("reg", &[n as u32]);
        f.strs("enable-method", &["psci"]);
        f.end();
    }
    f.end();
    f.begin("psci");
    f.strs("compatible", &["arm,psci-1.0", "arm,psci-0.2"]);
    f.strs("method", &["hvc"]);
    f.end();
    f.begin("intc@8000000");
    f.strs("compatible", &["arm,gic-v3"]);
    f.cells("#interrupt-cells", &[3]);
    f.prop("interrupt-controller", &[]);
    f.cells("#redistributor-regions", &[1]);
    f.cells("reg", &[0, GICD as u32, 0, GICD_LEN as u32, 0, GICR as u32, 0, GICR_FRAME.wrapping_mul(ncpu as u64) as u32]);
    f.cells("phandle", &[1]);
    f.end();
    f.begin("timer");
    f.strs("compatible", &["arm,armv8-timer"]);
    f.cells("interrupts", &[1, 13, 4, 1, 14, 4, 1, 11, 4, 1, 10, 4]);
    f.prop("always-on", &[]);
    f.end();
    for (i, name) in ["virtio_mmio@a000000", "virtio_mmio@a000200", "virtio_mmio@a000400"].iter().enumerate() {
        f.begin(name);
        f.strs("compatible", &["virtio,mmio"]);
        f.cells("reg", &[0, VIRTIO.wrapping_add(VIRTIO_LEN.wrapping_mul(i as u64)) as u32, 0, VIRTIO_LEN as u32]);
        f.cells("interrupts", &[0, VIRTIO_IRQ.wrapping_sub(32).wrapping_add(i as u32), 1]);
        f.prop("dma-coherent", &[]);
        f.end();
    }
    f.begin("serial@9000000");
    f.strs("compatible", &["ns16550a"]);
    f.cells("reg", &[0, UART as u32, 0, UART_LEN as u32]);
    f.cells("reg-shift", &[2]);
    f.cells("reg-io-width", &[4]);
    f.cells("clock-frequency", &[1_843_200]);
    f.end();
    f.end();
    f.finish(out)
}

/// A flattened device tree writer (devicetree specification v0.4, §5),
/// into fixed buffers; an overflow is remembered and fails `finish`.
struct Fdt {
    st: [u8; 2048],
    st_len: usize,
    strs: [u8; 512],
    strs_len: usize,
    full: bool,
}

impl Fdt {
    fn new() -> Fdt {
        Fdt { st: [0; 2048], st_len: 0, strs: [0; 512], strs_len: 0, full: false }
    }

    fn put(&mut self, b: &[u8]) {
        let end = self.st_len.saturating_add(b.len());
        match self.st.get_mut(self.st_len..end) {
            Some(d) => {
                copy(d, b);
                self.st_len = end;
            }
            None => self.full = true,
        }
    }

    fn pad(&mut self) {
        while self.st_len % 4 != 0 && !self.full {
            self.put(&[0]);
        }
    }

    fn u32(&mut self, v: u32) {
        self.put(&v.to_be_bytes());
    }

    fn string(&mut self, name: &str) -> u32 {
        let n = name.as_bytes();
        let mut i = 0usize;
        while i < self.strs_len {
            let rest = self.strs.get(i..self.strs_len).unwrap_or(&[]);
            let len = rest.iter().position(|&c| c == 0).unwrap_or(rest.len());
            if rest.get(..len) == Some(n) {
                return i as u32;
            }
            i = i.saturating_add(len).saturating_add(1);
        }
        let at = self.strs_len;
        let end = at.saturating_add(n.len());
        let room = end < self.strs.len();
        match (self.strs.get_mut(at..end), room) {
            (Some(d), true) => {
                copy(d, n);
                if let Some(z) = self.strs.get_mut(end) {
                    *z = 0;
                }
                self.strs_len = end.saturating_add(1);
            }
            _ => self.full = true,
        }
        at as u32
    }

    fn begin(&mut self, name: &str) {
        self.u32(1);
        self.put(name.as_bytes());
        self.put(&[0]);
        self.pad();
    }

    fn end(&mut self) {
        self.u32(2);
    }

    fn prop(&mut self, name: &str, value: &[u8]) {
        let off = self.string(name);
        self.u32(3);
        self.u32(value.len() as u32);
        self.u32(off);
        self.put(value);
        self.pad();
    }

    fn cells(&mut self, name: &str, cells: &[u32]) {
        let off = self.string(name);
        self.u32(3);
        self.u32(cells.len().saturating_mul(4) as u32);
        self.u32(off);
        for &c in cells {
            self.u32(c);
        }
    }

    fn strs(&mut self, name: &str, list: &[&str]) {
        let len = list.iter().fold(0usize, |a, s| a.saturating_add(s.len()).saturating_add(1));
        let off = self.string(name);
        self.u32(3);
        self.u32(len as u32);
        self.u32(off);
        for s in list {
            self.put(s.as_bytes());
            self.put(&[0]);
        }
        self.pad();
    }

    fn finish(mut self, out: &mut [u8]) -> Option<usize> {
        self.u32(9);
        if self.full {
            return None;
        }
        let rsv = 40usize; // after the header: one empty reservation entry
        let st = rsv.saturating_add(16);
        let strs = st.saturating_add(self.st_len);
        let total = strs.saturating_add(self.strs_len);
        let fields: [u32; 10] = [0xd00d_feed, total as u32, st as u32, strs as u32, rsv as u32, 17, 16, 0, self.strs_len as u32, self.st_len as u32];
        for (i, f) in fields.iter().enumerate() {
            copy(out.get_mut(i.saturating_mul(4)..i.saturating_mul(4).saturating_add(4))?, &f.to_be_bytes());
        }
        out.get_mut(rsv..st)?.fill(0);
        copy(out.get_mut(st..strs)?, self.st.get(..self.st_len)?);
        copy(out.get_mut(strs..total)?, self.strs.get(..self.strs_len)?);
        Some(total)
    }
}

/// The address of guest RAM byte `off` as the core sees it through the
/// process's window (for tests and messages).
#[allow(dead_code)]
pub fn window_of(off: u64) -> u64 {
    mmu::APP_START.wrapping_add(off)
}

// ------------------------------------------------------------- virtio ---

const DEV_CONSOLE: u32 = 3;
/// Entries per queue the device offers (and accepts at most).
const QMAX: u16 = 64;

/// The guest's RAM, read and written by guest physical address through the
/// process's window (`load` was given it; the vCPU's core has the process's
/// tables installed). Every access is bounds-checked against the RAM: a
/// guest address outside it reads as nothing and writes nowhere.
struct Gmem {
    ram: u64,
}

impl Gmem {
    /// Window address of `[ipa, ipa + len)`, if all of it is guest RAM.
    fn at(&self, ipa: u64, len: u64) -> Option<u64> {
        let off = ipa.checked_sub(RAM_IPA)?;
        if len > self.ram || off > self.ram.wrapping_sub(len) {
            return None;
        }
        Some(mmu::APP_START.wrapping_add(off))
    }

    fn rd(&self, ipa: u64, n: u64) -> Option<u64> {
        let a = self.at(ipa, n)?;
        let mut v = 0u64;
        for i in 0..n.min(8) {
            let b = unsafe { core::ptr::read_volatile(a.wrapping_add(i) as *const u8) };
            v |= (b as u64).wrapping_shl((8 * i) as u32);
        }
        Some(v)
    }

    fn wr(&self, ipa: u64, n: u64, v: u64) -> bool {
        let Some(a) = self.at(ipa, n) else { return false };
        for i in 0..n.min(8) {
            unsafe { core::ptr::write_volatile(a.wrapping_add(i) as *mut u8, v.wrapping_shr((8 * i) as u32) as u8) };
        }
        true
    }
}

#[derive(Clone, Copy)]
struct Queue {
    num: u16,
    ready: bool,
    desc: u64,
    avail: u64,
    used: u64,
    /// The next avail ring entry the device has not taken.
    next: u16,
}

const NO_QUEUE: Queue = Queue { num: 0, ready: false, desc: 0, avail: 0, used: 0, next: 0 };

/// A virtio-mmio device (virtio 1.2 §4.2.2, version 2 registers) on the
/// device side: the guest is the driver, and everything it puts in its
/// rings is untrusted. A ring that names something outside the guest's RAM,
/// a descriptor index past the queue or a chain longer than the queue
/// sets DEVICE_NEEDS_RESET and the queue stops: the guest hurts only
/// itself. So far only the console (device 3, no features beyond
/// VERSION_1): its transmit queue is printed, its receive queue never
/// filled.
struct Virtio {
    kind: u32,
    status: u32,
    dev_sel: u32,
    drv_sel: u32,
    drv_features: u64,
    qsel: u32,
    q: [Queue; 2],
    isr: u32,
    line: [u8; 200],
    len: usize,
    /// A block device: its size in sectors (the process's volume), and a
    /// buffer for one 4 KiB request to it.
    cap: u64,
    buf: Vec<u8>,
    /// A network card: its MAC, and a frame for the guest that is waiting
    /// for a receive buffer.
    mac: [u8; 6],
    rx: Option<Vec<u8>>,
}

const VIRTIO_F_VERSION_1: u64 = 1 << 32;
const NEEDS_RESET: u32 = 0x40;

impl Virtio {
    const fn new(kind: u32) -> Virtio {
        Virtio { kind, status: 0, dev_sel: 0, drv_sel: 0, drv_features: 0, qsel: 0, q: [NO_QUEUE; 2], isr: 0, line: [0; 200], len: 0, cap: 0, buf: Vec::new(), mac: [0; 6], rx: None }
    }

    /// A block device of `cap` sectors.
    fn blk(cap: u64) -> Virtio {
        let mut v = Virtio::new(DEV_BLK);
        v.cap = cap;
        v.buf = alloc::vec![0; CHUNK];
        v
    }

    /// The device, reset by the guest: its kind and its disk stay.
    fn reset(&mut self) {
        let (cap, buf, mac) = (self.cap, core::mem::take(&mut self.buf), self.mac);
        *self = Virtio::new(self.kind);
        self.cap = cap;
        self.buf = buf;
        self.mac = mac;
    }

    fn name(&self) -> &'static str {
        match self.kind {
            DEV_BLK => "disk",
            DEV_NET => "network card",
            _ => "console",
        }
    }

    fn features(&self) -> u64 {
        match self.kind {
            // The disk is in 4 KiB blocks (its requests are), and takes a
            // flush (every write is done when the device completes it).
            DEV_BLK => VIRTIO_F_VERSION_1 | BLK_F_BLK_SIZE | BLK_F_FLUSH,
            // The card has the core's MAC; no offloads: the guest computes
            // its own checksums and sends whole frames.
            DEV_NET => VIRTIO_F_VERSION_1 | NET_F_MAC,
            _ => VIRTIO_F_VERSION_1,
        }
    }

    /// The device configuration from byte `off` on, as a little-endian
    /// word (the guest reads it a byte, a half or a word at a time).
    fn config(&self, off: u64) -> u32 {
        // virtio-net: mac[6]. virtio-blk: capacity (u64) at 0, blk_size
        // (u32) at 0x14. The console: cols, rows, ports, all 0.
        let mut c = [0u8; 0x18];
        match self.kind {
            DEV_NET => {
                for (d, m) in c.iter_mut().zip(self.mac) {
                    *d = m;
                }
            }
            DEV_BLK => {
                for (d, b) in c.iter_mut().zip(self.cap.to_le_bytes()) {
                    *d = b;
                }
                if let Some(d) = c.get_mut(0x14..0x18) {
                    for (d, b) in d.iter_mut().zip((CHUNK as u32).to_le_bytes()) {
                        *d = b;
                    }
                }
            }
            _ => {}
        }
        let b = |i: u64| c.get(off.wrapping_add(i) as usize).copied().unwrap_or(0) as u32;
        b(0) | b(1) << 8 | b(2) << 16 | b(3) << 24
    }

    /// A register access: the value read, and whether the device now
    /// interrupts the guest.
    fn access(&mut self, k: usize, mem: &Gmem, off: u64, write: Option<u64>) -> (u64, bool) {
        let w = write.unwrap_or(0) as u32;
        let qs = self.qsel as usize;
        let mut irq = false;
        let r: u32 = match (off, write.is_some()) {
            (0x000, false) => 0x7472_6976, // "virt"
            (0x004, false) => 2,
            (0x008, false) => self.kind,
            (0x00c, false) => 0x4c41_4221, // vendor: "!BAL"
            (0x010, false) => self.features().wrapping_shr(32u32.wrapping_mul(self.dev_sel.min(1))) as u32 & if self.dev_sel < 2 { u32::MAX } else { 0 },
            (0x014, true) => {
                self.dev_sel = w;
                0
            }
            (0x020, true) => {
                match self.drv_sel {
                    0 => self.drv_features = self.drv_features & !0xffff_ffff | w as u64,
                    1 => self.drv_features = self.drv_features & 0xffff_ffff | (w as u64) << 32,
                    _ => {}
                }
                0
            }
            (0x024, true) => {
                self.drv_sel = w;
                0
            }
            (0x030, true) => {
                self.qsel = w;
                0
            }
            (0x034, false) => {
                if qs < self.q.len() {
                    QMAX as u32
                } else {
                    0
                }
            }
            (0x038, true) => {
                if let Some(q) = self.q.get_mut(qs) {
                    q.num = if w > 0 && w <= QMAX as u32 && w.is_power_of_two() { w as u16 } else { 0 };
                }
                0
            }
            (0x044, false) => self.q.get(qs).map_or(0, |q| q.ready as u32),
            (0x044, true) => {
                if let Some(q) = self.q.get_mut(qs) {
                    q.ready = w & 1 != 0 && q.num != 0;
                    q.next = 0;
                }
                0
            }
            (0x050, true) => {
                irq = self.notify(k, mem, w as usize);
                0
            }
            (0x060, false) => self.isr,
            (0x064, true) => {
                self.isr &= !w;
                0
            }
            (0x070, false) => self.status,
            (0x070, true) => {
                if w == 0 {
                    self.reset();
                } else {
                    let mut st = w & 0xff;
                    // FEATURES_OK only for a subset of ours that has VERSION_1.
                    if st & 8 != 0 && (self.drv_features & !self.features() != 0 || self.drv_features & VIRTIO_F_VERSION_1 == 0) {
                        st &= !8;
                    }
                    self.status = st | self.status & NEEDS_RESET;
                }
                0
            }
            (0x080..=0x0a4, true) => {
                if let Some(q) = self.q.get_mut(qs) {
                    let w = w as u64;
                    match off {
                        0x080 => q.desc = q.desc & !0xffff_ffff | w,
                        0x084 => q.desc = q.desc & 0xffff_ffff | w << 32,
                        0x090 => q.avail = q.avail & !0xffff_ffff | w,
                        0x094 => q.avail = q.avail & 0xffff_ffff | w << 32,
                        0x0a0 => q.used = q.used & !0xffff_ffff | w,
                        0x0a4 => q.used = q.used & 0xffff_ffff | w << 32,
                        _ => {}
                    }
                }
                0
            }
            (0x0fc, false) => 0, // config generation
            (0x100..=0x1ff, false) => self.config(off.wrapping_sub(0x100)),
            _ => 0,
        };
        (r as u64, irq)
    }

    /// The guest says queue `n` has new buffers. True if any were used (the
    /// guest is interrupted).
    fn notify(&mut self, k: usize, mem: &Gmem, n: usize) -> bool {
        // The console's transmit queue (1) and the disk's request queue (0)
        // have work; the console's receive queue keeps its buffers.
        let work = if self.kind == DEV_BLK { 0 } else { 1 };
        let mut sent: Vec<Vec<u8>> = Vec::new();
        if n != work || self.status & NEEDS_RESET != 0 || self.status & 4 == 0 {
            return false;
        }
        let Some(q) = self.q.get(n).copied() else { return false };
        if !q.ready {
            return false;
        }
        let num = q.num as u64;
        let mut q = q;
        let mut used_any = false;
        let mut bad = false;
        // At most one queue's worth per notify: a guest cannot keep the
        // core here.
        for _ in 0..num {
            let Some(avail_idx) = mem.rd(q.avail.wrapping_add(2), 2) else {
                bad = true;
                break;
            };
            if avail_idx as u16 == q.next {
                break;
            }
            let slot = (q.next as u64) % num;
            let Some(head) = mem.rd(q.avail.wrapping_add(4).wrapping_add(slot.wrapping_mul(2)), 2) else {
                bad = true;
                break;
            };
            // The chain: never past the queue's length or `MAX_CHAIN`, every
            // descriptor inside the guest's RAM.
            let Some((chain, len)) = walk(mem, &q, head) else {
                bad = true;
                break;
            };
            let chain = chain.get(..len).unwrap_or(&[]);
            let written = match self.kind {
                DEV_BLK => self.request(k, mem, chain),
                DEV_NET => frame(mem, chain).map(|f| {
                    sent.push(f);
                    0
                }),
                _ => Some(self.transmit(k, mem, chain)),
            };
            let Some(written) = written else {
                bad = true;
                break;
            };
            let Some(used_idx) = mem.rd(q.used.wrapping_add(2), 2) else {
                bad = true;
                break;
            };
            let e = q.used.wrapping_add(4).wrapping_add((used_idx % num).wrapping_mul(8));
            if !(mem.wr(e, 4, head) && mem.wr(e.wrapping_add(4), 4, written as u64)) {
                bad = true;
                break;
            }
            unsafe { core::arch::asm!("dmb ish", options(nostack)) };
            if !mem.wr(q.used.wrapping_add(2), 2, used_idx.wrapping_add(1) & 0xffff) {
                bad = true;
                break;
            }
            q.next = q.next.wrapping_add(1);
            used_any = true;
        }
        if let Some(slot) = self.q.get_mut(n) {
            *slot = q;
        }
        if !sent.is_empty() {
            net_tx(k, sent);
        }
        if bad {
            println!("core: vm{k}: its virtio {}'s ring names memory outside its RAM, or a descriptor past the queue, or a malformed request: the device stops until the guest resets it", self.name());
            self.status |= NEEDS_RESET;
            self.isr |= 2; // configuration change: the guest sees NEEDS_RESET
            return true;
        }
        if used_any {
            self.isr |= 1;
        }
        used_any
    }

    /// The console's transmit queue: print what the guest wrote. Nothing is
    /// written into the chain.
    fn transmit(&mut self, k: usize, mem: &Gmem, chain: &[Desc]) -> u32 {
        for d in chain {
            if d.flags & DESC_WRITE == 0 {
                for j in 0..(d.len as u64).min(4096) {
                    if let Some(b) = mem.rd(d.addr.wrapping_add(j), 1) {
                        self.put(k, b as u8);
                    }
                }
            }
        }
        0
    }

    /// A disk request (virtio 1.2 §5.2.6): a header the device reads, the
    /// data, and a status byte it writes. The bytes written into the chain,
    /// or `None` if the chain is not a request at all.
    fn request(&mut self, k: usize, mem: &Gmem, chain: &[Desc]) -> Option<u32> {
        let (hdr, rest) = chain.split_first()?;
        let (st, data) = rest.split_last()?;
        if hdr.flags & DESC_WRITE != 0 || hdr.len < 16 || st.flags & DESC_WRITE == 0 || st.len < 1 {
            return None;
        }
        let ty = mem.rd(hdr.addr, 4)?;
        let sector = mem.rd(hdr.addr.wrapping_add(8), 8)?;
        let (status, n) = match ty {
            BLK_T_IN | BLK_T_OUT => self.rw(k, mem, ty == BLK_T_OUT, sector, data),
            BLK_T_FLUSH => (BLK_S_OK, 0),
            _ => (BLK_S_UNSUPP, 0),
        };
        if !mem.wr(st.addr, 1, status) {
            return None;
        }
        Some(n.wrapping_add(1))
    }

    /// Read or write the data of a request at `sector`: its status and the
    /// bytes written into the chain. Whole 4 KiB blocks, inside the disk,
    /// each data buffer the right way round; anything else is an I/O error.
    fn rw(&mut self, k: usize, mem: &Gmem, write: bool, sector: u64, data: &[Desc]) -> (u64, u32) {
        let mut total = 0u64;
        for d in data {
            // Written by the device for a read, read by it for a write.
            if (d.flags & DESC_WRITE != 0) == write {
                return (BLK_S_IOERR, 0);
            }
            total = total.wrapping_add(d.len as u64);
        }
        let chunk = CHUNK as u64;
        let blocks = total / chunk;
        let end = sector.checked_add(total / 512);
        if total % chunk != 0 || sector % (chunk / 512) != 0 || end.is_none_or(|e| e > self.cap) || self.buf.len() != CHUNK {
            return (BLK_S_IOERR, 0);
        }
        for b in 0..blocks {
            let at = sector.wrapping_add(b.wrapping_mul(chunk / 512));
            let off = b.wrapping_mul(chunk);
            let ok = if write { gather(mem, data, off, &mut self.buf) && disk(k, true, at, &mut self.buf) } else { disk(k, false, at, &mut self.buf) && scatter(mem, data, off, &self.buf) };
            if !ok {
                return (BLK_S_IOERR, 0);
            }
        }
        (BLK_S_OK, if write { 0 } else { total as u32 })
    }

    fn put(&mut self, k: usize, b: u8) {
        if b == b'\n' || self.len >= self.line.len() {
            let text = self.line.get(..self.len).unwrap_or(&[]);
            let text = core::str::from_utf8(text).unwrap_or("(not UTF-8)");
            println!("vm{k} hvc0: {}", text.trim_end_matches('\r'));
            self.len = 0;
            if b == b'\n' {
                return;
            }
        }
        if let Some(c) = self.line.get_mut(self.len) {
            *c = b;
            self.len = self.len.wrapping_add(1);
        }
    }
}

/// One descriptor of a chain, as read (once) from the guest's table.
#[derive(Clone, Copy)]
struct Desc {
    addr: u64,
    len: u32,
    flags: u16,
}

const DESC_NEXT: u16 = 1;
const DESC_WRITE: u16 = 2;
/// The longest chain a device takes: a disk request is a header, its data
/// and a status byte.
const MAX_CHAIN: usize = 16;

/// The chain from descriptor `head` of `q`: its descriptors and how many.
/// `None` if a descriptor index is past the queue, the chain is longer than
/// the queue or `MAX_CHAIN`, a descriptor is indirect, or a descriptor or
/// its buffer is outside the guest's RAM.
fn walk(mem: &Gmem, q: &Queue, head: u64) -> Option<([Desc; MAX_CHAIN], usize)> {
    let num = q.num as u64;
    let mut out = [Desc { addr: 0, len: 0, flags: 0 }; MAX_CHAIN];
    let mut i = head;
    for n in 0..MAX_CHAIN.min(num as usize) {
        if i >= num {
            return None;
        }
        let d = q.desc.wrapping_add(i.wrapping_mul(16));
        let addr = mem.rd(d, 8)?;
        let len = mem.rd(d.wrapping_add(8), 4)? as u32;
        let flags = mem.rd(d.wrapping_add(12), 2)? as u16;
        let next = mem.rd(d.wrapping_add(14), 2)?;
        if flags & !(DESC_NEXT | DESC_WRITE) != 0 {
            return None; // indirect (not offered) or unknown
        }
        mem.at(addr, len as u64)?;
        *out.get_mut(n)? = Desc { addr, len, flags };
        if flags & DESC_NEXT == 0 {
            return Some((out, n.wrapping_add(1)));
        }
        i = next;
    }
    None
}

/// Copy `buf.len()` bytes from the guest's buffers `data`, taken as one run
/// of bytes, starting `off` bytes in.
fn gather(mem: &Gmem, data: &[Desc], off: u64, buf: &mut [u8]) -> bool {
    each(mem, data, off, buf.len() as u64, |i, a| match (buf.get_mut(i as usize), mem.rd(a, 1)) {
        (Some(b), Some(v)) => {
            *b = v as u8;
            true
        }
        _ => false,
    })
}

/// Copy `buf` into the guest's buffers `data` from `off` bytes in.
fn scatter(mem: &Gmem, data: &[Desc], off: u64, buf: &[u8]) -> bool {
    each(mem, data, off, buf.len() as u64, |i, a| buf.get(i as usize).is_some_and(|b| mem.wr(a, 1, *b as u64)))
}

/// `f(i, ipa)` for byte `i` of `n` at offset `off` into the run of bytes
/// `data` describes, `ipa` its guest address. False if `f` is, or the run
/// is shorter.
fn each(_mem: &Gmem, data: &[Desc], off: u64, n: u64, mut f: impl FnMut(u64, u64) -> bool) -> bool {
    let mut base = 0u64; // offset of the current buffer in the run
    let mut i = 0u64;
    for d in data {
        let len = d.len as u64;
        while i < n {
            let at = off.wrapping_add(i);
            if at < base || at.wrapping_sub(base) >= len {
                break;
            }
            if !f(i, d.addr.wrapping_add(at.wrapping_sub(base))) {
                return false;
            }
            i = i.wrapping_add(1);
        }
        base = base.wrapping_add(len);
    }
    i == n
}

/// One 4 KiB block of VM `k`'s disk (its volume), under the core's lock.
fn disk(k: usize, write: bool, sector: u64, buf: &mut [u8]) -> bool {
    let Some(_g) = crate::shared() else { return false };
    crate::vol::raw(k, write, sector, buf)
}

const DEV_BLK: u32 = 2;
const CHUNK: usize = 4096;
const BLK_F_BLK_SIZE: u64 = 1 << 6;
const BLK_F_FLUSH: u64 = 1 << 9;
const BLK_T_IN: u64 = 0;
const BLK_T_OUT: u64 = 1;
const BLK_T_FLUSH: u64 = 4;
const BLK_S_OK: u64 = 0;
const BLK_S_IOERR: u64 = 1;
const BLK_S_UNSUPP: u64 = 2;

const DEV_NET: u32 = 1;
const NET_F_MAC: u64 = 1 << 5;
/// `virtio_net_hdr` with VERSION_1: 12 bytes before each frame.
const NET_HDR: usize = 12;
const MAX_FRAME: usize = 1514;

/// Process `k` has ports (`net=` first on its command line): its VM gets a
/// network card.
fn has_net(k: usize) -> bool {
    crate::cmd_text(k).is_some_and(|t| t.split_whitespace().next().is_some_and(|w| w.starts_with("net=")))
}

/// The core gave VM `k` its ports (`core.rs`, under the lock): its card
/// takes the core's MAC.
pub fn start_net(k: usize, mac: [u8; 6]) {
    if let Some(n) = vcpu(k).and_then(|v| v.net.as_mut()) {
        n.mac = mac;
    }
}

/// The frame a transmit chain carries, without its header: everything the
/// device reads, at most one Ethernet frame. `None` if longer (malformed).
fn frame(mem: &Gmem, chain: &[Desc]) -> Option<Vec<u8>> {
    let mut f = Vec::new();
    let mut skip = NET_HDR as u64;
    for d in chain {
        if d.flags & DESC_WRITE != 0 {
            continue;
        }
        for j in 0..d.len as u64 {
            if skip > 0 {
                skip = skip.wrapping_sub(1);
                continue;
            }
            if f.len() >= MAX_FRAME {
                return None;
            }
            f.push(mem.rd(d.addr.wrapping_add(j), 1)? as u8);
        }
    }
    Some(f)
}

/// Put what the guest sent on the wire, each frame as from the process's
/// TCP server: the verified checks of `netd_send` decide.
fn net_tx(k: usize, frames: Vec<Vec<u8>>) {
    let Some(mut g) = crate::shared() else { return };
    let Some(n) = g.net.as_mut() else { return };
    for f in frames {
        let mut m = Vec::with_capacity(f.len().wrapping_add(1));
        m.push(1u8); // netd to core: Frame
        m.extend_from_slice(&f);
        n.netd_send(k as u8, &m);
    }
}

/// Fill the guest's receive buffers with the frames the core has for it
/// (its TCP server's inbox: `netd_recv`), at most a queue's worth.
fn net_rx(v: &mut Vcpu) {
    let k = v.k;
    let mem = Gmem { ram: v.ram };
    let Some(dev) = v.net.as_mut() else { return };
    if dev.status & 4 == 0 || dev.status & NEEDS_RESET != 0 {
        return;
    }
    let Some(mut q) = dev.q.first().copied() else { return };
    if !q.ready {
        return;
    }
    let num = q.num as u64;
    let mut used_any = false;
    let mut bad = false;
    for _ in 0..num {
        if dev.rx.is_none() {
            dev.rx = next_frame(k);
        }
        let Some(f) = dev.rx.as_ref() else { break };
        let Some(avail_idx) = mem.rd(q.avail.wrapping_add(2), 2) else {
            bad = true;
            break;
        };
        if avail_idx as u16 == q.next {
            break; // no buffer: the frame waits
        }
        let slot = (q.next as u64) % num;
        let Some(head) = mem.rd(q.avail.wrapping_add(4).wrapping_add(slot.wrapping_mul(2)), 2) else {
            bad = true;
            break;
        };
        let Some((chain, len)) = walk(&mem, &q, head) else {
            bad = true;
            break;
        };
        let chain = chain.get(..len).unwrap_or(&[]);
        if chain.iter().any(|d| d.flags & DESC_WRITE == 0) {
            bad = true;
            break;
        }
        // The header (num_buffers = 1, nothing else), then the frame; a
        // frame longer than the buffers is dropped (the buffer is returned
        // empty but for the header).
        let mut hdr = [0u8; NET_HDR];
        hdr[10] = 1;
        let room: u64 = chain.iter().map(|d| d.len as u64).fold(0, |a, b| a.wrapping_add(b));
        let total = (NET_HDR as u64).wrapping_add(f.len() as u64);
        let written = if total <= room && scatter(&mem, chain, 0, &hdr) && scatter(&mem, chain, NET_HDR as u64, f) {
            total
        } else {
            0
        };
        dev.rx = None;
        let Some(used_idx) = mem.rd(q.used.wrapping_add(2), 2) else {
            bad = true;
            break;
        };
        let e = q.used.wrapping_add(4).wrapping_add((used_idx % num).wrapping_mul(8));
        if !(mem.wr(e, 4, head) && mem.wr(e.wrapping_add(4), 4, written)) {
            bad = true;
            break;
        }
        unsafe { core::arch::asm!("dmb ish", options(nostack)) };
        if !mem.wr(q.used.wrapping_add(2), 2, used_idx.wrapping_add(1) & 0xffff) {
            bad = true;
            break;
        }
        q.next = q.next.wrapping_add(1);
        used_any = true;
    }
    if let Some(s) = dev.q.get_mut(0) {
        *s = q;
    }
    if bad {
        println!("core: vm{k}: its virtio network card's ring names memory outside its RAM, or a descriptor past the queue, or a malformed request: the device stops until the guest resets it");
        dev.status |= NEEDS_RESET;
        dev.isr |= 2;
        used_any = true;
    } else if used_any {
        dev.isr |= 1;
    }
    if used_any {
        v.spi |= 1u64.wrapping_shl(VIRTIO_IRQ.wrapping_sub(32).wrapping_add(2));
    }
}

/// The next frame the core has for VM `k`, if any (its TCP server's
/// messages that are not frames are dropped: the guest has no sockets in
/// the core).
fn next_frame(k: usize) -> Option<Vec<u8>> {
    let mut g = crate::shared()?;
    let n = g.net.as_mut()?;
    for _ in 0..8 {
        let m = n.netd_recv(k as u8, 0)??;
        if m.first() == Some(&2) {
            return m.get(1..).map(<[u8]>::to_vec);
        }
    }
    None
}
