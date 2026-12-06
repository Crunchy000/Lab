//! The interrupt controller, GICv2 or GICv3, whichever the device tree
//! names (`hw::GicInfo`): QEMU's `-M virt` has a GICv2 unless asked for
//! `gic-version=3`, a Raspberry Pi 5 a GIC-400 (GICv2), and an AWS Graviton
//! machine a GICv3. The core uses the same few things of either:
//!
//! * per core: the tick and nap timers (PPIs) and a wake-up SGI, enabled
//!   and at one priority (`cpu_init`); acknowledging and ending an
//!   interrupt (`ack`, `eoi`);
//! * shared: a device's interrupt (SPI) let through to one core or none
//!   (`spi_init`, `watch`), whether it is pending (`pending`, `clear`), and
//!   SGIs to a set of cores (`sgi`, `sgi_others`).
//!
//! GICv2 is reached through its memory-mapped CPU interface; GICv3 through
//! the system registers (ICC_*), with each core's redistributor for its
//! PPIs and SGIs and affinity routing for SPIs (GICv3 architecture
//! specification, IHI 0069). Every register access is one plain load or
//! store (`hw::mmio`): under KVM the host must decode it.
//!
//! Each core records its MPIDR affinity at `cpu_init`; an SGI or a routed
//! SPI names a core by it, so cores need not be numbered as their Aff0 (on
//! Graviton each core is its own Aff1).

use crate::arch;
use crate::hw;
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

/// QEMU `-M virt`'s GICv2, when the device tree names no controller.
const V2_DIST: usize = 0x0800_0000;
const V2_CPU: usize = 0x0801_0000;

static V3: AtomicBool = AtomicBool::new(false);
static DIST: AtomicUsize = AtomicUsize::new(V2_DIST);
static CPU: AtomicUsize = AtomicUsize::new(V2_CPU);
static CPU_LEN: AtomicUsize = AtomicUsize::new(0);
/// Each core's MPIDR affinity (Aff3 << 32 | Aff2 << 16 | Aff1 << 8 | Aff0)
/// and, on GICv3, its redistributor (0: not found).
static AFF: [AtomicU64; arch::MAX_CORES] = [const { AtomicU64::new(0) }; arch::MAX_CORES];
static REDIST: [AtomicUsize; arch::MAX_CORES] = [const { AtomicUsize::new(0) }; arch::MAX_CORES];

fn w32(a: usize, v: u32) {
    unsafe { hw::mmio::w32(a, v) }
}
fn r32(a: usize) -> u32 {
    unsafe { hw::mmio::r32(a) }
}
fn w8(a: usize, v: u8) {
    unsafe { hw::mmio::w8(a, v) }
}

fn dist() -> usize {
    DIST.load(Ordering::Relaxed)
}

pub fn is_v3() -> bool {
    V3.load(Ordering::Relaxed)
}

pub fn describe() -> &'static str {
    if is_v3() {
        "GICv3 (system registers, redistributors, affinity routing)"
    } else {
        "GICv2"
    }
}

// GICv3 distributor and redistributor registers (IHI 0069, §12).
const GICD_CTLR_RWP: u32 = 1 << 31;
const GICD_IGROUPR: usize = 0x080;
const GICD_IROUTER: usize = 0x6000;
const GICR_TYPER: usize = 0x08;
const GICR_WAKER: usize = 0x14;
/// A redistributor's second frame, for SGIs and PPIs.
const SGI_BASE: usize = 0x1_0000;

/// Once, on the boot core, before any `cpu_init`: find the controller and
/// switch its distributor on (GICv3: affinity routing, group 1, every SPI
/// in group 1).
pub fn init() {
    if let Some(g) = hw::gic_info() {
        V3.store(g.v3, Ordering::Relaxed);
        DIST.store(g.dist as usize, Ordering::Relaxed);
        CPU.store(g.cpu as usize, Ordering::Relaxed);
        CPU_LEN.store(g.cpu_len as usize, Ordering::Relaxed);
    }
    let d = dist();
    if !is_v3() {
        w32(d, 1); // distributor on
        return;
    }
    w32(d, 0);
    wait_rwp();
    for i in 1..lines() / 32 {
        w32(d.wrapping_add(GICD_IGROUPR).wrapping_add(i.wrapping_mul(4)), 0xffff_ffff);
    }
    // ARE_NS (bit 4) and EnableGrp1NS (bit 1), as the non-secure view (and
    // the single-security-state view, DS = 1) both number them.
    w32(d, 1 << 4 | 1 << 1);
    wait_rwp();
}

/// Wait (bounded) until the distributor has applied the last write to its
/// control or enable registers.
fn wait_rwp() {
    for _ in 0..1_000_000 {
        if r32(dist()) & GICD_CTLR_RWP == 0 {
            return;
        }
        core::hint::spin_loop();
    }
}

fn mpidr_aff() -> u64 {
    let m: u64;
    unsafe { core::arch::asm!("mrs {}, mpidr_el1", out(reg) m, options(nomem, nostack)) };
    (m & 0xff_00ff_ffff) as u64
}

/// GICR_TYPER's affinity field for an MPIDR affinity.
fn typer_aff(aff: u64) -> u64 {
    (aff >> 32 & 0xff) << 24 | (aff & 0xff_ffff)
}

/// This core's redistributor: the frame whose GICR_TYPER names its
/// affinity, walking the region until the frame marked last.
fn find_redist(aff: u64) -> usize {
    let (base, len) = (CPU.load(Ordering::Relaxed), CPU_LEN.load(Ordering::Relaxed));
    let mut at = base;
    while at.saturating_add(0x2_0000) <= base.saturating_add(len) {
        let lo = r32(at.wrapping_add(GICR_TYPER)) as u64;
        let hi = r32(at.wrapping_add(GICR_TYPER + 4)) as u64;
        if hi == typer_aff(aff) {
            return at;
        }
        if lo & (1 << 4) != 0 {
            break; // Last
        }
        // GICv4 redistributors have two more frames (VLPIS, bit 1).
        at = at.saturating_add(if lo & 2 != 0 { 0x4_0000 } else { 0x2_0000 });
    }
    0
}

/// This core's side of the controller: enable `ppis` (and SGIs) at one
/// priority, let every priority through, and switch the CPU interface on.
pub fn cpu_init(c: usize, ppis: &[usize]) {
    let aff = mpidr_aff();
    if let Some(a) = AFF.get(c) {
        a.store(aff, Ordering::Relaxed);
    }
    let mut mask = 0u32;
    for &i in ppis {
        mask |= 1 << (i % 32);
    }
    if !is_v3() {
        let (d, cpu) = (dist(), CPU.load(Ordering::Relaxed));
        w32(d.wrapping_add(0x100), mask);
        for &i in ppis {
            w8(d.wrapping_add(0x400).wrapping_add(i % 32), 0x80);
        }
        w32(cpu.wrapping_add(0x4), 0xff); // priority mask: let everything through
        w32(cpu, 1); // CPU interface on
        return;
    }
    let r = find_redist(aff);
    if let Some(x) = REDIST.get(c) {
        x.store(r, Ordering::Relaxed);
    }
    if r != 0 {
        // Wake the redistributor: ProcessorSleep off, wait for ChildrenAsleep.
        w32(r.wrapping_add(GICR_WAKER), r32(r.wrapping_add(GICR_WAKER)) & !2);
        for _ in 0..1_000_000 {
            if r32(r.wrapping_add(GICR_WAKER)) & 4 == 0 {
                break;
            }
            core::hint::spin_loop();
        }
        let s = r.wrapping_add(SGI_BASE);
        w32(s.wrapping_add(0x080), 0xffff_ffff); // every SGI and PPI in group 1
        for &i in ppis {
            w8(s.wrapping_add(0x400).wrapping_add(i % 32), 0x80);
        }
        w32(s.wrapping_add(0x100), mask);
    }
    unsafe {
        // ICC_SRE_EL1.SRE: the system register interface.
        let sre: u64;
        core::arch::asm!("mrs {}, S3_0_C12_C12_5", out(reg) sre);
        core::arch::asm!("msr S3_0_C12_C12_5, {}", "isb", in(reg) sre | 1);
        core::arch::asm!("msr S3_0_C4_C6_0, {}", in(reg) 0xffu64); // ICC_PMR_EL1
        core::arch::asm!("msr S3_0_C12_C12_3, xzr"); // ICC_BPR1_EL1
        core::arch::asm!("msr S3_0_C12_C12_7, {}", "isb", in(reg) 1u64); // ICC_IGRPEN1_EL1
    }
}

/// Acknowledge the highest-priority pending interrupt: its INTID (with the
/// source bits a GICv2 SGI carries), 1020 or more if none.
pub fn ack() -> u32 {
    if is_v3() {
        let v: u64;
        unsafe { core::arch::asm!("mrs {}, S3_0_C12_C12_0", out(reg) v, options(nomem, nostack)) }; // ICC_IAR1_EL1
        v as u32
    } else {
        r32(CPU.load(Ordering::Relaxed).wrapping_add(0xc))
    }
}

/// The interrupt number of what `ack` returned.
pub fn intid(iar: u32) -> usize {
    if is_v3() {
        (iar & 0xff_ffff) as usize
    } else {
        (iar & 0x3ff) as usize
    }
}

/// End the interrupt `ack` returned.
pub fn eoi(iar: u32) {
    if is_v3() {
        unsafe { core::arch::asm!("msr S3_0_C12_C12_1, {}", "isb", in(reg) iar as u64) }; // ICC_EOIR1_EL1
    } else {
        w32(CPU.load(Ordering::Relaxed).wrapping_add(0x10), iar);
    }
}

/// How many interrupt numbers the distributor has (GICD_TYPER.ITLinesNumber).
pub fn lines() -> usize {
    ((r32(dist().wrapping_add(0x4)) & 0x1f) as usize + 1) * 32
}

/// Set up SPI `irq`: level or edge triggered, one priority, disabled until
/// a core asks for it (`watch`).
pub fn spi_init(irq: usize, edge: bool) {
    let irq = irq & 0x3ff;
    let d = dist();
    let cfg = d.wrapping_add(0xc00 + 4 * (irq / 16));
    let bit = 2u32 << (2 * (irq % 16));
    w32(cfg, if edge { r32(cfg) | bit } else { r32(cfg) & !bit });
    w8(d.wrapping_add(0x400 + irq), 0x80);
    watch(irq, None);
}

/// Let SPI `irq` reach core `c` (`Some`), or no core (`None`). Only the
/// enable bit keeps it off: `None` leaves its target as it was. QEMU's
/// GICv2 records an edge that comes while an SPI is disabled as pending for
/// the cores it targets at that moment, and for none if it targets none,
/// so an MSI that came between a core asking the device for it and the GIC
/// sending it there was lost: the core slept until its timer (up to 100
/// ms, on every other request of one connection on two cores). A GICv3
/// keeps one pending state, whatever the route.
pub fn watch(irq: usize, c: Option<usize>) {
    let irq = irq & 0x3ff;
    let d = dist();
    let bit = 1u32 << (irq % 32);
    let Some(c) = c else {
        w32(d.wrapping_add(0x180 + 4 * (irq / 32)), bit); // disable
        if is_v3() {
            wait_rwp();
        }
        return;
    };
    if is_v3() {
        let aff = AFF.get(c).map_or(0, |a| a.load(Ordering::Relaxed));
        let r = d.wrapping_add(GICD_IROUTER + 8 * irq);
        w32(r, (aff & 0xff_ffff) as u32);
        w32(r.wrapping_add(4), (aff >> 32 & 0xff) as u32);
    } else {
        w8(d.wrapping_add(0x800 + irq), 1u8 << (c % 8));
    }
    w32(d.wrapping_add(0x100 + 4 * (irq / 32)), bit); // then enable
}

/// Was SPI `irq` raised (and not yet cleared)?
pub fn pending(irq: usize) -> bool {
    let irq = irq & 0x3ff;
    r32(dist().wrapping_add(0x200 + 4 * (irq / 32))) & (1u32 << (irq % 32)) != 0
}

/// Forget that SPI `irq` was raised.
pub fn clear(irq: usize) {
    let irq = irq & 0x3ff;
    w32(dist().wrapping_add(0x280 + 4 * (irq / 32)), 1u32 << (irq % 32));
}

/// Send SGI `sgi` to each core in `cores` (bit c: core c).
pub fn sgi(cores: u32, sgi: usize) {
    if !is_v3() {
        w32(dist().wrapping_add(0xf00), (cores & 0xff) << 16 | (sgi & 0xf) as u32);
        return;
    }
    for c in 0..arch::MAX_CORES {
        if cores & (1 << c) == 0 {
            continue;
        }
        let aff = AFF.get(c).map_or(0, |a| a.load(Ordering::Relaxed));
        // ICC_SGI1R_EL1: Aff3 [55:48], Aff2 [39:32], INTID [27:24], Aff1
        // [23:16], the target list [15:0] (one bit per Aff0, below 16).
        let (a0, a1, a2, a3) = (aff & 0xff, aff >> 8 & 0xff, aff >> 16 & 0xff, aff >> 32 & 0xff);
        if a0 >= 16 {
            continue;
        }
        let v = a3 << 48 | a2 << 32 | ((sgi & 0xf) as u64) << 24 | a1 << 16 | 1 << a0;
        unsafe { core::arch::asm!("msr S3_0_C12_C11_5, {}", "isb", in(reg) v) };
    }
}

/// Send SGI `sgi` to every core but this one.
pub fn sgi_others(sgi: usize) {
    if is_v3() {
        // IRM (bit 40): every PE but the sender.
        let v = 1u64 << 40 | ((sgi & 0xf) as u64) << 24;
        unsafe { core::arch::asm!("msr S3_0_C12_C11_5, {}", "isb", in(reg) v) };
    } else {
        w32(dist().wrapping_add(0xf00), 1 << 24 | (sgi & 0xf) as u32);
    }
}
