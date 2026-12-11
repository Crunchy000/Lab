//! The interrupt controller, GICv2 or GICv3, whichever the device tree
//! names (`hw::GicInfo`): QEMU's `-M virt` has a GICv2 unless asked for
//! `gic-version=3`, KVM on a Raspberry Pi 5 a GICv2, and an AWS Graviton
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
//!
//! A GICv3 has no GICv2m frame: a PCI device's MSI-X message is an event
//! written to the ITS, which turns it into an LPI (INTID 8192 and up) for
//! one redistributor. If the device tree names an ITS, `init` sets it up
//! (its device and collection tables and command queue) and each core's
//! `cpu_init` its redistributor's LPI tables and the core's collection.
//! The same calls then take an LPI where they take an SPI: `spi_init` maps
//! its event (`hw::its_event` says which device and vector it is) to it,
//! `watch` moves it to a core's collection and enables it, `pending` and
//! `clear` read and clear its pending bit.

use crate::arch;
use crate::hw;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};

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
/// GICv2: each core's CPU interface, as the one bit a target list names it
/// by. Read by the core itself from the banked GICD_ITARGETSR0 (it reads
/// as this interface's bit): on QEMU and under KVM interface n is core n,
/// on a GIC-400 it is whichever interface the core is wired to.
static IFACE: [AtomicU32; arch::MAX_CORES] = [const { AtomicU32::new(0) }; arch::MAX_CORES];

/// GICv2: the target-list bit of core `c`'s CPU interface (core `c`'s own
/// bit until that core has read it).
fn iface(c: usize) -> u32 {
    match IFACE.get(c).map_or(0, |i| i.load(Ordering::Relaxed)) {
        0 => 1 << (c % 8),
        m => m,
    }
}

fn w32(a: usize, v: u32) {
    unsafe { hw::mmio::w32(a, v) }
}
fn r32(a: usize) -> u32 {
    unsafe { hw::mmio::r32(a) }
}
fn w8(a: usize, v: u8) {
    unsafe { hw::mmio::w8(a, v) }
}

fn w64(a: usize, v: u64) {
    w32(a, v as u32);
    w32(a.wrapping_add(4), (v >> 32) as u32);
}
fn r64(a: usize) -> u64 {
    r32(a) as u64 | (r32(a.wrapping_add(4)) as u64) << 32
}

fn dist() -> usize {
    DIST.load(Ordering::Relaxed)
}

pub fn is_v3() -> bool {
    V3.load(Ordering::Relaxed)
}

pub fn describe() -> &'static str {
    if is_v3() && has_its() {
        "GICv3 (system registers, redistributors, affinity routing, ITS for MSIs)"
    } else if is_v3() {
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

/// The interrupt controller's name for an interrupt number, for the log.
pub const NAME: &str = "GIC";

/// Before the core looks for devices. Nothing here: where a device's MSI-X
/// messages go is in the machine's description (`hw::PciHost`).
pub fn msi_init() {}

/// Once, on the boot core, before any `cpu_init`: find the controller and
/// switch its distributor on (GICv3: affinity routing, group 1, every SPI
/// in group 1; and its ITS, if it has one).
pub fn init() {
    let mut its = None;
    if let Some(g) = hw::gic_info() {
        V3.store(g.v3, Ordering::Relaxed);
        DIST.store(g.dist as usize, Ordering::Relaxed);
        CPU.store(g.cpu as usize, Ordering::Relaxed);
        CPU_LEN.store(g.cpu_len as usize, Ordering::Relaxed);
        its = g.its;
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
    if let Some(a) = its {
        its_init(a as usize);
    }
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
        let me = r32(d.wrapping_add(0x800)) & 0xff;
        if let Some(i) = IFACE.get(c) {
            // Exactly one bit, or (a GIC with one interface reads 0) none.
            i.store(if me.count_ones() == 1 { me } else { 0 }, Ordering::Relaxed);
        }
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
        lpi_cpu_init(c, r);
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

/// Whether `intid` is the GIC saying there was nothing to acknowledge.
pub fn spurious(intid: usize) -> bool {
    (1020..=1023).contains(&intid)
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
    if irq >= LPI_FIRST {
        return lpi_init(irq);
    }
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
    if irq >= LPI_FIRST {
        return lpi_watch(irq, c);
    }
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
        w8(d.wrapping_add(0x800 + irq), iface(c) as u8);
    }
    w32(d.wrapping_add(0x100 + 4 * (irq / 32)), bit); // then enable
}

/// Was SPI `irq` raised (and not yet cleared)?
pub fn pending(irq: usize) -> bool {
    if irq >= LPI_FIRST {
        return lpi_pending(irq);
    }
    let irq = irq & 0x3ff;
    r32(dist().wrapping_add(0x200 + 4 * (irq / 32))) & (1u32 << (irq % 32)) != 0
}

/// Forget that SPI `irq` was raised.
pub fn clear(irq: usize) {
    if irq >= LPI_FIRST {
        return lpi_clear(irq);
    }
    let irq = irq & 0x3ff;
    w32(dist().wrapping_add(0x280 + 4 * (irq / 32)), 1u32 << (irq % 32));
}

/// Send SGI `sgi` to each core in `cores` (bit c: core c).
pub fn sgi(cores: u64, sgi: usize) {
    if !is_v3() {
        let mut list = 0u32;
        for c in 0..arch::MAX_CORES {
            if cores & (1 << c) != 0 {
                list |= iface(c);
            }
        }
        w32(dist().wrapping_add(0xf00), (list & 0xff) << 16 | (sgi & 0xf) as u32);
        return;
    }
    for c in 0..arch::MAX_CORES {
        if cores & (1 << c) == 0 {
            continue;
        }
        let aff = AFF.get(c).map_or(0, |a| a.load(Ordering::Relaxed));
        // ICC_SGI1R_EL1: Aff3 [55:48], RS [47:44], Aff2 [39:32], INTID
        // [27:24], Aff1 [23:16], the target list [15:0]: one bit per Aff0 of
        // the sixteen RS selects. RS above 0 only if the CPU interface has
        // range selector support (ICC_CTLR_EL1.RSS), as one with more than
        // sixteen cores numbered by Aff0 alone has.
        let (a0, a1, a2, a3) = (aff & 0xff, aff >> 8 & 0xff, aff >> 16 & 0xff, aff >> 32 & 0xff);
        if a0 >= 16 && !rss() {
            continue;
        }
        let v = a3 << 48 | (a0 >> 4) << 44 | a2 << 32 | ((sgi & 0xf) as u64) << 24 | a1 << 16 | 1 << (a0 & 0xf);
        unsafe { core::arch::asm!("msr S3_0_C12_C11_5, {}", "isb", in(reg) v) };
    }
}

/// ICC_CTLR_EL1.RSS: SGIs reach cores with Aff0 of 16 and more.
fn rss() -> bool {
    let v: u64;
    unsafe { core::arch::asm!("mrs {}, S3_0_C12_C12_4", out(reg) v, options(nomem, nostack)) };
    v >> 18 & 1 != 0
}

/// How many cores the controller can send SGIs to: 8 CPU interfaces on a
/// GICv2, `arch::MAX_CORES` on a GICv3.
pub fn max_cores() -> usize {
    if is_v3() { arch::MAX_CORES } else { 8 }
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

// ------------------------------------------------------- LPIs and the ITS --
//
// GICv3 architecture specification (IHI 0069): the redistributor's LPI
// configuration and pending tables (§5.1, GICR_PROPBASER, GICR_PENDBASER),
// the ITS's tables, command queue and commands (§5.2, §5.3, §12.19). The
// tables are this image's own memory, zeroed, and given to the GIC as
// inner-shareable write-back (the cores' own attributes for RAM); each
// line the GIC is to read is also cleaned to the point of coherency, so a
// GIC that does not snoop the caches reads it all the same.

/// The first LPI.
const LPI_FIRST: usize = 8192;
/// INTIDs below 1 << LPI_BITS are taken: LPIs 8192 to 16383, which hold
/// every LPI `hw::its_lpi` hands out.
const LPI_BITS: u64 = 14;
const LPI_END: usize = 1 << LPI_BITS;
const _: () = assert!(hw::ITS_LPI_BASE as usize == LPI_FIRST);
const _: () = assert!(hw::ITS_LPI_BASE as usize + hw::ITS_LPIS as usize <= LPI_END);
/// Events per ITS device: one per MSI-X vector (`hw::PCI_VECTORS`).
const EVENT_BITS: u64 = 5;
const _: () = assert!(1 << EVENT_BITS == hw::PCI_VECTORS as usize);
/// Each device number on bus 0 has an ITT (interrupt translation table) of
/// this many bytes, room for its 32 events at up to 32 bytes an entry.
const ITT_LEN: usize = 1024;
/// An LPI's priority (the same as every SPI's); bit 0 enables it.
const LPI_PRIO: u8 = 0x80;

const GITS_CTLR: usize = 0x0;
const GITS_TYPER: usize = 0x8;
const GITS_CBASER: usize = 0x80;
const GITS_CWRITER: usize = 0x88;
const GITS_CREADR: usize = 0x90;
const GITS_BASER: usize = 0x100;
const GICR_CTLR: usize = 0x0;
const GICR_PROPBASER: usize = 0x70;
const GICR_PENDBASER: usize = 0x78;
/// Inner-shareable, inner write-back read- and write-allocate: the
/// cacheability (bits 9:7) and shareability (11:10) fields of
/// GICR_PROPBASER, GICR_PENDBASER and GITS_CBASER; GITS_BASER's inner
/// cacheability is at 61:59.
const RAWAWB_IS: u64 = 0b111 << 7 | 0b01 << 10;

/// Memory the GIC reads and writes: `N` bytes, 64 KiB-aligned (what the
/// strictest of the tables, a pending table, needs).
#[repr(C, align(65536))]
struct Table<const N: usize>(core::cell::UnsafeCell<[u8; N]>);
// SAFETY: written only under `CMDQ_LOCK` or by one core for itself (its
// pending table), and otherwise by the GIC.
unsafe impl<const N: usize> Sync for Table<N> {}
impl<const N: usize> Table<N> {
    const fn new() -> Self {
        Table(core::cell::UnsafeCell::new([0; N]))
    }
    fn at(&self, o: usize) -> usize {
        (self.0.get() as usize).wrapping_add(o % N)
    }
}

/// The LPI configuration table, one byte per LPI (shared by every
/// redistributor), and each core's pending table (one bit per INTID).
static PROP: Table<{ LPI_END - LPI_FIRST }> = Table::new();
static PEND: [Table<{ LPI_END / 8 }>; arch::MAX_CORES] = [const { Table::new() }; arch::MAX_CORES];
/// The ITS's device and collection tables, its command queue, and each
/// device number's ITT.
static DEV_TABLE: Table<0x1_0000> = Table::new();
static COLL_TABLE: Table<0x1_0000> = Table::new();
static CMDQ: Table<0x1_0000> = Table::new();
static ITT: Table<{ 32 * ITT_LEN }> = Table::new();

/// The ITS once it is set up (0: none, or it could not be).
static ITS: AtomicUsize = AtomicUsize::new(0);
/// Where the next command goes in `CMDQ`.
static CMDQ_AT: AtomicUsize = AtomicUsize::new(0);
static CMDQ_LOCK: AtomicBool = AtomicBool::new(false);
/// Each core's collection's target, as MAPC and SYNC name it (the
/// redistributor's address or processor number, in place), once mapped.
static RDBASE: [AtomicU64; arch::MAX_CORES] = [const { AtomicU64::new(0) }; arch::MAX_CORES];
static COLL_MAPPED: AtomicU64 = AtomicU64::new(0);
/// The device numbers whose ITS device is mapped (MAPD), one bit each.
static DEV_MAPPED: AtomicU64 = AtomicU64::new(0);
/// The ITS device id of bus 0's requester id 0 (`hw::PciHost::its_ids`).
static ITS_IDS: AtomicU64 = AtomicU64::new(0);
/// GITS_TYPER.PTA: collections name a redistributor by its address.
static PTA: AtomicBool = AtomicBool::new(false);

/// Clean (and invalidate) the cache lines over `[a, a + len)` to the point
/// of coherency, so the GIC reads what the core wrote.
fn to_gic(a: usize, len: usize) {
    let mut l = a & !63;
    while l < a.wrapping_add(len) {
        unsafe { core::arch::asm!("dc civac, {}", in(reg) l, options(nostack, preserves_flags)) };
        l = l.wrapping_add(64);
    }
    unsafe { core::arch::asm!("dsb sy", options(nostack, preserves_flags)) };
}

/// Point one of the ITS's GITS_BASER registers at a table of ours, if it
/// is one the ITS wants (type 1: devices, 4: collections). False if the ITS
/// takes none of the page sizes, or wants a table nested (Indirect) or
/// bigger than ours for the ids used here.
fn its_baser(its: usize, n: usize) -> bool {
    let b = its.wrapping_add(GITS_BASER).wrapping_add(n.wrapping_mul(8));
    let v = r64(b);
    let (table, need) = match v >> 56 & 7 {
        // Device ids up to bus 0's last (`ITS_IDS` + 255).
        1 => (DEV_TABLE.at(0), (ITS_IDS.load(Ordering::Relaxed) as usize).saturating_add(256)),
        4 => (COLL_TABLE.at(0), arch::MAX_CORES),
        _ => return true,
    };
    let esz = (v >> 48 & 0x1f) as usize + 1;
    // 64 KiB pages first, then 16 and 4: whichever the ITS keeps.
    for ps in [2u64, 1, 0] {
        let page = [0x1000usize, 0x4000, 0x1_0000][ps as usize % 3];
        let pages = (0x1_0000 / page) as u64;
        let w = 1u64 << 63 | 0b111 << 59 | (v & (0x1f << 48 | 7 << 56)) | (table as u64 & 0xffff_ffff_f000) | 0b01 << 10 | ps << 8 | (pages - 1);
        w64(b, w);
        let got = r64(b);
        if got >> 8 & 3 == ps {
            return got >> 62 & 1 == 0 && esz.wrapping_mul(need) <= 0x1_0000;
        }
    }
    false
}

/// Set up the ITS at `its`: off, its tables and command queue, on.
fn its_init(its: usize) {
    let typer = r64(its.wrapping_add(GITS_TYPER));
    let ite = (typer >> 4 & 0xf) as usize + 1;
    let (idbits, devbits) = ((typer >> 8 & 0x1f) + 1, (typer >> 13 & 0x1f) + 1);
    let ids = hw::pci_host().map_or(0, |h| h.its_ids) as u64;
    if typer & 1 == 0 || ite.wrapping_mul(1 << EVENT_BITS) > ITT_LEN || idbits < EVENT_BITS || ids.saturating_add(256) > 1u64 << devbits.min(32) {
        return;
    }
    PTA.store(typer >> 19 & 1 != 0, Ordering::Relaxed);
    ITS_IDS.store(ids, Ordering::Relaxed);
    w32(its.wrapping_add(GITS_CTLR), 0);
    for _ in 0..1_000_000 {
        if r32(its.wrapping_add(GITS_CTLR)) & 1 << 31 != 0 {
            break; // Quiescent
        }
        core::hint::spin_loop();
    }
    for n in 0..8 {
        if !its_baser(its, n) {
            return;
        }
    }
    to_gic(DEV_TABLE.at(0), 0x1_0000);
    to_gic(COLL_TABLE.at(0), 0x1_0000);
    to_gic(CMDQ.at(0), 0x1_0000);
    to_gic(ITT.at(0), 32 * ITT_LEN);
    let q = CMDQ.at(0) as u64 & 0xffff_ffff_f000;
    w64(its.wrapping_add(GITS_CBASER), 1 << 63 | 0b111 << 59 | RAWAWB_IS & (3 << 10) | q | 15); // 16 pages
    w64(its.wrapping_add(GITS_CWRITER), 0);
    w32(its.wrapping_add(GITS_CTLR), 1);
    ITS.store(its, Ordering::Release);
}

/// Core `c`'s redistributor `r`: its LPI tables, LPIs on, and the core's
/// collection mapped to it.
fn lpi_cpu_init(c: usize, r: usize) {
    let its = ITS.load(Ordering::Acquire);
    let Some(pend) = PEND.get(c) else { return };
    if its == 0 || r32(r.wrapping_add(GICR_TYPER)) & 1 == 0 {
        return; // no ITS, or no LPIs here (PLPIS)
    }
    if r32(r.wrapping_add(GICR_CTLR)) & 1 == 0 {
        to_gic(pend.at(0), LPI_END / 8);
        to_gic(PROP.at(0), LPI_END - LPI_FIRST);
        w64(r.wrapping_add(GICR_PROPBASER), PROP.at(0) as u64 & 0xffff_ffff_f000 | RAWAWB_IS | (LPI_BITS - 1));
        w64(r.wrapping_add(GICR_PENDBASER), 1 << 62 | pend.at(0) as u64 & 0xffff_ffff_0000 | RAWAWB_IS);
        w32(r.wrapping_add(GICR_CTLR), r32(r.wrapping_add(GICR_CTLR)) | 1); // EnableLPIs
    }
    let rd = if PTA.load(Ordering::Relaxed) {
        r as u64 & 0xffff_ffff_0000
    } else {
        (r32(r.wrapping_add(GICR_TYPER)) as u64 >> 8 & 0xffff) << 16
    };
    let Some(slot) = RDBASE.get(c) else { return };
    slot.store(rd, Ordering::Relaxed);
    cmd([0x09, 0, 1 << 63 | rd | c as u64, 0]); // MAPC
    sync(rd);
    COLL_MAPPED.fetch_or(1 << c, Ordering::SeqCst);
}

/// Put one command on the ITS's queue and wait (bounded) until it is read.
fn cmd(c: [u64; 4]) {
    let its = ITS.load(Ordering::Acquire);
    if its == 0 {
        return;
    }
    while CMDQ_LOCK.swap(true, Ordering::Acquire) {
        core::hint::spin_loop();
    }
    let at = CMDQ_AT.load(Ordering::Relaxed) % 0x1_0000;
    let e = CMDQ.at(at);
    for (i, w) in c.iter().enumerate() {
        unsafe { core::ptr::write_volatile((e as *mut u64).wrapping_add(i), *w) };
    }
    to_gic(e, 32);
    let next = (at + 32) % 0x1_0000;
    CMDQ_AT.store(next, Ordering::Relaxed);
    w64(its.wrapping_add(GITS_CWRITER), next as u64);
    for _ in 0..1_000_000 {
        let rd = r64(its.wrapping_add(GITS_CREADR));
        if rd & 1 != 0 || rd & 0xf_ffe0 == next as u64 {
            break; // stalled on an error, or done
        }
        core::hint::spin_loop();
    }
    CMDQ_LOCK.store(false, Ordering::Release);
}

/// Wait for every command before to take effect at the redistributor `rd`
/// names.
fn sync(rd: u64) {
    cmd([0x05, 0, rd, 0]);
}

/// SYNC with every mapped collection's redistributor.
fn sync_all() {
    let m = COLL_MAPPED.load(Ordering::SeqCst);
    for (c, rd) in RDBASE.iter().enumerate() {
        if m & 1 << c != 0 {
            sync(rd.load(Ordering::Relaxed));
        }
    }
}

/// Set an LPI's configuration byte (priority, enable) and have the ITS
/// read it again.
fn lpi_config(lpi: usize, on: bool, dev: u64, ev: u64) {
    let a = PROP.at(lpi.wrapping_sub(LPI_FIRST));
    unsafe { core::ptr::write_volatile(a as *mut u8, LPI_PRIO | on as u8) };
    to_gic(a, 1);
    cmd([0x0c | dev << 32, ev, 0, 0]); // INV
    sync_all();
}

fn its_ids(lpi: usize) -> Option<(u64, u64)> {
    if ITS.load(Ordering::Acquire) == 0 || lpi >= LPI_END {
        return None;
    }
    let base = ITS_IDS.load(Ordering::Relaxed);
    hw::its_event(lpi as u32).map(|(rid, e)| (base.wrapping_add(rid as u64) & 0xffff_ffff, e as u64))
}

/// Map LPI `lpi`'s event to it, on core 0's collection, disabled.
fn lpi_init(lpi: usize) {
    let Some((dev, ev)) = its_ids(lpi) else { return };
    if COLL_MAPPED.load(Ordering::SeqCst) & 1 == 0 {
        return;
    }
    let slot = hw::its_slot(lpi as u32).map_or(0, |s| s as usize) % 32;
    if DEV_MAPPED.fetch_or(1 << slot, Ordering::SeqCst) & 1 << slot == 0 {
        let itt = ITT.at(slot.wrapping_mul(ITT_LEN)) as u64 & 0xf_ffff_ffff_ff00;
        cmd([0x08 | dev << 32, EVENT_BITS - 1, 1 << 63 | itt, 0]); // MAPD
    }
    cmd([0x0a | dev << 32, ev | (lpi as u64) << 32, 0, 0]); // MAPTI, collection 0
    lpi_config(lpi, false, dev, ev);
}

/// LPIs reach one core through its collection: move the event there, then
/// enable it; or disable it.
fn lpi_watch(lpi: usize, c: Option<usize>) {
    let Some((dev, ev)) = its_ids(lpi) else { return };
    match c {
        Some(c) if c < arch::MAX_CORES && COLL_MAPPED.load(Ordering::SeqCst) & 1 << c != 0 => {
            cmd([0x01 | dev << 32, ev, c as u64, 0]); // MOVI
            lpi_config(lpi, true, dev, ev);
        }
        _ => lpi_config(lpi, false, dev, ev),
    }
}

/// Is the LPI pending at any redistributor (it was raised while disabled)?
fn lpi_pending(lpi: usize) -> bool {
    if its_ids(lpi).is_none() {
        return false;
    }
    sync_all();
    PEND.iter().any(|p| {
        let a = p.at(lpi / 8);
        to_gic(a, 1);
        let b = unsafe { core::ptr::read_volatile(a as *const u8) };
        b & 1 << (lpi % 8) != 0
    })
}

/// Forget that the LPI was raised.
fn lpi_clear(lpi: usize) {
    let Some((dev, ev)) = its_ids(lpi) else { return };
    cmd([0x04 | dev << 32, ev, 0, 0]); // CLEAR
    sync_all();
}

/// Is there an ITS, set up: do MSIs become LPIs?
pub fn has_its() -> bool {
    ITS.load(Ordering::Relaxed) != 0
}
