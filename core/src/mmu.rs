//! Verified isolation: the aarch64 stage-1 page tables the core installs
//! before it runs the app at EL0 (QEMU `-M virt`, 4 KiB granule, 32-bit VA).
//!
//! `walk` is a model of what the MMU does with a virtual address: read the
//! level-1 descriptor, follow it to our level-2 table or take it as a 1 GiB
//! block, inside the app window follow the level-2 table descriptor to one of
//! the process's level-3 tables (32 per 64 MiB unit), and decode the
//! permission bits.
//! `isolated` is the policy:
//!
//! * everything outside the process's window is identity mapped (`pa == va`)
//!   or faults, but for the device gigabyte at 0, which is at `DEV_PA` (`phys`)
//! * the window (`APP_START..win_end(n)` for a process of `n` units, 1 to
//!   14, starting at the same virtual address in every process) maps unit
//!   `u` of the window to *that process's own* unit `pbs[u]` of physical
//!   memory, page by page; processes get disjoint units
//! * the app (EL0) can read, write or execute **only** inside its window
//! * no app page is both writable and executable (W^X)
//! * the app region is never executable by the core (no ret2user)
//! * device memory (virtio, GIC, UART) is never accessible to the app and never executable
//! * the core region stays mapped for the core
//! * no descriptor is ever "wild" (a table pointer to memory we did not build)
//!
//! The app window is described by a `PageMap`: each 4 KiB page is unmapped,
//! read-only, read-write or read-execute (there is no read-write-execute), and
//! the map keeps the level-3 descriptors in step with those permissions.
//! `lemma_isolated` proves the policy for every one of the 2^32 virtual
//! addresses; `lemma_page` proves each app page is exactly what the map says
//! (unmapped pages fault); `lemma_range` lifts that to a whole buffer, which
//! is what the syscall boundary (`sys.rs`) relies on; `plan_units`,
//! `lemma_ranges_apart` and `lemma_no_cross_process` prove that tables built
//! for different processes can never reach each other's memory. The trusted assumption is
//! that the hardware walk matches `walk` (Arm ARM D8.3, block, table and page
//! descriptor formats) and that the core installs exactly these tables where
//! TTBR0 points (and invalidates the TLB when a page changes).

#![allow(unused_imports)]

use alloc::vec::Vec;
use vstd::prelude::*;


verus! {

// ---------------------------------------------------------------- layout --

/// Core region: image, DMA buffers, core heap, staged app image.
pub const CORE_START: u64 = 0x4000_0000;
pub const CORE_END: u64 = 0x4800_0000;
/// The app window starts here in every process; it is `n` units long for a
/// process of `n` units (`win_end`), at most up to `APP_END`. The only
/// memory EL0 can touch.
pub const APP_START: u64 = 0x4800_0000;
pub const APP_END: u64 = 0x8000_0000;

/// Level-2 block index (2 MiB each) of the regions inside the 1 GiB at 0x4000_0000.
pub const CORE_BLOCKS: u64 = 64;  // 0x4000_0000 .. 0x4800_0000
pub const APP_FIRST: u64 = 64;  // 0x4800_0000

/// Process memory comes in units of `APP_SIZE` (64 MiB) of physical memory,
/// each 64 MiB aligned. A process of `n` units sees them one after the other
/// in its window: unit `u` backs `[APP_START + u * APP_SIZE, + APP_SIZE)`.
/// The units need not be next to each other in physical memory.
pub const APP_PHYS0: u64 = 0x4800_0000;
pub const APP_SIZE: u64 = 0x0400_0000;
/// The most units one process may have: its window then fills the rest of
/// the 1 GiB at 0x4000_0000 (896 MiB).
pub const MAX_UNITS: u64 = 14;
/// The physical addresses a unit may be at: below 2^40, the physical
/// address size `TCR_EL1` sets. Units are reached
/// only through level-3 page descriptors, whose output address holds any
/// such address, so a unit may be above the 4 GiB of *virtual* addresses
/// the tables translate: RAM above 4 GiB (QEMU `-m` over 3G, a Graviton
/// instance) is process memory like the rest.
pub const PA_LIMIT: u64 = 0x100_0000_0000;
/// The most units in the machine: every 64 MiB from `APP_PHYS0` up to
/// `PA_LIMIT` (about 1 TiB). Which of them are RAM the firmware says
/// (`plan_units` is given the runs of them that are).
pub const TOTAL_UNITS: u64 = 16366;
pub const MAX_PROCS: u64 = 16;

/// 4 KiB pages per unit, and the bytes of level-3 tables that hold them
/// (32 tables of 512 descriptors).
pub const UNIT_PAGES: u64 = 16384;
pub const UNIT_L3_TABLES: u64 = 32;
pub const UNIT_L3_BYTES: u64 = 0x2_0000;

/// `pb` is a legal physical base for a unit: 64 MiB aligned, above the
/// core's memory, and below `PA_LIMIT`.
pub open spec fn region_ok(pb: u64) -> bool {
    &&& pb & 0x3ff_ffff == 0
    &&& CORE_END <= pb
    &&& pb + APP_SIZE <= PA_LIMIT
}

/// Every unit of a process is legal, and it has 1 to `MAX_UNITS` of them.
pub open spec fn units_ok(pbs: Seq<u64>) -> bool {
    &&& 1 <= pbs.len() <= MAX_UNITS
    &&& forall|u: int| 0 <= u < pbs.len() ==> #[trigger] region_ok(pbs[u])
}

/// Physical base of unit number `u` of the machine.
pub open spec fn unit_pb(u: nat) -> nat { (APP_PHYS0 + u * APP_SIZE) as nat }

/// The end of the window of a process of `n` units.
pub open spec fn win_end(n: nat) -> nat { (APP_START + n * APP_SIZE) as nat }

// ----------------------------------------------------- descriptor format --

pub const OA1: u64 = 0x0000_ffff_c000_0000;  // level-1 block output address, bits 47:30
pub const OA2: u64 = 0x0000_ffff_ffe0_0000;  // level-2 block output address, bits 47:21
pub const TBL: u64 = 0x0000_ffff_ffff_f000;  // next-level table / page output address, bits 47:12

/// Normal memory, inner shareable, accessed, EL1 read/write only,
/// unprivileged-execute-never.
pub const CORE_FLAGS: u64 = 0x0040_0000_0000_0705;
/// Where the first gigabyte of virtual addresses, the devices, is in
/// physical memory. On QEMU `-M virt` it is the identity: the GIC, UART and
/// virtio-mmio slots are below 1 GiB. The proofs take it as a parameter
/// (`phys`, `lemma_dev_pa`): any value that is 1 GiB aligned and below
/// 2^40, the physical address size `TCR_EL1` sets, would do.
pub const DEV_PA: u64 = 0x0;
/// The attributes of the device gigabyte: Device-nGnRnE (MAIR attr 0),
/// accessed, EL1 only, never executable.
pub const DEV_ATTRS: u64 = 0x0060_0000_0000_0401;
/// The level-1 block for the first gigabyte: the devices, at `DEV_PA`.
pub const DEV_BLOCK: u64 = DEV_ATTRS | DEV_PA;

/// The level-1 entry for the last gigabyte (3..4 GiB): a second device
/// gigabyte, with the same attributes as the first, at `DEV2_PA`. No
/// process window and no core memory is above 2 GiB, so the core's own
/// addresses there were unused.
pub const DEV2_BLOCK: u64 = DEV_ATTRS | DEV2_PA;
/// Where the second device gigabyte is, the identity: physical 0xc000_0000..0x1_0000_0000, the top of the PCI
/// window AWS Graviton's host bridge decodes (0x8000_0000..0xffff_ffff,
/// with its RAM at 0x4000_0000..0x8000_0000 and from 4 GiB), where the
/// core puts the BARs of its devices (`hw::PCI_HIGH`). On QEMU, RAM can
/// be there (`-m` over 3G); the core never touches a process's memory
/// through this mapping, only through the process's window.
pub const DEV2_PA: u64 = 0xc000_0000;

/// Where virtual address `va` outside a process's window is in physical
/// memory: the device gigabyte at `DEV_PA`, the second one (if there is
/// one) at `DEV2_PA`, everything else the identity.
pub open spec fn phys(va: u64) -> u64 {
    if va < 0x4000_0000 {
        va | DEV_PA
    } else if va >= 0xc000_0000 {
        (va & 0x3fff_ffffu64) | DEV2_PA
    } else {
        va
    }
}

/// Level-3 page descriptors for app pages: normal memory (MAIR attr 1),
/// inner shareable, accessed, EL0 access, privileged-execute-never always.
/// Read-only (AP[2]) and unprivileged-execute-never (UXN) as the permission says.
pub const PG_R: u64 = 0x0060_0000_0000_07c7;
pub const PG_RW: u64 = 0x0060_0000_0000_0747;
pub const PG_RX: u64 = 0x0020_0000_0000_07c7;

// ------------------------------------------------ system register values --

/// MAIR_EL1: attribute 0 = Device-nGnRnE, attribute 1 = Normal write-back.
/// The descriptors above select them by index (`device`, AttrIndx).
pub const MAIR_EL1: u64 = 0xff00;
/// TCR_EL1: T0SZ = 32 (a 4 GiB address space, so the walk starts at level 1
/// with four entries), 4 KiB granule, inner-shareable write-back table walks,
/// EPD1 = 1 (no walks through TTBR1: every address above 2^32 faults), a
/// 40-bit physical address size (IPS = 2: every output address the tables
/// hold is below 2^40, `lemma_dev_pa`; RAM above 4 GiB is process memory,
/// and 40 physical address bits are as many as any CPU the core runs on
/// has), no top-byte-ignore, no hardware updates of the
/// access flag or dirty state. These are the assumptions `walk` makes.
pub const TCR_EL1: u64 = 0x2_0080_3520;
/// SCTLR_EL1 bits the core turns on (M: MMU, C: data cache, I: instruction
/// cache) and off (WXN: so permissions come from the descriptors alone, A:
/// alignment checking, DSSBS: so every exception into the core starts with
/// PSTATE.SSBS 0, speculative store bypass off; RES0 on a core without
/// FEAT_SSBS); every other bit keeps its value.
pub const SCTLR_SET: u64 = 0x1005;
pub const SCTLR_CLR: u64 = 0x1000_0008_0002;

/// The register values say what `walk` assumes (Arm ARM D19, TCR_EL1 and MAIR_EL1 fields).
pub proof fn lemma_sysregs()
    ensures
        MAIR_EL1 & 0xff == 0x00,
        (MAIR_EL1 >> 8) & 0xff == 0xff,
        TCR_EL1 & 0x3f == 32,
        (TCR_EL1 >> 8) & 3 == 1,
        (TCR_EL1 >> 10) & 3 == 1,
        (TCR_EL1 >> 12) & 3 == 3,
        (TCR_EL1 >> 14) & 3 == 0,
        (TCR_EL1 >> 22) & 1 == 0,
        (TCR_EL1 >> 23) & 1 == 1,
        (TCR_EL1 >> 32) & 7 == 2,
        (TCR_EL1 >> 37) & 3 == 0,
        (TCR_EL1 >> 39) & 3 == 0,
        SCTLR_SET == (1u64 << 0) | (1u64 << 2) | (1u64 << 12),
        SCTLR_CLR == (1u64 << 1) | (1u64 << 19) | (1u64 << 44),
        SCTLR_SET & SCTLR_CLR == 0,
{
    assert(MAIR_EL1 & 0xff == 0x00) by(compute_only);
    assert((MAIR_EL1 >> 8) & 0xff == 0xff) by(compute_only);
    assert(TCR_EL1 & 0x3f == 32) by(compute_only);
    assert((TCR_EL1 >> 8) & 3 == 1) by(compute_only);
    assert((TCR_EL1 >> 10) & 3 == 1) by(compute_only);
    assert((TCR_EL1 >> 12) & 3 == 3) by(compute_only);
    assert((TCR_EL1 >> 14) & 3 == 0) by(compute_only);
    assert((TCR_EL1 >> 22) & 1 == 0) by(compute_only);
    assert((TCR_EL1 >> 23) & 1 == 1) by(compute_only);
    assert((TCR_EL1 >> 32) & 7 == 2) by(compute_only);
    assert((TCR_EL1 >> 37) & 3 == 0) by(compute_only);
    assert((TCR_EL1 >> 39) & 3 == 0) by(compute_only);
    assert(SCTLR_SET == (1u64 << 0) | (1u64 << 2) | (1u64 << 12)) by(compute_only);
    assert(SCTLR_CLR == (1u64 << 1) | (1u64 << 19) | (1u64 << 44)) by(compute_only);
    assert(SCTLR_SET & SCTLR_CLR == 0) by(compute_only);
}

/// The device gigabyte's block: device memory, EL1 only, never executable,
/// its output address `DEV_PA`, 1 GiB aligned and below the 2^40 bytes of
/// physical addresses `TCR_EL1` sets.
pub proof fn lemma_dev_pa()
    ensures
        DEV_PA & 0x3fff_ffff == 0,
        DEV_PA < 0x100_0000_0000,
        DEV_BLOCK & OA1 == DEV_PA,
        is_block(DEV_BLOCK),
        device(DEV_BLOCK),
        DEV_BLOCK & 0x40 == 0,
        !el0(DEV_BLOCK),
        pxn(DEV_BLOCK),
        uxn(DEV_BLOCK),
{
    assert(DEV_PA & 0x3fff_ffff == 0) by(compute_only);
    assert(DEV_PA < 0x100_0000_0000) by(compute_only);
    assert(DEV_BLOCK & OA1 == DEV_PA) by(compute_only);
    assert(DEV_BLOCK & 3 == 1) by(compute_only);
    assert(DEV_BLOCK & 0x1c == 0) by(compute_only);
    assert(DEV_BLOCK & 0x40 == 0) by(compute_only);
    assert(DEV_BLOCK & 0x0020_0000_0000_0000 != 0) by(compute_only);
    assert(DEV_BLOCK & 0x0040_0000_0000_0000 != 0) by(compute_only);
}

/// The second device gigabyte's entry: nothing, or a block like the first
/// one's, at `DEV2_PA`, 1 GiB aligned and below 2^40.
pub proof fn lemma_dev2()
    ensures
        DEV2_PA & 0x3fff_ffff == 0,
        DEV2_PA < 0x100_0000_0000,
        DEV2_BLOCK == 0 || DEV2_BLOCK == DEV_ATTRS | DEV2_PA,
        DEV2_BLOCK != 0 ==> DEV2_BLOCK & OA1 == DEV2_PA,
        DEV2_BLOCK != 0 ==> DEV2_BLOCK & 3 == 1,
        DEV2_BLOCK != 0 ==> DEV2_BLOCK & 0x1c == 0,
        DEV2_BLOCK != 0 ==> DEV2_BLOCK & 0x40 == 0,
        DEV2_BLOCK != 0 ==> DEV2_BLOCK & 0x0020_0000_0000_0000 != 0,
        DEV2_BLOCK != 0 ==> DEV2_BLOCK & 0x0040_0000_0000_0000 != 0,
        DEV2_BLOCK == 0 ==> DEV2_BLOCK & 1 == 0,
{
    assert(DEV2_PA & 0x3fff_ffff == 0) by(compute_only);
    assert(DEV2_PA < 0x100_0000_0000) by(compute_only);
    assert(DEV2_BLOCK == 0 || DEV2_BLOCK == DEV_ATTRS | DEV2_PA) by(compute_only);
    assert((DEV_ATTRS | DEV2_PA) & OA1 == DEV2_PA) by(compute_only);
    assert((DEV_ATTRS | DEV2_PA) & 3 == 1) by(compute_only);
    assert((DEV_ATTRS | DEV2_PA) & 0x1c == 0) by(compute_only);
    assert((DEV_ATTRS | DEV2_PA) & 0x40 == 0) by(compute_only);
    assert((DEV_ATTRS | DEV2_PA) & 0x0020_0000_0000_0000 != 0) by(compute_only);
    assert((DEV_ATTRS | DEV2_PA) & 0x0040_0000_0000_0000 != 0) by(compute_only);
    assert(0u64 & 1 == 0) by(compute_only);
}

/// Page permissions in a `PageMap`. There is deliberately no read-write-execute.
pub const P_NONE: u8 = 0;
pub const P_R: u8 = 1;
pub const P_RW: u8 = 2;
pub const P_RX: u8 = 3;


pub open spec fn valid(d: u64) -> bool { d & 1 == 1 }
pub open spec fn is_block(d: u64) -> bool { d & 3 == 1 }
/// AP[1]: EL0 may access.
pub open spec fn el0(d: u64) -> bool { d & 0x40 == 0x40 }
/// AP[2]: read-only.
pub open spec fn ro(d: u64) -> bool { d & 0x80 == 0x80 }
/// AttrIndx 0: device memory.
pub open spec fn device(d: u64) -> bool { d & 0x1c == 0 }
pub open spec fn pxn(d: u64) -> bool { d & 0x0020_0000_0000_0000 != 0 }
pub open spec fn uxn(d: u64) -> bool { d & 0x0040_0000_0000_0000 != 0 }

pub struct Access {
    pub pa: u64,
    pub el0_read: bool,
    pub el0_write: bool,
    /// Conservative: EL0 may fetch instructions whenever UXN is clear.
    pub el0_exec: bool,
    pub el1_exec: bool,
    /// The core itself may write (AP[2] clear).
    pub el1_write: bool,
    pub device: bool,
}

pub enum Walk {
    Fault,
    Map(Access),
    /// A descriptor the model does not cover (e.g. a table pointer to memory
    /// we did not build). The policy forbids it.
    Wild,
}

pub open spec fn access(d: u64, pa: u64) -> Access {
    Access {
        pa,
        el0_read: el0(d),
        el0_write: el0(d) && !ro(d),
        el0_exec: !uxn(d),
        el1_exec: !pxn(d),
        el1_write: !ro(d),
        device: device(d),
    }
}

/// Level 3: `t` is the address a level-2 table descriptor points at. It must
/// be one of our level-3 tables (at `l3_addr`, 4 KiB apart, as many as `l3`
/// holds), whose entries are `l3[m * 512 ..]` for table `m`.
pub open spec fn walk3(l3: Seq<u64>, l3_addr: u64, t: u64, va: u64) -> Walk {
    if l3_addr <= t && t < l3_addr + l3.len() * 8 && ((t - l3_addr) as u64) & 0xfff == 0 {
        let m = ((t - l3_addr) as u64) >> 12u64;
        let f = l3[(m * 512 + ((va >> 12u64) & 0x1ffu64)) as int];
        if !valid(f) {
            Walk::Fault
        } else if f & 3 == 3 {
            Walk::Map(access(f, (f & TBL) | (va & 0xfffu64)))
        } else {
            Walk::Wild  // a block descriptor is not allowed at level 3
        }
    } else {
        Walk::Wild
    }
}

/// The MMU's translation of `va` (< 2^32) with TTBR0 -> `l1`, whose table
/// descriptors may point only at `l2` (at physical address `l2_addr`), whose
/// table descriptors may point only at our level-3 tables.
pub open spec fn walk(l1: Seq<u64>, l2: Seq<u64>, l2_addr: u64, l3: Seq<u64>, l3_addr: u64, va: u64) -> Walk {
    let d = l1[(va >> 30u64) as int];
    if !valid(d) {
        Walk::Fault
    } else if is_block(d) {
        Walk::Map(access(d, (d & OA1) | (va & 0x3fff_ffffu64)))
    } else if d & TBL == l2_addr {
        let e = l2[((va >> 21u64) & 0x1ffu64) as int];
        if !valid(e) {
            Walk::Fault
        } else if is_block(e) {
            Walk::Map(access(e, (e & OA2) | (va & 0x1f_ffffu64)))
        } else {
            walk3(l3, l3_addr, e & TBL, va)
        }
    } else {
        Walk::Wild
    }
}


/// Anywhere a process window may reach (the largest window).
pub open spec fn in_app(va: u64) -> bool { APP_START <= va < APP_END }
/// Inside the window of a process of `n` units.
pub open spec fn in_win(va: u64, n: nat) -> bool { APP_START <= va && va < win_end(n) }
pub open spec fn in_core(va: u64) -> bool { CORE_START <= va < CORE_END }

/// Which unit of the window `va` is in (meaningful for `in_app(va)`).
pub open spec fn unit_of(va: u64) -> int { (((va - APP_START) as u64) >> 26u64) as int }

/// The isolation policy for one virtual address, for a process whose units
/// are `pbs`.
pub open spec fn isolated(w: Walk, va: u64, pbs: Seq<u64>) -> bool {
    match w {
        Walk::Wild => false,
        Walk::Fault => !in_core(va),
        Walk::Map(a) => {
            &&& in_win(va, pbs.len()) ==> a.pa == (pbs[unit_of(va)] | (va & 0x3ff_ffffu64))
            &&& !in_win(va, pbs.len()) ==> a.pa == phys(va)
            &&& (a.el0_read || a.el0_write || a.el0_exec) ==> in_win(va, pbs.len()) && !a.device
            &&& in_win(va, pbs.len()) ==> !a.el1_exec
            &&& !(a.el0_write && a.el0_exec)
            &&& a.device ==> !a.el0_exec && !a.el1_exec
        },
    }
}

// --------------------------------------------------------------- tables --

pub open spec fn block_base(j: u64) -> u64 { 0x4000_0000u64 | (j << 21u64) }

/// Which app page `va` is in (meaningful for `in_app(va)`).
pub open spec fn page_of(va: u64) -> int { (va >> 12u64) as int - 0x48000 }

/// Physical address of app page `i` of a process with units `pbs`: page
/// `i & 0x3fff` of unit `i >> 14`.
pub open spec fn page_pa(pbs: Seq<u64>, i: u64) -> u64 { pbs[(i >> 14u64) as int] | ((i & 0x3fffu64) << 12u64) }

/// The level-3 descriptor for app page `i` with permission `p`.
pub open spec fn pte(pbs: Seq<u64>, i: u64, p: u8) -> u64 {
    if p == P_R {
        page_pa(pbs, i) | PG_R
    } else if p == P_RW {
        page_pa(pbs, i) | PG_RW
    } else if p == P_RX {
        page_pa(pbs, i) | PG_RX
    } else {
        0
    }
}

/// What `build` puts in level-2 entry `j` for a window of `n` units: a
/// table pointer to level-3 table `j - APP_FIRST` inside the window, a
/// block in the core region, else nothing.
pub open spec fn l2_entry(l3_addr: u64, j: u64, n: nat) -> u64 {
    if APP_FIRST <= j < APP_FIRST + n * UNIT_L3_TABLES {
        (l3_addr + ((j - APP_FIRST) as u64) * 4096) as u64 | 3
    } else if j < CORE_BLOCKS {
        block_base(j) | CORE_FLAGS
    } else {
        0
    }
}

pub open spec fn tables_ok(
    l1: Seq<u64>,
    l2: Seq<u64>,
    l2_addr: u64,
    l3: Seq<u64>,
    l3_addr: u64,
    pbs: Seq<u64>,
    perm: Seq<u8>,
) -> bool {
    &&& units_ok(pbs)
    &&& l1.len() == 4
    &&& l2.len() == 512
    &&& l3.len() == pbs.len() * UNIT_PAGES
    &&& perm.len() == pbs.len() * UNIT_PAGES
    &&& l2_addr & 0xfff == 0
    &&& l2_addr < 0x1_0000_0000
    &&& l3_addr & 0xfff == 0
    &&& l3_addr + pbs.len() * UNIT_L3_BYTES <= 0x1_0000_0000
    &&& l1[0] == DEV_BLOCK
    &&& l1[1] == l2_addr | 3
    &&& l1[2] == 0
    &&& l1[3] == DEV2_BLOCK
    &&& forall|j: int| 0 <= j < 512 ==> #[trigger] l2[j] == l2_entry(l3_addr, j as u64, pbs.len())
    &&& forall|i: int| 0 <= i < l3.len() ==> #[trigger] l3[i] == pte(pbs, i as u64, perm[i])
}

/// Build the level-1 table (4 entries) and the level-2 table (512 entries)
/// that the core installs at `l2_addr`, for a window of `n` units whose
/// level-3 tables are at `l3_addr`; level 3 comes from the `PageMap`.
pub fn build(l2_addr: u64, l3_addr: u64, n: u64) -> (r: (Vec<u64>, Vec<u64>))
    requires
        l2_addr & 0xfff == 0,
        l2_addr < 0x1_0000_0000,
        l3_addr & 0xfff == 0,
        1 <= n <= MAX_UNITS,
        l3_addr + n * UNIT_L3_BYTES <= 0x1_0000_0000,
    ensures
        r.0@.len() == 4,
        r.1@.len() == 512,
        r.0@[0] == DEV_BLOCK,
        r.0@[1] == l2_addr | 3,
        r.0@[2] == 0,
        r.0@[3] == DEV2_BLOCK,
        forall|j: int| 0 <= j < 512 ==> #[trigger] r.1@[j] == l2_entry(l3_addr, j as u64, n as nat),
{
    let mut l2: Vec<u64> = Vec::new();
    let mut j: u64 = 0;
    let last = APP_FIRST + n * UNIT_L3_TABLES;
    while j < 512
        invariant
            j <= 512,
            l2@.len() == j,
            1 <= n <= MAX_UNITS,
            last == APP_FIRST + n * UNIT_L3_TABLES,
            l3_addr + n * UNIT_L3_BYTES <= 0x1_0000_0000,
            forall|k: int| 0 <= k < j ==> #[trigger] l2@[k] == l2_entry(l3_addr, k as u64, n as nat),
        decreases 512 - j,
    {
        let e = if APP_FIRST <= j && j < last {
            proof {
                assert((j - APP_FIRST) * 4096 < n * UNIT_L3_BYTES) by (nonlinear_arith)
                    requires
                        j - APP_FIRST < n * 32,
                ;
            }
            (l3_addr + (j - APP_FIRST) * 4096) | 3
        } else if j < CORE_BLOCKS {
            (0x4000_0000u64 | (j << 21u64)) | CORE_FLAGS
        } else {
            0
        };
        l2.push(e);
        j = j + 1;
    }
    let mut l1: Vec<u64> = Vec::new();
    l1.push(DEV_BLOCK);
    l1.push(l2_addr | 3);
    l1.push(0);
    l1.push(DEV2_BLOCK);
    (l1, l2)
}

// ------------------------------------------------------------- page map --

/// The app window of one process, page by page, and the units behind it.
/// The level-3 descriptors that say the same thing are not kept: each is
/// computed from the page's permission when it is installed (`pte_at`), so
/// a process's metadata in the core's heap is one byte per 4 KiB page
/// (16 KiB per unit) beside the installed tables themselves.
pub struct PageMap {
    pub pbs: Vec<u64>,
    pub perm: Vec<u8>,
    /// Empty, except for a clone of a frozen template (`clone_of`): then,
    /// per page, the machine frame (`frame_addr`) of the clone's own copy
    /// of it, or `NO_FRAME` while the page is still the template's. A
    /// clone's `pbs` are the template's units, which it only ever reads
    /// (`cpte`).
    pub own: Vec<u32>,
    /// Empty, except for a clone of a layer (`layer_of`: a clone that set
    /// itself up further, then froze): then, per page, the frame the layer
    /// left there (its own, or one of its layer's), or `NO_FRAME` where the
    /// page is still the base template's. A clone only ever reads these
    /// (`cpte`), as it reads the base's units.
    pub low: Vec<u32>,
}

/// May an access that needs `write` touch a page with permission `p`?
pub open spec fn allows(p: u8, write: bool) -> bool {
    if write { p == P_RW } else { p == P_R || p == P_RW || p == P_RX }
}

/// Every page that `[addr, addr + len)` touches allows the access.
pub open spec fn pages_ok(perm: Seq<u8>, addr: u64, len: u64, write: bool) -> bool {
    len == 0 || forall|i: int| page_of(addr) <= i <= page_of((addr + len - 1) as u64) ==> #[trigger] allows(perm[i], write)
}

impl PageMap {
    pub open spec fn wf(self) -> bool {
        &&& units_ok(self.pbs@)
        &&& self.perm@.len() == self.pbs@.len() * UNIT_PAGES
        &&& forall|i: int| 0 <= i < self.perm@.len() ==> #[trigger] self.perm@[i] <= P_RX
        &&& self.own@.len() == 0 || self.own@.len() == self.perm@.len()
        &&& forall|i: int| 0 <= i < self.own@.len() ==> #[trigger] frame_ok(self.own@[i])
        &&& self.low@.len() == 0 || (self.own@.len() > 0 && self.low@.len() == self.perm@.len())
        &&& forall|i: int| 0 <= i < self.low@.len() ==> #[trigger] frame_ok(self.low@[i])
    }

    /// A clone of a frozen template.
    pub open spec fn is_clone(self) -> bool {
        self.own@.len() > 0
    }

    /// The level-3 descriptors the map stands for: page `i`'s is
    /// `pte(pbs, i, perm[i])`, or for a clone `cpte(pbs, own, i, perm[i])`.
    /// What the core installs (`pte_at`).
    pub open spec fn l3(self) -> Seq<u64> {
        if self.is_clone() {
            Seq::new(self.perm@.len(), |i: int| cpte(self.pbs@, self.low@, self.own@, i as u64, self.perm@[i]))
        } else {
            Seq::new(self.perm@.len(), |i: int| pte(self.pbs@, i as u64, self.perm@[i]))
        }
    }

    /// Pages in the window.
    pub open spec fn pages(self) -> nat { (self.pbs@.len() * UNIT_PAGES) as nat }

    /// The end of the window.
    pub open spec fn end(self) -> nat { win_end(self.pbs@.len()) }

    /// A process whose units are `pbs`, nothing mapped.
    pub fn new(pbs: Vec<u64>) -> (m: PageMap)
        requires
            units_ok(pbs@),
        ensures
            m.wf(),
            m.pbs@ == pbs@,
            !m.is_clone(),
            forall|i: int| 0 <= i < m.pages() ==> #[trigger] m.perm@[i] == P_NONE,
    {
        let total = pbs.len() as u64 * UNIT_PAGES;
        let mut perm: Vec<u8> = Vec::new();
        let mut i: u64 = 0;
        while i < total
            invariant
                i <= total,
                total == pbs@.len() * UNIT_PAGES,
                perm@.len() == i,
                forall|k: int| 0 <= k < i ==> #[trigger] perm@[k] == P_NONE,
            decreases total - i,
        {
            perm.push(P_NONE);
            i = i + 1;
        }
        PageMap { pbs, perm, own: Vec::new(), low: Vec::new() }
    }

    /// Is this a clone's map (`is_clone`)?
    pub fn is_clone_map(&self) -> (r: bool)
        requires
            self.wf(),
        ensures
            r == self.is_clone(),
    {
        self.own.len() > 0
    }

    /// Pages in the window.
    pub fn n_pages(&self) -> (r: u64)
        requires
            self.wf(),
        ensures
            r == self.pages(),
    {
        self.pbs.len() as u64 * UNIT_PAGES
    }

    /// The end of the window.
    pub fn window_end(&self) -> (r: u64)
        requires
            self.wf(),
        ensures
            r == self.end(),
            r <= APP_END,
    {
        APP_START + self.pbs.len() as u64 * APP_SIZE
    }

    /// The descriptor for page `i` with permission `p`.
    pub fn pte_of(pbs: &Vec<u64>, i: u64, p: u8) -> (r: u64)
        requires
            units_ok(pbs@),
            i < pbs@.len() * UNIT_PAGES,
        ensures
            r == pte(pbs@, i, p),
    {
        proof {
            lemma_unit_index(i, pbs@.len());
        }
        let a = pbs[(i >> 14u64) as usize] | ((i & 0x3fffu64) << 12u64);
        if p == P_R {
            a | PG_R
        } else if p == P_RW {
            a | PG_RW
        } else if p == P_RX {
            a | PG_RX
        } else {
            0
        }
    }

    /// The level-3 descriptor of page `i`, for the installed table.
    pub fn pte_at(&self, i: u64) -> (r: u64)
        requires
            self.wf(),
            i < self.pages(),
        ensures
            r == self.l3()[i as int],
    {
        if self.own.len() == 0 {
            PageMap::pte_of(&self.pbs, i, self.perm[i as usize])
        } else {
            let l = if self.low.len() == 0 { NO_FRAME } else { self.low[i as usize] };
            PageMap::cpte_of(&self.pbs, l, self.own[i as usize], i, self.perm[i as usize])
        }
    }

    /// A clone's descriptor for page `i` with permission `p`, backed by its
    /// own frame `g`, or else its layer's frame `l`, or else (both
    /// `NO_FRAME`) the base template's page.
    pub fn cpte_of(pbs: &Vec<u64>, l: u32, g: u32, i: u64, p: u8) -> (r: u64)
        requires
            units_ok(pbs@),
            i < pbs@.len() * UNIT_PAGES,
            frame_ok(g),
            frame_ok(l),
        ensures
            forall|low: Seq<u32>, own: Seq<u32>| i < own.len() && own[i as int] == g && lowf(low, i) == l ==> r == #[trigger] cpte(pbs@, low, own, i, p),
    {
        if p == P_NONE {
            0
        } else if g != NO_FRAME {
            let a = APP_PHYS0 + (g as u64) * 4096;
            if p == P_R {
                a | PG_R
            } else if p == P_RW {
                a | PG_RW
            } else if p == P_RX {
                a | PG_RX
            } else {
                0
            }
        } else if l != NO_FRAME {
            let a = APP_PHYS0 + (l as u64) * 4096;
            if p == P_RX {
                a | PG_RX
            } else {
                a | PG_R
            }
        } else if p == P_RW {
            proof {
                lemma_unit_index(i, pbs@.len());
            }
            (pbs[(i >> 14u64) as usize] | ((i & 0x3fffu64) << 12u64)) | PG_R
        } else {
            PageMap::pte_of(pbs, i, p)
        }
    }

    /// A clone of this process, which must not be a clone itself: the same
    /// units (read, never written: `cpte`), the same permissions, and no
    /// page of its own yet.
    pub fn clone_of(&self) -> (m: PageMap)
        requires
            self.wf(),
            !self.is_clone(),
        ensures
            m.wf(),
            m.is_clone(),
            m.pbs@ == self.pbs@,
            m.perm@ == self.perm@,
            m.low@.len() == 0,
            forall|i: int| 0 <= i < m.pages() ==> #[trigger] m.own@[i] == NO_FRAME,
    {
        let n = self.n_pages();
        let mut own: Vec<u32> = Vec::new();
        let mut i: u64 = 0;
        while i < n
            invariant
                i <= n,
                n == self.pages(),
                own@.len() == i,
                forall|k: int| 0 <= k < i ==> #[trigger] own@[k] == NO_FRAME,
            decreases n - i,
        {
            own.push(NO_FRAME);
            i = i + 1;
        }
        proof {
            assert(n > 0) by (nonlinear_arith)
                requires n == self.pbs@.len() * UNIT_PAGES, self.pbs@.len() >= 1;
        }
        PageMap { pbs: self.pbs.clone(), perm: self.perm.clone(), own, low: Vec::new() }
    }

    /// A clone of this clone, which set itself up and froze (a layer): the
    /// same units, the same permissions, no page of its own yet, and below
    /// that each page as the layer has it, read, never written: the
    /// layer's own frame, or its layer's (`low`), or the base's unit.
    pub fn layer_of(&self) -> (m: PageMap)
        requires
            self.wf(),
            self.is_clone(),
        ensures
            m.wf(),
            m.is_clone(),
            m.pbs@ == self.pbs@,
            m.perm@ == self.perm@,
            m.low@.len() == m.pages(),
            forall|i: int| 0 <= i < m.pages() ==> #[trigger] m.own@[i] == NO_FRAME,
            forall|i: int| 0 <= i < m.pages() ==> #[trigger] m.low@[i] == (if self.own@[i] != NO_FRAME { self.own@[i] } else { lowf(self.low@, i as u64) }),
    {
        let n = self.n_pages();
        let mut own: Vec<u32> = Vec::new();
        let mut low: Vec<u32> = Vec::new();
        let mut i: u64 = 0;
        while i < n
            invariant
                self.wf(),
                self.is_clone(),
                i <= n,
                n == self.pages(),
                own@.len() == i,
                low@.len() == i,
                forall|k: int| 0 <= k < i ==> #[trigger] own@[k] == NO_FRAME,
                forall|k: int| 0 <= k < i ==> #[trigger] low@[k] == (if self.own@[k] != NO_FRAME { self.own@[k] } else { lowf(self.low@, k as u64) }),
                forall|k: int| 0 <= k < i ==> #[trigger] frame_ok(low@[k]),
            decreases n - i,
        {
            let g = self.own[i as usize];
            let l = if g != NO_FRAME {
                g
            } else if self.low.len() == 0 {
                NO_FRAME
            } else {
                self.low[i as usize]
            };
            own.push(NO_FRAME);
            low.push(l);
            i = i + 1;
        }
        PageMap { pbs: self.pbs.clone(), perm: self.perm.clone(), own, low }
    }

    /// A clone's permissions back to its template's `tpl` (same units);
    /// its frames are unchanged.
    pub fn reset_perm(&mut self, tpl: &PageMap)
        requires
            old(self).wf(),
            tpl.wf(),
            tpl.pbs@ == old(self).pbs@,
        ensures
            final(self).wf(),
            final(self).pbs@ == old(self).pbs@,
            final(self).own@ == old(self).own@,
            final(self).low@ == old(self).low@,
            final(self).perm@ == tpl.perm@,
    {
        self.perm = tpl.perm.clone();
    }

    /// The frame that backs a clone's page `i` (`NO_FRAME`: the template's;
    /// also for a process that is not a clone, and a page past the window).
    pub fn own_at(&self, i: u64) -> (r: u32)
        requires
            self.wf(),
        ensures
            self.is_clone() && i < self.pages() ==> r == self.own@[i as int],
            !(self.is_clone() && i < self.pages()) ==> r == NO_FRAME,
    {
        if i < self.own.len() as u64 {
            self.own[i as usize]
        } else {
            NO_FRAME
        }
    }

    /// Back a clone's page `i` with frame `g` (`NO_FRAME`: the template's
    /// page again). Nothing else changes. The caller (`clone.rs`) has
    /// filled `g` first, and installs `pte_at(i)` after.
    pub fn set_own(&mut self, i: u64, g: u32)
        requires
            old(self).wf(),
            old(self).is_clone(),
            i < old(self).pages(),
            frame_ok(g),
        ensures
            final(self).wf(),
            final(self).is_clone(),
            final(self).pbs@ == old(self).pbs@,
            final(self).perm@ == old(self).perm@,
            final(self).own@ == old(self).own@.update(i as int, g),
            final(self).low@ == old(self).low@,
    {
        self.own.set(i as usize, g);
    }

    /// Every level-3 descriptor (`l3`), in a vector: for tests and the
    /// fuzz build's checks, which compare it with the installed tables.
    pub fn l3_entries(&self) -> (r: Vec<u64>)
        requires
            self.wf(),
        ensures
            r@ == self.l3(),
    {
        let n = self.n_pages();
        let mut v: Vec<u64> = Vec::new();
        let mut i: u64 = 0;
        while i < n
            invariant
                self.wf(),
                n == self.pages(),
                i <= n,
                v@.len() == i,
                forall|k: int| 0 <= k < i ==> #[trigger] v@[k] == self.l3()[k],
            decreases n - i,
        {
            v.push(self.pte_at(i));
            i = i + 1;
        }
        v
    }

    /// Give pages `[lo, hi)` permission `p` (`P_NONE` unmaps them); every
    /// other page is unchanged. The caller installs `pte_at(i)` for each of
    /// `[lo, hi)` and invalidates the TLB for those pages.
    pub fn set(&mut self, lo: u64, hi: u64, p: u8)
        requires
            old(self).wf(),
            lo <= hi <= old(self).pages(),
            p <= P_RX,
        ensures
            final(self).wf(),
            final(self).pbs@ == old(self).pbs@,
            final(self).own@ == old(self).own@,
            final(self).low@ == old(self).low@,
            forall|i: int| lo <= i < hi ==> #[trigger] final(self).perm@[i] == p,
            forall|i: int| 0 <= i < old(self).pages() && !(lo <= i < hi) ==> #[trigger] final(self).perm@[i] == old(self).perm@[i],
    {
        let mut i = lo;
        while i < hi
            invariant
                lo <= i <= hi <= old(self).pages(),
                p <= P_RX,
                self.wf(),
                self.pbs@ == old(self).pbs@,
                self.own@ == old(self).own@,
                self.low@ == old(self).low@,
                forall|k: int| lo <= k < i ==> #[trigger] self.perm@[k] == p,
                forall|k: int| 0 <= k < old(self).pages() && !(lo <= k < i) ==> #[trigger] self.perm@[k] == old(self).perm@[k],
            decreases hi - i,
        {
            self.perm.set(i as usize, p);
            i = i + 1;
        }
    }

    /// The pages `[lo, hi)` that the byte range `[addr, addr + len)` is, if
    /// it is whole pages inside the window and below `limit` (the start of
    /// the process's scratch region, which it may not remap: `u64::MAX` for
    /// none). `None` for anything else, so nothing is changed. What
    /// `set_pages` (`guest/core.rs`) gives `set` and installs: every page it
    /// changes is a page of the window below `limit`.
    pub fn page_span(&self, addr: u64, len: u64, limit: u64) -> (r: Option<(u64, u64)>)
        requires
            self.wf(),
        ensures
            r matches Some((lo, hi)) ==> {
                &&& lo <= hi <= self.pages()
                &&& addr == APP_START + lo * 4096
                &&& len == (hi - lo) * 4096
                &&& addr + len <= limit
                &&& addr + len <= self.end()
            },
    {
        let end = if self.window_end() < limit { self.window_end() } else { limit };
        if !(addr % 4096 == 0 && len % 4096 == 0 && addr >= APP_START && addr <= end && len <= end - addr) {
            return None;
        }
        let off = addr - APP_START;
        let lo = off / 4096;
        let hi = (off + len) / 4096;
        assert(off == lo * 4096 && len == (hi - lo) * 4096 && hi <= self.pages()) by (nonlinear_arith)
            requires
                lo == off / 4096,
                hi == (off + len) / 4096,
                off % 4096 == 0,
                len % 4096 == 0,
                off + len <= end - APP_START,
                end <= self.end(),
                self.pages() == self.pbs@.len() * UNIT_PAGES,
                self.end() == APP_START + self.pbs@.len() * APP_SIZE,
                UNIT_PAGES == 16384u64,
                APP_SIZE == 0x400_0000u64;
        Some((lo, hi))
    }

    /// The permission of the page holding `addr`: `P_NONE` for an address
    /// outside the window, or at or above `limit` (the scratch region reads
    /// as not mapped, as `page_span` will not change it).
    pub fn perm_at_addr(&self, addr: u64, limit: u64) -> (r: u8)
        requires
            self.wf(),
        ensures
            (addr >= limit || addr < APP_START || addr >= self.end()) ==> r == P_NONE,
            !(addr >= limit || addr < APP_START || addr >= self.end()) ==> r == self.perm@[((addr - APP_START) / 4096) as int],
    {
        if addr >= limit || addr < APP_START {
            return P_NONE;
        }
        let i = (addr - APP_START) / 4096;
        if i < self.n_pages() {
            proof {
                assert(addr < self.end() <==> i < self.pages()) by (nonlinear_arith)
                    requires
                        i == (addr - APP_START) / 4096,
                        APP_START <= addr,
                        self.pages() == self.pbs@.len() * UNIT_PAGES,
                        self.end() == APP_START + self.pbs@.len() * APP_SIZE,
                        UNIT_PAGES == 16384u64,
                        APP_SIZE == 0x400_0000u64;
            }
            self.get(i)
        } else {
            proof {
                assert(addr >= self.end()) by (nonlinear_arith)
                    requires
                        i == (addr - APP_START) / 4096,
                        APP_START <= addr,
                        i >= self.pages(),
                        self.pages() == self.pbs@.len() * UNIT_PAGES,
                        self.end() == APP_START + self.pbs@.len() * APP_SIZE,
                        UNIT_PAGES == 16384u64,
                        APP_SIZE == 0x400_0000u64;
            }
            P_NONE
        }
    }

    /// Permission of page `i`.
    pub fn get(&self, i: u64) -> (r: u8)
        requires
            self.wf(),
            i < self.pages(),
        ensures
            r == self.perm@[i as int],
    {
        self.perm[i as usize]
    }

    /// Is `[addr, addr + len)` inside the window, with every page it touches
    /// allowing the access (`write`: read-write pages only)?
    pub fn range_ok(&self, addr: u64, len: u64, write: bool) -> (r: bool)
        requires
            self.wf(),
        ensures
            r == (APP_START <= addr && addr + len <= self.end() && pages_ok(self.perm@, addr, len, write)),
    {
        let end = self.window_end();
        if !(addr >= APP_START && len <= end - APP_START && addr <= end - len) {
            return false;
        }
        if len == 0 {
            return true;
        }
        proof {
            lemma_pages_in_window(addr, len, self.pbs@.len());
        }
        let first = (addr >> 12u64) - 0x48000;
        let last = ((addr + len - 1) >> 12u64) - 0x48000;
        let mut i = first;
        while i <= last
            invariant
                first <= i,
                last < self.pages(),
                len > 0,
                APP_START <= addr,
                addr + len <= self.end(),
                first == page_of(addr),
                last == page_of((addr + len - 1) as u64),
                self.wf(),
                forall|k: int| first <= k < i ==> #[trigger] allows(self.perm@[k], write),
            decreases last + 1 - i,
        {
            let p = self.perm[i as usize];
            let ok = if write { p == P_RW } else { p == P_R || p == P_RW || p == P_RX };
            if !ok {
                assert(!allows(self.perm@[i as int], write));
                assert(page_of(addr) <= i as int <= page_of((addr + len - 1) as u64));
                assert(!pages_ok(self.perm@, addr, len, write));
                return false;
            }
            i = i + 1;
        }
        true
    }
}

// ---------------------------------------------------------------- clones --
//
// A clone of a frozen template (a process that set itself up, then froze)
// has the template's window: its `pbs` are the template's units. Each page
// is either still the template's, mapped read-only whatever its permission
// (a write to a read-write one faults, and the core copies it), or the
// clone's own copy in a frame of the page pool (`frames.rs`), mapped with
// its permission. `isolated_c` is the policy: a clone reaches the template
// only to read it, and writes only its own frames.

/// No frame of its own: the page is still the template's.
pub const NO_FRAME: u32 = 0xffff_ffff;
/// Frames of the machine: every 4 KiB of every unit (`frame_addr`).
pub const MAX_GFRAMES: u64 = 268_140_544;  // TOTAL_UNITS * UNIT_PAGES

/// A machine frame number, or `NO_FRAME`.
pub open spec fn frame_ok(g: u32) -> bool {
    g == NO_FRAME || (g as u64) < MAX_GFRAMES
}

/// Where machine frame `g` is: the `g`th 4 KiB from `APP_PHYS0`.
pub open spec fn frame_addr(g: u32) -> u64 {
    (APP_PHYS0 + (g as u64) * 4096) as u64
}

/// The frame a clone's layer left at page `i` (`NO_FRAME`: none, the base's
/// page; also for a clone of the base itself, whose `low` is empty).
pub open spec fn lowf(low: Seq<u32>, i: u64) -> u32 {
    if (i as int) < low.len() { low[i as int] } else { NO_FRAME }
}

/// A clone's level-3 descriptor for page `i` with permission `p`: its own
/// frame with `p`; or else its layer's frame, read-only; or else the base
/// template's page, read-only if `p` would let it be written.
pub open spec fn cpte(pbs: Seq<u64>, low: Seq<u32>, own: Seq<u32>, i: u64, p: u8) -> u64 {
    if p == P_NONE {
        0
    } else if own[i as int] != NO_FRAME {
        if p == P_R {
            frame_addr(own[i as int]) | PG_R
        } else if p == P_RW {
            frame_addr(own[i as int]) | PG_RW
        } else if p == P_RX {
            frame_addr(own[i as int]) | PG_RX
        } else {
            0
        }
    } else if lowf(low, i) != NO_FRAME {
        if p == P_RX {
            frame_addr(lowf(low, i)) | PG_RX
        } else {
            frame_addr(lowf(low, i)) | PG_R
        }
    } else if p == P_RW {
        page_pa(pbs, i) | PG_R
    } else {
        pte(pbs, i, p)
    }
}

// --------------------------------------------------------------- proofs --

proof fn lemma_dev(va: u64)
    requires
        va >> 30u64 == 0,
    ensures
        DEV_BLOCK & 1 == 1,
        DEV_BLOCK & 3 == 1,
        DEV_BLOCK & 0x40 == 0,
        DEV_BLOCK & 0x1c == 0,
        DEV_BLOCK & 0x0020_0000_0000_0000 != 0,
        DEV_BLOCK & 0x0040_0000_0000_0000 != 0,
        (DEV_BLOCK & OA1) | (va & 0x3fff_ffffu64) == phys(va),
        va < CORE_START,
{
    lemma_dev_pa();
    let (b, p) = (DEV_BLOCK, DEV_PA);
    assert(b & 1 == 1 && b & 3 == 1 && b & 0x40 == 0 && b & 0x1c == 0) by (bit_vector)
        requires b & 3 == 1, b & 0x1c == 0, b & 0x40 == 0;
    assert((b & OA1) | (va & 0x3fff_ffffu64) == va | p && va < 0x4000_0000u64) by (bit_vector)
        requires
            va >> 30u64 == 0,
            b & OA1 == p,
    ;
}

proof fn lemma_table(a: u64)
    requires
        a & 0xfff == 0,
        a < 0x1_0000_0000,
    ensures
        (a | 3) & 1 == 1,
        (a | 3) & 3 == 3,
        (a | 3) & TBL == a,
{
    assert((a | 3) & 1 == 1 && (a | 3) & 3 == 3 && (a | 3) & 0x0000_ffff_ffff_f000u64 == a)
        by (bit_vector)
        requires
            a & 0xfff == 0,
            a < 0x1_0000_0000,
    ;
}

proof fn lemma_core_block(b: u64)
    requires
        b & 0x1f_ffff == 0,
        b < 0x1_0000_0000,
    ensures
        (b | CORE_FLAGS) & 1 == 1,
        (b | CORE_FLAGS) & 3 == 1,
        (b | CORE_FLAGS) & 0x40 == 0,
        (b | CORE_FLAGS) & 0x1c != 0,
        (b | CORE_FLAGS) & 0x0040_0000_0000_0000 != 0,
        (b | CORE_FLAGS) & OA2 == b,
{
    assert((b | CORE_FLAGS) & 1 == 1 && (b | CORE_FLAGS) & 3 == 1 && (b | CORE_FLAGS) & 0x40 == 0
        && (b | CORE_FLAGS) & 0x1c != 0 && (b | CORE_FLAGS) & 0x0040_0000_0000_0000 != 0
        && (b | CORE_FLAGS) & OA2 == b) by (bit_vector)
        requires
            b & 0x1f_ffff == 0,
            b < 0x1_0000_0000,
    ;
}


/// Page `i` of a window of `n` units is in unit `i >> 14 < n`.
pub proof fn lemma_unit_index(i: u64, n: nat)
    requires
        i < n * UNIT_PAGES,
        n <= MAX_UNITS,
    ensures
        (i >> 14u64) < n,
{
    let x = i >> 14u64;
    assert(x * 16384 <= i) by (bit_vector)
        requires
            x == i >> 14u64,
    ;
}

/// Inside the 1 GiB at 0x4000_0000: the level-2 index of `va`, and which
/// region `va` is in, in terms of that index.
pub proof fn lemma_index(va: u64, n: nat)
    requires
        va >> 30u64 == 1,
        n <= MAX_UNITS,
    ensures
        ((va >> 21u64) & 0x1ffu64) < 512,
        block_base((va >> 21u64) & 0x1ffu64) | (va & 0x1f_ffffu64) == va,
        block_base((va >> 21u64) & 0x1ffu64) & 0x1f_ffff == 0,
        block_base((va >> 21u64) & 0x1ffu64) < 0x1_0000_0000,
        in_app(va) <==> APP_FIRST <= ((va >> 21u64) & 0x1ffu64),
        in_win(va, n) <==> (APP_FIRST <= ((va >> 21u64) & 0x1ffu64) < APP_FIRST + n * UNIT_L3_TABLES),
        in_core(va) <==> ((va >> 21u64) & 0x1ffu64) < CORE_BLOCKS,
{
    let j = (va >> 21u64) & 0x1ffu64;
    assert(j < 512) by (bit_vector)
        requires
            j == (va >> 21u64) & 0x1ffu64,
    ;
    assert((0x4000_0000u64 | (j << 21u64)) | (va & 0x1f_ffffu64) == va) by (bit_vector)
        requires
            j == (va >> 21u64) & 0x1ffu64,
            va >> 30u64 == 1,
    ;
    assert((0x4000_0000u64 | (j << 21u64)) & 0x1f_ffff == 0 && (0x4000_0000u64 | (j << 21u64))
        < 0x1_0000_0000) by (bit_vector)
        requires
            j < 512,
    ;
    assert(j * 0x20_0000 + 0x4000_0000 <= va && va < j * 0x20_0000 + 0x4020_0000) by (bit_vector)
        requires
            j == (va >> 21u64) & 0x1ffu64,
            va >> 30u64 == 1,
    ;
    assert(va < 0x8000_0000u64) by (bit_vector)
        requires
            va >> 30u64 == 1,
    ;
}

/// Where an address inside a window of `n` units lies: its page, and the
/// unit and the page of that unit it is in.
pub proof fn lemma_win_page(va: u64, n: nat)
    requires
        in_win(va, n),
        n <= MAX_UNITS,
    ensures
        va >> 30u64 == 1,
        in_app(va),
        0 <= page_of(va) < n * UNIT_PAGES,
        0 <= unit_of(va) < n,
        (page_of(va) as u64) >> 14u64 == unit_of(va) as u64,
        (page_of(va) as u64) & 0x3fffu64 == (va >> 12u64) & 0x3fffu64,
{
    assert(va < 0x8000_0000u64);
    assert(va >> 30u64 == 1 && (va >> 12u64) >= 0x48000u64) by (bit_vector)
        requires
            0x4800_0000u64 <= va && va < 0x8000_0000u64,
    ;
    let x = va >> 12u64;
    assert(x * 4096 <= va) by (bit_vector)
        requires
            x == va >> 12u64,
    ;
    let i = (x - 0x48000u64) as u64;
    let u = ((va - APP_START) as u64) >> 26u64;
    assert(u * 0x400_0000 <= va - 0x4800_0000u64 && i >> 14u64 == u && i & 0x3fffu64 == x & 0x3fffu64)
        by (bit_vector)
        requires
            x == va >> 12u64,
            i == x - 0x48000u64,
            u == ((va - 0x4800_0000u64) as u64) >> 26u64,
            0x4800_0000u64 <= va && va < 0x8000_0000u64,
    ;
}

/// The pages a non-empty buffer inside the window touches are app pages.
pub proof fn lemma_pages_in_window(addr: u64, len: u64, n: nat)
    requires
        APP_START <= addr,
        addr + len <= win_end(n),
        len > 0,
        n <= MAX_UNITS,
    ensures
        (addr >> 12u64) >= 0x48000,
        ((addr + len - 1) as u64 >> 12u64) >= (addr >> 12u64),
        page_of(addr) == (addr >> 12u64) - 0x48000,
        page_of((addr + len - 1) as u64) == (((addr + len - 1) as u64) >> 12u64) - 0x48000,
        page_of((addr + len - 1) as u64) < n * UNIT_PAGES,
{
    let e = (addr + len - 1) as u64;
    lemma_win_page(e, n);
    assert((addr >> 12u64) >= 0x48000 && (e >> 12u64) >= (addr >> 12u64))
        by (bit_vector)
        requires
            0x4800_0000u64 <= addr,
            addr <= e,
    ;
}

/// Index arithmetic for an address in the window: its level-2 entry is a
/// table pointer to level-3 table `m`, and the level-3 entry the walk reads
/// is page `page_of(va)`.
proof fn lemma_app_index(l3_addr: u64, va: u64, n: nat)
    requires
        l3_addr & 0xfff == 0,
        1 <= n <= MAX_UNITS,
        l3_addr + n * UNIT_L3_BYTES <= 0x1_0000_0000,
        in_win(va, n),
    ensures
        va >> 30u64 == 1,
        APP_FIRST <= ((va >> 21u64) & 0x1ffu64) < APP_FIRST + n * UNIT_L3_TABLES,
        ({
            let j = (va >> 21u64) & 0x1ffu64;
            let t = (l3_addr + ((j - APP_FIRST) as u64) * 4096) as u64;
            &&& (t | 3) & 1 == 1
            &&& (t | 3) & 3 == 3
            &&& (t | 3) & TBL == t
            &&& l3_addr <= t < l3_addr + (n * UNIT_PAGES) * 8
            &&& ((t - l3_addr) as u64) & 0xfff == 0
            &&& ((((t - l3_addr) as u64) >> 12u64) * 512 + ((va >> 12u64) & 0x1ffu64)) as int == page_of(va)
        }),
        0 <= page_of(va) < n * UNIT_PAGES,
{
    lemma_win_page(va, n);
    lemma_index(va, n);
    let j = (va >> 21u64) & 0x1ffu64;
    let m = (j - 64) as u64;
    let t = (l3_addr + m * 4096) as u64;
    assert(m < 448);
    assert(m * 4096 == m << 12u64) by (bit_vector)
        requires
            m < 448,
    ;
    assert((t | 3) & 1 == 1 && (t | 3) & 3 == 3 && (t | 3) & 0x0000_ffff_ffff_f000u64 == t
        && l3_addr <= t && ((t - l3_addr) as u64) & 0xfff == 0
        && ((t - l3_addr) as u64) >> 12u64 == m) by (bit_vector)
        requires
            t == l3_addr + (m << 12u64),
            m < 448,
            l3_addr & 0xfff == 0,
            l3_addr < 0x1_0000_0000u64,
    ;
    assert((m << 9u64) + ((va >> 12u64) & 0x1ffu64) == (va >> 12u64) - 0x48000u64) by (bit_vector)
        requires
            j == (va >> 21u64) & 0x1ffu64,
            m == j - 64,
            0x4800_0000u64 <= va && va < 0x8000_0000u64,
    ;
    assert(m * 512 == m << 9u64) by (bit_vector)
        requires
            m < 448,
    ;
}

/// An app page's descriptor: where it points and which bits it has.
proof fn lemma_pte(pbs: Seq<u64>, va: u64, p: u8)
    requires
        units_ok(pbs),
        in_win(va, pbs.len()),
        p <= P_RX,
    ensures
        0 <= page_of(va) < pbs.len() * UNIT_PAGES,
        0 <= unit_of(va) < pbs.len(),
        ({
            let f = pte(pbs, page_of(va) as u64, p);
            &&& (p == P_NONE) ==> f & 1 == 0
            &&& (p != P_NONE) ==> {
                &&& f & 1 == 1
                &&& f & 3 == 3
                &&& (f & TBL) | (va & 0xfffu64) == (pbs[unit_of(va)] | (va & 0x3ff_ffffu64))
                &&& f & 0x40 == 0x40
                &&& f & 0x1c != 0
                &&& f & 0x0020_0000_0000_0000 != 0
                &&& (f & 0x80 == 0x80) == (p != P_RW)
                &&& (f & 0x0040_0000_0000_0000 != 0) == (p != P_RX)
            }
        }),
        pbs[unit_of(va)] <= (pbs[unit_of(va)] | (va & 0x3ff_ffffu64)) < pbs[unit_of(va)] + APP_SIZE,
{
    lemma_win_page(va, pbs.len());
    let i = page_of(va) as u64;
    let pb = pbs[unit_of(va)];
    assert(region_ok(pb));
    let l = i & 0x3fffu64;
    let a = pb | (l << 12u64);
    assert(page_pa(pbs, i) == a);
    assert(a & 0xfff == 0 && a < 0x100_0000_0000u64 && a | (va & 0xfffu64) == (pb | (va & 0x3ff_ffffu64))
        && pb <= (pb | (va & 0x3ff_ffffu64)) && (pb | (va & 0x3ff_ffffu64)) < pb + 0x0400_0000u64)
        by (bit_vector)
        requires
            a == pb | (l << 12u64),
            l == (va >> 12u64) & 0x3fffu64,
            pb & 0x3ff_ffff == 0,
            pb + 0x0400_0000u64 <= 0x100_0000_0000u64,
    ;
    assert(0u64 & 1 == 0) by (bit_vector);
    assert((a | PG_R) & 1 == 1 && (a | PG_R) & 3 == 3 && (a | PG_R) & 0x0000_ffff_ffff_f000u64 == a
        && (a | PG_R) & 0x40 == 0x40 && (a | PG_R) & 0x1c != 0 && (a | PG_R) & 0x0020_0000_0000_0000 != 0
        && (a | PG_R) & 0x80 == 0x80 && (a | PG_R) & 0x0040_0000_0000_0000 != 0) by (bit_vector)
        requires
            a & 0xfff == 0,
            a < 0x100_0000_0000u64,
    ;
    assert((a | PG_RW) & 1 == 1 && (a | PG_RW) & 3 == 3 && (a | PG_RW) & 0x0000_ffff_ffff_f000u64 == a
        && (a | PG_RW) & 0x40 == 0x40 && (a | PG_RW) & 0x1c != 0 && (a | PG_RW) & 0x0020_0000_0000_0000 != 0
        && (a | PG_RW) & 0x80 == 0 && (a | PG_RW) & 0x0040_0000_0000_0000 != 0) by (bit_vector)
        requires
            a & 0xfff == 0,
            a < 0x100_0000_0000u64,
    ;
    assert((a | PG_RX) & 1 == 1 && (a | PG_RX) & 3 == 3 && (a | PG_RX) & 0x0000_ffff_ffff_f000u64 == a
        && (a | PG_RX) & 0x40 == 0x40 && (a | PG_RX) & 0x1c != 0 && (a | PG_RX) & 0x0020_0000_0000_0000 != 0
        && (a | PG_RX) & 0x80 == 0x80 && (a | PG_RX) & 0x0040_0000_0000_0000 == 0) by (bit_vector)
        requires
            a & 0xfff == 0,
            a < 0x100_0000_0000u64,
    ;
}

/// **Each app page is exactly what the page map says**: unmapped pages
/// fault; mapped pages land on that page of the process's own unit with
/// the map's permissions, never writable and executable at once.
pub proof fn lemma_page(l1: Seq<u64>, l2: Seq<u64>, l2_addr: u64, l3: Seq<u64>, l3_addr: u64, pbs: Seq<u64>, perm: Seq<u8>, va: u64)
    requires
        tables_ok(l1, l2, l2_addr, l3, l3_addr, pbs, perm),
        forall|i: int| 0 <= i < perm.len() ==> #[trigger] perm[i] <= P_RX,
        in_win(va, pbs.len()),
    ensures
        0 <= page_of(va) < pbs.len() * UNIT_PAGES,
        0 <= unit_of(va) < pbs.len(),
        perm[page_of(va)] == P_NONE ==> walk(l1, l2, l2_addr, l3, l3_addr, va) is Fault,
        perm[page_of(va)] != P_NONE ==> (walk(l1, l2, l2_addr, l3, l3_addr, va) matches Walk::Map(a) && {
            &&& a.pa == (pbs[unit_of(va)] | (va & 0x3ff_ffffu64))
            &&& a.el0_read
            &&& a.el0_write == (perm[page_of(va)] == P_RW)
            &&& a.el0_exec == (perm[page_of(va)] == P_RX)
            &&& !a.el1_exec
            &&& !a.device
        }),
{
    lemma_app_index(l3_addr, va, pbs.len());
    lemma_table(l2_addr);
    let j = (va >> 21u64) & 0x1ffu64;
    assert(l2[j as int] == l2_entry(l3_addr, j, pbs.len()));
    let i = page_of(va);
    assert(l3[i] == pte(pbs, i as u64, perm[i]));
    lemma_pte(pbs, va, perm[i]);
}

/// **The isolation theorem**: with these tables, every one of the 2^32
/// virtual addresses satisfies the policy, whatever the page map says.
pub proof fn lemma_isolated(l1: Seq<u64>, l2: Seq<u64>, l2_addr: u64, l3: Seq<u64>, l3_addr: u64, pbs: Seq<u64>, perm: Seq<u8>, va: u64)
    requires
        tables_ok(l1, l2, l2_addr, l3, l3_addr, pbs, perm),
        forall|i: int| 0 <= i < perm.len() ==> #[trigger] perm[i] <= P_RX,
        va < 0x1_0000_0000,
    ensures
        isolated(walk(l1, l2, l2_addr, l3, l3_addr, va), va, pbs),
{
    let i = va >> 30u64;
    assert(i < 4) by (bit_vector)
        requires
            i == va >> 30u64,
            va < 0x1_0000_0000,
    ;
    if in_win(va, pbs.len()) {
        lemma_page(l1, l2, l2_addr, l3, l3_addr, pbs, perm, va);
        assert(!in_core(va));
    } else if i == 0 {
        lemma_dev(va);
        assert(!in_win(va, pbs.len()));
    } else if i == 1 {
        lemma_table(l2_addr);
        lemma_index(va, pbs.len());
        let j = (va >> 21u64) & 0x1ffu64;
        let b = block_base(j);
        assert(l2[j as int] == l2_entry(l3_addr, j, pbs.len()));
        if j < CORE_BLOCKS {
            lemma_core_block(b);
        } else {
            assert(0u64 & 1 == 0) by (bit_vector);
        }
    } else if i == 2 {
        assert(0u64 & 1 == 0) by (bit_vector);
        assert(va >= 0x8000_0000u64) by (bit_vector)
            requires
                i == va >> 30u64,
                i >= 2,
        ;
    } else {
        // The second device gigabyte, or nothing.
        lemma_dev2();
        let (b, p) = (DEV2_BLOCK, DEV2_PA);
        assert(va >= 0xc000_0000u64) by (bit_vector)
            requires
                i == va >> 30u64,
                i >= 3,
        ;
        if b != 0 {
            assert((b & OA1) | (va & 0x3fff_ffffu64) == (va & 0x3fff_ffffu64) | p) by (bit_vector)
                requires b & OA1 == p;
            assert(b & 1 == 1) by (bit_vector) requires b & 3 == 1;
        }
    }
}

/// Every address the app can reach is in its window, and the core region
/// is closed to it.
pub proof fn lemma_app_reach(l1: Seq<u64>, l2: Seq<u64>, l2_addr: u64, l3: Seq<u64>, l3_addr: u64, pbs: Seq<u64>, perm: Seq<u8>)
    requires
        tables_ok(l1, l2, l2_addr, l3, l3_addr, pbs, perm),
        forall|i: int| 0 <= i < perm.len() ==> #[trigger] perm[i] <= P_RX,
    ensures
        forall|va: u64|
            va < 0x1_0000_0000 ==> #[trigger] isolated(walk(l1, l2, l2_addr, l3, l3_addr, va), va, pbs),
{
    assert forall|va: u64| va < 0x1_0000_0000 implies #[trigger] isolated(walk(l1, l2, l2_addr, l3, l3_addr, va), va, pbs) by {
        lemma_isolated(l1, l2, l2_addr, l3, l3_addr, pbs, perm, va);
    }
}

/// **A checked buffer is one the app could touch itself**: if the page map
/// allows `[addr, addr + len)` (as `PageMap::range_ok` checks before every
/// copy), then every byte of it is mapped for the app, readable, and
/// writable when `write` was asked, in the process's own units. So a
/// syscall never makes the core do more than the app could (no confused
/// deputy).
pub proof fn lemma_range(l1: Seq<u64>, l2: Seq<u64>, l2_addr: u64, l3: Seq<u64>, l3_addr: u64, pbs: Seq<u64>, perm: Seq<u8>, addr: u64, len: u64, write: bool, va: u64)
    requires
        tables_ok(l1, l2, l2_addr, l3, l3_addr, pbs, perm),
        forall|i: int| 0 <= i < perm.len() ==> #[trigger] perm[i] <= P_RX,
        APP_START <= addr,
        addr + len <= win_end(pbs.len()),
        pages_ok(perm, addr, len, write),
        addr <= va < addr + len,
    ensures
        walk(l1, l2, l2_addr, l3, l3_addr, va) matches Walk::Map(a) && a.el0_read && (write ==> a.el0_write)
            && a.pa == (pbs[unit_of(va)] | (va & 0x3ff_ffffu64)),
{
    let e = (addr + len - 1) as u64;
    assert((va >> 12u64) >= (addr >> 12u64) && (va >> 12u64) <= (e >> 12u64)) by (bit_vector)
        requires
            addr <= va,
            va <= e,
    ;
    assert(allows(perm[page_of(va)], write));
    lemma_page(l1, l2, l2_addr, l3, l3_addr, pbs, perm, va);
}

// ----------------------------------------------------- several processes --

/// No unit of one process is a unit of the other.
pub open spec fn units_apart(a: Seq<u64>, b: Seq<u64>) -> bool {
    forall|u: int, v: int| 0 <= u < a.len() && 0 <= v < b.len() ==> #[trigger] a[u] != #[trigger] b[v]
}

/// Unit `u` of the machine is a legal unit.
pub proof fn lemma_unit_region_ok(u: nat)
    requires
        u < TOTAL_UNITS,
    ensures
        region_ok(unit_pb(u) as u64),
{
    let pb = unit_pb(u) as u64;
    assert(pb % 0x0400_0000 == 0) by (nonlinear_arith)
        requires
            pb == APP_PHYS0 + u * APP_SIZE,
    ;
    assert(pb & 0x3ff_ffff == pb % 0x0400_0000) by (bit_vector);
}

/// The units `[first, first + n)` of the machine, as a process's units.
pub fn unit_bases(first: u64, n: u64) -> (r: Vec<u64>)
    requires
        1 <= n <= MAX_UNITS,
        first + n <= TOTAL_UNITS,
    ensures
        r@.len() == n,
        forall|u: int| 0 <= u < n ==> #[trigger] r@[u] == unit_pb((first + u) as nat),
        units_ok(r@),
{
    let mut r: Vec<u64> = Vec::new();
    let mut u: u64 = 0;
    while u < n
        invariant
            u <= n <= MAX_UNITS,
            first + n <= TOTAL_UNITS,
            r@.len() == u,
            forall|k: int| 0 <= k < u ==> #[trigger] r@[k] == unit_pb((first + k) as nat),
            forall|k: int| 0 <= k < u ==> #[trigger] region_ok(r@[k]),
        decreases n - u,
    {
        proof {
            lemma_unit_region_ok((first + u) as nat);
        }
        r.push(APP_PHYS0 + (first + u) * APP_SIZE);
        u = u + 1;
    }
    r
}

/// Processes given disjoint ranges of the machine's units share no unit.
pub proof fn lemma_ranges_apart(a: Seq<u64>, fa: nat, b: Seq<u64>, fb: nat)
    requires
        forall|u: int| 0 <= u < a.len() ==> #[trigger] a[u] == unit_pb((fa + u) as nat),
        forall|v: int| 0 <= v < b.len() ==> #[trigger] b[v] == unit_pb((fb + v) as nat),
        fa + a.len() <= fb || fb + b.len() <= fa,
    ensures
        units_apart(a, b),
{
    assert forall|u: int, v: int| 0 <= u < a.len() && 0 <= v < b.len() implies #[trigger] a[u] != #[trigger] b[v] by {
        assert(fa + u != fb + v);
        assert(unit_pb((fa + u) as nat) != unit_pb((fb + v) as nat)) by (nonlinear_arith)
            requires
                fa + u != fb + v,
                fa + u >= 0,
                fb + v >= 0,
        ;
    }
}

/// Units `[f, f + n)` lie inside one of `runs`, the runs of the machine's
/// units that are RAM the core may use (`[lo, hi)` each).
pub open spec fn in_runs(runs: Seq<(u64, u64)>, f: u64, n: u64) -> bool {
    exists|j: int| 0 <= j < runs.len() && (#[trigger] runs[j]).0 <= f && f + n <= runs[j].1
}

/// The machine's units, handed out in order: process `k` of `sizes` gets
/// `sizes[k]` units starting at `r[k]`, all inside one of `runs` (the
/// runs of units that are RAM, from the firmware: RAM need not be one
/// range, as on a Graviton instance, whose PCI window is between its RAM
/// below and above 4 GiB). Each process goes in the first run, from where
/// the one before it ended, that holds it whole. `None` if a size is
/// outside `1..=MAX_UNITS` or a process fits in no run. Proven: every
/// range is inside a run and no two overlap, so with `unit_bases` and
/// `lemma_ranges_apart` no two processes share a unit.
pub fn plan_units(sizes: &Vec<u64>, runs: &Vec<(u64, u64)>) -> (r: Option<Vec<u64>>)
    requires
        forall|j: int| 0 <= j < runs@.len() ==> (#[trigger] runs@[j]).1 <= TOTAL_UNITS,
    ensures
        r matches Some(f) ==> {
            &&& f@.len() == sizes@.len()
            &&& forall|k: int| 0 <= k < f@.len() ==> 1 <= #[trigger] sizes@[k] <= MAX_UNITS
            &&& forall|k: int| 0 <= k < f@.len() ==> #[trigger] f@[k] + sizes@[k] <= TOTAL_UNITS
            &&& forall|k: int| 0 <= k < f@.len() ==> in_runs(runs@, #[trigger] f@[k], sizes@[k])
            &&& forall|k: int, m: int| 0 <= k < m < f@.len() ==> #[trigger] f@[k] + sizes@[k] <= #[trigger] f@[m]
        },
{
    let mut f: Vec<u64> = Vec::new();
    let mut next: u64 = 0;
    let mut k: usize = 0;
    while k < sizes.len()
        invariant
            k <= sizes@.len(),
            f@.len() == k,
            next <= TOTAL_UNITS,
            forall|j: int| 0 <= j < runs@.len() ==> (#[trigger] runs@[j]).1 <= TOTAL_UNITS,
            forall|i: int| 0 <= i < k ==> 1 <= #[trigger] sizes@[i] <= MAX_UNITS,
            forall|i: int| 0 <= i < k ==> #[trigger] f@[i] + sizes@[i] <= next,
            forall|i: int| 0 <= i < k ==> in_runs(runs@, #[trigger] f@[i], sizes@[i]),
            forall|i: int, m: int| 0 <= i < m < k ==> #[trigger] f@[i] + sizes@[i] <= #[trigger] f@[m],
        decreases sizes@.len() - k,
    {
        let n = sizes[k];
        if n < 1 || n > MAX_UNITS {
            return None;
        }
        let mut found: Option<u64> = None;
        let mut j: usize = 0;
        while j < runs.len()
            invariant
                j <= runs@.len(),
                next <= TOTAL_UNITS,
                1 <= n <= MAX_UNITS,
                forall|i: int| 0 <= i < runs@.len() ==> (#[trigger] runs@[i]).1 <= TOTAL_UNITS,
                found matches Some(lo) ==> next <= lo && lo + n <= TOTAL_UNITS && in_runs(runs@, lo, n),
            decreases runs@.len() - j,
        {
            if found.is_none() {
                let (rlo, rhi) = runs[j];
                let lo = if rlo > next { rlo } else { next };
                if lo <= rhi && n <= rhi - lo {
                    proof {
                        assert(runs@[j as int].0 <= lo && lo + n <= runs@[j as int].1);
                    }
                    found = Some(lo);
                }
            }
            j = j + 1;
        }
        match found {
            None => return None,
            Some(lo) => {
                f.push(lo);
                next = lo + n;
            },
        }
        proof {
            assert(f@[k as int] == found->Some_0);
        }
        k = k + 1;
    }
    Some(f)
}

/// Two 64 MiB-aligned units that share an address are the same unit.
pub proof fn lemma_same_unit(p: u64, q: u64, pa: u64)
    requires
        p & 0x3ff_ffff == 0,
        q & 0x3ff_ffff == 0,
        p <= pa < p + APP_SIZE,
        q <= pa < q + APP_SIZE,
        p + APP_SIZE <= PA_LIMIT,
        q + APP_SIZE <= PA_LIMIT,
    ensures
        p == q,
{
    assert(p == q) by (bit_vector)
        requires
            p & 0x3ff_ffff == 0,
            q & 0x3ff_ffff == 0,
            p <= pa && pa < p + 0x0400_0000u64,
            q <= pa && pa < q + 0x0400_0000u64,
            p + 0x0400_0000u64 <= 0x100_0000_0000u64,
            q + 0x0400_0000u64 <= 0x100_0000_0000u64,
    ;
}

/// **No process can reach another's memory.** With the tables of a process
/// whose units are `p`, anything EL0 can read, write or execute lies inside
/// one of `p`'s own units; so it is never inside a unit of another process
/// whose units `q` are apart from `p`'s, and never in the core's memory or
/// the device window.
pub proof fn lemma_no_cross_process(
    l1: Seq<u64>,
    l2: Seq<u64>,
    l2_addr: u64,
    l3: Seq<u64>,
    l3_addr: u64,
    perm: Seq<u8>,
    p: Seq<u64>,
    q: Seq<u64>,
    va: u64,
)
    requires
        tables_ok(l1, l2, l2_addr, l3, l3_addr, p, perm),
        units_ok(q),
        units_apart(p, q),
        forall|i: int| 0 <= i < perm.len() ==> #[trigger] perm[i] <= P_RX,
        va < 0x1_0000_0000,
    ensures
        walk(l1, l2, l2_addr, l3, l3_addr, va) matches Walk::Map(a) ==> ((a.el0_read || a.el0_write || a.el0_exec)
            ==> (0 <= unit_of(va) < p.len() && p[unit_of(va)] <= a.pa < p[unit_of(va)] + APP_SIZE
            && (forall|v: int| 0 <= v < q.len() ==> !(#[trigger] q[v] <= a.pa < q[v] + APP_SIZE))
            && !(CORE_START <= a.pa < CORE_END) && !a.device)),
{
    lemma_isolated(l1, l2, l2_addr, l3, l3_addr, p, perm, va);
    if let Walk::Map(a) = walk(l1, l2, l2_addr, l3, l3_addr, va) {
      if a.el0_read || a.el0_write || a.el0_exec {
        lemma_pte(p, va, P_R);
        let pb = p[unit_of(va)];
        assert(region_ok(pb));
        assert forall|v: int| 0 <= v < q.len() implies !(#[trigger] q[v] <= a.pa < q[v] + APP_SIZE) by {
            assert(region_ok(q[v]));
            if q[v] <= a.pa && a.pa < q[v] + APP_SIZE {
                lemma_same_unit(pb, q[v], a.pa);
                assert(p[unit_of(va)] != q[v]);
            }
        }
      }
    }
}


/// Where the wipe of physical `[pa, pa + len)` goes, through the window of a
/// process whose units are the machine's units `first .. first + n` (the
/// layout the core gives every process: next to each other, in order).
/// `Some((at, i, inner))`: the bytes `[at, at + len)` of its window are
/// exactly them. `at` is `inner` bytes into window unit `i`, which is
/// machine unit `first + i`, whose physical base is `unit_pb(first + i)`;
/// the whole range stays in that one unit, so inside the process's window
/// (`in_win`) and inside its own memory, and no other process's, and
/// none of the core's. `None` (nothing may be written) for any `pa` that
/// is not inside one of the process's units, or a `len` that crosses the
/// end of its unit. (That the window's unit `i` is backed by machine unit
/// `first + i` is how the core makes each process's tables at boot;
/// `unit_apart` and `units_ok` above are about the tables that result.)
pub fn wipe_at(pa: u64, len: u64, first: u64, n: u64) -> (r: Option<(u64, u64, u64)>)
    requires
        1 <= n <= MAX_UNITS,
        first + n <= TOTAL_UNITS,
    ensures
        r matches Some((at, i, inner)) ==> {
            &&& i < n
            &&& inner + len <= APP_SIZE
            &&& pa as int == unit_pb((first + i) as nat) + inner
            &&& at as int == APP_START + i * APP_SIZE + inner
            &&& in_win(at, n as nat)
            &&& at as int + len <= win_end(n as nat)
            &&& unit_of(at) == i as int
        },
{
    if pa < APP_PHYS0 {
        return None;
    }
    let off = pa - APP_PHYS0;
    let u = off / APP_SIZE;
    let inner = off % APP_SIZE;
    if len > APP_SIZE - inner {
        return None;
    }
    if u < first || u - first >= n {
        return None;
    }
    let i = u - first;
    assert(off == APP_SIZE * u + inner) by (nonlinear_arith)
        requires u == off / APP_SIZE, inner == off % APP_SIZE, APP_SIZE == 0x400_0000u64;
    assert(i * APP_SIZE <= 13 * APP_SIZE) by (nonlinear_arith)
        requires i < n, n <= 14u64, APP_SIZE == 0x400_0000u64;
    let at = APP_START + i * APP_SIZE + inner;
    assert(unit_of(at) == i as int) by (bit_vector)
        requires
            at == APP_START + i * APP_SIZE + inner,
            APP_START == 0x4800_0000u64,
            APP_SIZE == 0x400_0000u64,
            i < 14u64,
            inner < 0x400_0000u64;
    Some((at, i, inner))
}

// ------------------------------------------------------- clone proofs --

/// The policy for one virtual address of a clone whose template's units
/// are `pbs` and whose own frames are `own`: as `isolated`, except that a
/// page of the window lands either on the template's page, which neither
/// the clone nor the core can write through these tables, or on the
/// clone's own frame for that page.
pub open spec fn isolated_c(w: Walk, va: u64, pbs: Seq<u64>, low: Seq<u32>, own: Seq<u32>) -> bool {
    match w {
        Walk::Wild => false,
        Walk::Fault => !in_core(va),
        Walk::Map(a) => {
            &&& in_win(va, pbs.len()) ==> (
                    (a.pa == (pbs[unit_of(va)] | (va & 0x3ff_ffffu64)) && !a.el0_write && !a.el1_write)
                    || (lowf(low, page_of(va) as u64) != NO_FRAME && a.pa == (frame_addr(lowf(low, page_of(va) as u64)) | (va & 0xfffu64)) && !a.el0_write && !a.el1_write)
                    || (own[page_of(va)] != NO_FRAME && a.pa == (frame_addr(own[page_of(va)]) | (va & 0xfffu64))))
            &&& !in_win(va, pbs.len()) ==> a.pa == phys(va)
            &&& (a.el0_read || a.el0_write || a.el0_exec) ==> in_win(va, pbs.len()) && !a.device
            &&& in_win(va, pbs.len()) ==> !a.el1_exec
            &&& !(a.el0_write && a.el0_exec)
            &&& a.device ==> !a.el0_exec && !a.el1_exec
        },
    }
}

/// `tables_ok`, for a clone: the same tables above level 3, and level 3
/// from `cpte`.
pub open spec fn tables_ok_c(
    l1: Seq<u64>,
    l2: Seq<u64>,
    l2_addr: u64,
    l3: Seq<u64>,
    l3_addr: u64,
    pbs: Seq<u64>,
    low: Seq<u32>,
    own: Seq<u32>,
    perm: Seq<u8>,
) -> bool {
    &&& units_ok(pbs)
    &&& l1.len() == 4
    &&& l2.len() == 512
    &&& l3.len() == pbs.len() * UNIT_PAGES
    &&& perm.len() == pbs.len() * UNIT_PAGES
    &&& own.len() == perm.len()
    &&& forall|i: int| 0 <= i < own.len() ==> #[trigger] frame_ok(own[i])
    &&& forall|i: int| 0 <= i < low.len() ==> #[trigger] frame_ok(low[i])
    &&& forall|i: int| 0 <= i < perm.len() ==> #[trigger] perm[i] <= P_RX
    &&& l2_addr & 0xfff == 0
    &&& l2_addr < 0x1_0000_0000
    &&& l3_addr & 0xfff == 0
    &&& l3_addr + pbs.len() * UNIT_L3_BYTES <= 0x1_0000_0000
    &&& l1[0] == DEV_BLOCK
    &&& l1[1] == l2_addr | 3
    &&& l1[2] == 0
    &&& l1[3] == DEV2_BLOCK
    &&& forall|j: int| 0 <= j < 512 ==> #[trigger] l2[j] == l2_entry(l3_addr, j as u64, pbs.len())
    &&& forall|i: int| 0 <= i < l3.len() ==> #[trigger] l3[i] == cpte(pbs, low, own, i as u64, perm[i])
}

/// A clone page's descriptor: where it points and which bits it has.
proof fn lemma_cpte(pbs: Seq<u64>, low: Seq<u32>, own: Seq<u32>, va: u64, p: u8)
    requires
        units_ok(pbs),
        in_win(va, pbs.len()),
        own.len() == pbs.len() * UNIT_PAGES,
        forall|i: int| 0 <= i < own.len() ==> #[trigger] frame_ok(own[i]),
        forall|i: int| 0 <= i < low.len() ==> #[trigger] frame_ok(low[i]),
        p <= P_RX,
    ensures
        0 <= page_of(va) < pbs.len() * UNIT_PAGES,
        0 <= unit_of(va) < pbs.len(),
        ({
            let i = page_of(va);
            let f = cpte(pbs, low, own, i as u64, p);
            &&& (p == P_NONE) ==> f & 1 == 0
            &&& (p != P_NONE) ==> {
                &&& f & 1 == 1
                &&& f & 3 == 3
                &&& f & 0x40 == 0x40
                &&& f & 0x1c != 0
                &&& f & 0x0020_0000_0000_0000 != 0
                &&& (f & 0x0040_0000_0000_0000 != 0) == (p != P_RX)
                &&& own[i] != NO_FRAME ==> {
                    &&& (f & TBL) | (va & 0xfffu64) == (frame_addr(own[i]) | (va & 0xfffu64))
                    &&& (f & 0x80 == 0x80) == (p != P_RW)
                }
                &&& own[i] == NO_FRAME && lowf(low, i as u64) != NO_FRAME ==> {
                    &&& (f & TBL) | (va & 0xfffu64) == (frame_addr(lowf(low, i as u64)) | (va & 0xfffu64))
                    &&& f & 0x80 == 0x80
                }
                &&& own[i] == NO_FRAME && lowf(low, i as u64) == NO_FRAME ==> {
                    &&& (f & TBL) | (va & 0xfffu64) == (pbs[unit_of(va)] | (va & 0x3ff_ffffu64))
                    &&& f & 0x80 == 0x80
                }
            }
        }),
{
    lemma_win_page(va, pbs.len());
    lemma_pte(pbs, va, p);
    let i = page_of(va);
    if p != P_NONE && own[i] != NO_FRAME {
        let g = own[i];
        let a = frame_addr(g);
        assert(frame_ok(own[i]));
        assert((g as u64) < MAX_GFRAMES);
        assert(a & 0xfff == 0 && a < 0x100_0000_0000u64) by (bit_vector)
            requires
                a == 0x4800_0000u64 + (g as u64) * 4096,
                (g as u64) < 268_140_544u64,
        ;
        assert((a | PG_R) & 1 == 1 && (a | PG_R) & 3 == 3 && (a | PG_R) & 0x0000_ffff_ffff_f000u64 == a
            && (a | PG_R) & 0x40 == 0x40 && (a | PG_R) & 0x1c != 0 && (a | PG_R) & 0x0020_0000_0000_0000 != 0
            && (a | PG_R) & 0x80 == 0x80 && (a | PG_R) & 0x0040_0000_0000_0000 != 0) by (bit_vector)
            requires a & 0xfff == 0, a < 0x100_0000_0000u64;
        assert((a | PG_RW) & 1 == 1 && (a | PG_RW) & 3 == 3 && (a | PG_RW) & 0x0000_ffff_ffff_f000u64 == a
            && (a | PG_RW) & 0x40 == 0x40 && (a | PG_RW) & 0x1c != 0 && (a | PG_RW) & 0x0020_0000_0000_0000 != 0
            && (a | PG_RW) & 0x80 == 0 && (a | PG_RW) & 0x0040_0000_0000_0000 != 0) by (bit_vector)
            requires a & 0xfff == 0, a < 0x100_0000_0000u64;
        assert((a | PG_RX) & 1 == 1 && (a | PG_RX) & 3 == 3 && (a | PG_RX) & 0x0000_ffff_ffff_f000u64 == a
            && (a | PG_RX) & 0x40 == 0x40 && (a | PG_RX) & 0x1c != 0 && (a | PG_RX) & 0x0020_0000_0000_0000 != 0
            && (a | PG_RX) & 0x80 == 0x80 && (a | PG_RX) & 0x0040_0000_0000_0000 == 0) by (bit_vector)
            requires a & 0xfff == 0, a < 0x100_0000_0000u64;
    } else if p != P_NONE && lowf(low, i as u64) != NO_FRAME {
        // The layer's frame, read-only.
        let g = lowf(low, i as u64);
        let a = frame_addr(g);
        assert(frame_ok(low[i]));
        assert((g as u64) < MAX_GFRAMES);
        assert(a & 0xfff == 0 && a < 0x100_0000_0000u64) by (bit_vector)
            requires
                a == 0x4800_0000u64 + (g as u64) * 4096,
                (g as u64) < 268_140_544u64,
        ;
        assert((a | PG_R) & 1 == 1 && (a | PG_R) & 3 == 3 && (a | PG_R) & 0x0000_ffff_ffff_f000u64 == a
            && (a | PG_R) & 0x40 == 0x40 && (a | PG_R) & 0x1c != 0 && (a | PG_R) & 0x0020_0000_0000_0000 != 0
            && (a | PG_R) & 0x80 == 0x80 && (a | PG_R) & 0x0040_0000_0000_0000 != 0) by (bit_vector)
            requires a & 0xfff == 0, a < 0x100_0000_0000u64;
        assert((a | PG_RX) & 1 == 1 && (a | PG_RX) & 3 == 3 && (a | PG_RX) & 0x0000_ffff_ffff_f000u64 == a
            && (a | PG_RX) & 0x40 == 0x40 && (a | PG_RX) & 0x1c != 0 && (a | PG_RX) & 0x0020_0000_0000_0000 != 0
            && (a | PG_RX) & 0x80 == 0x80 && (a | PG_RX) & 0x0040_0000_0000_0000 == 0) by (bit_vector)
            requires a & 0xfff == 0, a < 0x100_0000_0000u64;
    } else if p == P_RW {
        // The template's page, read-only.
        let pb = pbs[unit_of(va)];
        assert(region_ok(pb));
        let l = (i as u64) & 0x3fffu64;
        let a = pb | (l << 12u64);
        assert(page_pa(pbs, i as u64) == a);
        assert(a & 0xfff == 0 && a < 0x100_0000_0000u64 && a | (va & 0xfffu64) == (pb | (va & 0x3ff_ffffu64)))
            by (bit_vector)
            requires
                a == pb | (l << 12u64),
                l == (va >> 12u64) & 0x3fffu64,
                pb & 0x3ff_ffff == 0,
                pb + 0x0400_0000u64 <= 0x100_0000_0000u64,
        ;
        assert((a | PG_R) & 1 == 1 && (a | PG_R) & 3 == 3 && (a | PG_R) & 0x0000_ffff_ffff_f000u64 == a
            && (a | PG_R) & 0x40 == 0x40 && (a | PG_R) & 0x1c != 0 && (a | PG_R) & 0x0020_0000_0000_0000 != 0
            && (a | PG_R) & 0x80 == 0x80 && (a | PG_R) & 0x0040_0000_0000_0000 != 0) by (bit_vector)
            requires a & 0xfff == 0, a < 0x100_0000_0000u64;
    }
}

/// **Each clone page is exactly what its map says**: unmapped pages fault;
/// a page of its own lands on its own frame with the map's permissions; a
/// page that is still the template's lands on the template's page, and
/// neither the clone nor the core can write it.
pub proof fn lemma_page_c(l1: Seq<u64>, l2: Seq<u64>, l2_addr: u64, l3: Seq<u64>, l3_addr: u64, pbs: Seq<u64>, low: Seq<u32>, own: Seq<u32>, perm: Seq<u8>, va: u64)
    requires
        tables_ok_c(l1, l2, l2_addr, l3, l3_addr, pbs, low, own, perm),
        in_win(va, pbs.len()),
    ensures
        0 <= page_of(va) < pbs.len() * UNIT_PAGES,
        0 <= unit_of(va) < pbs.len(),
        perm[page_of(va)] == P_NONE ==> walk(l1, l2, l2_addr, l3, l3_addr, va) is Fault,
        perm[page_of(va)] != P_NONE ==> (walk(l1, l2, l2_addr, l3, l3_addr, va) matches Walk::Map(a) && {
            &&& a.el0_read
            &&& a.el0_exec == (perm[page_of(va)] == P_RX)
            &&& !a.el1_exec
            &&& !a.device
            &&& own[page_of(va)] != NO_FRAME ==> {
                &&& a.pa == (frame_addr(own[page_of(va)]) | (va & 0xfffu64))
                &&& a.el0_write == (perm[page_of(va)] == P_RW)
            }
            &&& own[page_of(va)] == NO_FRAME && lowf(low, page_of(va) as u64) != NO_FRAME ==> {
                &&& a.pa == (frame_addr(lowf(low, page_of(va) as u64)) | (va & 0xfffu64))
                &&& !a.el0_write
                &&& !a.el1_write
            }
            &&& own[page_of(va)] == NO_FRAME && lowf(low, page_of(va) as u64) == NO_FRAME ==> {
                &&& a.pa == (pbs[unit_of(va)] | (va & 0x3ff_ffffu64))
                &&& !a.el0_write
                &&& !a.el1_write
            }
        }),
{
    lemma_app_index(l3_addr, va, pbs.len());
    lemma_table(l2_addr);
    let j = (va >> 21u64) & 0x1ffu64;
    assert(l2[j as int] == l2_entry(l3_addr, j, pbs.len()));
    let i = page_of(va);
    assert(l3[i] == cpte(pbs, low, own, i as u64, perm[i]));
    assert(perm[i] <= P_RX);
    lemma_cpte(pbs, low, own, va, perm[i]);
}

/// **The isolation theorem for a clone**: with its tables, every one of the
/// 2^32 virtual addresses satisfies `isolated_c`, whatever its map says.
pub proof fn lemma_isolated_c(l1: Seq<u64>, l2: Seq<u64>, l2_addr: u64, l3: Seq<u64>, l3_addr: u64, pbs: Seq<u64>, low: Seq<u32>, own: Seq<u32>, perm: Seq<u8>, va: u64)
    requires
        tables_ok_c(l1, l2, l2_addr, l3, l3_addr, pbs, low, own, perm),
        va < 0x1_0000_0000,
    ensures
        isolated_c(walk(l1, l2, l2_addr, l3, l3_addr, va), va, pbs, low, own),
{
    let i = va >> 30u64;
    assert(i < 4) by (bit_vector)
        requires
            i == va >> 30u64,
            va < 0x1_0000_0000,
    ;
    if in_win(va, pbs.len()) {
        lemma_page_c(l1, l2, l2_addr, l3, l3_addr, pbs, low, own, perm, va);
        assert(!in_core(va));
    } else if i == 0 {
        lemma_dev(va);
        assert(!in_win(va, pbs.len()));
    } else if i == 1 {
        lemma_table(l2_addr);
        lemma_index(va, pbs.len());
        let j = (va >> 21u64) & 0x1ffu64;
        let b = block_base(j);
        assert(l2[j as int] == l2_entry(l3_addr, j, pbs.len()));
        if j < CORE_BLOCKS {
            lemma_core_block(b);
        } else {
            assert(0u64 & 1 == 0) by (bit_vector);
        }
    } else if i == 2 {
        assert(0u64 & 1 == 0) by (bit_vector);
        assert(va >= 0x8000_0000u64) by (bit_vector)
            requires
                i == va >> 30u64,
                i >= 2,
        ;
    } else {
        lemma_dev2();
        let (b, p) = (DEV2_BLOCK, DEV2_PA);
        assert(va >= 0xc000_0000u64) by (bit_vector)
            requires
                i == va >> 30u64,
                i >= 3,
        ;
        if b != 0 {
            assert((b & OA1) | (va & 0x3fff_ffffu64) == (va & 0x3fff_ffffu64) | p) by (bit_vector)
                requires b & OA1 == p;
            assert(b & 1 == 1) by (bit_vector) requires b & 3 == 1;
        }
    }
}

/// **What a clone can reach.** With a clone's tables, anything EL0 can
/// read, write or execute is either in the template's own unit for that
/// address, and then neither EL0 nor the core can write it, or inside the
/// clone's own frame for that page. So a clone writes only frames it holds
/// (`clone.rs` proves those are its own in the pool, which no one else
/// holds), and the template is never written by any clone; nothing in the
/// core's memory or a device is reachable.
pub proof fn lemma_reach_c(l1: Seq<u64>, l2: Seq<u64>, l2_addr: u64, l3: Seq<u64>, l3_addr: u64, pbs: Seq<u64>, low: Seq<u32>, own: Seq<u32>, perm: Seq<u8>, va: u64)
    requires
        tables_ok_c(l1, l2, l2_addr, l3, l3_addr, pbs, low, own, perm),
        va < 0x1_0000_0000,
    ensures
        walk(l1, l2, l2_addr, l3, l3_addr, va) matches Walk::Map(a) ==> ((a.el0_read || a.el0_write || a.el0_exec) ==> {
            &&& in_win(va, pbs.len())
            &&& 0 <= unit_of(va) < pbs.len()
            &&& 0 <= page_of(va) < own.len()
            &&& !a.device
            &&& !(CORE_START <= a.pa < CORE_END)
            &&& ((pbs[unit_of(va)] <= a.pa < pbs[unit_of(va)] + APP_SIZE && !a.el0_write && !a.el1_write)
                || (lowf(low, page_of(va) as u64) != NO_FRAME && frame_addr(lowf(low, page_of(va) as u64)) <= a.pa < frame_addr(lowf(low, page_of(va) as u64)) + 4096 && !a.el0_write && !a.el1_write)
                || (own[page_of(va)] != NO_FRAME && frame_addr(own[page_of(va)]) <= a.pa < frame_addr(own[page_of(va)]) + 4096))
        }),
{
    lemma_isolated_c(l1, l2, l2_addr, l3, l3_addr, pbs, low, own, perm, va);
    if let Walk::Map(a) = walk(l1, l2, l2_addr, l3, l3_addr, va) {
        if a.el0_read || a.el0_write || a.el0_exec {
            lemma_pte(pbs, va, P_R);
            lemma_win_page(va, pbs.len());
            let pb = pbs[unit_of(va)];
            assert(region_ok(pb));
            let i = page_of(va);
            if own[i] != NO_FRAME && a.pa == (frame_addr(own[i]) | (va & 0xfffu64)) {
                let g = own[i];
                assert(frame_ok(g));
                let fa = frame_addr(g);
                assert(fa <= (fa | (va & 0xfffu64)) && (fa | (va & 0xfffu64)) < fa + 4096 && fa >= 0x4800_0000u64)
                    by (bit_vector)
                    requires
                        fa == 0x4800_0000u64 + (g as u64) * 4096,
                        (g as u64) < 268_140_544u64,
                ;
            } else if lowf(low, i as u64) != NO_FRAME && a.pa == (frame_addr(lowf(low, i as u64)) | (va & 0xfffu64)) {
                let g = lowf(low, i as u64);
                assert(frame_ok(low[i]));
                let fa = frame_addr(g);
                assert(fa <= (fa | (va & 0xfffu64)) && (fa | (va & 0xfffu64)) < fa + 4096 && fa >= 0x4800_0000u64)
                    by (bit_vector)
                    requires
                        fa == 0x4800_0000u64 + (g as u64) * 4096,
                        (g as u64) < 268_140_544u64,
                ;
            } else {
                assert(pb >= APP_PHYS0) by {
                    assert(region_ok(pb));
                }
            }
        }
    }
}

/// The machine frame of frame `f` of a pool at machine unit `first` is
/// that pool frame's address (`frames::frame_pa`).
pub proof fn lemma_frame_addr(first: nat, f: nat)
    requires
        first * UNIT_PAGES + f < MAX_GFRAMES,
    ensures
        frame_addr((first * UNIT_PAGES + f) as u32) as nat == unit_pb(first) + f * 4096,
{
    assert((first * UNIT_PAGES + f) * 4096 == first * APP_SIZE + f * 4096) by (nonlinear_arith)
        requires UNIT_PAGES == 16384, APP_SIZE == 0x400_0000;
}

} // verus!
