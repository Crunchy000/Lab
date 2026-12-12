//! Verified isolation on x86-64: the 4-level page tables the core installs
//! before it runs the app in ring 3 (a KVM guest on QEMU `-M q35`, 4 KiB
//! pages, 48-bit virtual addresses).
//!
//! The memory layout, the page map behind a process's window (`PageMap`),
//! the plan that gives processes their units and the **policy** (`isolated`)
//! are the ones in `mmu.rs`, shared with aarch64: only the format of a table
//! entry and the walk differ, and those are here. So the same sentence is
//! proven about both machines, each against a model of its own hardware.
//!
//! `walk` is a model of what the processor does with a virtual address
//! (Intel SDM vol. 3A, 4.5 "4-level paging"): refuse an address that is not
//! canonical, read the PML4 entry, follow it to our page-directory-pointer
//! table, take that entry as a 1 GiB page or follow it to our page
//! directory, take that entry as a 2 MiB page or follow it to one of the
//! process's page tables (32 per 64 MiB unit), and decode the rights. On
//! x86 the rights are not the leaf's alone: an access is allowed only if
//! *every* entry on the way allows it (`Rights`, `meet`), which the model
//! follows level by level.
//!
//! What is the same as on aarch64, entry for entry:
//!
//! * virtual gigabyte 0 and gigabyte 3 are 1 GiB pages for the core alone,
//!   never executable (on a PC: low memory with the firmware's tables, and
//!   the PCI window with the ECAM, the BARs and the APICs), at `phys`
//! * the core region is 2 MiB pages for the core alone, identity mapped
//! * a process's window is 4 KiB pages of its own units, each unmapped,
//!   read-only, read-write or read-execute as its `PageMap` says
//! * everything else faults: gigabyte 2, and on x86 every address from
//!   4 GiB to the top of the 64-bit address space
//!
//! `lemma_isolated` proves the policy for **every one of the 2^64 virtual
//! addresses**; `lemma_page` proves each app page is exactly what the map
//! says; `lemma_range` lifts that to a buffer (what `sys.rs` relies on);
//! `lemma_no_cross_process` proves tables built for processes with
//! different units reach no common memory.
//!
//! Two x86 rules the model leans on, both switched on by the control
//! register values below (`lemma_ctlregs`):
//!
//! * **SMEP** (CR4 bit 20): the core cannot execute a page the app can
//!   reach. Arm says this per page (PXN); x86 says it once, for every user
//!   page. Without it a read-execute app page would be executable by the
//!   core (ret2user), so the core refuses to start on a processor without it.
//! * **NXE** (EFER bit 11): bit 63 of an entry means "never execute".
//!   Without it that bit is reserved, and W^X could not be said at all.
//!
//! The trusted assumptions are that the hardware walk matches `walk`, and
//! that the core installs exactly these tables where CR3 points (and
//! invalidates the TLB when a page changes).

#![allow(unused_imports)]

// Everything shared: the layout, the page map, the policy. (A name defined
// below, such as `walk` or `build`, is this file's own, not `mmu.rs`'s.)
use crate::mmu::*;
use alloc::vec::Vec;
use vstd::prelude::*;

verus! {

// ------------------------------------------------------------ entry format --
//
// Bits of a paging-structure entry (SDM vol. 3A, tables 4-15 to 4-20):
// 0 P (present), 1 R/W (writable), 2 U/S (user), 3 PWT, 4 PCD (cache
// disable), 5 A (accessed), 6 D (dirty), 7 PS (this entry maps a page: in a
// PDPT entry 1 GiB, in a PD entry 2 MiB), 51:12 the address, 63 XD (never
// execute).

/// Where the next table, or a 4 KiB page, is: bits 51:12.
pub const ADDR: u64 = 0x000f_ffff_ffff_f000;
/// Where a 1 GiB page is: bits 51:30.
pub const ADDR_1G: u64 = 0x000f_ffff_c000_0000;
/// Where a 2 MiB page is: bits 51:21.
pub const ADDR_2M: u64 = 0x000f_ffff_ffe0_0000;
/// Bits of a 1 GiB page's entry that must be zero: 29:13 are reserved, and
/// 12 is PAT, which would pick another memory type than the model's.
pub const MBZ_1G: u64 = 0x3fff_f000;
/// The same for a 2 MiB page's entry: bits 20:12.
pub const MBZ_2M: u64 = 0x001f_f000;
/// Never execute (XD).
pub const NX: u64 = 0x8000_0000_0000_0000;

/// An entry that points at the next table: present, writable, user,
/// accessed, executable. A table entry takes nothing away, so the rights
/// are the page's own; accessed is set here so the processor never writes
/// to a table.
pub const TABLE: u64 = 0x27;
/// A 2 MiB page of the core's own memory: present, writable, accessed,
/// dirty, page size; not user. Executable by the core (its code is there).
pub const CORE_FLAGS: u64 = 0xe3;
/// A device gigabyte: present, writable, write-through and cache-disable
/// (PAT entry 3 at reset: uncacheable), accessed, dirty, page size, never
/// execute; not user.
pub const DEV_ATTRS: u64 = 0x8000_0000_0000_00fb;
/// The PDPT entry for the first gigabyte, at `DEV_PA`. On a PC it is low
/// memory: the firmware's tables, and the page below 1 MiB the other cores
/// start in.
pub const DEV_BLOCK: u64 = DEV_ATTRS | DEV_PA;
/// The PDPT entry for gigabyte 3, at `DEV2_PA`: the PCI window (the ECAM
/// and the BARs the core places, `hw::PCI_MEM`), the I/O APIC and the local
/// APIC's page.
pub const DEV2_BLOCK: u64 = DEV_ATTRS | DEV2_PA;

/// Page-table entries for app pages: present, user, accessed; writable and
/// dirty, or not; never execute, or not. Dirty is set on writable pages so
/// the processor never writes to a table; a read-only page is not marked
/// dirty.
pub const PG_R: u64 = 0x8000_0000_0000_0025;
pub const PG_RW: u64 = 0x8000_0000_0000_0067;
pub const PG_RX: u64 = 0x0000_0000_0000_0025;

// ------------------------------------------------ control register values --

/// CR0 bits the core sets: PE (protected mode), WP (the core cannot write
/// a read-only page either: a page the map says is read-only is read-only
/// for everyone) and PG (paging).
pub const CR0_SET: u64 = 0x8001_0001;
/// CR4 bits the core sets: PAE (with EFER.LME: 4-level paging) and SMEP
/// (the core cannot execute a user page).
pub const CR4_SET: u64 = 0x0010_0020;
/// CR4 bits the core clears: PGE (no global translations, so loading CR3
/// drops every translation this core holds), LA57 (4 levels, not 5), PCIDE
/// (no address-space identifiers: the same), SMAP (the core reads and
/// writes app memory through the app's own window, after `range_ok`), PKE,
/// CET and PKS (no protection keys and no shadow stacks, which would give
/// entry bits other meanings than the model's).
pub const CR4_CLR: u64 = 0x01e2_1080;
/// EFER bits the core sets: LME (long mode) and NXE (bit 63 of an entry is
/// "never execute").
pub const EFER_SET: u64 = 0x900;

/// The register values say what `walk` assumes (SDM vol. 3A, 2.5 and 4.1).
pub proof fn lemma_ctlregs()
    ensures
        CR0_SET == (1u64 << 0) | (1u64 << 16) | (1u64 << 31),
        CR4_SET == (1u64 << 5) | (1u64 << 20),
        CR4_CLR == (1u64 << 7) | (1u64 << 12) | (1u64 << 17) | (1u64 << 21) | (1u64 << 22) | (1u64 << 23) | (1u64 << 24),
        CR4_SET & CR4_CLR == 0,
        EFER_SET == (1u64 << 8) | (1u64 << 11),
{
    assert(CR0_SET == (1u64 << 0) | (1u64 << 16) | (1u64 << 31)) by(compute_only);
    assert(CR4_SET == (1u64 << 5) | (1u64 << 20)) by(compute_only);
    assert(CR4_CLR == (1u64 << 7) | (1u64 << 12) | (1u64 << 17) | (1u64 << 21) | (1u64 << 22) | (1u64 << 23) | (1u64 << 24)) by(compute_only);
    assert(CR4_SET & CR4_CLR == 0) by(compute_only);
    assert(EFER_SET == (1u64 << 8) | (1u64 << 11)) by(compute_only);
}

// ---------------------------------------------------------------- the walk --

pub open spec fn present(e: u64) -> bool { e & 1 == 1 }
pub open spec fn writable(e: u64) -> bool { e & 2 == 2 }
pub open spec fn user(e: u64) -> bool { e & 4 == 4 }
/// PCD: the page is not cached. The core's sign of device memory.
pub open spec fn uncached(e: u64) -> bool { e & 0x10 == 0x10 }
/// PS: the entry maps a page itself (in a PDPT or PD entry).
pub open spec fn huge(e: u64) -> bool { e & 0x80 == 0x80 }
pub open spec fn nx(e: u64) -> bool { e & NX != 0 }

/// A 48-bit address sign-extended to 64 bits. Any other address is refused
/// before any table is read (a general-protection or stack fault).
pub open spec fn canonical(va: u64) -> bool { va < 0x8000_0000_0000 || va >= 0xffff_8000_0000_0000 }

/// What the entries read so far allow: a write, an access from ring 3, an
/// instruction fetch. Each needs every entry on the way to allow it (SDM
/// vol. 3A, 4.6.1).
pub struct Rights {
    pub w: bool,
    pub u: bool,
    pub x: bool,
}

/// Nothing read yet: nothing refused.
pub open spec fn all() -> Rights { Rights { w: true, u: true, x: true } }

/// `r`, less what entry `e` refuses.
pub open spec fn meet(r: Rights, e: u64) -> Rights { Rights { w: r.w && writable(e), u: r.u && user(e), x: r.x && !nx(e) } }

/// What a page reached with rights `r` through its entry `e` grants.
/// (`el0` is ring 3 and `el1` ring 0 here: the fields are the shared
/// policy's.) Ring 3 reaches user pages only. With SMEP, ring 0 executes
/// only pages that are *not* user pages.
pub open spec fn access(r: Rights, e: u64, pa: u64) -> Access {
    let r = meet(r, e);
    Access { pa, el0_read: r.u, el0_write: r.u && r.w, el0_exec: r.u && r.x, el1_exec: r.x && !r.u, el1_write: r.w, device: uncached(e) }
}

/// The last level: `t` is the address a page-directory entry points at. It
/// must be one of our page tables (at `pt_addr`, 4 KiB apart, as many as
/// `pt` holds), whose entries are `pt[m * 512 ..]` for table `m`.
pub open spec fn walk_pt(pt: Seq<u64>, pt_addr: u64, r: Rights, t: u64, va: u64) -> Walk {
    if pt_addr <= t && t < pt_addr + pt.len() * 8 && ((t - pt_addr) as u64) & 0xfff == 0 {
        let m = ((t - pt_addr) as u64) >> 12u64;
        let f = pt[(m * 512 + ((va >> 12u64) & 0x1ffu64)) as int];
        if !present(f) {
            Walk::Fault
        } else if f & 0x80 == 0 {
            Walk::Map(access(r, f, (f & ADDR) | (va & 0xfffu64)))
        } else {
            Walk::Wild  // bit 7 of a page-table entry is PAT: a memory type the model does not cover
        }
    } else {
        Walk::Wild
    }
}

/// The processor's translation of `va` (any 64-bit value) with CR3 ->
/// `pml4`, whose entries may point only at `pdpt` (at physical address
/// `pdpt_addr`), whose table entries may point only at `pd` (at `pd_addr`),
/// whose table entries may point only at our page tables.
pub open spec fn walk(
    pml4: Seq<u64>,
    pdpt: Seq<u64>,
    pdpt_addr: u64,
    pd: Seq<u64>,
    pd_addr: u64,
    pt: Seq<u64>,
    pt_addr: u64,
    va: u64,
) -> Walk {
    let a = pml4[((va >> 39u64) & 0x1ffu64) as int];
    let b = pdpt[((va >> 30u64) & 0x1ffu64) as int];
    let c = pd[((va >> 21u64) & 0x1ffu64) as int];
    if !canonical(va) {
        Walk::Fault
    } else if !present(a) {
        Walk::Fault
    } else if huge(a) || a & ADDR != pdpt_addr {
        Walk::Wild  // PS is reserved in a PML4 entry
    } else if !present(b) {
        Walk::Fault
    } else if huge(b) {
        if b & MBZ_1G == 0 {
            Walk::Map(access(meet(all(), a), b, (b & ADDR_1G) | (va & 0x3fff_ffffu64)))
        } else {
            Walk::Wild
        }
    } else if b & ADDR != pd_addr {
        Walk::Wild
    } else if !present(c) {
        Walk::Fault
    } else if huge(c) {
        if c & MBZ_2M == 0 {
            Walk::Map(access(meet(meet(all(), a), b), c, (c & ADDR_2M) | (va & 0x1f_ffffu64)))
        } else {
            Walk::Wild
        }
    } else {
        walk_pt(pt, pt_addr, meet(meet(meet(all(), a), b), c), c & ADDR, va)
    }
}

// ------------------------------------------------------------------ tables --

/// The page-table entry for app page `i` with permission `p`.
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

/// What `build` puts in PML4 entry `j`: the first 512 GiB go to our PDPT,
/// and nothing else is mapped.
pub open spec fn pml4_entry(pdpt_addr: u64, j: u64) -> u64 {
    if j == 0 { pdpt_addr | TABLE } else { 0 }
}

/// What `build` puts in PDPT entry `j`: the device gigabyte, the gigabyte
/// of the core and the window (through our page directory), nothing, the
/// second device gigabyte, and nothing from 4 GiB up.
pub open spec fn pdpt_entry(pd_addr: u64, j: u64) -> u64 {
    if j == 0 {
        DEV_BLOCK
    } else if j == 1 {
        pd_addr | TABLE
    } else if j == 3 {
        DEV2_BLOCK
    } else {
        0
    }
}

/// What `build` puts in page-directory entry `j` for a window of `n`
/// units: a pointer to page table `j - APP_FIRST` inside the window, a
/// 2 MiB page in the core region, else nothing.
pub open spec fn pd_entry(pt_addr: u64, j: u64, n: nat) -> u64 {
    if APP_FIRST <= j < APP_FIRST + n * UNIT_L3_TABLES {
        (pt_addr + ((j - APP_FIRST) as u64) * 4096) as u64 | TABLE
    } else if j < CORE_BLOCKS {
        block_base(j) | CORE_FLAGS
    } else {
        0
    }
}

pub open spec fn tables_ok(
    pml4: Seq<u64>,
    pdpt: Seq<u64>,
    pdpt_addr: u64,
    pd: Seq<u64>,
    pd_addr: u64,
    pt: Seq<u64>,
    pt_addr: u64,
    pbs: Seq<u64>,
    perm: Seq<u8>,
) -> bool {
    &&& units_ok(pbs)
    &&& pml4.len() == 512
    &&& pdpt.len() == 512
    &&& pd.len() == 512
    &&& pt.len() == pbs.len() * UNIT_PAGES
    &&& perm.len() == pbs.len() * UNIT_PAGES
    &&& pdpt_addr & 0xfff == 0
    &&& pdpt_addr < 0x1_0000_0000
    &&& pd_addr & 0xfff == 0
    &&& pd_addr < 0x1_0000_0000
    &&& pt_addr & 0xfff == 0
    &&& pt_addr + pbs.len() * UNIT_L3_BYTES <= 0x1_0000_0000
    &&& forall|j: int| 0 <= j < 512 ==> #[trigger] pml4[j] == pml4_entry(pdpt_addr, j as u64)
    &&& forall|j: int| 0 <= j < 512 ==> #[trigger] pdpt[j] == pdpt_entry(pd_addr, j as u64)
    &&& forall|j: int| 0 <= j < 512 ==> #[trigger] pd[j] == pd_entry(pt_addr, j as u64, pbs.len())
    &&& forall|i: int| 0 <= i < pt.len() ==> #[trigger] pt[i] == pte(pbs, i as u64, perm[i])
}

/// Build the PML4, the page-directory-pointer table the core installs at
/// `pdpt_addr` and the page directory it installs at `pd_addr` (512 entries
/// each), for a window of `n` units whose page tables are at `pt_addr`; the
/// page tables come from the `PageMap` (`pte_at`).
pub fn build(pdpt_addr: u64, pd_addr: u64, pt_addr: u64, n: u64) -> (r: (Vec<u64>, Vec<u64>, Vec<u64>))
    requires
        pdpt_addr & 0xfff == 0,
        pdpt_addr < 0x1_0000_0000,
        pd_addr & 0xfff == 0,
        pd_addr < 0x1_0000_0000,
        pt_addr & 0xfff == 0,
        1 <= n <= MAX_UNITS,
        pt_addr + n * UNIT_L3_BYTES <= 0x1_0000_0000,
    ensures
        r.0@.len() == 512,
        r.1@.len() == 512,
        r.2@.len() == 512,
        forall|j: int| 0 <= j < 512 ==> #[trigger] r.0@[j] == pml4_entry(pdpt_addr, j as u64),
        forall|j: int| 0 <= j < 512 ==> #[trigger] r.1@[j] == pdpt_entry(pd_addr, j as u64),
        forall|j: int| 0 <= j < 512 ==> #[trigger] r.2@[j] == pd_entry(pt_addr, j as u64, n as nat),
{
    let mut pml4: Vec<u64> = Vec::new();
    let mut pdpt: Vec<u64> = Vec::new();
    let mut pd: Vec<u64> = Vec::new();
    let mut j: u64 = 0;
    let last = APP_FIRST + n * UNIT_L3_TABLES;
    while j < 512
        invariant
            j <= 512,
            pml4@.len() == j,
            pdpt@.len() == j,
            pd@.len() == j,
            1 <= n <= MAX_UNITS,
            last == APP_FIRST + n * UNIT_L3_TABLES,
            pt_addr + n * UNIT_L3_BYTES <= 0x1_0000_0000,
            forall|k: int| 0 <= k < j ==> #[trigger] pml4@[k] == pml4_entry(pdpt_addr, k as u64),
            forall|k: int| 0 <= k < j ==> #[trigger] pdpt@[k] == pdpt_entry(pd_addr, k as u64),
            forall|k: int| 0 <= k < j ==> #[trigger] pd@[k] == pd_entry(pt_addr, k as u64, n as nat),
        decreases 512 - j,
    {
        pml4.push(if j == 0 { pdpt_addr | TABLE } else { 0 });
        pdpt.push(if j == 0 {
            DEV_BLOCK
        } else if j == 1 {
            pd_addr | TABLE
        } else if j == 3 {
            DEV2_BLOCK
        } else {
            0
        });
        let e = if APP_FIRST <= j && j < last {
            proof {
                assert((j - APP_FIRST) * 4096 < n * UNIT_L3_BYTES) by (nonlinear_arith)
                    requires
                        j - APP_FIRST < n * 32,
                ;
            }
            (pt_addr + (j - APP_FIRST) * 4096) | TABLE
        } else if j < CORE_BLOCKS {
            (0x4000_0000u64 | (j << 21u64)) | CORE_FLAGS
        } else {
            0
        };
        pd.push(e);
        j = j + 1;
    }
    (pml4, pdpt, pd)
}

// ---------------------------------------------------------------- page map --

/// The page-table entries a page map stands for on x86: page `i`'s is
/// `pte(pbs, i, perm[i])`. What the core installs (`pte_at`).
pub open spec fn pt_of(pm: PageMap) -> Seq<u64> {
    Seq::new(pm.perm@.len(), |i: int| pte(pm.pbs@, i as u64, pm.perm@[i]))
}

/// The entry for page `i` with permission `p`.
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

/// The page-table entry of page `i` of `pm`, for the installed table.
pub fn pte_at(pm: &PageMap, i: u64) -> (r: u64)
    requires
        pm.wf(),
        i < pm.pages(),
    ensures
        r == pt_of(*pm)[i as int],
{
    pte_of(&pm.pbs, i, pm.perm[i as usize])
}

/// Every page-table entry (`pt_of`), in a vector: for tests and the fuzz
/// build's checks, which compare it with the installed tables.
pub fn pt_entries(pm: &PageMap) -> (r: Vec<u64>)
    requires
        pm.wf(),
    ensures
        r@ == pt_of(*pm),
{
    let n = pm.n_pages();
    let mut v: Vec<u64> = Vec::new();
    let mut i: u64 = 0;
    while i < n
        invariant
            pm.wf(),
            n == pm.pages(),
            i <= n,
            v@.len() == i,
            forall|k: int| 0 <= k < i ==> #[trigger] v@[k] == pt_of(*pm)[k],
        decreases n - i,
    {
        v.push(pte_at(pm, i));
        i = i + 1;
    }
    v
}

// ------------------------------------------------------------------ proofs --

/// A table entry: present, not a page, every right, and the address it was
/// made from.
proof fn lemma_table(a: u64)
    requires
        a & 0xfff == 0,
        a < 0x1_0000_0000,
    ensures
        present(a | TABLE),
        !huge(a | TABLE),
        (a | TABLE) & ADDR == a,
        meet(all(), a | TABLE) == all(),
{
    assert((a | 0x27) & 1 == 1 && (a | 0x27) & 0x80 != 0x80 && (a | 0x27) & 0x000f_ffff_ffff_f000u64 == a
        && (a | 0x27) & 2 == 2 && (a | 0x27) & 4 == 4 && (a | 0x27) & 0x8000_0000_0000_0000u64 == 0)
        by (bit_vector)
        requires
            a & 0xfff == 0,
            a < 0x1_0000_0000,
    ;
}

/// A device gigabyte's entry: a 1 GiB page at `pa`, not cached, for the
/// core alone, never executable.
proof fn lemma_dev_block(pa: u64)
    requires
        pa & 0x3fff_ffff == 0,
        pa < 0x100_0000_0000,
    ensures
        present(DEV_ATTRS | pa),
        huge(DEV_ATTRS | pa),
        (DEV_ATTRS | pa) & MBZ_1G == 0,
        (DEV_ATTRS | pa) & ADDR_1G == pa,
        !user(DEV_ATTRS | pa),
        nx(DEV_ATTRS | pa),
        uncached(DEV_ATTRS | pa),
{
    let b = DEV_ATTRS | pa;
    assert(b & 1 == 1 && b & 0x80 == 0x80 && b & 0x3fff_f000 == 0 && b & 0x000f_ffff_c000_0000u64 == pa
        && b & 4 != 4 && b & 0x8000_0000_0000_0000u64 != 0 && b & 0x10 == 0x10) by (bit_vector)
        requires
            b == 0x8000_0000_0000_00fbu64 | pa,
            pa & 0x3fff_ffff == 0,
            pa < 0x100_0000_0000,
    ;
}

/// A 2 MiB page of the core region: for the core alone, cached, at `b`.
proof fn lemma_core_block(b: u64)
    requires
        b & 0x1f_ffff == 0,
        b < 0x1_0000_0000,
    ensures
        present(b | CORE_FLAGS),
        huge(b | CORE_FLAGS),
        (b | CORE_FLAGS) & MBZ_2M == 0,
        (b | CORE_FLAGS) & ADDR_2M == b,
        !user(b | CORE_FLAGS),
        !uncached(b | CORE_FLAGS),
{
    assert((b | 0xe3) & 1 == 1 && (b | 0xe3) & 0x80 == 0x80 && (b | 0xe3) & 0x001f_f000 == 0
        && (b | 0xe3) & 0x000f_ffff_ffe0_0000u64 == b && (b | 0xe3) & 4 != 4 && (b | 0xe3) & 0x10 != 0x10)
        by (bit_vector)
        requires
            b & 0x1f_ffff == 0,
            b < 0x1_0000_0000,
    ;
}

/// The indices the walk reads for an address below 4 GiB, and that every
/// other canonical address has a PML4 or PDPT index that `build` leaves empty.
proof fn lemma_top(va: u64)
    ensures
        va < 0x1_0000_0000 ==> canonical(va) && (va >> 39u64) & 0x1ffu64 == 0 && (va >> 30u64) & 0x1ffu64 == va >> 30u64
            && (va >> 30u64) < 4,
        canonical(va) && va >= 0x1_0000_0000 ==> ((va >> 39u64) & 0x1ffu64 != 0 || (va >> 30u64) & 0x1ffu64 >= 4),
        ((va >> 39u64) & 0x1ffu64) < 512,
        ((va >> 30u64) & 0x1ffu64) < 512,
        ((va >> 21u64) & 0x1ffu64) < 512,
{
    assert(va < 0x1_0000_0000 ==> (va >> 39u64) & 0x1ffu64 == 0 && (va >> 30u64) & 0x1ffu64 == va >> 30u64
        && (va >> 30u64) < 4) by (bit_vector);
    assert((va < 0x8000_0000_0000 || va >= 0xffff_8000_0000_0000) && va >= 0x1_0000_0000 ==> ((va >> 39u64) & 0x1ffu64
        != 0 || (va >> 30u64) & 0x1ffu64 >= 4)) by (bit_vector);
    assert(((va >> 39u64) & 0x1ffu64) < 512 && ((va >> 30u64) & 0x1ffu64) < 512 && ((va >> 21u64) & 0x1ffu64) < 512)
        by (bit_vector);
}

/// Index arithmetic for an address in the window: its page-directory entry
/// points at page table `m`, and the entry the walk reads there is page
/// `page_of(va)`.
proof fn lemma_app_index(pt_addr: u64, va: u64, n: nat)
    requires
        pt_addr & 0xfff == 0,
        1 <= n <= MAX_UNITS,
        pt_addr + n * UNIT_L3_BYTES <= 0x1_0000_0000,
        in_win(va, n),
    ensures
        va >> 30u64 == 1,
        APP_FIRST <= ((va >> 21u64) & 0x1ffu64) < APP_FIRST + n * UNIT_L3_TABLES,
        ({
            let j = (va >> 21u64) & 0x1ffu64;
            let t = (pt_addr + ((j - APP_FIRST) as u64) * 4096) as u64;
            &&& present(t | TABLE)
            &&& !huge(t | TABLE)
            &&& (t | TABLE) & ADDR == t
            &&& meet(all(), t | TABLE) == all()
            &&& pt_addr <= t < pt_addr + (n * UNIT_PAGES) * 8
            &&& ((t - pt_addr) as u64) & 0xfff == 0
            &&& ((((t - pt_addr) as u64) >> 12u64) * 512 + ((va >> 12u64) & 0x1ffu64)) as int == page_of(va)
        }),
        0 <= page_of(va) < n * UNIT_PAGES,
{
    lemma_win_page(va, n);
    lemma_index(va, n);
    let j = (va >> 21u64) & 0x1ffu64;
    let m = (j - 64) as u64;
    let t = (pt_addr + m * 4096) as u64;
    assert(m < 448);
    assert(m * 4096 == m << 12u64) by (bit_vector)
        requires
            m < 448,
    ;
    assert(t & 0xfff == 0 && t < 0x1_0000_0000 && pt_addr <= t && ((t - pt_addr) as u64) & 0xfff == 0
        && ((t - pt_addr) as u64) >> 12u64 == m) by (bit_vector)
        requires
            t == pt_addr + (m << 12u64),
            m < 448,
            pt_addr & 0xfff == 0,
            pt_addr + (m << 12u64) < 0x1_0000_0000u64,
    ;
    lemma_table(t);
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

/// An app page's entry: where it points and which bits it has.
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
            &&& (p == P_NONE) ==> !present(f)
            &&& (p != P_NONE) ==> {
                &&& present(f)
                &&& f & 0x80 == 0
                &&& (f & ADDR) | (va & 0xfffu64) == (pbs[unit_of(va)] | (va & 0x3ff_ffffu64))
                &&& user(f)
                &&& !uncached(f)
                &&& writable(f) == (p == P_RW)
                &&& nx(f) == (p != P_RX)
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
    assert(0u64 & 1 != 1) by (bit_vector);
    assert((a | PG_R) & 1 == 1 && (a | PG_R) & 0x80 == 0 && (a | PG_R) & 0x000f_ffff_ffff_f000u64 == a
        && (a | PG_R) & 4 == 4 && (a | PG_R) & 0x10 != 0x10 && (a | PG_R) & 2 != 2
        && (a | PG_R) & 0x8000_0000_0000_0000u64 != 0) by (bit_vector)
        requires
            a & 0xfff == 0,
            a < 0x100_0000_0000u64,
    ;
    assert((a | PG_RW) & 1 == 1 && (a | PG_RW) & 0x80 == 0 && (a | PG_RW) & 0x000f_ffff_ffff_f000u64 == a
        && (a | PG_RW) & 4 == 4 && (a | PG_RW) & 0x10 != 0x10 && (a | PG_RW) & 2 == 2
        && (a | PG_RW) & 0x8000_0000_0000_0000u64 != 0) by (bit_vector)
        requires
            a & 0xfff == 0,
            a < 0x100_0000_0000u64,
    ;
    assert((a | PG_RX) & 1 == 1 && (a | PG_RX) & 0x80 == 0 && (a | PG_RX) & 0x000f_ffff_ffff_f000u64 == a
        && (a | PG_RX) & 4 == 4 && (a | PG_RX) & 0x10 != 0x10 && (a | PG_RX) & 2 != 2
        && (a | PG_RX) & 0x8000_0000_0000_0000u64 == 0) by (bit_vector)
        requires
            a & 0xfff == 0,
            a < 0x100_0000_0000u64,
    ;
}

/// **Each app page is exactly what the page map says**: unmapped pages
/// fault; mapped pages land on that page of the process's own unit with
/// the map's permissions, never writable and executable at once, and never
/// executable by the core.
pub proof fn lemma_page(
    pml4: Seq<u64>,
    pdpt: Seq<u64>,
    pdpt_addr: u64,
    pd: Seq<u64>,
    pd_addr: u64,
    pt: Seq<u64>,
    pt_addr: u64,
    pbs: Seq<u64>,
    perm: Seq<u8>,
    va: u64,
)
    requires
        tables_ok(pml4, pdpt, pdpt_addr, pd, pd_addr, pt, pt_addr, pbs, perm),
        forall|i: int| 0 <= i < perm.len() ==> #[trigger] perm[i] <= P_RX,
        in_win(va, pbs.len()),
    ensures
        0 <= page_of(va) < pbs.len() * UNIT_PAGES,
        0 <= unit_of(va) < pbs.len(),
        perm[page_of(va)] == P_NONE ==> walk(pml4, pdpt, pdpt_addr, pd, pd_addr, pt, pt_addr, va) is Fault,
        perm[page_of(va)] != P_NONE ==> (walk(pml4, pdpt, pdpt_addr, pd, pd_addr, pt, pt_addr, va) matches Walk::Map(a) && {
            &&& a.pa == (pbs[unit_of(va)] | (va & 0x3ff_ffffu64))
            &&& a.el0_read
            &&& a.el0_write == (perm[page_of(va)] == P_RW)
            &&& a.el0_exec == (perm[page_of(va)] == P_RX)
            &&& !a.el1_exec
            &&& !a.device
        }),
{
    lemma_app_index(pt_addr, va, pbs.len());
    lemma_top(va);
    lemma_table(pdpt_addr);
    lemma_table(pd_addr);
    assert(pml4[0] == pml4_entry(pdpt_addr, 0));
    assert(pdpt[1] == pdpt_entry(pd_addr, 1));
    let j = (va >> 21u64) & 0x1ffu64;
    assert(pd[j as int] == pd_entry(pt_addr, j, pbs.len()));
    let i = page_of(va);
    assert(pt[i] == pte(pbs, i as u64, perm[i]));
    lemma_pte(pbs, va, perm[i]);
}

/// **The isolation theorem**: with these tables, every one of the 2^64
/// virtual addresses satisfies the policy, whatever the page map says.
pub proof fn lemma_isolated(
    pml4: Seq<u64>,
    pdpt: Seq<u64>,
    pdpt_addr: u64,
    pd: Seq<u64>,
    pd_addr: u64,
    pt: Seq<u64>,
    pt_addr: u64,
    pbs: Seq<u64>,
    perm: Seq<u8>,
    va: u64,
)
    requires
        tables_ok(pml4, pdpt, pdpt_addr, pd, pd_addr, pt, pt_addr, pbs, perm),
        forall|i: int| 0 <= i < perm.len() ==> #[trigger] perm[i] <= P_RX,
    ensures
        isolated(walk(pml4, pdpt, pdpt_addr, pd, pd_addr, pt, pt_addr, va), va, pbs),
{
    lemma_top(va);
    let i4 = (va >> 39u64) & 0x1ffu64;
    let i3 = (va >> 30u64) & 0x1ffu64;
    assert(pml4[i4 as int] == pml4_entry(pdpt_addr, i4));
    assert(pdpt[i3 as int] == pdpt_entry(pd_addr, i3));
    assert(0u64 & 1 != 1) by (bit_vector);
    lemma_table(pdpt_addr);
    lemma_table(pd_addr);
    if in_win(va, pbs.len()) {
        lemma_page(pml4, pdpt, pdpt_addr, pd, pd_addr, pt, pt_addr, pbs, perm, va);
        assert(!in_core(va));
    } else if va >= 0x1_0000_0000 {
        // Not canonical, or an index `build` leaves empty: a fault, far
        // from the core's memory.
        assert(!in_core(va));
    } else if i3 == 0 {
        assert(DEV_PA & 0x3fff_ffff == 0 && DEV_PA < 0x100_0000_0000) by (compute_only);
        lemma_dev_block(DEV_PA);
        assert((DEV_PA | (va & 0x3fff_ffffu64)) == va | DEV_PA && va < 0x4000_0000u64) by (bit_vector)
            requires
                va >> 30u64 == 0,
        ;
    } else if i3 == 1 {
        lemma_index(va, pbs.len());
        let j = (va >> 21u64) & 0x1ffu64;
        let b = block_base(j);
        assert(pd[j as int] == pd_entry(pt_addr, j, pbs.len()));
        if j < CORE_BLOCKS {
            lemma_core_block(b);
        }
    } else if i3 == 2 {
        assert(va >= 0x8000_0000u64 && va < 0xc000_0000u64) by (bit_vector)
            requires
                va >> 30u64 == 2,
        ;
    } else {
        assert(DEV2_PA & 0x3fff_ffff == 0 && DEV2_PA < 0x100_0000_0000) by (compute_only);
        lemma_dev_block(DEV2_PA);
        assert(va >= 0xc000_0000u64 && (DEV2_PA | (va & 0x3fff_ffffu64)) == (va & 0x3fff_ffffu64) | DEV2_PA) by (bit_vector)
            requires
                va >> 30u64 == 3,
        ;
    }
}

/// Every address the app can reach is in its window, and the core region
/// is closed to it.
pub proof fn lemma_app_reach(
    pml4: Seq<u64>,
    pdpt: Seq<u64>,
    pdpt_addr: u64,
    pd: Seq<u64>,
    pd_addr: u64,
    pt: Seq<u64>,
    pt_addr: u64,
    pbs: Seq<u64>,
    perm: Seq<u8>,
)
    requires
        tables_ok(pml4, pdpt, pdpt_addr, pd, pd_addr, pt, pt_addr, pbs, perm),
        forall|i: int| 0 <= i < perm.len() ==> #[trigger] perm[i] <= P_RX,
    ensures
        forall|va: u64| #[trigger] isolated(walk(pml4, pdpt, pdpt_addr, pd, pd_addr, pt, pt_addr, va), va, pbs),
{
    assert forall|va: u64| #[trigger] isolated(walk(pml4, pdpt, pdpt_addr, pd, pd_addr, pt, pt_addr, va), va, pbs) by {
        lemma_isolated(pml4, pdpt, pdpt_addr, pd, pd_addr, pt, pt_addr, pbs, perm, va);
    }
}

/// **A checked buffer is one the app could touch itself**: if the page map
/// allows `[addr, addr + len)` (as `PageMap::range_ok` checks before every
/// copy), then every byte of it is mapped for the app, readable, and
/// writable when `write` was asked, in the process's own units. So a
/// syscall never makes the core do more than the app could.
pub proof fn lemma_range(
    pml4: Seq<u64>,
    pdpt: Seq<u64>,
    pdpt_addr: u64,
    pd: Seq<u64>,
    pd_addr: u64,
    pt: Seq<u64>,
    pt_addr: u64,
    pbs: Seq<u64>,
    perm: Seq<u8>,
    addr: u64,
    len: u64,
    write: bool,
    va: u64,
)
    requires
        tables_ok(pml4, pdpt, pdpt_addr, pd, pd_addr, pt, pt_addr, pbs, perm),
        forall|i: int| 0 <= i < perm.len() ==> #[trigger] perm[i] <= P_RX,
        APP_START <= addr,
        addr + len <= win_end(pbs.len()),
        pages_ok(perm, addr, len, write),
        addr <= va < addr + len,
    ensures
        walk(pml4, pdpt, pdpt_addr, pd, pd_addr, pt, pt_addr, va) matches Walk::Map(a) && a.el0_read && (write ==> a.el0_write)
            && a.pa == (pbs[unit_of(va)] | (va & 0x3ff_ffffu64)),
{
    let e = (addr + len - 1) as u64;
    assert((va >> 12u64) >= (addr >> 12u64) && (va >> 12u64) <= (e >> 12u64)) by (bit_vector)
        requires
            addr <= va,
            va <= e,
    ;
    assert(allows(perm[page_of(va)], write));
    lemma_page(pml4, pdpt, pdpt_addr, pd, pd_addr, pt, pt_addr, pbs, perm, va);
}

/// **No process can reach another's memory.** With the tables of a process
/// whose units are `p`, anything ring 3 can read, write or execute lies
/// inside one of `p`'s own units; so it is never inside a unit of another
/// process whose units `q` are apart from `p`'s, and never in the core's
/// memory or a device gigabyte.
pub proof fn lemma_no_cross_process(
    pml4: Seq<u64>,
    pdpt: Seq<u64>,
    pdpt_addr: u64,
    pd: Seq<u64>,
    pd_addr: u64,
    pt: Seq<u64>,
    pt_addr: u64,
    perm: Seq<u8>,
    p: Seq<u64>,
    q: Seq<u64>,
    va: u64,
)
    requires
        tables_ok(pml4, pdpt, pdpt_addr, pd, pd_addr, pt, pt_addr, p, perm),
        units_ok(q),
        units_apart(p, q),
        forall|i: int| 0 <= i < perm.len() ==> #[trigger] perm[i] <= P_RX,
    ensures
        walk(pml4, pdpt, pdpt_addr, pd, pd_addr, pt, pt_addr, va) matches Walk::Map(a) ==> ((a.el0_read || a.el0_write || a.el0_exec)
            ==> (0 <= unit_of(va) < p.len() && p[unit_of(va)] <= a.pa < p[unit_of(va)] + APP_SIZE
            && (forall|v: int| 0 <= v < q.len() ==> !(#[trigger] q[v] <= a.pa < q[v] + APP_SIZE))
            && !(CORE_START <= a.pa < CORE_END) && !a.device)),
{
    lemma_isolated(pml4, pdpt, pdpt_addr, pd, pd_addr, pt, pt_addr, p, perm, va);
    if let Walk::Map(a) = walk(pml4, pdpt, pdpt_addr, pd, pd_addr, pt, pt_addr, va) {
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

} // verus!
