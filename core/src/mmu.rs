//! Verified isolation: the aarch64 stage-1 page tables the core installs
//! before it runs the app at EL0 (QEMU `-M virt`, 4 KiB granule, 32-bit VA).
//!
//! `walk` is a model of what the MMU does with a virtual address: read the
//! level-1 descriptor, follow it to our level-2 table or take it as a 1 GiB
//! block, inside the app window follow the level-2 table descriptor to one of
//! the process's 32 level-3 tables, and decode the permission bits.
//! `isolated` is the policy:
//!
//! * everything outside the app window is identity mapped (`pa == va`)
//! * the app window (`APP_START..APP_END`, the same virtual addresses in
//!   every process) maps to *that process's own* physical region
//!   (`pb + (va - APP_START)`), page by page; processes get disjoint regions
//! * the app (EL0) can read, write or execute **only** inside the app window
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
//! is what the syscall boundary (`sys.rs`) relies on; `lemma_procs_disjoint`
//! and `lemma_no_cross_process` prove that tables built for different
//! processes can never reach each other's memory. The trusted assumption is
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
/// App region: the only memory EL0 can touch.
pub const APP_START: u64 = 0x4800_0000;
pub const APP_END: u64 = 0x4c00_0000;

/// Level-2 block index (2 MiB each) of the regions inside the 1 GiB at 0x4000_0000.
pub const CORE_BLOCKS: u64 = 64;  // 0x4000_0000 .. 0x4800_0000
pub const APP_FIRST: u64 = 64;  // 0x4800_0000
pub const APP_LAST: u64 = 96;  // 0x4c00_0000 (exclusive)

/// Physical memory of the processes: process `k` owns
/// `[APP_PHYS0 + k * APP_SIZE, + APP_SIZE)`. Process 0 is where the single
/// app used to live, so its virtual and physical addresses coincide.
pub const APP_PHYS0: u64 = 0x4800_0000;
pub const APP_SIZE: u64 = 0x0400_0000;
pub const MAX_PROCS: u64 = 16;

/// `pb` is a legal physical base for a process region: 64 MiB aligned, above
/// the core's memory, and inside the 4 GiB the tables can address.
pub open spec fn region_ok(pb: u64) -> bool {
    &&& pb & 0x3ff_ffff == 0
    &&& CORE_END <= pb
    &&& pb + APP_SIZE <= 0x1_0000_0000
}

/// Physical base of process `k`.
pub open spec fn proc_pb(k: nat) -> nat { (APP_PHYS0 + k * APP_SIZE) as nat }

// ----------------------------------------------------- descriptor format --

pub const OA1: u64 = 0x0000_ffff_c000_0000;  // level-1 block output address, bits 47:30
pub const OA2: u64 = 0x0000_ffff_ffe0_0000;  // level-2 block output address, bits 47:21
pub const TBL: u64 = 0x0000_ffff_ffff_f000;  // next-level table / page output address, bits 47:12

/// Normal memory, inner shareable, accessed, EL1 read/write only,
/// unprivileged-execute-never.
pub const CORE_FLAGS: u64 = 0x0040_0000_0000_0705;
/// 1 GiB at 0: Device-nGnRnE (MAIR attr 0), accessed, EL1 only, never executable.
pub const DEV_BLOCK: u64 = 0x0060_0000_0000_0401;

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
/// 32-bit physical address size, no top-byte-ignore, no hardware updates of
/// the access flag or dirty state. These are the assumptions `walk` makes.
pub const TCR_EL1: u64 = 0x80_3520;
/// SCTLR_EL1 bits the core turns on (M: MMU, C: data cache, I: instruction
/// cache) and off (WXN: so permissions come from the descriptors alone, A:
/// alignment checking); every other bit keeps its value.
pub const SCTLR_SET: u64 = 0x1005;
pub const SCTLR_CLR: u64 = 0x8_0002;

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
        (TCR_EL1 >> 32) & 7 == 0,
        (TCR_EL1 >> 37) & 3 == 0,
        (TCR_EL1 >> 39) & 3 == 0,
        SCTLR_SET == (1u64 << 0) | (1u64 << 2) | (1u64 << 12),
        SCTLR_CLR == (1u64 << 1) | (1u64 << 19),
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
    assert((TCR_EL1 >> 32) & 7 == 0) by(compute_only);
    assert((TCR_EL1 >> 37) & 3 == 0) by(compute_only);
    assert((TCR_EL1 >> 39) & 3 == 0) by(compute_only);
    assert(SCTLR_SET == (1u64 << 0) | (1u64 << 2) | (1u64 << 12)) by(compute_only);
    assert(SCTLR_CLR == (1u64 << 1) | (1u64 << 19)) by(compute_only);
    assert(SCTLR_SET & SCTLR_CLR == 0) by(compute_only);
}

/// Page permissions in a `PageMap`. There is deliberately no read-write-execute.
pub const P_NONE: u8 = 0;
pub const P_R: u8 = 1;
pub const P_RW: u8 = 2;
pub const P_RX: u8 = 3;

/// 4 KiB pages in the app window, and the level-3 tables that hold them.
pub const PAGES: u64 = 16384;
pub const L3_TABLES: u64 = 32;
pub const L3_BYTES: u64 = 0x2_0000;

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
        device: device(d),
    }
}

/// Level 3: `t` is the address a level-2 table descriptor points at. It must
/// be one of our 32 level-3 tables (at `l3_addr`, 4 KiB apart), whose
/// entries are `l3[m * 512 ..]` for table `m`.
pub open spec fn walk3(l3: Seq<u64>, l3_addr: u64, t: u64, va: u64) -> Walk {
    if l3_addr <= t && t < l3_addr + L3_BYTES && ((t - l3_addr) as u64) & 0xfff == 0 {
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

pub open spec fn in_app(va: u64) -> bool { APP_START <= va < APP_END }
pub open spec fn in_core(va: u64) -> bool { CORE_START <= va < CORE_END }

/// The isolation policy for one virtual address.
pub open spec fn isolated(w: Walk, va: u64, pb: u64) -> bool {
    match w {
        Walk::Wild => false,
        Walk::Fault => !in_core(va),
        Walk::Map(a) => {
            &&& in_app(va) ==> a.pa == (pb | (va & 0x3ff_ffffu64))
            &&& !in_app(va) ==> a.pa == va
            &&& (a.el0_read || a.el0_write || a.el0_exec) ==> in_app(va) && !a.device
            &&& in_app(va) ==> !a.el1_exec
            &&& !(a.el0_write && a.el0_exec)
            &&& a.device ==> !a.el0_exec && !a.el1_exec
        },
    }
}

// --------------------------------------------------------------- tables --

pub open spec fn block_base(j: u64) -> u64 { 0x4000_0000u64 | (j << 21u64) }

/// Which app page `va` is in (meaningful for `in_app(va)`).
pub open spec fn page_of(va: u64) -> int { (va >> 12u64) as int - 0x48000 }

/// Physical address of app page `i` of a process whose region starts at `pb`.
pub open spec fn page_pa(pb: u64, i: u64) -> u64 { pb | (i << 12u64) }

/// The level-3 descriptor for app page `i` with permission `p`.
pub open spec fn pte(pb: u64, i: u64, p: u8) -> u64 {
    if p == P_R {
        page_pa(pb, i) | PG_R
    } else if p == P_RW {
        page_pa(pb, i) | PG_RW
    } else if p == P_RX {
        page_pa(pb, i) | PG_RX
    } else {
        0
    }
}

/// What `build` puts in level-2 entry `j`: a table pointer to level-3 table
/// `j - APP_FIRST` in the app window, a block in the core region, else nothing.
pub open spec fn l2_entry(l3_addr: u64, j: u64) -> u64 {
    if APP_FIRST <= j < APP_LAST {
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
    pb: u64,
    perm: Seq<u8>,
) -> bool {
    &&& l1.len() == 4
    &&& l2.len() == 512
    &&& l3.len() == PAGES
    &&& perm.len() == PAGES
    &&& l2_addr & 0xfff == 0
    &&& l2_addr < 0x1_0000_0000
    &&& l3_addr & 0xfff == 0
    &&& l3_addr + L3_BYTES <= 0x1_0000_0000
    &&& l1[0] == DEV_BLOCK
    &&& l1[1] == l2_addr | 3
    &&& l1[2] == 0
    &&& l1[3] == 0
    &&& forall|j: int| 0 <= j < 512 ==> #[trigger] l2[j] == l2_entry(l3_addr, j as u64)
    &&& forall|i: int| 0 <= i < PAGES ==> #[trigger] l3[i] == pte(pb, i as u64, perm[i])
}

/// Build the level-1 table (4 entries) and the level-2 table (512 entries)
/// that the core installs at `l2_addr`; level 3 comes from the `PageMap`.
pub fn build(l2_addr: u64, l3_addr: u64) -> (r: (Vec<u64>, Vec<u64>))
    requires
        l2_addr & 0xfff == 0,
        l2_addr < 0x1_0000_0000,
        l3_addr & 0xfff == 0,
        l3_addr + L3_BYTES <= 0x1_0000_0000,
    ensures
        r.0@.len() == 4,
        r.1@.len() == 512,
        r.0@[0] == DEV_BLOCK,
        r.0@[1] == l2_addr | 3,
        r.0@[2] == 0,
        r.0@[3] == 0,
        forall|j: int| 0 <= j < 512 ==> #[trigger] r.1@[j] == l2_entry(l3_addr, j as u64),
{
    let mut l2: Vec<u64> = Vec::new();
    let mut j: u64 = 0;
    while j < 512
        invariant
            j <= 512,
            l2@.len() == j,
            l3_addr + L3_BYTES <= 0x1_0000_0000,
            forall|k: int| 0 <= k < j ==> #[trigger] l2@[k] == l2_entry(l3_addr, k as u64),
        decreases 512 - j,
    {
        let e = if APP_FIRST <= j && j < APP_LAST {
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
    l1.push(0);
    (l1, l2)
}

// ------------------------------------------------------------- page map --

/// The app window of one process, page by page, with the level-3
/// descriptors that say the same thing.
pub struct PageMap {
    pub pb: u64,
    pub perm: Vec<u8>,
    pub l3: Vec<u64>,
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
        &&& region_ok(self.pb)
        &&& self.perm@.len() == PAGES
        &&& self.l3@.len() == PAGES
        &&& forall|i: int| 0 <= i < PAGES ==> #[trigger] self.perm@[i] <= P_RX
        &&& forall|i: int| 0 <= i < PAGES ==> #[trigger] self.l3@[i] == pte(self.pb, i as u64, self.perm@[i])
    }

    /// Process region `pb`, nothing mapped.
    pub fn new(pb: u64) -> (m: PageMap)
        requires
            region_ok(pb),
        ensures
            m.wf(),
            m.pb == pb,
            forall|i: int| 0 <= i < PAGES ==> #[trigger] m.perm@[i] == P_NONE,
    {
        let mut perm: Vec<u8> = Vec::new();
        let mut l3: Vec<u64> = Vec::new();
        let mut i: u64 = 0;
        while i < PAGES
            invariant
                i <= PAGES,
                perm@.len() == i,
                l3@.len() == i,
                forall|k: int| 0 <= k < i ==> #[trigger] perm@[k] == P_NONE,
                forall|k: int| 0 <= k < i ==> #[trigger] l3@[k] == pte(pb, k as u64, perm@[k]),
            decreases PAGES - i,
        {
            perm.push(P_NONE);
            l3.push(0);
            i = i + 1;
        }
        PageMap { pb, perm, l3 }
    }

    /// The descriptor for page `i` with permission `p`.
    pub fn pte_of(pb: u64, i: u64, p: u8) -> (r: u64)
        ensures
            r == pte(pb, i, p),
    {
        if p == P_R {
            pb | (i << 12u64) | PG_R
        } else if p == P_RW {
            pb | (i << 12u64) | PG_RW
        } else if p == P_RX {
            pb | (i << 12u64) | PG_RX
        } else {
            0
        }
    }

    /// Give pages `[lo, hi)` permission `p` (`P_NONE` unmaps them); every
    /// other page is unchanged. The caller copies `l3[lo..hi]` to the
    /// installed table and invalidates the TLB for those pages.
    pub fn set(&mut self, lo: u64, hi: u64, p: u8)
        requires
            old(self).wf(),
            lo <= hi <= PAGES,
            p <= P_RX,
        ensures
            final(self).wf(),
            final(self).pb == old(self).pb,
            forall|i: int| lo <= i < hi ==> #[trigger] final(self).perm@[i] == p,
            forall|i: int| 0 <= i < PAGES && !(lo <= i < hi) ==> #[trigger] final(self).perm@[i] == old(self).perm@[i],
    {
        let mut i = lo;
        while i < hi
            invariant
                lo <= i <= hi <= PAGES,
                p <= P_RX,
                self.wf(),
                self.pb == old(self).pb,
                forall|k: int| lo <= k < i ==> #[trigger] self.perm@[k] == p,
                forall|k: int| 0 <= k < PAGES && !(lo <= k < i) ==> #[trigger] self.perm@[k] == old(self).perm@[k],
            decreases hi - i,
        {
            let e = PageMap::pte_of(self.pb, i, p);
            self.perm.set(i as usize, p);
            self.l3.set(i as usize, e);
            i = i + 1;
        }
    }

    /// Permission of page `i`.
    pub fn get(&self, i: u64) -> (r: u8)
        requires
            self.wf(),
            i < PAGES,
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
            r == (APP_START <= addr && addr + len <= APP_END && pages_ok(self.perm@, addr, len, write)),
    {
        if !(addr >= APP_START && len <= APP_END - APP_START && addr <= APP_END - len) {
            return false;
        }
        if len == 0 {
            return true;
        }
        proof {
            lemma_pages_in_window(addr, len);
        }
        let first = (addr >> 12u64) - 0x48000;
        let last = ((addr + len - 1) >> 12u64) - 0x48000;
        let mut i = first;
        while i <= last
            invariant
                first <= i,
                last < PAGES,
                len > 0,
                APP_START <= addr,
                addr + len <= APP_END,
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
        (DEV_BLOCK & OA1) | (va & 0x3fff_ffffu64) == va,
        va < CORE_START,
{
    assert(DEV_BLOCK & 1 == 1 && DEV_BLOCK & 3 == 1 && DEV_BLOCK & 0x40 == 0 && DEV_BLOCK & 0x1c == 0)
        by (bit_vector);
    assert(DEV_BLOCK & 0x0020_0000_0000_0000 != 0 && DEV_BLOCK & 0x0040_0000_0000_0000 != 0)
        by (bit_vector);
    assert((DEV_BLOCK & OA1) | (va & 0x3fff_ffffu64) == va && va < 0x4000_0000u64) by (bit_vector)
        requires
            va >> 30u64 == 0,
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

/// Inside the 1 GiB at 0x4000_0000: the level-2 index of `va`, and which
/// region `va` is in, in terms of that index.
proof fn lemma_index(va: u64)
    requires
        va >> 30u64 == 1,
    ensures
        ((va >> 21u64) & 0x1ffu64) < 512,
        block_base((va >> 21u64) & 0x1ffu64) | (va & 0x1f_ffffu64) == va,
        block_base((va >> 21u64) & 0x1ffu64) & 0x1f_ffff == 0,
        block_base((va >> 21u64) & 0x1ffu64) < 0x1_0000_0000,
        in_app(va) <==> (APP_FIRST <= ((va >> 21u64) & 0x1ffu64) < APP_LAST),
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
    assert((0x4800_0000u64 <= va && va < 0x4c00_0000u64) <==> (64 <= j && j < 96)) by (bit_vector)
        requires
            j == (va >> 21u64) & 0x1ffu64,
            va >> 30u64 == 1,
    ;
    assert((0x4000_0000u64 <= va && va < 0x4800_0000u64) <==> j < 64) by (bit_vector)
        requires
            j == (va >> 21u64) & 0x1ffu64,
            va >> 30u64 == 1,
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


/// The pages a non-empty buffer inside the window touches are app pages.
proof fn lemma_pages_in_window(addr: u64, len: u64)
    requires
        APP_START <= addr,
        addr + len <= APP_END,
        len > 0,
    ensures
        (addr >> 12u64) >= 0x48000,
        ((addr + len - 1) as u64 >> 12u64) >= (addr >> 12u64),
        page_of(addr) == (addr >> 12u64) - 0x48000,
        page_of((addr + len - 1) as u64) == (((addr + len - 1) as u64) >> 12u64) - 0x48000,
        page_of((addr + len - 1) as u64) < PAGES,
{
    let e = (addr + len - 1) as u64;
    assert((addr >> 12u64) >= 0x48000 && (e >> 12u64) >= (addr >> 12u64) && (e >> 12u64) < 0x4c000)
        by (bit_vector)
        requires
            0x4800_0000u64 <= addr,
            addr <= e,
            e < 0x4c00_0000u64,
    ;
}

/// Index arithmetic for an app address: its level-2 entry is a table pointer
/// to level-3 table `m`, and the level-3 entry the walk reads is page `page_of(va)`.
proof fn lemma_app_index(l3_addr: u64, va: u64)
    requires
        l3_addr & 0xfff == 0,
        l3_addr + L3_BYTES <= 0x1_0000_0000,
        in_app(va),
    ensures
        va >> 30u64 == 1,
        APP_FIRST <= ((va >> 21u64) & 0x1ffu64) < APP_LAST,
        ({
            let j = (va >> 21u64) & 0x1ffu64;
            let t = (l3_addr + ((j - APP_FIRST) as u64) * 4096) as u64;
            &&& (t | 3) & 1 == 1
            &&& (t | 3) & 3 == 3
            &&& (t | 3) & TBL == t
            &&& l3_addr <= t < l3_addr + L3_BYTES
            &&& ((t - l3_addr) as u64) & 0xfff == 0
            &&& ((((t - l3_addr) as u64) >> 12u64) * 512 + ((va >> 12u64) & 0x1ffu64)) as int == page_of(va)
        }),
        0 <= page_of(va) < PAGES,
{
    let j = (va >> 21u64) & 0x1ffu64;
    assert(va >> 30u64 == 1 && 64 <= j && j < 96) by (bit_vector)
        requires
            j == (va >> 21u64) & 0x1ffu64,
            0x4800_0000u64 <= va && va < 0x4c00_0000u64,
    ;
    let m = (j - 64) as u64;
    let t = (l3_addr + m * 4096) as u64;
    assert(m < 32);
    assert(m * 4096 == m << 12u64) by (bit_vector)
        requires
            m < 32,
    ;
    assert((t | 3) & 1 == 1 && (t | 3) & 3 == 3 && (t | 3) & 0x0000_ffff_ffff_f000u64 == t
        && l3_addr <= t && t < l3_addr + 0x2_0000u64 && ((t - l3_addr) as u64) & 0xfff == 0
        && ((t - l3_addr) as u64) >> 12u64 == m) by (bit_vector)
        requires
            t == l3_addr + (m << 12u64),
            m < 32,
            l3_addr & 0xfff == 0,
            l3_addr + 0x2_0000u64 <= 0x1_0000_0000u64,
    ;
    assert((m << 9u64) + ((va >> 12u64) & 0x1ffu64) == (va >> 12u64) - 0x48000u64
        && (va >> 12u64) >= 0x48000u64 && (va >> 12u64) - 0x48000u64 < 16384) by (bit_vector)
        requires
            j == (va >> 21u64) & 0x1ffu64,
            m == j - 64,
            0x4800_0000u64 <= va && va < 0x4c00_0000u64,
    ;
    assert(m * 512 == m << 9u64) by (bit_vector)
        requires
            m < 32,
    ;
}

/// An app page's descriptor: where it points and which bits it has.
proof fn lemma_pte(pb: u64, va: u64, p: u8)
    requires
        region_ok(pb),
        in_app(va),
        p <= P_RX,
    ensures
        0 <= page_of(va) < PAGES,
        ({
            let f = pte(pb, page_of(va) as u64, p);
            &&& (p == P_NONE) ==> f & 1 == 0
            &&& (p != P_NONE) ==> {
                &&& f & 1 == 1
                &&& f & 3 == 3
                &&& (f & TBL) | (va & 0xfffu64) == (pb | (va & 0x3ff_ffffu64))
                &&& f & 0x40 == 0x40
                &&& f & 0x1c != 0
                &&& f & 0x0020_0000_0000_0000 != 0
                &&& (f & 0x80 == 0x80) == (p != P_RW)
                &&& (f & 0x0040_0000_0000_0000 != 0) == (p != P_RX)
            }
        }),
        pb <= (pb | (va & 0x3ff_ffffu64)) < pb + APP_SIZE,
{
    let i = ((va >> 12u64) - 0x48000u64) as u64;
    assert((va >> 12u64) >= 0x48000u64 && (va >> 12u64) - 0x48000u64 < 16384) by (bit_vector)
        requires
            0x4800_0000u64 <= va && va < 0x4c00_0000u64,
    ;
    assert(page_of(va) as u64 == i);
    let a = pb | (i << 12u64);
    assert(a & 0xfff == 0 && a < 0x1_0000_0000u64 && a | (va & 0xfffu64) == (pb | (va & 0x3ff_ffffu64))
        && pb <= (pb | (va & 0x3ff_ffffu64)) && (pb | (va & 0x3ff_ffffu64)) < pb + 0x0400_0000u64)
        by (bit_vector)
        requires
            a == pb | (i << 12u64),
            i == (va >> 12u64) - 0x48000u64,
            0x4800_0000u64 <= va && va < 0x4c00_0000u64,
            pb & 0x3ff_ffff == 0,
            pb + 0x0400_0000u64 <= 0x1_0000_0000u64,
    ;
    assert(0u64 & 1 == 0) by (bit_vector);
    assert((a | PG_R) & 1 == 1 && (a | PG_R) & 3 == 3 && (a | PG_R) & 0x0000_ffff_ffff_f000u64 == a
        && (a | PG_R) & 0x40 == 0x40 && (a | PG_R) & 0x1c != 0 && (a | PG_R) & 0x0020_0000_0000_0000 != 0
        && (a | PG_R) & 0x80 == 0x80 && (a | PG_R) & 0x0040_0000_0000_0000 != 0) by (bit_vector)
        requires
            a & 0xfff == 0,
            a < 0x1_0000_0000u64,
    ;
    assert((a | PG_RW) & 1 == 1 && (a | PG_RW) & 3 == 3 && (a | PG_RW) & 0x0000_ffff_ffff_f000u64 == a
        && (a | PG_RW) & 0x40 == 0x40 && (a | PG_RW) & 0x1c != 0 && (a | PG_RW) & 0x0020_0000_0000_0000 != 0
        && (a | PG_RW) & 0x80 == 0 && (a | PG_RW) & 0x0040_0000_0000_0000 != 0) by (bit_vector)
        requires
            a & 0xfff == 0,
            a < 0x1_0000_0000u64,
    ;
    assert((a | PG_RX) & 1 == 1 && (a | PG_RX) & 3 == 3 && (a | PG_RX) & 0x0000_ffff_ffff_f000u64 == a
        && (a | PG_RX) & 0x40 == 0x40 && (a | PG_RX) & 0x1c != 0 && (a | PG_RX) & 0x0020_0000_0000_0000 != 0
        && (a | PG_RX) & 0x80 == 0x80 && (a | PG_RX) & 0x0040_0000_0000_0000 == 0) by (bit_vector)
        requires
            a & 0xfff == 0,
            a < 0x1_0000_0000u64,
    ;
}

/// **Each app page is exactly what the page map says**: unmapped pages
/// fault; mapped pages land on that page of the process's own region with
/// the map's permissions, never writable and executable at once.
pub proof fn lemma_page(l1: Seq<u64>, l2: Seq<u64>, l2_addr: u64, l3: Seq<u64>, l3_addr: u64, pb: u64, perm: Seq<u8>, va: u64)
    requires
        tables_ok(l1, l2, l2_addr, l3, l3_addr, pb, perm),
        region_ok(pb),
        forall|i: int| 0 <= i < PAGES ==> #[trigger] perm[i] <= P_RX,
        in_app(va),
    ensures
        0 <= page_of(va) < PAGES,
        perm[page_of(va)] == P_NONE ==> walk(l1, l2, l2_addr, l3, l3_addr, va) is Fault,
        perm[page_of(va)] != P_NONE ==> (walk(l1, l2, l2_addr, l3, l3_addr, va) matches Walk::Map(a) && {
            &&& a.pa == (pb | (va & 0x3ff_ffffu64))
            &&& a.el0_read
            &&& a.el0_write == (perm[page_of(va)] == P_RW)
            &&& a.el0_exec == (perm[page_of(va)] == P_RX)
            &&& !a.el1_exec
            &&& !a.device
        }),
{
    lemma_app_index(l3_addr, va);
    lemma_table(l2_addr);
    let j = (va >> 21u64) & 0x1ffu64;
    assert(l2[j as int] == l2_entry(l3_addr, j));
    let i = page_of(va);
    assert(l3[i] == pte(pb, i as u64, perm[i]));
    lemma_pte(pb, va, perm[i]);
}

/// **The isolation theorem**: with these tables, every one of the 2^32
/// virtual addresses satisfies the policy, whatever the page map says.
pub proof fn lemma_isolated(l1: Seq<u64>, l2: Seq<u64>, l2_addr: u64, l3: Seq<u64>, l3_addr: u64, pb: u64, perm: Seq<u8>, va: u64)
    requires
        tables_ok(l1, l2, l2_addr, l3, l3_addr, pb, perm),
        region_ok(pb),
        forall|i: int| 0 <= i < PAGES ==> #[trigger] perm[i] <= P_RX,
        va < 0x1_0000_0000,
    ensures
        isolated(walk(l1, l2, l2_addr, l3, l3_addr, va), va, pb),
{
    let i = va >> 30u64;
    assert(i < 4) by (bit_vector)
        requires
            i == va >> 30u64,
            va < 0x1_0000_0000,
    ;
    if in_app(va) {
        lemma_page(l1, l2, l2_addr, l3, l3_addr, pb, perm, va);
        assert(!in_core(va));
    } else if i == 0 {
        lemma_dev(va);
    } else if i == 1 {
        lemma_table(l2_addr);
        lemma_index(va);
        let j = (va >> 21u64) & 0x1ffu64;
        let b = block_base(j);
        assert(l2[j as int] == l2_entry(l3_addr, j));
        if j < CORE_BLOCKS {
            lemma_core_block(b);
        } else {
            assert(0u64 & 1 == 0) by (bit_vector);
        }
    } else {
        assert(0u64 & 1 == 0) by (bit_vector);
        assert(va >= 0x8000_0000u64) by (bit_vector)
            requires
                i == va >> 30u64,
                i >= 2,
        ;
    }
}

/// Every address the app can reach is in the app region, and the core
/// region is closed to it.
pub proof fn lemma_app_reach(l1: Seq<u64>, l2: Seq<u64>, l2_addr: u64, l3: Seq<u64>, l3_addr: u64, pb: u64, perm: Seq<u8>)
    requires
        tables_ok(l1, l2, l2_addr, l3, l3_addr, pb, perm),
        region_ok(pb),
        forall|i: int| 0 <= i < PAGES ==> #[trigger] perm[i] <= P_RX,
    ensures
        forall|va: u64|
            va < 0x1_0000_0000 ==> #[trigger] isolated(walk(l1, l2, l2_addr, l3, l3_addr, va), va, pb),
{
    assert forall|va: u64| va < 0x1_0000_0000 implies #[trigger] isolated(walk(l1, l2, l2_addr, l3, l3_addr, va), va, pb) by {
        lemma_isolated(l1, l2, l2_addr, l3, l3_addr, pb, perm, va);
    }
}

/// **A checked buffer is one the app could touch itself**: if the page map
/// allows `[addr, addr + len)` (as `PageMap::range_ok` checks before every
/// copy), then every byte of it is mapped for the app, readable, and
/// writable when `write` was asked, in the process's own region. So a
/// syscall never makes the core do more than the app could (no confused
/// deputy).
pub proof fn lemma_range(l1: Seq<u64>, l2: Seq<u64>, l2_addr: u64, l3: Seq<u64>, l3_addr: u64, pb: u64, perm: Seq<u8>, addr: u64, len: u64, write: bool, va: u64)
    requires
        tables_ok(l1, l2, l2_addr, l3, l3_addr, pb, perm),
        region_ok(pb),
        forall|i: int| 0 <= i < PAGES ==> #[trigger] perm[i] <= P_RX,
        APP_START <= addr,
        addr + len <= APP_END,
        pages_ok(perm, addr, len, write),
        addr <= va < addr + len,
    ensures
        walk(l1, l2, l2_addr, l3, l3_addr, va) matches Walk::Map(a) && a.el0_read && (write ==> a.el0_write)
            && a.pa == (pb | (va & 0x3ff_ffffu64)),
{
    let e = (addr + len - 1) as u64;
    assert((va >> 12u64) >= (addr >> 12u64) && (va >> 12u64) <= (e >> 12u64)) by (bit_vector)
        requires
            addr <= va,
            va <= e,
    ;
    assert(allows(perm[page_of(va)], write));
    lemma_page(l1, l2, l2_addr, l3, l3_addr, pb, perm, va);
}

// ----------------------------------------------------- several processes --

/// The regions of two different processes never overlap.
pub proof fn lemma_procs_disjoint(k: nat, m: nat)
    requires
        k != m,
    ensures
        proc_pb(k) + APP_SIZE <= proc_pb(m) || proc_pb(m) + APP_SIZE <= proc_pb(k),
{
    if k < m {
        assert(m * APP_SIZE >= (k + 1) * APP_SIZE) by (nonlinear_arith)
            requires
                m >= k + 1,
        ;
    } else {
        assert(k * APP_SIZE >= (m + 1) * APP_SIZE) by (nonlinear_arith)
            requires
                k >= m + 1,
        ;
    }
}

/// Process `k`'s region is a legal region as long as `k < MAX_PROCS`.
pub proof fn lemma_proc_region_ok(k: nat)
    requires
        k < MAX_PROCS,
    ensures
        region_ok(proc_pb(k) as u64),
{
    assert(k * APP_SIZE <= (MAX_PROCS - 1) * APP_SIZE) by (nonlinear_arith)
        requires
            k <= MAX_PROCS - 1,
    ;
    let pb = proc_pb(k) as u64;
    assert(pb % 0x0400_0000 == 0) by (nonlinear_arith)
        requires
            pb == APP_PHYS0 + k * APP_SIZE,
    ;
    assert(pb & 0x3ff_ffff == pb % 0x0400_0000) by (bit_vector);
}

/// Physical base of process `k`'s region, the one `build` is given.
pub fn proc_base(k: u64) -> (r: u64)
    requires
        k < MAX_PROCS,
    ensures
        r == proc_pb(k as nat),
        region_ok(r),
{
    proof {
        lemma_proc_region_ok(k as nat);
        assert(k * APP_SIZE <= (MAX_PROCS - 1) * APP_SIZE) by (nonlinear_arith)
            requires
                k <= MAX_PROCS - 1,
        ;
    }
    APP_PHYS0 + k * APP_SIZE
}

/// **No process can reach another's memory.** With the tables of process
/// `p` (physical base `proc_pb(p)`), anything EL0 can read, write or execute
/// lies inside `p`'s own region; so it is never inside the region of another
/// process `q`, and never in the core's memory or the device window.
pub proof fn lemma_no_cross_process(
    l1: Seq<u64>,
    l2: Seq<u64>,
    l2_addr: u64,
    l3: Seq<u64>,
    l3_addr: u64,
    perm: Seq<u8>,
    p: nat,
    q: nat,
    va: u64,
)
    requires
        p < MAX_PROCS,
        q < MAX_PROCS,
        p != q,
        tables_ok(l1, l2, l2_addr, l3, l3_addr, proc_pb(p) as u64, perm),
        forall|i: int| 0 <= i < PAGES ==> #[trigger] perm[i] <= P_RX,
        va < 0x1_0000_0000,
    ensures
        walk(l1, l2, l2_addr, l3, l3_addr, va) matches Walk::Map(a) ==> ((a.el0_read || a.el0_write || a.el0_exec)
            ==> (proc_pb(p) <= a.pa < proc_pb(p) + APP_SIZE && !(proc_pb(q) <= a.pa < proc_pb(q)
            + APP_SIZE) && !(CORE_START <= a.pa < CORE_END) && !a.device)),
{
    lemma_proc_region_ok(p);
    lemma_procs_disjoint(p, q);
    lemma_isolated(l1, l2, l2_addr, l3, l3_addr, proc_pb(p) as u64, perm, va);
    if walk(l1, l2, l2_addr, l3, l3_addr, va) matches Walk::Map(a) && (a.el0_read || a.el0_write || a.el0_exec) {
        lemma_pte(proc_pb(p) as u64, va, P_R);
    }
}

} // verus!
