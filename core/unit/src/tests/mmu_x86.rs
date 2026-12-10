//! `mmu_x86.rs`: the page tables a process runs under on x86-64. The
//! layout, the page map behind a window and the plan of units are shared
//! with aarch64 and tested in `mmu.rs`; here are the tables themselves.
//!
//! Proven (`mmu_x86.rs`): for the tables `build` and the page map produce,
//! a model of the processor's walk obeys the isolation policy at the top of
//! `mmu.rs` for every one of the 2^64 addresses, and tables built for
//! processes with different units reach no common memory. Trusted: that the
//! hardware walks as the model does.
//!
//! Added here: a second reading of the hardware. The walker below is
//! written from the Intel SDM (vol. 3A, chapter 4), not from the proof's
//! model: one loop over the four levels, the rights gathered on the way
//! down, the reserved bits, the memory type through the PAT. It is run over
//! the tables the core's own functions build, from the PML4 down, for every
//! page below 4 GiB and for every gigabyte above. So a mistake in the
//! proof's model of the walk, or in how the four levels are put together,
//! would have to be made twice. Also here, and not proven: the control
//! register values the walk depends on, bit by bit; that the processor
//! never has to write to a table; and that a PC's devices and the core's
//! own memory stay reachable for the core.

use crate::mmu::{plan_units, unit_bases, PageMap, APP_END, APP_SIZE, APP_START, CORE_END, CORE_START, DEV2_PA, DEV_PA, MAX_UNITS, PA_LIMIT, P_NONE, P_R, P_RW, P_RX, TOTAL_UNITS, UNIT_L3_BYTES, UNIT_PAGES};
use crate::mmu_x86::*;
use crate::support::{cases, Rng};

// ----------------------------------------- the processor, from the SDM --

/// What the tables grant at one address.
#[derive(Clone, Copy, Debug)]
struct Leaf {
    pa: u64,
    user_r: bool,
    user_w: bool,
    user_x: bool,
    core_w: bool,
    core_x: bool,
    device: bool,
}

/// One process's paging structures as they lie in memory: the PML4 that
/// CR3 points at, the page-directory-pointer table at `pdpt_addr`, the page
/// directory at `pd_addr`, and the page tables, 4 KiB each, from `pt_addr`.
struct Tables {
    pml4: Vec<u64>,
    pdpt_addr: u64,
    pdpt: Vec<u64>,
    pd_addr: u64,
    pd: Vec<u64>,
    pt_addr: u64,
    pm: PageMap,
}

/// The physical address bits the walker's processor has: 40, as many as
/// the units of the machine need (`PA_LIMIT`). An address bit above them
/// set in an entry is a reserved bit.
const MAXPHYADDR: u32 = 40;
/// The PAT as the processor has it after reset (SDM vol. 3A, 13.12.4): the
/// core does not write it.
const PAT_RESET: u64 = 0x0007_0406_0007_0406;

impl Tables {
    fn new(pdpt_addr: u64, pd_addr: u64, pt_addr: u64, pbs: Vec<u64>) -> Tables {
        let (pml4, pdpt, pd) = build(pdpt_addr, pd_addr, pt_addr, pbs.len() as u64);
        assert_eq!((pml4.len(), pdpt.len(), pd.len()), (512, 512, 512), "every paging structure has 512 entries");
        Tables { pml4, pdpt_addr, pdpt, pd_addr, pd, pt_addr, pm: PageMap::new(pbs) }
    }

    /// The table at physical address `pa`. The walk may be sent only to a
    /// table the core built: anything else is memory whose contents nobody
    /// checked, read as entries.
    fn table(&self, pa: u64) -> Vec<u64> {
        if pa == self.pdpt_addr {
            return self.pdpt.clone();
        }
        if pa == self.pd_addr {
            return self.pd.clone();
        }
        let m = pa.wrapping_sub(self.pt_addr) / 4096;
        assert!(pa >= self.pt_addr && pa % 4096 == 0 && m < self.pm.n_pages() / 512, "an entry points at {pa:#x}, which is no table of this process");
        // The page table the core installs from the page map (`pte_at`).
        (m * 512..(m + 1) * 512).map(|i| pte_at(&self.pm, i)).collect()
    }

    /// Translate `va` as the processor does (SDM vol. 3A, 4.5: 4-level
    /// paging; 4.6 for the rights, with CR0.WP, CR4.SMEP and EFER.NXE set
    /// and CR4.SMAP, PKE and CET clear; 4.7 for the reserved bits). `None`
    /// is a fault.
    fn walk(&self, va: u64) -> Option<Leaf> {
        // Bits 63:47 all alike, or no translation is tried at all.
        if (va as i64) << 16 >> 16 != va as i64 {
            return None;
        }
        // What every entry so far allows.
        let (mut user, mut write, mut exec) = (true, true, true);
        let mut table: Vec<u64> = self.pml4.clone();
        for level in (1..=4u32).rev() {
            let shift = 12 + 9 * (level - 1);
            let e = table[(va >> shift) as usize & 511];
            if e & 1 == 0 {
                return None; // not present
            }
            let page = level == 1 || e >> 7 & 1 == 1;
            // Reserved bits: a fault, were one set. The tables never have
            // one, so it is refused here as a mistake of the builder's.
            assert!(e >> MAXPHYADDR & ((1 << (52 - MAXPHYADDR)) - 1) == 0, "level {level}: entry {e:#x} has an address bit the processor does not have");
            assert!(e >> 52 & 0x7ff == 0, "level {level}: entry {e:#x} uses bits 62:52 (ignored, or a protection key)");
            assert!(!(page && level == 4), "a PML4 entry with PS set");
            if page && level > 1 {
                assert!(e >> 13 & ((1 << (shift - 13)) - 1) == 0, "level {level}: entry {e:#x} maps a page and has address bits below its size");
            }
            // The processor sets the accessed flag in every entry it uses,
            // and the dirty flag when it writes through one: the core sets
            // them itself, so that no processor ever writes to a table.
            assert!(e >> 5 & 1 == 1, "level {level}: entry {e:#x} is not marked accessed, so the processor would write to the table");
            user &= e >> 2 & 1 == 1;
            write &= e >> 1 & 1 == 1;
            exec &= e >> 63 == 0;
            if !page {
                table = self.table(e & ((1 << MAXPHYADDR) - 1) & !0xfff);
                continue;
            }
            assert!(e >> 6 & 1 == 1 || e >> 1 & 1 == 0, "level {level}: entry {e:#x} is writable and not marked dirty, so the processor would write to the table");
            let inside = (1u64 << shift) - 1;
            // The memory type: PAT, PCD and PWT pick a byte of the PAT.
            let pat = if level == 1 { e >> 7 & 1 } else { e >> 12 & 1 };
            let memory_type = PAT_RESET >> (8 * (pat << 2 | (e >> 4 & 1) << 1 | e >> 3 & 1)) & 0xff;
            return Some(Leaf {
                pa: e & ((1 << MAXPHYADDR) - 1) & !inside | va & inside,
                user_r: user,
                user_w: user && write,
                user_x: user && exec,
                // CR0.WP: ring 0 cannot write a read-only page either.
                core_w: write,
                // CR4.SMEP: ring 0 cannot fetch from a user page.
                core_x: exec && !user,
                // 0 is uncacheable and 7 is uncacheable too (UC-).
                device: memory_type == 0 || memory_type == 7,
            });
        }
        unreachable!("level 1 is a page or a fault")
    }

    /// Could the program do this access itself, to every byte of it?
    fn program_could(&self, addr: u64, len: u64, write: bool) -> bool {
        let (first, last) = (addr as u128 >> 12, (addr as u128 + len as u128 - 1) >> 12);
        (first..=last).all(|page| page < 1 << 52 && self.walk((page as u64) << 12).is_some_and(|a| if write { a.user_w } else { a.user_r }))
    }
}

/// Tables for a process with units `pbs`, anywhere page-aligned in the
/// core's memory, or as high as tables can lie.
fn tables(r: &mut Rng, pbs: Vec<u64>) -> Tables {
    let size = pbs.len() as u64 * UNIT_L3_BYTES;
    let pt_addr = if r.chance(1, 4) { (1 << 32) - size } else { CORE_START + (64 + r.below(4096)) * 4096 };
    let pd_addr = pt_addr - (1 + r.below(16)) * 4096;
    Tables::new(pd_addr - (1 + r.below(16)) * 4096, pd_addr, pt_addr, pbs)
}

/// Random `set` calls over the window, the same made to a plain list of
/// permissions.
fn scribble(r: &mut Rng, pm: &mut PageMap, model: &mut [u8], sets: u64) {
    let n = pm.n_pages();
    let edges = [0, 1, UNIT_PAGES - 1, UNIT_PAGES, UNIT_PAGES + 1, n - 1, n];
    for _ in 0..sets {
        let mut ends = [0, 0].map(|_| if r.chance(1, 3) { r.pick(&edges).min(n) } else { r.below(n + 1) });
        ends.sort();
        let p = r.pick(&[P_NONE, P_R, P_RW, P_RX]);
        pm.set(ends[0], ends[1], p);
        model[ends[0] as usize..ends[1] as usize].fill(p);
    }
}

/// Some units of the machine for one process: a run of them, or any that
/// are legal, in any order.
fn some_units(r: &mut Rng, n: u64) -> Vec<u64> {
    if r.chance(1, 2) {
        return unit_bases(r.below(TOTAL_UNITS - n + 1), n);
    }
    let mut all: Vec<u64> = (0..TOTAL_UNITS).map(|u| unit_bases(u, 1)[0]).collect();
    (0..n).map(|_| all.swap_remove(r.below(all.len() as u64) as usize)).collect()
}

// ---------------------------------------------------------------- policy --

/// The policy at the top of `mmu.rs`, for every page below 4 GiB, and that
/// nothing at all is mapped above: one address in every gigabyte of the
/// 48-bit address space, both halves, and addresses that are not canonical.
fn check_every_address(t: &Tables, model: &[u8]) {
    let pbs = &t.pm.pbs;
    let end = APP_START + pbs.len() as u64 * APP_SIZE;
    assert_eq!((t.pm.window_end(), t.pm.n_pages()), (end, model.len() as u64));
    for va in (0..1u64 << 32).step_by(4096) {
        let got = t.walk(va);
        if (APP_START..end).contains(&va) {
            // The window: each page is exactly what the page map says.
            let i = (va - APP_START) / 4096;
            let want = model[i as usize];
            assert_eq!(t.pm.get(i), want, "page {i} of the window");
            let Some(a) = got else {
                assert_eq!(want, P_NONE, "{va:#x} faults, but its page has permission {want}");
                continue;
            };
            assert_ne!(want, P_NONE, "{va:#x} is mapped, but its page is not");
            let own = pbs[(i / UNIT_PAGES) as usize] + i % UNIT_PAGES * 4096;
            assert_eq!(a.pa, own, "{va:#x} is not that page of the process's own unit");
            assert_eq!((a.user_r, a.user_w, a.user_x), (true, want == P_RW, want == P_RX), "{va:#x}, permission {want}: what the program may do");
            assert_eq!(a.core_w, want == P_RW, "{va:#x}, permission {want}: the core writes a page only if the program may");
            assert!(!a.core_x, "{va:#x}: the core could be made to run a program's page");
            assert!(!a.device);
            if i % 251 == 0 {
                assert_eq!(t.walk(va + 0x123).map(|a| a.pa), Some(own + 0x123), "inside the page");
            }
            continue;
        }
        if (CORE_START..CORE_END).contains(&va) {
            assert!(got.is_some_and(|a| a.core_w && !a.device), "{va:#x}: the core's own memory is not mapped for it");
        }
        // Outside the window: nothing for the program; for the core, the
        // memory that is there or a fault.
        if let Some(a) = got {
            assert!(!(a.user_r || a.user_w || a.user_x), "{va:#x} is outside the window and open to the program");
            let at = if va < 0x4000_0000 {
                va + DEV_PA
            } else if va >= 0xc000_0000 {
                va - 0xc000_0000 + DEV2_PA
            } else {
                va
            };
            assert_eq!(a.pa, at, "{va:#x} is outside the window and maps somewhere else");
            assert_eq!(a.device, va < 0x4000_0000 || va >= 0xc000_0000, "{va:#x}: the first gigabyte and gigabyte 3 are not cached, the core's memory is");
            assert!(!(a.device && a.core_x), "{va:#x}: a device's registers can be run as code");
        } else {
            assert!((CORE_END..0xc000_0000).contains(&va), "{va:#x} is not mapped");
        }
    }
    // From 4 GiB up: nothing, whatever the PML4 and PDPT indices. (In the
    // lower half a gigabyte from 2^17 on is not canonical; in the upper
    // half every one is.)
    for gigabyte in 4..1u64 << 18 {
        for half in [0, 0xffff_8000_0000_0000] {
            let va = half | gigabyte << 30 | (gigabyte * 0x9e37_79b9 & 0x3fff_f000);
            assert!(t.walk(va).is_none(), "{va:#x} is above 4 GiB and mapped");
        }
    }
    // Not canonical: refused before any table is read, also where the low
    // 48 bits are an address that is mapped.
    for va in [1 << 47, 0xffff_7fff_ffff_f000, 1 << 63, 1 << 48 | CORE_START, 0x00ff_0000_0000_0000 | APP_START, 0xfffe_0000_0000_0000 | CORE_START] {
        assert!(t.walk(va).is_none(), "{va:#x} is not canonical and translates");
    }
    assert!(t.walk(0xffff_ffff_ffff_f000).is_none() && t.walk(0xffff_8000_0000_0000 | CORE_START).is_none(), "the upper half is empty");
}

/// **Isolation.** Windows of every size, units anywhere in the machine,
/// tables anywhere, any page map: the program reaches its own units through
/// its window, with the access the page map says and never write and
/// execute together; it reaches nothing else; the core cannot be made to
/// run a program's page; no entry points at memory the core did not build
/// as a table.
#[test]
fn every_address_obeys_the_policy_under_the_tables_the_core_builds() {
    let mut seen = [0u32; 4];
    cases(8, |r: &mut Rng| {
        let n = match r.below(4) {
            0 => 1,
            1 => MAX_UNITS,
            _ => 1 + r.below(MAX_UNITS),
        };
        let pbs = some_units(r, n);
        let mut t = tables(r, pbs);
        let mut model = vec![P_NONE; (n * UNIT_PAGES) as usize];
        check_every_address(&t, &model);
        scribble(r, &mut t.pm, &mut model, 12);
        check_every_address(&t, &model);
        model.iter().for_each(|&p| seen[p as usize] += 1);
    });
    assert!(seen.iter().all(|&n| n > 1000), "pages checked, by permission: {seen:?}");
}

/// A permission that does not exist maps nothing, and the entries the page
/// map hands the core are the ones `pte_of` makes.
#[test]
fn only_the_three_permissions_map_a_page() {
    let pbs = unit_bases(3, 2);
    for p in 0..=u8::MAX {
        let d = pte_of(&pbs, UNIT_PAGES + 5, p);
        assert_eq!(d & 1 == 1, [P_R, P_RW, P_RX].contains(&p), "permission {p}");
    }
    let mut pm = PageMap::new(pbs.clone());
    pm.set(3, 9, P_RX);
    pm.set(UNIT_PAGES - 1, UNIT_PAGES + 2, P_RW);
    let all = pt_entries(&pm);
    assert_eq!(all.len() as u64, pm.n_pages());
    for i in [0, 3, 8, 9, UNIT_PAGES - 1, UNIT_PAGES, UNIT_PAGES + 1, UNIT_PAGES + 2, 2 * UNIT_PAGES - 1] {
        assert_eq!(all[i as usize], pte_of(&pbs, i, pm.get(i)), "page {i}");
        assert_eq!(all[i as usize], pte_at(&pm, i), "page {i}");
    }
}

// Where a PC (QEMU's `q35` machine) has what the core touches outside its
// own memory: the page the other cores start in and the firmware's tables
// in low memory, the PCI memory window the core places BARs in and its
// ECAM (`hw.rs`), the I/O APIC and the local APIC. Address, length.
const DEVICES: [(u64, u64); 6] = [(0x8000, 0x1000), (0xe_0000, 0x2_0000), (0xc000_0000, 0x2000_0000), (0xe000_0000, 0x1000_0000), (0xfec0_0000, 0x1000), (0xfee0_0000, 0x1000)];

#[test]
fn the_devices_are_mapped_for_the_core_alone_and_never_as_code() {
    cases(4, |r: &mut Rng| {
        let n = 1 + r.below(MAX_UNITS);
        let pbs = some_units(r, n);
        let t = tables(r, pbs);
        for (base, len) in DEVICES {
            for off in [0, 4, len - 4] {
                let va = base + off;
                let a = t.walk(va).unwrap_or_else(|| panic!("the device at {va:#x} is not mapped"));
                assert!(a.pa == va && a.device && a.core_w, "{va:#x}: {a:?}");
                assert!(!(a.user_r || a.user_w || a.user_x || a.core_x), "{va:#x}: {a:?}");
            }
        }
    });
}

// ------------------------------------------------------------ range_ok --

/// **No confused deputy.** `range_ok` is what the core asks before it reads
/// or writes a buffer for a program. It says yes exactly when the program
/// could do that to every byte itself, under its own x86 tables.
#[test]
fn a_buffer_the_core_accepts_is_one_the_program_could_touch_itself() {
    let mut yes = 0;
    cases(24, |r: &mut Rng| {
        let n = 1 + r.below(3);
        let pbs = some_units(r, n);
        let mut t = tables(r, pbs);
        let mut model = vec![P_RW; (n * UNIT_PAGES) as usize];
        t.pm.set(0, n * UNIT_PAGES, P_RW);
        scribble(r, &mut t.pm, &mut model, 6);
        let end = t.pm.window_end();
        let edges = [0, APP_START, APP_START + APP_SIZE, end, APP_END, 1 << 32, 1 << 47, u64::MAX];
        for _ in 0..250 {
            let inside_page = r.below(4096);
            let addr = match r.below(4) {
                0 => r.near(&edges),
                1 => end - r.below(3 * 4096),
                _ => APP_START + r.below(n * UNIT_PAGES) * 4096 + r.pick(&[0, 0, 1, 4095, inside_page]),
            };
            let len = match r.below(8) {
                0 => r.near(&[0, 4096, end - APP_START, u64::MAX]),
                1 => end.wrapping_sub(addr).wrapping_add(r.below(3)).wrapping_sub(1),
                2 => r.below(64 * 4096),
                _ => 1 + r.below(3 * 4096),
            };
            let write = r.chance(1, 2);
            let got = t.pm.range_ok(addr, len, write);
            if len == 0 {
                if addr >= APP_START && addr < end {
                    assert!(got, "an empty buffer at {addr:#x}");
                }
                continue;
            }
            // A buffer the core accepts is short (inside the window), so
            // the walk over a refused one is cut at the window's size.
            let want = len <= APP_END - APP_START && t.program_could(addr, len, write);
            assert_eq!(got, want, "range_ok({addr:#x}, {len:#x}, write: {write})");
            yes += got as u32;
        }
    });
    assert!(yes > 500, "only {yes} buffers were accepted");
}

// ----------------------------------------------------- several processes --

/// **No process can reach another's memory.** Units planned for several
/// processes, each with its own tables and every page of its window in
/// use: every page of physical memory is reachable by at most one program,
/// at one address, and none of them is the core's memory or a device.
#[test]
fn no_two_processes_can_reach_the_same_memory() {
    cases(3, |r: &mut Rng| {
        let sizes: Vec<u64> = (0..2 + r.below(4)).map(|_| 1 + r.below(4)).collect();
        let firsts = plan_units(&sizes, &vec![(0, TOTAL_UNITS)]).expect("these fit in the machine");
        let mut owner = vec![usize::MAX; 1 << 20];
        for (k, (&first, &n)) in firsts.iter().zip(&sizes).enumerate() {
            let mut t = tables(r, unit_bases(first, n));
            let pages = t.pm.n_pages();
            t.pm.set(0, pages / 3, P_R);
            t.pm.set(pages / 3, pages / 3 * 2, P_RW);
            t.pm.set(pages / 3 * 2, pages, P_RX);
            let mut reached = 0;
            for va in (0..1u64 << 32).step_by(4096) {
                let Some(a) = t.walk(va).filter(|a| a.user_r || a.user_w || a.user_x) else { continue };
                assert!(a.pa >= CORE_END, "process {k} reaches the core's memory or a device at {:#x}", a.pa);
                let o = &mut owner[(a.pa >> 12) as usize];
                assert!(*o == usize::MAX, "physical page {:#x} is reached by process {k} at {va:#x} and already by process {}", a.pa, *o);
                *o = k;
                reached += 1;
            }
            assert_eq!(reached, pages, "process {k} reaches all of its own memory");
        }
    });
}

// ------------------------------------------------------------- registers --

/// The walk above, and the proof's, hold for one configuration of the
/// processor. These are the values the core loads, read bit by bit (SDM
/// vol. 3A, 2.5: CR0 and CR4; vol. 4: IA32_EFER).
#[test]
fn the_control_registers_say_what_the_tables_assume() {
    let bit = |v: u64, n: u32| v >> n & 1 == 1;
    assert!(bit(CR0_SET, 0) && bit(CR0_SET, 31), "PE and PG: protected mode with paging");
    assert!(bit(CR0_SET, 16), "WP: the core cannot write a read-only page");
    assert!(bit(CR4_SET, 5) && bit(EFER_SET, 8), "PAE and LME: 4-level paging, 64-bit entries");
    assert!(bit(CR4_SET, 20), "SMEP: the core cannot execute a program's page");
    assert!(bit(EFER_SET, 11), "NXE: bit 63 of an entry is never-execute, not a reserved bit");
    assert!(bit(CR4_CLR, 12), "LA57 off: four levels, not five");
    assert!(bit(CR4_CLR, 7) && bit(CR4_CLR, 17), "PGE and PCIDE off: loading CR3 drops every translation the core holds");
    assert!(bit(CR4_CLR, 21), "SMAP off: the core reaches a program's memory through the program's window");
    assert!(bit(CR4_CLR, 22) && bit(CR4_CLR, 23) && bit(CR4_CLR, 24), "PKE, CET and PKS off: entry bits mean what the walk says");
    assert_eq!(CR4_SET & CR4_CLR, 0, "no bit is both turned on and turned off");
    assert_eq!((CR0_SET.count_ones(), CR4_SET.count_ones(), CR4_CLR.count_ones(), EFER_SET.count_ones()), (3, 2, 7, 2), "and no other bit is named");
    // The entries the core writes pick the two memory types the walk knows.
    for e in [TABLE, CORE_FLAGS, PG_R, PG_RW, PG_RX] {
        assert_eq!(e & 0x18, 0, "entry {e:#x}: cached memory (PAT entry 0, write-back)");
    }
    assert_eq!(DEV_ATTRS & 0x18, 0x18, "a device gigabyte: PAT entry 3, uncacheable");
    assert!(DEV_PA < PA_LIMIT && DEV_PA % (1 << 30) == 0 && DEV2_PA < PA_LIMIT && DEV2_PA % (1 << 30) == 0, "the device gigabytes are 1 GiB pages");
}
