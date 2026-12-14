//! `mmu.rs`: the page tables a process runs under, and the page map behind
//! its window.
//!
//! Proven (ASSURANCE.md): for the tables `build` and `PageMap` produce, a
//! model of the MMU's walk obeys the isolation policy at the top of
//! `mmu.rs` for every one of the 2^32 addresses, and tables built for
//! processes with different units reach no common memory. Trusted: that the
//! hardware walks as the model does. Fuzzed (`fuzz/page_map`): the window's
//! level-3 descriptors and `range_ok`, against a model.
//!
//! Added here: a second reading of the hardware. The walker below is
//! written from the Arm ARM, not from the proof's model, and is run over
//! the tables the core's own functions build, from the level-1 table down,
//! for every page of the 4 GiB address space. So a mistake in the proof's
//! model of the walk, or in how the three levels are put together, would
//! have to be made twice. Also here, and neither proven nor fuzzed: that a
//! set of sizes that fits the machine is given its units (the proof says
//! only that units given out are disjoint); the system register values the
//! walk depends on, field by field; and that the devices and the core's own
//! memory stay reachable for the core.

use crate::mmu::*;
use crate::support::{cases, Rng};

// ------------------------------------------- the MMU, from the Arm ARM --

/// What the tables grant at one address.
#[derive(Clone, Copy, Debug)]
struct Leaf {
    pa: u64,
    el0_r: bool,
    el0_w: bool,
    el0_x: bool,
    el1_w: bool,
    el1_x: bool,
    device: bool,
}

/// One process's translation tables as they lie in memory: the level-1
/// table TTBR0 points at, the level-2 table at `l2_addr`, and the level-3
/// tables, 4 KiB each, from `l3_addr`.
struct Tables {
    l1: Vec<u64>,
    l2_addr: u64,
    l2: Vec<u64>,
    l3_addr: u64,
    pm: PageMap,
}

/// Bits 47:12 of a descriptor: where the next table, or the page, is.
const ADDRESS: u64 = 0x0000_ffff_ffff_f000;

impl Tables {
    fn new(l2_addr: u64, l3_addr: u64, pbs: Vec<u64>) -> Tables {
        let (l1, l2) = build(l2_addr, l3_addr, pbs.len() as u64);
        assert_eq!((l1.len(), l2.len()), (4, 512), "a level-1 table for 4 GiB and one level-2 table");
        Tables { l1, l2_addr, l2, l3_addr, pm: PageMap::new(pbs) }
    }

    /// The table at physical address `pa`. The walk may be sent only to a
    /// table the core built: anything else is memory whose contents nobody
    /// checked, read as descriptors.
    fn table(&self, pa: u64) -> Vec<u64> {
        if pa == self.l2_addr {
            return self.l2.clone();
        }
        let m = pa.wrapping_sub(self.l3_addr) / 4096;
        assert!(pa >= self.l3_addr && pa % 4096 == 0 && m < self.pm.n_pages() / 512, "a descriptor points at {pa:#x}, which is no table of this process");
        // The level-3 table the core installs from the page map (`pte_at`).
        (m * 512..(m + 1) * 512).map(|i| self.pm.pte_at(i)).collect()
    }

    /// Translate `va` as the MMU does (Arm ARM D8.2.4 and D8.3: stage 1,
    /// 4 KiB granule, a 32-bit input address, so the walk starts at level 1
    /// with VA[31:30]; D8.4.1 for the permissions, EL1&0 regime). `None` is
    /// a fault.
    fn walk(&self, va: u64) -> Option<Leaf> {
        assert!(va < 1 << 32, "with T0SZ = 32 and no TTBR1 walks, nothing above 4 GiB translates");
        // What the table descriptors on the way take from everything below
        // them (APTable, UXNTable, PXNTable).
        let (mut no_el0, mut no_write, mut uxn, mut pxn) = (false, false, false, false);
        let mut table: Vec<u64> = self.l1.clone();
        for level in 1..=3u32 {
            let shift = 12 + 9 * (3 - level);
            let d = table[(va >> shift) as usize & if level == 1 { 3 } else { 511 }];
            if d & 1 == 0 {
                return None; // not valid: translation fault
            }
            if level < 3 && d & 2 != 0 {
                no_el0 |= d >> 61 & 1 == 1;
                no_write |= d >> 62 & 1 == 1;
                uxn |= d >> 60 & 1 == 1;
                pxn |= d >> 59 & 1 == 1;
                table = self.table(d & ADDRESS);
                continue;
            }
            if level == 3 && d & 2 == 0 {
                return None; // 0b01 is reserved at level 3: translation fault
            }
            // A block (1 GiB or 2 MiB) or a page.
            if d >> 10 & 1 == 0 {
                return None; // access flag clear, and no hardware to set it: fault
            }
            let inside = (1u64 << shift) - 1;
            let (el0, read_only) = (d >> 6 & 1 == 1 && !no_el0, d >> 7 & 1 == 1 || no_write);
            return Some(Leaf {
                pa: d & ADDRESS & !inside | va & inside,
                el0_r: el0,
                el0_w: el0 && !read_only,
                // An EL0 fetch needs UXN clear and nothing else (AP[1] is for data).
                el0_x: d >> 54 & 1 == 0 && !uxn,
                el1_w: !read_only,
                el1_x: d >> 53 & 1 == 0 && !pxn,
                // AttrIndx picks a byte of MAIR_EL1; 0b0000dd00 is device memory.
                device: MAIR_EL1 >> (8 * (d >> 2 & 7)) & 0xf0 == 0,
            });
        }
        unreachable!("level 3 is a page or a fault")
    }

    /// Could the program do this access itself, to every byte of it?
    fn program_could(&self, addr: u64, len: u64, write: bool) -> bool {
        let (first, last) = (addr as u128 >> 12, (addr as u128 + len as u128 - 1) >> 12);
        (first..=last).all(|page| page < 1 << 20 && self.walk((page as u64) << 12).is_some_and(|a| if write { a.el0_w } else { a.el0_r }))
    }
}

/// Tables for a process with units `pbs`, anywhere page-aligned in the
/// core's memory, or as high as tables can lie.
fn tables(r: &mut Rng, pbs: Vec<u64>) -> Tables {
    let size = pbs.len() as u64 * UNIT_L3_BYTES;
    let l3_addr = if r.chance(1, 4) { (1 << 32) - size } else { CORE_START + (16 + r.below(4096)) * 4096 };
    Tables::new(l3_addr - (1 + r.below(16)) * 4096, l3_addr, pbs)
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

/// The policy at the top of `mmu.rs`, for every page of the address space.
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
            assert_eq!((a.el0_r, a.el0_w, a.el0_x), (true, want == P_RW, want == P_RX), "{va:#x}, permission {want}: what the program may do");
            assert!(!a.el1_x, "{va:#x}: the core could be made to run a program's page");
            assert!(!a.device);
            if i % 251 == 0 {
                assert_eq!(t.walk(va + 0x123).map(|a| a.pa), Some(own + 0x123), "inside the page");
            }
            continue;
        }
        if (CORE_START..CORE_END).contains(&va) {
            assert!(got.is_some_and(|a| a.el1_w && !a.device), "{va:#x}: the core's own memory is not mapped for it");
        }
        // Outside the window: nothing for the program; for the core, the
        // memory that is there or a fault.
        if let Some(a) = got {
            assert!(!(a.el0_r || a.el0_w || a.el0_x), "{va:#x} is outside the window and open to the program");
            let at = if va < 0x4000_0000 {
                va + DEV_PA
            } else if va >= 0xc000_0000 {
                va - 0xc000_0000 + DEV2_PA
            } else {
                va
            };
            assert_eq!(a.pa, at, "{va:#x} is outside the window and maps somewhere else");
            assert!(va < 0x4000_0000 || va >= 0xc000_0000 || !a.device, "{va:#x}: devices only in the first gigabyte and the last");
            assert!(va >= CORE_START || a.device, "{va:#x}: below the core's memory are devices");
            assert!(va < 0xc000_0000 || a.device, "{va:#x}: the last gigabyte is devices (the top of Graviton's PCI window)");
            assert!(va < 0xc000_0000 || a.pa == va, "{va:#x}: the last gigabyte is itself");
            assert!(!(a.device && a.el1_x), "{va:#x}: a device's registers can be run as code");
        }
    }
}

/// **Isolation.** Windows of every size, units anywhere in the machine,
/// tables anywhere, any page map: the program reaches its own units through
/// its window, with the access the page map says and never write and
/// execute together; it reaches nothing else; the core cannot be made to
/// run a program's page; no descriptor points at memory the core did not
/// build as a table.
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

/// A permission that does not exist maps nothing.
#[test]
fn only_the_three_permissions_map_a_page() {
    let pbs = unit_bases(3, 2);
    for p in 0..=u8::MAX {
        let d = PageMap::pte_of(&pbs, UNIT_PAGES + 5, p);
        assert_eq!(d & 1 == 1, [P_R, P_RW, P_RX].contains(&p), "permission {p}");
    }
}

// Where QEMU's `virt` machine puts the devices the core drives
// (hw/arm/virt.c): the interrupt controller, the UART, 32 virtio slots.
// Virtual address, physical address, length.
const DEVICES: [(u64, u64, u64); 3] = [(0x0800_0000, 0x0800_0000, 0x2_0000), (0x0900_0000, 0x0900_0000, 0x1000), (0x0a00_0000, 0x0a00_0000, 32 * 0x200)];

#[test]
fn the_devices_are_mapped_for_the_core_alone_and_never_as_code() {
    cases(4, |r: &mut Rng| {
        let n = 1 + r.below(MAX_UNITS);
        let pbs = some_units(r, n);
        let t = tables(r, pbs);
        for (base, pa, len) in DEVICES {
            for off in [0, 4, len - 4] {
                let va = base + off;
                let a = t.walk(va).unwrap_or_else(|| panic!("the device at {va:#x} is not mapped"));
                assert!(a.pa == pa + off && a.device && a.el1_w, "{va:#x}: {a:?}");
                assert!(!(a.el0_r || a.el0_w || a.el0_x || a.el1_x), "{va:#x}: {a:?}");
            }
        }
    });
}

// ------------------------------------------------------------ range_ok --

/// **No confused deputy.** `range_ok` is what the core asks before it reads
/// or writes a buffer for a program. It says yes exactly when the program
/// could do that to every byte itself, under its own tables: so a system
/// call never reaches more than the program could, and is never refused
/// memory the program has.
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
        let edges = [0, APP_START, APP_START + APP_SIZE, end, APP_END, 1 << 32, u64::MAX];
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
                // No byte is touched. Inside the window that is always fine;
                // elsewhere it is not pinned down.
                if addr >= APP_START && addr < end {
                    assert!(got, "an empty buffer at {addr:#x}");
                }
                continue;
            }
            assert_eq!(got, t.program_could(addr, len, write), "range_ok({addr:#x}, {len:#x}, write: {write})");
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
                let Some(a) = t.walk(va).filter(|a| a.el0_r || a.el0_w || a.el0_x) else { continue };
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

/// The machine's units are handed out once, and a set of processes that
/// fits is never turned away: with the machine's RAM in one run of units,
/// `plan_units` refuses only a process of no units, one of more than
/// `MAX_UNITS`, or more units than the run has.
#[test]
fn the_machines_units_are_handed_out_once_and_while_they_last() {
    let mut planned = 0;
    cases(4000, |r: &mut Rng| {
        let limit = if r.chance(1, 3) { TOTAL_UNITS } else { r.below(TOTAL_UNITS + 1) };
        let start = if r.chance(1, 2) { 0 } else { r.below(limit + 1) };
        let most = r.pick(&[2, 4, MAX_UNITS]);
        let sizes: Vec<u64> = (0..r.below(MAX_PROCS + 3)).map(|_| if r.chance(1, 16) { r.near(&[0, MAX_UNITS, u64::MAX]) } else { 1 + r.below(most) }).collect();
        let legal = sizes.iter().all(|n| (1..=MAX_UNITS).contains(n));
        let fits = legal && sizes.iter().map(|&n| n as u128).sum::<u128>() <= (limit - start) as u128;
        let Some(firsts) = plan_units(&sizes, &vec![(start, limit)]) else {
            assert!(!fits, "{sizes:?} fit in units {start}..{limit} and were refused");
            return;
        };
        assert!(fits, "{sizes:?} were given units, of {start}..{limit}");
        assert_eq!(firsts.len(), sizes.len());
        let mut taken = vec![false; limit as usize];
        for (&first, &n) in firsts.iter().zip(&sizes) {
            for u in first..first + n {
                assert!(start <= u && u < limit, "{sizes:?} in units {start}..{limit}: unit {u} is not one of them");
                assert!(!std::mem::replace(&mut taken[u as usize], true), "{sizes:?}: unit {u} was given to two processes");
            }
        }
        planned += 1;
    });
    assert!(planned > 1000, "only {planned} plans were made");
}

/// RAM in several runs (a Graviton instance's below and above its PCI
/// window; memory firmware keeps in between): every process lies inside
/// one run, none shares a unit, and a process that fits in a run from
/// where the one before it ended is not turned away.
#[test]
fn units_come_from_the_runs_of_ram_only() {
    let mut planned = 0;
    cases(4000, |r: &mut Rng| {
        let mut cuts: Vec<u64> = (0..2 * (1 + r.below(4))).map(|_| r.below(256)).collect();
        cuts.sort();
        let runs: Vec<(u64, u64)> = cuts.chunks(2).map(|c| (c[0], c[1])).collect();
        let sizes: Vec<u64> = (0..r.below(MAX_PROCS + 1)).map(|_| 1 + r.below(MAX_UNITS)).collect();
        // The reference: first fit, from where the last process ended.
        let mut next = 0;
        let mut want = Some(Vec::new());
        for &n in &sizes {
            match runs.iter().map(|&(lo, hi)| (lo.max(next), hi)).find(|&(lo, hi)| lo + n <= hi) {
                Some((lo, _)) => {
                    want.as_mut().unwrap().push(lo);
                    next = lo + n;
                }
                None => {
                    want = None;
                    break;
                }
            }
        }
        let got = plan_units(&sizes, &runs);
        assert_eq!(got, want, "{sizes:?} in {runs:?}");
        let Some(firsts) = got else { return };
        let mut taken = vec![false; 256];
        for (&first, &n) in firsts.iter().zip(&sizes) {
            assert!(runs.iter().any(|&(lo, hi)| lo <= first && first + n <= hi), "{sizes:?}: units {first}..{} are in no run of {runs:?}", first + n);
            for u in first..first + n {
                assert!(!std::mem::replace(&mut taken[u as usize], true), "{sizes:?}: unit {u} was given to two processes");
            }
        }
        planned += 1;
    });
    assert!(planned > 500, "only {planned} plans were made");
}

/// Every unit of the machine is its own 64 MiB of memory above the core's,
/// below the 2^40 physical addresses the tables can output (`PA_LIMIT`),
/// above 4 GiB too; a process's units are those.
#[test]
fn every_unit_of_the_machine_is_its_own_memory_above_the_core() {
    let base = |u: u64| unit_bases(u, 1)[0];
    for u in 0..TOTAL_UNITS {
        let pb = base(u);
        assert!(pb % APP_SIZE == 0 && pb >= CORE_END && pb + APP_SIZE <= PA_LIMIT, "unit {u} at {pb:#x}");
        assert!(u == 0 || base(u - 1) + APP_SIZE == pb, "unit {u} follows the one before it, so it is no other unit");
    }
    assert_eq!(base(TOTAL_UNITS - 1) + APP_SIZE, PA_LIMIT - (PA_LIMIT - APP_PHYS0) % APP_SIZE, "the units reach PA_LIMIT");
    cases(300, |r: &mut Rng| {
        let n = 1 + r.below(MAX_UNITS);
        let first = r.below(TOTAL_UNITS - n + 1);
        assert_eq!(unit_bases(first, n), (first..first + n).map(base).collect::<Vec<_>>(), "units {first}.. of a process of {n}");
    });
}

// ------------------------------------------------------------- registers --

/// The walk above, and the proof's, hold for one configuration of the MMU.
/// These are the values the core loads, read field by field (Arm ARM
/// D19.2: TCR_EL1, MAIR_EL1, SCTLR_EL1).
#[test]
fn the_system_registers_say_what_the_tables_assume() {
    let field = |v: u64, hi: u32, lo: u32| v >> lo & ((1 << (hi - lo + 1)) - 1);
    let tcr = TCR_EL1;
    assert_eq!(field(tcr, 5, 0), 32, "T0SZ: a 4 GiB address space, so a level-1 table of four entries");
    assert_eq!(field(tcr, 7, 7), 0, "EPD0: walks through TTBR0 are on");
    assert_eq!(field(tcr, 15, 14), 0, "TG0: 4 KiB pages");
    assert_eq!(field(tcr, 23, 23), 1, "EPD1: no walks through TTBR1, so every address above 4 GiB faults");
    assert_eq!(field(tcr, 34, 32), 2, "IPS: 40-bit physical addresses (RAM above 4 GiB is process memory)");
    assert!(DEV_PA < 1 << 40 && DEV_PA % (1 << 30) == 0, "the device gigabyte is a 1 GiB block the physical address size reaches");
    assert_eq!(field(tcr, 38, 37), 0, "TBI: no address byte is ignored");
    assert_eq!(field(tcr, 40, 39), 0, "HA, HD: the hardware never rewrites a descriptor");
    assert_eq!(field(tcr, 42, 41), 0, "HPD: table descriptors may still take permissions away");

    assert_eq!(field(MAIR_EL1, 7, 0), 0x00, "attribute 0 is device memory (nGnRnE)");
    assert_eq!(field(MAIR_EL1, 15, 8), 0xff, "attribute 1 is normal memory");

    assert_eq!(SCTLR_SET & SCTLR_CLR, 0, "no bit is both turned on and turned off");
    assert_eq!(field(SCTLR_SET, 0, 0), 1, "M: the MMU is turned on");
    // The descriptors the core writes use exactly those two attributes.
    for d in [CORE_FLAGS, DEV_BLOCK, PG_R, PG_RW, PG_RX] {
        assert!(field(d, 4, 2) <= 1, "descriptor {d:#x} uses attribute {}", field(d, 4, 2));
    }
}

// ------------------------------- wipes, page spans, permissions by address --
// Planted bugs in `wipe_at`, `page_span` and `perm_at_addr` survived every
// test here until December 2026 (their only callers' tests went with the
// Linux layer): each is checked against a reference written from its
// comment.

/// `wipe_at`, as its comment says: `[pa, pa + len)` inside one of the
/// process's units (machine units `first..first + n`), and where that is
/// in its window.
fn wipe_ref(pa: u64, len: u64, first: u64, n: u64) -> Option<(u64, u64, u64)> {
    let off = pa.checked_sub(APP_PHYS0)?;
    let (u, inner) = (off / APP_SIZE, off % APP_SIZE);
    let i = u.checked_sub(first).filter(|&i| i < n)?;
    (inner as u128 + len as u128 <= APP_SIZE as u128).then_some((APP_START + i * APP_SIZE + inner, i, inner))
}

#[test]
fn a_wipe_is_placed_in_the_window_only_inside_one_of_the_processs_own_units() {
    cases(4000, |r| {
        let n = 1 + r.below(MAX_UNITS);
        let first = if r.chance(1, 2) { r.below(4) } else { r.below(TOTAL_UNITS - n + 1) };
        let edges: Vec<u64> = (0..=n + 1).flat_map(|i| [APP_PHYS0 + (first + i).saturating_sub(1) * APP_SIZE, APP_PHYS0 + (first + i) * APP_SIZE]).collect();
        let pa = r.near(&edges);
        let len = r.near(&[0, 4096, APP_SIZE / 2, APP_SIZE, APP_SIZE + 4096, 2 * APP_SIZE]);
        assert_eq!(wipe_at(pa, len, first, n), wipe_ref(pa, len, first, n), "pa {pa:#x} len {len:#x} first {first} n {n}");
    });
    // The edges themselves, every unit.
    for n in [1, 2, MAX_UNITS] {
        let first = 7;
        for i in 0..n + 2 {
            let base = APP_PHYS0 + (first + i).wrapping_sub(1) * APP_SIZE;
            for (pa, len) in [(base, APP_SIZE), (base, APP_SIZE + 1), (base + 4096, APP_SIZE - 4096), (base + 4096, APP_SIZE), (base, 1)] {
                assert_eq!(wipe_at(pa, len, first, n), wipe_ref(pa, len, first, n), "pa {pa:#x} len {len:#x} n {n}");
            }
        }
    }
}

#[test]
fn only_whole_pages_of_the_window_below_the_scratch_region_can_change_permission() {
    cases(3000, |r| {
        let n = 1 + r.below(4);
        let pm = PageMap::new(unit_bases(r.below(64), n));
        let end = pm.window_end();
        let limit = if r.chance(1, 3) { u64::MAX } else { APP_START + r.below(n * UNIT_PAGES + 2) * 4096 + if r.chance(1, 8) { 1 } else { 0 } };
        let top = end.min(limit);
        let addr = r.near(&[APP_START, APP_START + 4096, top - 4096, top, end, limit]) & if r.chance(3, 4) { !0xfff } else { !0 };
        let len = r.near(&[0, 4096, top.wrapping_sub(addr), top.wrapping_sub(addr).wrapping_add(4096), APP_SIZE]) & if r.chance(3, 4) { !0xfff } else { !0 };
        let want = (addr % 4096 == 0 && len % 4096 == 0 && addr >= APP_START && (addr as u128 + len as u128) <= top as u128)
            .then(|| ((addr - APP_START) / 4096, (addr - APP_START + len) / 4096));
        assert_eq!(pm.page_span(addr, len, limit), want, "addr {addr:#x} len {len:#x} limit {limit:#x} end {end:#x}");
    });
}

#[test]
fn the_scratch_region_and_what_is_outside_the_window_read_as_not_mapped() {
    cases(500, |r| {
        let n = 1 + r.below(3);
        let mut pm = PageMap::new(unit_bases(r.below(64), n));
        let pages = pm.n_pages();
        let mut model = vec![P_NONE; pages as usize];
        scribble(r, &mut pm, &mut model, 8);
        let end = pm.window_end();
        let limit = if r.chance(1, 4) { u64::MAX } else { APP_START + r.below(pages + 1) * 4096 };
        for _ in 0..200 {
            let addr = r.near(&[APP_START, limit, end, limit - 1, end - 1]);
            let want = if addr >= limit || addr < APP_START || addr >= end { P_NONE } else { model[((addr - APP_START) / 4096) as usize] };
            assert_eq!(pm.perm_at_addr(addr, limit), want, "addr {addr:#x} limit {limit:#x}");
        }
    });
}
