//! A process's whole stage-1 tables, as the core installs them: `mmu::build`
//! (levels 1 and 2) over the level-3 tables of a `PageMap` with random
//! permissions, walked the way the MMU walks them from `TCR_EL1`'s own
//! fields (T0SZ, TG0, EPD1; Arm ARM D8), not from `mmu.rs`'s specs. What
//! `lemma_isolated` and `lemma_no_cross_process` claim, checked per address:
//! EL0 reaches only pages of its own units, at the offset the window says,
//! with the page map's permission, never writable and executable; nothing
//! EL0 can touch is the core's memory or a device; every address past the
//! window or above 4 GiB faults. Also `plan_units` against a reference, and
//! `PageMap::get`.
#![no_main]

use core_fuzz::{mmu, Input};
use libfuzzer_sys::fuzz_target;

#[derive(Debug, PartialEq)]
enum Walk {
    Fault,
    /// Output address, descriptor (its attribute bits).
    Pa(u64, u64),
}

/// The stage-1 walk for `va` with TCR_EL1 = `tcr`, TTBR0 at the level-1
/// table `l1`; the level-2 table is at `l2_addr`, the level-3 tables at
/// `l3_addr` (one 4 KiB table after another). Panics if the walk reaches a
/// table the core did not build.
fn walk(tcr: u64, l1: &[u64], l2: &[u64], l2_addr: u64, l3: &[u64], l3_addr: u64, va: u64) -> Walk {
    let t0sz = tcr & 0x3f;
    let tg0 = (tcr >> 14) & 3;
    assert_eq!(tg0, 0, "TCR: not a 4 KiB granule");
    assert!(tcr >> 23 & 1 == 1, "TCR: EPD1 clear, TTBR1 walks");
    let ia = 64 - t0sz;
    if va >> ia != 0 {
        return Walk::Fault; // TTBR1's half, which EPD1 turns off, or past T0SZ
    }
    // 4 KiB granule, 32-bit input: the walk starts at level 1.
    assert_eq!(ia, 32, "TCR: T0SZ is not 32");
    let d1 = l1[(va >> 30) as usize & 3];
    match d1 & 3 {
        0 | 2 => return Walk::Fault,
        1 => return Walk::Pa((d1 & mmu::OA1) | (va & 0x3fff_ffff), d1 & !mmu::OA1),
        _ => {}
    }
    assert_eq!(d1 & mmu::TBL, l2_addr, "level 1 points to a table the core did not build: {d1:#x}");
    let d2 = l2[(va >> 21) as usize & 511];
    match d2 & 3 {
        0 | 2 => return Walk::Fault,
        1 => return Walk::Pa((d2 & mmu::OA2) | (va & 0x1f_ffff), d2 & !mmu::OA2),
        _ => {}
    }
    let t = d2 & mmu::TBL;
    assert!(t >= l3_addr && (t - l3_addr) % 4096 == 0, "level 2 points to a table the core did not build: {d2:#x}");
    let k = ((t - l3_addr) / 4096) as usize;
    assert!((k + 1) * 512 <= l3.len(), "level 2 points past the level-3 tables: {d2:#x}");
    let d3 = l3[k * 512 + ((va >> 12) as usize & 511)];
    if d3 & 3 != 3 {
        return Walk::Fault; // invalid, or a reserved encoding at level 3
    }
    Walk::Pa((d3 & mmu::TBL) | (va & 0xfff), d3 & !mmu::TBL)
}

/// What EL0 may do with a descriptor's attributes: (read, write, execute).
fn el0(attrs: u64) -> (bool, bool, bool) {
    let ap = (attrs >> 6) & 3;
    let uxn = attrs >> 54 & 1 == 1;
    let user = ap & 1 == 1;
    (user, user && ap & 2 == 0, user && !uxn)
}

fuzz_target!(|data: &[u8]| {
    let mut i = Input(data);

    // plan_units: units handed out in order, each size 1..=MAX_UNITS, each
    // process in the first of `runs` (from where the one before it ended)
    // that holds it whole.
    let runs: Vec<(u64, u64)> = (0..i.below(4))
        .map(|_| {
            let a = i.below(mmu::TOTAL_UNITS as usize + 1) as u64;
            let b = i.below(mmu::TOTAL_UNITS as usize + 1) as u64;
            (a.min(b), a.max(b))
        })
        .collect();
    let sizes: Vec<u64> = (0..i.below(6)).map(|_| [0, 1, 2, mmu::MAX_UNITS, mmu::MAX_UNITS + 1, i.u64()][i.below(6)]).collect();
    let mut next = 0u64;
    let mut want = Some(Vec::new());
    for &n in &sizes {
        let at = (1..=mmu::MAX_UNITS).contains(&n).then(|| runs.iter().map(|&(lo, hi)| (lo.max(next), hi)).find(|&(lo, hi)| lo + n <= hi)).flatten();
        match at {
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
    assert_eq!(mmu::plan_units(&sizes, &runs), want, "plan_units({sizes:?}, {runs:?})");

    // A process of `n` units somewhere among the machine's.
    let n = 1 + i.below(mmu::MAX_UNITS as usize) as u64;
    let first = i.below((mmu::TOTAL_UNITS - n + 1) as usize) as u64;
    let pbs = mmu::unit_bases(first, n);
    let mut pm = mmu::PageMap::new(pbs.clone());
    let pages = pm.n_pages();
    let mut perm = vec![mmu::P_NONE; pages as usize];
    for _ in 0..i.below(12) {
        let a = match i.below(3) {
            0 => i.u64() % (pages + 1),
            1 => [0, 1, mmu::UNIT_PAGES - 1, mmu::UNIT_PAGES, pages - 1, pages][i.below(6)].min(pages),
            _ => (i.u64() % (pages + 1)) & !511,
        };
        let b = (a + [1, 2, 511, 512, 513, i.u16() as u64, pages][i.below(7)]).min(pages);
        let p = i.below(4) as u8;
        pm.set(a, b, p);
        perm[a as usize..b as usize].fill(p);
    }
    for k in [0, pages / 2, pages - 1, i.u64() % pages] {
        assert_eq!(pm.get(k), perm[k as usize], "get({k})");
    }

    // Where the core keeps the tables: page aligned, inside its own memory.
    let l2_addr = mmu::CORE_START + (i.u16() as u64 % 0x4000) * 4096;
    let l3_addr = mmu::CORE_START + (i.u16() as u64 % 0x4000) * 4096;
    let (l1, l2) = mmu::build(l2_addr, l3_addr, n);
    assert_eq!((l1.len(), l2.len()), (4, 512));
    let l3 = pm.l3_entries();

    let end = pm.window_end();
    assert_eq!(end, mmu::APP_START + n * mmu::APP_SIZE);
    let mut vas = vec![0, 0x3fff_ffff, mmu::CORE_START, mmu::CORE_END - 1, mmu::APP_START, end - 1, end, mmu::APP_END - 1, mmu::APP_END, 1 << 32, u64::MAX];
    for u in 0..n {
        let b = mmu::APP_START + u * mmu::APP_SIZE;
        vas.extend([b, b + 0x1000, b + 0x20_0000, b + mmu::APP_SIZE - 1]);
    }
    // Every 2 MiB of the 4 GiB at one offset, and random addresses.
    let off = i.u64() & 0x1f_ffff;
    vas.extend((0..2048u64).map(|b| (b << 21) | off));
    for _ in 0..64 {
        vas.push(match i.below(3) {
            0 => i.u64(),
            1 => mmu::APP_START + i.u64() % (end - mmu::APP_START + 0x40_0000),
            _ => i.u64() & 0xffff_ffff,
        });
    }
    for va in vas {
        let got = walk(mmu::TCR_EL1, &l1, &l2, l2_addr, &l3, l3_addr, va);
        if va >= mmu::APP_START && va < end {
            // The window: page (va - APP_START) / 4 KiB of the process's own units.
            let pg = (va - mmu::APP_START) / 4096;
            let p = perm[pg as usize];
            if p == mmu::P_NONE {
                assert_eq!(got, Walk::Fault, "va {va:#x}: unmapped page reached");
                continue;
            }
            let own = pbs[(pg / mmu::UNIT_PAGES) as usize] + (pg % mmu::UNIT_PAGES) * 4096 + (va & 0xfff);
            let Walk::Pa(pa, attrs) = got else { panic!("va {va:#x}: mapped page faults") };
            assert_eq!(pa, own, "va {va:#x}");
            let want = match p {
                mmu::P_R => (true, false, false),
                mmu::P_RW => (true, true, false),
                _ => (true, false, true),
            };
            assert_eq!(el0(attrs), want, "va {va:#x}: permission {p}");
            assert!(attrs >> 53 & 1 == 1, "va {va:#x}: app page executable by the core");
            assert_eq!(attrs >> 10 & 1, 1, "va {va:#x}: no access flag");
        } else if va >= mmu::CORE_START && va < mmu::CORE_END {
            // The core's memory: mapped flat, EL1 only.
            let Walk::Pa(pa, attrs) = got else { panic!("va {va:#x}: the core's memory is not mapped") };
            assert_eq!((pa, attrs), (va, mmu::CORE_FLAGS & !mmu::OA2), "va {va:#x}");
            assert_eq!(el0(attrs), (false, false, false), "va {va:#x}: core memory reachable from EL0");
        } else if va < mmu::CORE_START {
            // Devices: flat, EL1 only, never executable.
            let Walk::Pa(pa, attrs) = got else { panic!("va {va:#x}: devices not mapped") };
            assert_eq!(pa, va);
            assert_eq!(el0(attrs), (false, false, false), "va {va:#x}: a device reachable from EL0");
            assert!(attrs >> 53 & 3 == 3, "va {va:#x}: device memory executable");
        } else if (mmu::DEV2_PA..1 << 32).contains(&va) {
            // The second device gigabyte (the top of the PCI window, where
            // the BARs are): flat, EL1 only, never executable.
            let Walk::Pa(pa, attrs) = got else { panic!("va {va:#x}: the second device gigabyte is not mapped") };
            assert_eq!(pa, va);
            assert_eq!(attrs & 0x1c, 0, "va {va:#x}: not device memory");
            assert_eq!(el0(attrs), (false, false, false), "va {va:#x}: a device reachable from EL0");
            assert!(attrs >> 53 & 3 == 3, "va {va:#x}: device memory executable");
        } else {
            assert_eq!(got, Walk::Fault, "va {va:#x}: outside the window, the core and the devices, yet mapped");
        }
    }
});
