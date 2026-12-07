//! A VM's stage-2 tables (`stage2.rs`) against an independent walker: for
//! one to `MAX_UNITS` units anywhere among the machine's (or any 64-bit
//! values, to test `may_build`), `may_build` must accept exactly the legal
//! ones; the tables `build` makes are then walked the way the MMU walks
//! them, from `VTCR`'s own fields (T0SZ, SL0, TG0, PS; Arm ARM D8.3, not
//! `stage2::walk`), and every IPA must either fault or land at the same
//! offset in the unit that backs it. Beyond what `lemma_confined` says:
//! every byte of the guest's RAM is mapped (nothing missing), every mapped
//! block has exactly the attributes `S2_BLOCK` names, no descriptor has a
//! bit set outside its output address and those attributes, and nothing
//! the walk reaches is a table the core did not build.
#![no_main]

use core_fuzz::{mmu, stage2, Input};
use libfuzzer_sys::fuzz_target;

/// The reference: is `pb` a unit a VM may have? 64 MiB aligned, above the
/// core, below 4 GiB.
fn legal(pb: u64) -> bool {
    pb % mmu::APP_SIZE == 0 && pb >= mmu::CORE_END && pb.checked_add(mmu::APP_SIZE).is_some_and(|e| e <= 1 << 32)
}

#[derive(Debug, PartialEq)]
enum Walk {
    Fault,
    Pa(u64),
}

/// The stage-2 translation of `ipa`, as the MMU does it with VTCR_EL2 =
/// `vtcr` and VTTBR pointing at `l1`, the level-2 table at `l2_addr`.
/// Panics if the walk reaches a table other than `l2` (memory the core did
/// not build), a level-3 table, or a reserved encoding.
fn walk(vtcr: u64, l1: &[u64], l2: &[u64], l2_addr: u64, ipa: u64) -> Walk {
    let t0sz = vtcr & 0x3f;
    let sl0 = (vtcr >> 6) & 3;
    let tg0 = (vtcr >> 14) & 3;
    let ps = (vtcr >> 16) & 7;
    assert_eq!(tg0, 0, "VTCR: not a 4 KiB granule");
    let ia_bits = 64 - t0sz;
    // 4 KiB granule: SL0 0 starts at level 2, 1 at level 1, 2 at level 0.
    let start = match sl0 {
        0 => 2,
        1 => 1,
        2 => 0,
        _ => panic!("VTCR: SL0 {sl0} reserved with a 4 KiB granule"),
    };
    let pa_bits = [32, 36, 40, 42, 44, 48, 52, 52][ps as usize];
    if ia_bits < 64 && ipa >> ia_bits != 0 {
        return Walk::Fault; // translation fault at the start level
    }
    let oa_mask = ((1u64 << pa_bits) - 1) & !0xfff;
    let mut table = l1;
    let mut level = start;
    loop {
        let shift = 12 + 9 * (3 - level);
        let idx_bits = if level == start { ia_bits - shift } else { 9 };
        let idx = ((ipa >> shift) & ((1 << idx_bits) - 1)) as usize;
        assert!(idx < table.len(), "level {level}: index {idx} past a {}-entry table", table.len());
        let d = table[idx];
        if d & 1 == 0 {
            return Walk::Fault;
        }
        let oa = d & 0x0000_ffff_ffff_f000;
        if oa & !oa_mask != 0 {
            return Walk::Fault; // address size fault: past the PS bits
        }
        if d & 2 == 0 {
            // A block: only at levels 1 and 2 with a 4 KiB granule.
            assert!(level == 1 || level == 2, "level {level}: a block descriptor");
            let size = 1u64 << shift;
            assert_eq!(oa & (size - 1), 0, "level {level}: block {d:#x} not aligned to its size");
            return Walk::Pa(oa | (ipa & (size - 1)));
        }
        // A table: only ever the level-2 table the core built.
        assert!(level < 3, "a level-3 page");
        assert!(level == 1 && oa == l2_addr, "level {level}: descriptor {d:#x} points to a table the core did not build");
        table = l2;
        level += 1;
    }
}

fuzz_target!(|data: &[u8]| {
    let mut i = Input(data);
    let l2_addr = match i.u8() % 4 {
        0 => i.u64(),
        1 => i.u64() & 0x0000_ffff_ffff_f000,
        2 => (i.u64() & 0xffff_ffff_f000) | ((i.u8() as u64 & 1) << 48),
        _ => 0x4000_0000 + (i.u16() as u64) * 0x1000,
    };
    let units = i.below(mmu::MAX_UNITS as usize + 2);
    let mut pbs = Vec::new();
    for _ in 0..units {
        let pb = match i.u8() % 4 {
            0 => mmu::APP_PHYS0 + (i.below(mmu::TOTAL_UNITS as usize + 2) as u64) * mmu::APP_SIZE,
            1 => (i.u64() & 0xffff_ffff) & !(mmu::APP_SIZE - 1),
            2 => i.u64(),
            _ => [0, mmu::CORE_END - mmu::APP_SIZE, mmu::CORE_END, (1 << 32) - mmu::APP_SIZE, 1 << 32, u64::MAX & !(mmu::APP_SIZE - 1)]
                [i.below(6)],
        };
        pbs.push(pb);
    }
    let want = l2_addr % 0x1000 == 0
        && l2_addr < 1 << 48
        && (1..=mmu::MAX_UNITS as usize).contains(&pbs.len())
        && pbs.iter().all(|&pb| legal(pb));
    assert_eq!(stage2::may_build(l2_addr, &pbs), want, "may_build({l2_addr:#x}, {pbs:x?})");
    if !want {
        return;
    }
    let (l1, l2) = stage2::build(l2_addr, &pbs);
    assert_eq!((l1.len(), l2.len()), (4, 512));

    // Every descriptor: no bits but its output address and the attributes.
    for (j, &d) in l1.iter().enumerate() {
        assert!(d == 0 || d == l2_addr | 3, "level-1 entry {j}: {d:#x}");
    }
    let attrs = stage2::S2_BLOCK;
    assert_eq!(attrs & 3, 1, "S2_BLOCK is not a block");
    assert_eq!((attrs >> 2) & 0xf, 0xf, "MemAttr: not Normal write-back");
    assert_eq!((attrs >> 6) & 3, 3, "S2AP: not read/write");
    assert_eq!((attrs >> 8) & 3, 3, "SH: not inner shareable");
    assert_eq!((attrs >> 10) & 1, 1, "AF not set");
    for (j, &d) in l2.iter().enumerate() {
        if d & 1 == 0 {
            assert_eq!(d, 0, "level-2 entry {j}: invalid but not zero");
            continue;
        }
        assert_eq!(d & !mmu::OA2, attrs, "level-2 entry {j}: {d:#x}");
    }

    // The walk, at the edges and at random.
    let n = pbs.len() as u64;
    let ram = n * mmu::APP_SIZE;
    let ram_ipa = stage2::RAM_IPA;
    let mut ipas = vec![0, ram_ipa - 1, ram_ipa, ram_ipa + ram - 1, ram_ipa + ram, 1 << 31, (1 << 32) - 1, 1 << 32, u64::MAX];
    for u in 0..n {
        let b = ram_ipa + u * mmu::APP_SIZE;
        ipas.extend([b, b + 0x20_0000 - 1, b + mmu::APP_SIZE - 1]);
    }
    for _ in 0..64 {
        ipas.push(match i.u8() % 3 {
            0 => i.u64(),
            1 => ram_ipa + i.u64() % (ram + 0x40_0000),
            _ => i.u64() & 0xffff_ffff,
        });
    }
    // Every 2 MiB block of the 4 GiB of IPA, at a random offset.
    let off = i.u64() & 0x1f_ffff;
    ipas.extend((0..2048u64).map(|b| (b << 21) | off));
    // The core's own tables are in its memory, well inside VTCR.PS; an
    // `l2_addr` past it (which `may_build` allows, up to 2^48) faults every
    // IPA: still confined, but then the guest's RAM is not all there.
    let complete = l2_addr < 1 << 40;
    for ipa in ipas {
        let want = if complete && ipa >= ram_ipa && ipa - ram_ipa < ram {
            let o = ipa - ram_ipa;
            Walk::Pa(pbs[(o / mmu::APP_SIZE) as usize] + o % mmu::APP_SIZE)
        } else {
            Walk::Fault
        };
        let got = walk(stage2::VTCR, &l1, &l2, l2_addr, ipa);
        assert_eq!(got, want, "IPA {ipa:#x}; units {pbs:x?}, l2 at {l2_addr:#x}");
    }
});
