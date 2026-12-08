//! The page map (W^X) against a model: a process of one to four units of
//! memory, anywhere among the machine's units; random `set` calls over its
//! window, then every page's descriptor is decoded independently (Arm ARM
//! D8.3) and must be exactly that page of the process's own unit with the
//! model's access, never writable and executable, never executable by the
//! core; and `range_ok` must agree with the model for random ranges,
//! including ones that wrap or leave the window.
#![no_main]

use core_fuzz::{mmu, Input};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut i = Input(data);
    let units = 1 + i.below(4) as u64;
    let first = i.below((mmu::TOTAL_UNITS - units + 1) as usize) as u64;
    let pbs = mmu::unit_bases(first, units);
    let mut pm = mmu::PageMap::new(pbs.clone());
    let n = (units * mmu::UNIT_PAGES) as usize;
    let end = mmu::APP_START + units * mmu::APP_SIZE;
    assert_eq!((pm.n_pages(), pm.window_end()), (n as u64, end));
    let mut model = vec![mmu::P_NONE; n];
    let unit = mmu::UNIT_PAGES as usize;
    let edge = [0, 1, n - 1, n, 7, 4096, unit - 1, unit, unit + 1];
    for _ in 0..(1 + i.below(16)) {
        let a = if i.bool() { edge[i.below(edge.len())].min(n) } else { i.u64() as usize % (n + 1) };
        let b = if i.bool() { edge[i.below(edge.len())].min(n) } else { i.u64() as usize % (n + 1) };
        let (lo, hi) = (a.min(b), a.max(b));
        let p = i.below(4) as u8;
        pm.set(lo as u64, hi as u64, p);
        model[lo..hi].fill(p);
    }
    let l3 = pm.l3_entries();
    for (j, &want) in model.iter().enumerate() {
        assert_eq!(pm.get(j as u64), want);
        let d = l3[j];
        if want == mmu::P_NONE {
            assert_eq!(d & 1, 0, "page {j} unmapped in the model but valid");
            continue;
        }
        let ap = (d >> 6) & 3;
        let (pxn, uxn) = (d >> 53 & 1 == 1, d >> 54 & 1 == 1);
        assert_eq!(d & 3, 3, "page {j}: not a page descriptor");
        // Page j is page (j mod a unit) of the process's own unit (j div a unit).
        let own = pbs[j / unit] + (j % unit) as u64 * 4096;
        assert_eq!(d & 0x0000_ffff_ffff_f000, own, "page {j}: wrong output address");
        assert!(d & (1 << 10) != 0, "page {j}: no access flag");
        assert!(pxn, "page {j}: executable by the core");
        assert!(!(ap == 1 && !uxn), "page {j}: writable and executable");
        let got = match (ap, uxn) {
            (1, true) => mmu::P_RW,
            (3, true) => mmu::P_R,
            (3, false) => mmu::P_RX,
            _ => panic!("page {j}: AP {ap} UXN {uxn} is none of R, RW, RX"),
        };
        assert_eq!(got, want, "page {j}");
    }
    for _ in 0..32 {
        let addr = match i.u8() % 4 {
            0 => mmu::APP_START + (i.u64() % (n as u64 + 2)) * 4096 + (i.u16() as u64 % 4096),
            1 => i.u64(),
            2 => end - (i.u16() as u64),
            _ => mmu::APP_START.wrapping_sub(i.u16() as u64),
        };
        let len = match i.u8() % 4 {
            0 => i.u16() as u64,
            1 => i.u64(),
            2 => 0,
            _ => (i.u16() as u64) << 12,
        };
        let write = i.bool();
        let inside = addr >= mmu::APP_START && addr.checked_add(len).is_some_and(|e| e <= end);
        let want = inside && (len == 0 || {
            let (a, b) = ((addr - mmu::APP_START) / 4096, (addr + len - 1 - mmu::APP_START) / 4096);
            (a..=b).all(|p| match model[p as usize] {
                mmu::P_RW => true,
                mmu::P_R | mmu::P_RX => !write,
                _ => false,
            })
        });
        assert_eq!(pm.range_ok(addr, len, write), want, "range_ok({addr:#x}, {len:#x}, {write})");
    }
});
