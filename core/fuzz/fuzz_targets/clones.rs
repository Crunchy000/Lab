//! Clones of a frozen template (`clones.rs`, and `mmu::PageMap`'s clone
//! descriptors) against a plain model: a fuzzed template, up to four clones
//! on one small pool, and any mix of writes (`cow`), mprotects (`set`) and
//! ends of runs (`discard`), with fills and pool exhaustion. After every
//! step: each clone's descriptors map its own pages to its own frames with
//! their permission and every other page to the template's, never
//! writable; each new page was filled exactly once, with the frame then
//! mapped; no frame is used twice; the clones own exactly the frames their
//! maps use; a discarded clone owns nothing and is the template again.
#![no_main]

use core_fuzz::clones::{cow, discard, spawn, Fill};
use core_fuzz::frames::{Pool, FREE};
use core_fuzz::machine::{refuse_fills, take_fills};
use core_fuzz::mmu::*;
use core_fuzz::Input;
use libfuzzer_sys::fuzz_target;
use std::collections::BTreeMap;

const POOL_UNIT: u64 = 40;

fuzz_target!(|data: &[u8]| {
    let mut i = Input(data);
    let _ = take_fills();
    refuse_fills(false);
    let mut tpl = PageMap::new(unit_bases(3, 1));
    let pages = tpl.n_pages();
    for _ in 0..i.below(8) {
        let lo = i.below(pages as usize) as u64;
        let hi = (lo + 1 + i.below(300) as u64).min(pages);
        tpl.set(lo, hi, [P_NONE, P_R, P_RW, P_RX][i.below(4)]);
    }
    let mut pool = Pool::new(POOL_UNIT, 1).unwrap();
    // Leave only a few frames free, so clones run out.
    let left = 1 + i.below(40) as u64;
    for _ in 0..UNIT_PAGES - left {
        pool.alloc(FREE - 1).unwrap();
    }
    let k = 1 + i.below(4);
    let mut cs: Vec<PageMap> = (0..k).map(|me| spawn(&tpl, &pool, me as u16)).collect();
    let mut fills: Vec<Fill> = (0..k).map(|_| Fill::new(pages)).collect();
    let mut steps = 0;
    while !i.done() && steps < 200 {
        steps += 1;
        let me = i.below(k);
        let c = &mut cs[me];
        match i.u8() % 6 {
            0 => {
                discard(c, &mut pool, me as u16, &tpl);
                fills[me] = Fill::new(pages);
                assert_eq!(c.perm, tpl.perm);
                assert!((0..pages).all(|p| c.own_at(p) == NO_FRAME));
            }
            1 => {
                let lo = i.below(pages as usize) as u64;
                let hi = (lo + i.below(8) as u64).min(pages);
                c.set(lo, hi, [P_NONE, P_R, P_RW, P_RX][i.below(4)]);
            }
            _ => {
                let p = match i.below(3) { 0 => 0, 1 => pages - 1, _ => i.below(pages as usize) as u64 };
                if c.own_at(p) != NO_FRAME {
                    continue;
                }
                let refuse = i.below(6) == 0;
                refuse_fills(refuse);
                let free = pool.free_frames();
                let ok = cow(c, &mut pool, me as u16, p, &mut fills[me]);
                refuse_fills(false);
                assert_eq!(ok, free > 0 && !refuse, "cow of page {p}");
                let f = take_fills();
                if ok {
                    assert_eq!(f, [(p, c.own_at(p))], "filled once, the frame then mapped");
                } else {
                    assert_eq!(c.own_at(p), NO_FRAME);
                    assert_eq!(pool.free_frames(), free);
                }
            }
        }
        // The descriptors of the clone that moved.
        for p in 0..pages {
            let d = c.pte_at(p);
            let perm = c.get(p);
            if perm == P_NONE {
                assert_eq!(d & 1, 0, "page {p} unmapped");
                continue;
            }
            let ro = d >> 7 & 1 == 1;
            let g = c.own_at(p);
            if g == NO_FRAME {
                assert_eq!(d & 0x0000_ffff_ffff_f000, tpl.pbs[0] + p * 4096, "page {p} is the template's");
                assert!(ro, "page {p} is the template's and writable");
            } else {
                assert_eq!(d & 0x0000_ffff_ffff_f000, APP_PHYS0 + g as u64 * 4096);
                assert_eq!(!ro, perm == P_RW);
            }
        }
    }
    // Who owns what.
    let mut used: BTreeMap<u32, usize> = BTreeMap::new();
    for (me, c) in cs.iter().enumerate() {
        for p in 0..pages {
            let g = c.own_at(p);
            if g != NO_FRAME {
                assert!(used.insert(g, me).is_none(), "frame {g} used twice");
                assert_eq!(pool.owner_of(g - (POOL_UNIT * UNIT_PAGES) as u32), me as u16);
            }
        }
    }
    let owned = (0..UNIT_PAGES as u32).filter(|&f| (pool.owner_of(f) as usize) < k).count();
    assert_eq!(owned, used.len(), "the clones own exactly the frames their maps use");
    for (me, c) in cs.iter_mut().enumerate() {
        discard(c, &mut pool, me as u16, &tpl);
    }
    assert_eq!(pool.free_frames(), left, "every frame went back");
});
