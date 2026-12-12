//! The page pool (`frames.rs`) against a plain map: a fuzzed pool (its
//! first unit and size, near the machine's edges too), then any mix of
//! `alloc`, `alloc_zeroed`, `free`, `reclaim` and `owner_of` by a few
//! owners (and `FREE`, which is nobody). Each frame is handed to one owner
//! at a time, only its owner can give it back, `reclaim` frees exactly one
//! owner's frames, the free count is right, a frame's address is where the
//! pool says, and a frame asked for zeroed is wiped (the host model's
//! `zero_phys`, which can be told to refuse) exactly when it is handed out.
#![no_main]

use core_fuzz::frames::{apart_from, Pool, FRAME, FREE};
use core_fuzz::machine::{refuse_wipes, take_wipes};
use core_fuzz::mmu::{APP_PHYS0, APP_SIZE, TOTAL_UNITS, UNIT_PAGES};
use core_fuzz::Input;
use libfuzzer_sys::fuzz_target;

fn unit(i: &mut Input) -> u64 {
    match i.below(4) {
        0 => TOTAL_UNITS - i.below(3) as u64,
        1 => u64::MAX - i.below(2) as u64,
        _ => i.below(40) as u64,
    }
}

fuzz_target!(|data: &[u8]| {
    let mut i = Input(data);
    let _ = take_wipes();
    refuse_wipes(false);
    // The boot check against a plain model.
    let plan: Vec<(u64, u64)> = (0..i.below(4)).map(|_| (unit(&mut i), i.below(6) as u64)).collect();
    let (pf, pn) = (unit(&mut i), i.below(3) as u64);
    let model = plan.iter().all(|&(g, m)| (pf as u128 + pn as u128) <= g as u128 || (g as u128 + m as u128) <= pf as u128);
    assert_eq!(apart_from(pf, pn, &plan), model, "{pf}+{pn} against {plan:?}");
    // A pool: one unit is 16384 frames, enough to fuzz.
    let Some(mut p) = Pool::new(pf, 1) else {
        assert!(pf >= TOTAL_UNITS, "a pool of unit {pf} refused");
        return;
    };
    let n = UNIT_PAGES as usize;
    let mut owner = vec![FREE; n];
    let mut held: Vec<u32> = Vec::new();
    let mut free = n as u64;
    let mut steps = 0;
    while !i.done() && steps < 256 {
        steps += 1;
        let who = match i.below(6) { 0 => FREE, k => (k - 1) as u16 };
        let refuse = i.below(6) == 0;
        refuse_wipes(refuse);
        match i.u8() % 6 {
            0 | 1 => {
                let zeroed = i.below(2) == 0;
                let got = if zeroed { p.alloc_zeroed(who) } else { p.alloc(who) };
                let w = take_wipes();
                let expect = who != FREE && free > 0 && !(zeroed && refuse);
                assert_eq!(got.is_some(), expect, "alloc by {who} (zeroed {zeroed}, refuse {refuse})");
                if let Some(f) = got {
                    assert_eq!(owner[f as usize], FREE, "frame {f} handed out while held");
                    owner[f as usize] = who;
                    held.push(f);
                    free -= 1;
                    let pa = APP_PHYS0 + pf * APP_SIZE + f as u64 * FRAME;
                    assert_eq!(p.pa_of(f), pa);
                    assert_eq!(w, if zeroed { vec![(pa, FRAME)] } else { vec![] });
                } else if !(zeroed && refuse && who != FREE && free > 0) {
                    assert!(w.is_empty(), "a refused alloc wiped something");
                }
            }
            2 | 3 => {
                let f = match i.below(3) {
                    0 if !held.is_empty() => held[i.below(held.len())],
                    1 => n as u32 + i.below(3) as u32,
                    _ => i.below(n) as u32,
                };
                let ok = (f as usize) < n && who != FREE && owner[f as usize] == who;
                assert_eq!(p.free(who, f), ok, "free {f} by {who}");
                if ok {
                    owner[f as usize] = FREE;
                    free += 1;
                }
                assert!(take_wipes().is_empty(), "free wipes nothing");
            }
            4 => {
                p.reclaim(who);
                if who != FREE {
                    for o in owner.iter_mut().filter(|o| **o == who) {
                        *o = FREE;
                        free += 1;
                    }
                }
                assert!(take_wipes().is_empty(), "reclaim wipes nothing");
            }
            _ => {
                let f = i.below(n + 2) as u32;
                let want = if (f as usize) < n { owner[f as usize] } else { FREE };
                assert_eq!(p.owner_of(f), want);
            }
        }
        held.retain(|&f| owner[f as usize] != FREE);
        assert_eq!(p.free_frames(), free);
    }
    for (f, &o) in owner.iter().enumerate() {
        assert_eq!(p.owner_of(f as u32), o, "frame {f}");
    }
    refuse_wipes(false);
});
