//! `frames.rs`: the page pool clones take their own pages from.
//!
//! Proven (ASSURANCE.md): each frame is free or has one owner and the free
//! list is exactly the free frames; `alloc` hands out only a free frame,
//! `free` takes back only the caller's own, `reclaim` frees exactly one
//! owner's frames; frames never overlap and lie inside the pool's units;
//! `apart_from` accepts a pool only if it shares no unit with the plan; and
//! `alloc_zeroed` hands a frame over only once it is wiped.
//!
//! Added here: the same against a plain model, that a good request is
//! granted (a pool hands out every frame it has, not merely safe ones), and
//! the one trusted step (the wipe) watched from outside: exactly the frame
//! handed over is wiped, whole, and a refused wipe hands nothing out.

use crate::frames::*;
use crate::machine;
use crate::mmu::{APP_PHYS0, APP_SIZE, TOTAL_UNITS, UNIT_PAGES};
use crate::support::{cases, Rng};

fn pa(first: u64, f: u32) -> u64 {
    APP_PHYS0 + first * APP_SIZE + f as u64 * FRAME
}

#[test]
fn a_pool_hands_out_every_frame_once() {
    let mut p = Pool::new(3, 1).unwrap();
    let n = UNIT_PAGES;
    assert_eq!(p.frames(), n);
    assert_eq!(p.free_frames(), n);
    let mut seen = vec![false; n as usize];
    for k in 0..n {
        let f = p.alloc(7).expect("a free frame");
        assert!(!seen[f as usize], "frame {f} handed out twice");
        seen[f as usize] = true;
        assert_eq!(p.owner_of(f), 7);
        assert_eq!(p.free_frames(), n - k - 1);
    }
    assert_eq!(p.alloc(7), None, "none left");
    assert!(p.free(7, 5));
    assert_eq!(p.alloc(8), Some(5), "the one given back");
    assert_eq!(p.owner_of(5), 8);
}

#[test]
fn only_the_owner_gives_a_frame_back() {
    let mut p = Pool::new(0, 1).unwrap();
    let f = p.alloc(1).unwrap();
    assert!(!p.free(2, f), "not its frame");
    assert!(!p.free(FREE, f));
    assert_eq!(p.owner_of(f), 1);
    assert!(p.free(1, f));
    assert!(!p.free(1, f), "not twice");
    assert_eq!(p.owner_of(f), FREE);
    for g in [UNIT_PAGES as u32, u32::MAX] {
        assert!(!p.free(1, g), "frame {g} is not in the pool");
        assert_eq!(p.owner_of(g), FREE);
    }
    assert_eq!(p.alloc(FREE), None, "FREE is nobody");
}

#[test]
fn a_pool_must_be_whole_units_of_the_machine() {
    assert!(Pool::new(0, 0).is_none());
    assert!(Pool::new(TOTAL_UNITS - 1, 1).is_some());
    assert!(Pool::new(TOTAL_UNITS - 1, 2).is_none());
    assert!(Pool::new(TOTAL_UNITS, 1).is_none());
    assert!(Pool::new(u64::MAX, 1).is_none());
    assert!(Pool::new(1, u64::MAX).is_none());
    let p = Pool::new(TOTAL_UNITS - 1, 1).unwrap();
    let last = p.pa_of(UNIT_PAGES as u32 - 1);
    assert_eq!(last + FRAME, APP_PHYS0 + TOTAL_UNITS * APP_SIZE, "the last frame ends where the machine's units do");
}

#[test]
fn frames_are_where_the_pool_says() {
    let p = Pool::new(5, 2).unwrap();
    for f in [0u32, 1, 4095, 16383, 16384, 32767] {
        assert_eq!(p.pa_of(f), pa(5, f));
    }
}

/// What the last owner left is gone before the next one can look, when
/// the frame is asked for zeroed: the wipe is of exactly that frame.
#[test]
fn alloc_zeroed_wipes_the_frame_it_hands_over() {
    let mut p = Pool::new(2, 1).unwrap();
    machine::refuse_wipes(false);
    let _ = machine::take_wipes();
    let f = p.alloc_zeroed(4).unwrap();
    assert_eq!(machine::take_wipes(), [(pa(2, f), FRAME)]);
    let g = p.alloc(4).unwrap();
    assert_eq!(machine::take_wipes(), [], "a plain alloc wipes nothing (its caller overwrites the frame)");
    assert_ne!(f, g);
}

#[test]
fn a_frame_that_cannot_be_wiped_is_not_handed_over() {
    let mut p = Pool::new(2, 1).unwrap();
    let free = p.free_frames();
    machine::refuse_wipes(true);
    assert_eq!(p.alloc_zeroed(4), None);
    machine::refuse_wipes(false);
    let _ = machine::take_wipes();
    assert_eq!(p.free_frames(), free, "it went back");
    assert!(p.alloc_zeroed(4).is_some());
}

#[test]
fn reclaim_frees_one_owners_frames_and_no_others() {
    let mut p = Pool::new(0, 1).unwrap();
    let a: Vec<u32> = (0..10).map(|_| p.alloc(1).unwrap()).collect();
    let b: Vec<u32> = (0..10).map(|_| p.alloc(2).unwrap()).collect();
    p.reclaim(1);
    assert!(a.iter().all(|&f| p.owner_of(f) == FREE));
    assert!(b.iter().all(|&f| p.owner_of(f) == 2));
    assert_eq!(p.free_frames(), UNIT_PAGES - 10);
    p.reclaim(FREE);
    assert_eq!(p.free_frames(), UNIT_PAGES - 10, "reclaiming nobody's frames changes nothing");
}

#[test]
fn the_boot_check_refuses_a_pool_that_shares_a_unit() {
    let plan = vec![(0u64, 2u64), (2, 1), (10, 4)];
    assert!(apart_from(3, 7, &plan));
    assert!(apart_from(14, 100, &plan));
    assert!(!apart_from(2, 1, &plan), "a process's whole unit");
    assert!(!apart_from(1, 1, &plan), "inside a process's units");
    assert!(!apart_from(3, 8, &plan), "its last unit is a process's first");
    assert!(!apart_from(13, 1, &plan));
    assert!(apart_from(u64::MAX, 1, &plan), "no wrap in the sums");
    assert!(!apart_from(0, u64::MAX, &plan));
    cases(300, |r: &mut Rng| {
        let plan: Vec<(u64, u64)> = (0..r.below(4)).map(|_| (r.below(20), r.below(5))).collect();
        let (f, n) = (r.below(20), r.below(5));
        let model = plan.iter().all(|&(g, m)| f + n <= g || g + m <= f);
        assert_eq!(apart_from(f, n, &plan), model, "{f}+{n} against {plan:?}");
    });
}

/// Any mix of calls by a few owners against a plain map of who holds what.
#[test]
fn the_pool_agrees_with_a_plain_model() {
    cases(40, |r: &mut Rng| {
        machine::refuse_wipes(false);
        let mut p = Pool::new(1, 1).unwrap();
        let mut owner = vec![FREE; UNIT_PAGES as usize];
        let mut free = UNIT_PAGES;
        for _ in 0..400 {
            let who = r.below(4) as u16;
            match r.below(5) {
                0 | 1 => {
                    let z = r.below(2) == 0;
                    let got = if z { p.alloc_zeroed(who) } else { p.alloc(who) };
                    let f = got.expect("frames are free");
                    assert_eq!(owner[f as usize], FREE, "frame {f} handed out while held");
                    owner[f as usize] = who;
                    free -= 1;
                }
                2 | 3 => {
                    let f = if r.below(4) == 0 { r.below(UNIT_PAGES + 2) as u32 } else {
                        match owner.iter().position(|&o| o == who) { Some(f) => f as u32, None => 0 }
                    };
                    let ok = (f as usize) < owner.len() && owner[f as usize] == who;
                    assert_eq!(p.free(who, f), ok, "free {f} by {who}");
                    if ok {
                        owner[f as usize] = FREE;
                        free += 1;
                    }
                }
                _ => {
                    p.reclaim(who);
                    for o in owner.iter_mut() {
                        if *o == who {
                            *o = FREE;
                            free += 1;
                        }
                    }
                }
            }
            assert_eq!(p.free_frames(), free);
        }
        for (f, &o) in owner.iter().enumerate() {
            assert_eq!(p.owner_of(f as u32), o, "frame {f}");
        }
        let _ = machine::take_wipes();
    });
}
