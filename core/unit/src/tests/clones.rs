//! `clones.rs` and the clone half of `mmu.rs`: copy-on-write clones of a
//! frozen template.
//!
//! Proven (ASSURANCE.md): a clone's tables map each page of its window to
//! the template's page, which neither it nor the core can write, or to its
//! own frame (`lemma_page_c`, `lemma_reach_c`); every frame a clone's map
//! uses is one it owns in its core's pool, no two pages share one, and it
//! owns no other (`holds`, kept by `spawn`, `cow` and `discard`); `cow`
//! fills a frame before the map uses it; after `discard` the clone owns
//! nothing and its map is the template's again.
//!
//! Added here: the same walked by the Arm ARM walker of `tests/mmu.rs`'s
//! kind, written apart from the proof's model, over every page of the
//! window; the trusted fill watched from outside (exactly one fill per new
//! page, of the frame then mapped; a refused fill maps nothing); and runs of
//! many clones sharing one pool, against a plain model of who owns what.

use crate::clones::*;
use crate::frames::{Pool, FREE};
use crate::machine;
use crate::mmu::*;
use crate::support::{cases, Rng};

/// The template: a process of `n` units at machine unit `first`, with some
/// pages of each permission.
fn template(r: &mut Rng, first: u64, n: u64) -> PageMap {
    let mut pm = PageMap::new(unit_bases(first, n));
    let pages = pm.n_pages();
    for _ in 0..20 {
        let lo = r.below(pages);
        let hi = (lo + 1 + r.below(64)).min(pages);
        pm.set(lo, hi, r.pick(&[P_NONE, P_R, P_RW, P_RX]));
    }
    pm
}

/// What a descriptor grants, read from its bits as the Arm ARM says
/// (D8.3, D8.4.1), for a level-3 page descriptor.
struct Leaf {
    pa: u64,
    el0_w: bool,
    el0_x: bool,
    el1_w: bool,
}

fn leaf(d: u64) -> Option<Leaf> {
    if d & 3 != 3 || d >> 10 & 1 == 0 {
        return None;
    }
    let el0 = d >> 6 & 1 == 1;
    let ro = d >> 7 & 1 == 1;
    Some(Leaf { pa: d & 0x0000_ffff_ffff_f000, el0_w: el0 && !ro, el0_x: d >> 54 & 1 == 0, el1_w: !ro })
}

/// Every page of a clone's window: unmapped pages fault, its own pages are
/// its frames with their permission, every other page is the template's,
/// and nobody may write it.
fn check_clone(c: &PageMap, tpl: &PageMap) {
    for i in 0..c.n_pages() {
        let p = c.get(i);
        let d = leaf(c.pte_at(i));
        if p == P_NONE {
            assert!(d.is_none(), "page {i} is unmapped and its descriptor is valid");
            continue;
        }
        let a = d.expect("a mapped page has a valid descriptor");
        assert_eq!(a.el0_x, p == P_RX, "page {i}: executable exactly when its permission says so");
        let g = c.own_at(i);
        if g == NO_FRAME {
            let at = tpl.pbs[(i / UNIT_PAGES) as usize] + i % UNIT_PAGES * 4096;
            assert_eq!(a.pa, at, "page {i} is the template's");
            assert!(!a.el0_w && !a.el1_w, "page {i} is the template's, and writable");
        } else {
            assert_eq!(a.pa, APP_PHYS0 + g as u64 * 4096, "page {i} is not its own frame");
            assert_eq!(a.el0_w, p == P_RW, "page {i}: its own page, writable exactly when read-write");
        }
    }
}

#[test]
fn a_new_clone_is_the_template_read_only() {
    cases(4, |r: &mut Rng| {
        let n = 1 + r.below(2);
        let tpl = template(r, 2, n);
        let pool = Pool::new(10, 1).unwrap();
        let c = spawn(&tpl, &pool, 3);
        assert_eq!(c.perm, tpl.perm);
        check_clone(&c, &tpl);
        // The template's own tables are unchanged: its pages are its own,
        // read-write where it wrote.
        for i in (0..tpl.n_pages()).step_by(97) {
            if tpl.get(i) == P_RW {
                assert!(leaf(tpl.pte_at(i)).unwrap().el0_w);
            }
        }
    });
}

#[test]
fn a_write_gives_the_page_a_filled_frame_of_its_own() {
    let mut r = Rng::new(7);
    let tpl = template(&mut r, 2, 1);
    let mut pool = Pool::new(10, 1).unwrap();
    let mut c = spawn(&tpl, &pool, 3);
    let mut fill = Fill::new(c.n_pages());
    machine::refuse_fills(false);
    let _ = machine::take_fills();
    let i = (0..c.n_pages()).find(|&i| c.get(i) == P_RW).expect("a read-write page");
    assert!(cow(&mut c, &mut pool, 3, i, &mut fill));
    let g = c.own_at(i);
    assert_eq!(machine::take_fills(), [(i, g)], "filled once, the frame then mapped");
    assert_eq!(pool.owner_of(g - 10 * UNIT_PAGES as u32), 3);
    check_clone(&c, &tpl);
    assert!(leaf(c.pte_at(i)).unwrap().el0_w, "now writable");
    // A refused fill maps nothing and keeps nothing.
    let free = pool.free_frames();
    machine::refuse_fills(true);
    let j = (0..c.n_pages()).find(|&j| j != i && c.get(j) != P_NONE).unwrap();
    assert!(!cow(&mut c, &mut pool, 3, j, &mut fill));
    machine::refuse_fills(false);
    assert_eq!(c.own_at(j), NO_FRAME);
    assert_eq!(pool.free_frames(), free);
}

#[test]
fn an_empty_pool_maps_nothing() {
    let mut r = Rng::new(9);
    let tpl = template(&mut r, 2, 1);
    let mut pool = Pool::new(10, 1).unwrap();
    while pool.alloc(1).is_some() {}
    let mut c = spawn(&tpl, &pool, 3);
    let mut fill = Fill::new(c.n_pages());
    let _ = machine::take_fills();
    assert!(!cow(&mut c, &mut pool, 3, 5, &mut fill));
    assert_eq!(c.own_at(5), NO_FRAME);
    assert_eq!(machine::take_fills(), [], "nothing filled");
}

/// Many clones of one template on one pool, each writing pages, running
/// out of frames, ending and starting again, against a plain model.
#[test]
fn clones_share_a_pool_and_each_run_ends_with_nothing_left() {
    cases(6, |r: &mut Rng| {
        machine::refuse_fills(false);
        let tpl = template(r, 2, 1);
        // A small pool: a unit, mostly taken, so clones run out.
        let mut pool = Pool::new(20, 1).unwrap();
        let reserve: Vec<u32> = (0..UNIT_PAGES - 300).map(|_| pool.alloc(FREE - 1).unwrap()).collect();
        let k = 4u16;
        let mut cs: Vec<PageMap> = (0..k).map(|me| spawn(&tpl, &pool, me)).collect();
        let mut fills: Vec<Fill> = (0..k).map(|_| Fill::new(tpl.n_pages())).collect();
        for _ in 0..600 {
            let me = r.below(k as u64) as u16;
            let c = &mut cs[me as usize];
            if r.chance(1, 20) {
                discard(c, &mut pool, me, &tpl);
                fills[me as usize] = Fill::new(tpl.n_pages());
                assert!((0..c.n_pages()).all(|i| c.own_at(i) == NO_FRAME));
                assert_eq!(c.perm, tpl.perm);
                continue;
            }
            if r.chance(1, 10) {
                // An mprotect during the run.
                let lo = r.below(c.n_pages());
                c.set(lo, (lo + 3).min(c.n_pages()), r.pick(&[P_NONE, P_R, P_RW]));
            }
            let i = r.below(c.n_pages());
            if c.own_at(i) == NO_FRAME {
                let free = pool.free_frames();
                let ok = cow(c, &mut pool, me, i, &mut fills[me as usize]);
                assert_eq!(ok, free > 0);
                if ok {
                    let g = c.own_at(i);
                    assert_eq!(machine::take_fills(), [(i, g)]);
                }
            }
            check_clone(c, &tpl);
        }
        // Every frame in use is used once, by its owner.
        let mut seen = std::collections::BTreeMap::new();
        for (me, c) in cs.iter().enumerate() {
            for i in 0..c.n_pages() {
                let g = c.own_at(i);
                if g != NO_FRAME {
                    assert!(seen.insert(g, me).is_none(), "frame {g} used twice");
                    assert_eq!(pool.owner_of(g - 20 * UNIT_PAGES as u32), me as u16);
                }
            }
        }
        let owned = (0..UNIT_PAGES as u32).filter(|&f| pool.owner_of(f) < k).count();
        assert_eq!(owned, seen.len(), "the clones own exactly the frames their maps use");
        for (me, c) in cs.iter_mut().enumerate() {
            discard(c, &mut pool, me as u16, &tpl);
        }
        assert_eq!(pool.free_frames(), 300, "every clone's frames went back");
        assert!(reserve.iter().all(|&f| pool.owner_of(f) == FREE - 1), "and nobody else's moved");
        let _ = machine::take_fills();
    });
}

/// Every page counts: the first and the last of the window too.
#[test]
fn discard_gives_back_the_frames_of_the_windows_first_and_last_pages() {
    let mut r = Rng::new(3);
    let tpl = template(&mut r, 2, 1);
    let mut pool = Pool::new(10, 1).unwrap();
    let mut c = spawn(&tpl, &pool, 3);
    let mut fill = Fill::new(c.n_pages());
    let free = pool.free_frames();
    let last = c.n_pages() - 1;
    assert!(cow(&mut c, &mut pool, 3, 0, &mut fill));
    assert!(cow(&mut c, &mut pool, 3, last, &mut fill));
    assert_eq!(pool.free_frames(), free - 2);
    discard(&mut c, &mut pool, 3, &tpl);
    assert_eq!(pool.free_frames(), free);
    assert_eq!((c.own_at(0), c.own_at(last)), (NO_FRAME, NO_FRAME));
    let _ = machine::take_fills();
}
