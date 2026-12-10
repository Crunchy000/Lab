//! `chunks.rs`: which 2 MiB chunks of RAM a container holds.
//!
//! Proven (ASSURANCE.md): a container's table holds only chunks of its own
//! region, and the boot layout check `all_apart` accepts only regions that
//! share no chunk, so no chunk has two owners; `claim` grants only a free
//! chunk of the region; `release` frees all of them; `may_map` is true only
//! for a held chunk; and a chunk is handed over only when its memory is all
//! zeros at that moment (zero on transfer).
//!
//! Added here: the same against a plain model, with the one trusted step
//! (the wipe, `Ram::zero`) watched from outside: every grant has a wipe of
//! exactly that chunk since it was last let go, no chunk is wiped while it
//! is held, and a wipe the machine refuses means no grant.

use crate::chunks::*;
use crate::machine;
use crate::support::{cases, Rng};

/// The chunks wiped since the last call, by number. Each wipe must cover
/// exactly one whole chunk.
fn wiped() -> Vec<usize> {
    machine::take_wipes()
        .into_iter()
        .map(|(pa, len)| {
            assert_eq!(len, CHUNK_BYTES, "a wipe is of one whole chunk");
            assert_eq!(pa % CHUNK_BYTES, 0, "and starts where the chunk starts");
            (pa / CHUNK_BYTES) as usize
        })
        .collect()
}

#[test]
fn a_region_holds_only_its_own_chunks() {
    let mut t = Region::new(10, 4).unwrap();
    assert!(t.claim(12));
    assert!(!t.claim(12), "not twice");
    assert!(t.may_map(12));
    assert!(!t.may_map(13), "a chunk it does not hold");
    for c in [0, 9, 14, 15, usize::MAX] {
        assert!(!t.claim(c), "chunk {c} is outside the region");
        assert!(!t.may_map(c));
    }
    assert_eq!(wiped(), [12], "and nothing outside the region was wiped");
}

#[test]
fn a_region_must_fit_the_machine() {
    assert!(Region::new(MAX_CHUNKS - 4, 4).is_some());
    assert!(Region::new(MAX_CHUNKS - 4, 5).is_none());
    assert!(Region::new(usize::MAX, 1).is_none());
    assert!(Region::new(1, usize::MAX).is_none());
    let mut t = Region::new(MAX_CHUNKS - 1, 1).unwrap();
    assert!(t.claim(MAX_CHUNKS - 1), "the last chunk");
    wiped();
}

/// What the last run left in a chunk is gone before the next run can look:
/// the chunk is wiped between the two.
#[test]
fn a_chunk_is_wiped_before_it_is_held_again() {
    let mut t = Region::new(7, 1).unwrap();
    assert!(t.claim(7));
    assert_eq!(wiped(), [7], "what was in memory at boot is unknown: wiped before the first run");
    t.release();
    assert!(!t.may_map(7));
    assert!(t.claim(7));
    assert_eq!(wiped(), [7], "wiped again before the second");
    assert!(!t.claim(7));
    assert_eq!(wiped(), [], "a refused claim wipes nothing: the chunk is held");
}

/// The wipe is the core's `memset`, which refuses memory outside a
/// process's region. No wipe, no grant.
#[test]
fn a_chunk_that_cannot_be_wiped_is_not_handed_over() {
    let mut t = Region::new(7, 2).unwrap();
    machine::refuse_wipes(true);
    assert!(!t.claim(7));
    assert!(!t.may_map(7), "it stays free");
    machine::refuse_wipes(false);
    assert!(t.claim(7));
    assert_eq!(wiped(), [7]);
}

#[test]
fn release_frees_every_chunk() {
    let mut t = Region::new(100, 96).unwrap();
    for c in 100..196 {
        assert!(t.claim(c));
    }
    wiped();
    t.release();
    for c in 100..196 {
        assert!(!t.may_map(c), "chunk {c}");
    }
    t.release();
    assert_eq!(wiped(), [], "a release wipes nothing (the next claim does)");
}

#[test]
fn the_boot_layout_check_refuses_any_overlap() {
    assert!(all_apart(&vec![]));
    assert!(all_apart(&vec![(0, 4), (4, 4), (8, 0), (100, 1)]));
    assert!(all_apart(&vec![(4, 4), (0, 4)]), "order does not matter");
    assert!(!all_apart(&vec![(0, 5), (4, 4)]), "one chunk shared");
    assert!(!all_apart(&vec![(4, 4), (0, 5)]));
    assert!(!all_apart(&vec![(0, 10), (3, 2)]), "one inside the other");
    assert!(!all_apart(&vec![(3, 2), (0, 10)]));
    assert!(!all_apart(&vec![(MAX_CHUNKS, 1)]), "past the machine");
    assert!(!all_apart(&vec![(1, usize::MAX)]));
    // Against a plain model on small layouts (every process has memory; an
    // empty region inside another is refused too, which is stricter).
    cases(300, |r: &mut Rng| {
        let n = r.below(5) as usize;
        let rs: Vec<(usize, usize)> = (0..n).map(|_| (r.below(20) as usize, 1 + r.below(6) as usize)).collect();
        let mut owner = [0u32; 32];
        for &(f, len) in &rs {
            for c in f..f + len {
                owner[c] += 1;
            }
        }
        assert_eq!(all_apart(&rs), owner.iter().all(|&o| o <= 1), "{rs:?}");
    });
}

/// Any mix of calls on a few regions. `dirty` is what memory would be: a
/// chunk is dirty from boot and from the moment it is granted (its run may
/// write anything), and clean only after a wipe.
#[test]
fn the_tables_agree_with_a_plain_model_and_every_grant_is_of_wiped_memory() {
    // Four containers' regions of three chunks each, side by side.
    let n = 12usize;
    cases(25, |r: &mut Rng| {
        machine::refuse_wipes(false);
        let mut ts: Vec<Region> = (0..4).map(|k| Region::new(3 * k, 3).unwrap()).collect();
        wiped();
        let mut held = vec![false; n];
        let mut dirty = vec![true; n];
        for _ in 0..240 {
            let c = r.below(n as u64 + 1) as usize;
            let who = r.below(4) as usize;
            let refuse = r.chance(1, 5);
            machine::refuse_wipes(refuse);
            let granted = if r.below(12) < 11 {
                let ok = c < n && c / 3 == who && !held[c];
                let got = ts[who].claim(c);
                assert_eq!(got, ok && !refuse, "claim({c}) by {who}, wipes refused: {refuse}");
                got.then_some(c)
            } else {
                ts[who].release();
                for h in held.iter_mut().skip(3 * who).take(3) {
                    *h = false;
                }
                None
            };
            for w in wiped() {
                assert!(w < n && !held[w], "chunk {w} was wiped while it was held");
                dirty[w] = false;
            }
            if let Some(c) = granted {
                assert!(!dirty[c], "chunk {c} was handed over with its last run's bytes in it");
                held[c] = true;
                dirty[c] = true;
            }
            for c in 0..n {
                for (k, t) in ts.iter().enumerate() {
                    assert_eq!(t.may_map(c), held[c] && c / 3 == k, "may_map({c}) by {k}");
                }
            }
        }
    });
    machine::refuse_wipes(false);
}
