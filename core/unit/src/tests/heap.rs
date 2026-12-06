//! `heap.rs`: the reserve that lets a system call finish when its
//! container's share of the core's heap has run out.
//!
//! Proven (ASSURANCE.md): a segment hands out only addresses inside
//! itself, each block aligned as asked and never overlapping a block still
//! live in that segment; an allocation is refused exactly when it does not
//! fit after the last block, counting the padding its alignment needs, so
//! room for its size and one byte less than its alignment is always enough;
//! a segment whose blocks are all freed starts over.
//!
//! Added here: the same against blocks the test itself holds, the exact
//! point at which a segment refuses, that an address of the reserve
//! belongs to exactly one segment, and what "a whole call fits" means. Until
//! December 2026 the documentation said an empty segment serves any
//! allocations whose sizes, each rounded up to its alignment, add up to
//! `SEG`, which leaves out the padding between blocks and is not true
//! (`alignment_padding_counts_against_the_segment`). It now says what these
//! tests check: they are served when each size plus its alignment less one
//! adds up to `SEG`.

use crate::heap::*;
use crate::support::{cases, Rng};

/// Alignments an allocator is asked for, and one that is not a power of two.
const ALIGNS: [usize; 7] = [1, 2, 8, 16, 4096, 24, SEG];

fn round_up(x: usize, a: usize) -> usize {
    x.div_ceil(a) * a
}

#[test]
fn a_block_is_inside_its_segment_and_aligned_as_asked() {
    let mut h = Reserve::new();
    for (s, &align) in ALIGNS.iter().enumerate() {
        assert!(h.is_empty(s));
        assert_eq!(h.alloc(s, 1, 1), Some(0), "an empty segment starts from its beginning");
        if align < SEG {
            let off = h.alloc(s, 100, align).expect("room");
            assert_eq!(off % align, 0, "aligned to {align}");
            assert!(off >= 1 && off + 100 <= SEG);
        }
        assert!(!h.is_empty(s));
    }
}

#[test]
fn a_segment_refuses_exactly_what_does_not_fit_and_changes_nothing() {
    let mut h = Reserve::new();
    assert_eq!(h.alloc(0, SEG + 1, 1), None, "more than a whole segment");
    assert!(h.is_empty(0));
    assert_eq!(h.alloc(0, SEG, 1), Some(0), "exactly a whole segment");
    assert_eq!(h.alloc(0, 1, 1), None, "and then not one byte more");
    h.free(0);
    assert!(h.is_empty(0));

    assert_eq!(h.alloc(0, SEG - 10, 1), Some(0));
    assert_eq!(h.alloc(0, 11, 1), None);
    assert_eq!(h.alloc(0, 8, 16), None, "8 bytes would fit, but not at the next multiple of 16");
    assert_eq!(h.alloc(0, 10, 2), Some(SEG - 10), "a refusal left the segment as it was");
    assert_eq!(h.alloc(0, usize::MAX, 1), None, "no size overflows");
}

/// The promise the restart logic rests on: a segment that is empty serves
/// a whole call, whatever was allocated from it before.
#[test]
fn an_empty_segment_has_room_for_a_whole_call_again() {
    let mut h = Reserve::new();
    for round in 0..3 {
        let mut blocks = 0;
        while h.alloc(5, 4096, 4096).is_some() {
            blocks += 1;
        }
        assert_eq!(blocks, SEG / 4096, "round {round}: the whole segment was there");
        for _ in 0..blocks {
            assert!(!h.is_empty(5));
            h.free(5);
        }
        assert!(h.is_empty(5), "every block freed: empty");
    }
    h.free(5);
    assert!(h.is_empty(5), "freeing with nothing live changes nothing");
    assert_eq!(h.alloc(5, SEG, 1), Some(0));
}

#[test]
fn one_containers_segment_is_not_used_up_by_another() {
    let mut h = Reserve::new();
    assert_eq!(h.alloc(3, SEG, 1), Some(0));
    for s in (0..SEGS).filter(|&s| s != 3) {
        assert!(h.is_empty(s), "segment {s}");
        assert_eq!(h.alloc(s, SEG, 1), Some(0), "segment {s} is whole");
    }
    h.free(3);
    assert!(h.is_empty(3) && !h.is_empty(4), "freeing in one segment frees nothing in another");
}

/// Any mix of allocations and frees in every segment. The test holds each
/// block it was given until it frees it: no block may overlap one still
/// held, and a refusal must be exactly when the block would not fit after
/// everything handed out since the segment was last empty.
#[test]
fn blocks_never_overlap_and_a_refusal_means_no_room() {
    cases(300, |r: &mut Rng| {
        let mut h = Reserve::new();
        // Per segment: the blocks held (offset, size), and the end of everything handed out since it was last empty.
        let mut held: Vec<Vec<(usize, usize)>> = vec![Vec::new(); SEGS];
        let mut end = vec![0usize; SEGS];
        for _ in 0..400 {
            let s = r.below(SEGS as u64) as usize;
            if r.chance(3, 5) {
                let align = r.pick(&ALIGNS);
                let size = match r.below(4) {
                    0 => 1 + r.below(64) as usize,
                    1 => 1 + r.below(SEG as u64 / 4) as usize,
                    2 => r.near(&[SEG as u64 - end[s] as u64, SEG as u64]).clamp(1, 2 * SEG as u64) as usize,
                    _ => 4096,
                };
                let at = round_up(end[s], align);
                match h.alloc(s, size, align) {
                    Some(off) => {
                        assert!(off % align == 0 && off + size <= SEG, "a block of {size} at {off}, aligned to {align}");
                        for &(o, n) in &held[s] {
                            assert!(off >= o + n || off + size <= o, "the block at {off} overlaps the one held at {o}");
                        }
                        assert!(at + size <= SEG);
                        held[s].push((off, size));
                        end[s] = end[s].max(off + size);
                    }
                    None => assert!(at + size > SEG, "refused {size} bytes aligned to {align} with {} of the segment handed out", end[s]),
                }
            } else {
                h.free(s);
                if !held[s].is_empty() {
                    let k = r.below(held[s].len() as u64) as usize;
                    held[s].swap_remove(k);
                }
                if held[s].is_empty() {
                    end[s] = 0;
                }
            }
            for t in 0..SEGS {
                assert_eq!(h.is_empty(t), held[t].is_empty(), "segment {t}");
            }
        }
    });
}

/// A block starts at the next multiple of its alignment after the last
/// one, so a block aligned more strictly than the block before it costs
/// padding as well as its size. (Sizes rounded up to their own alignments
/// do not count this: 1 byte and then a page-aligned page is 4097 that way,
/// and takes two pages.)
#[test]
fn alignment_padding_counts_against_the_segment() {
    let mut h = Reserve::new();
    assert_eq!(h.alloc(0, 1, 1), Some(0));
    assert_eq!(h.alloc(0, 4096, 4096), Some(4096), "after one byte, the next page boundary");
    assert_eq!(h.alloc(0, 1, 1), Some(8192), "two pages are used, not 4097 bytes");
    // Half a segment of such pairs is refused although the sizes add up to a quarter of it.
    let mut h = Reserve::new();
    let mut pairs = 0;
    while h.alloc(1, 1, 1).is_some() && h.alloc(1, 4096, 4096).is_some() {
        pairs += 1;
    }
    assert_eq!(pairs, SEG / 8192);
}

/// After a segment empties, a call is served in full when its sizes, each
/// with the most padding its alignment can cost (one byte less than the
/// alignment), add up to no more than the segment.
#[test]
fn a_call_that_fits_an_empty_segment_with_its_padding_is_served_in_full() {
    cases(500, |r: &mut Rng| {
        let mut h = Reserve::new();
        let s = r.below(SEGS as u64) as usize;
        let mut budget = SEG;
        let mut asked = 0;
        loop {
            let align = r.pick(&[1usize, 2, 8, 16, 64, 4096]);
            let size = 1 + r.below(SEG as u64 / 8) as usize;
            let cost = size + align - 1;
            if cost > budget {
                break;
            }
            budget -= cost;
            asked += 1;
            assert!(h.alloc(s, size, align).is_some(), "allocation {asked} of a call that fits was refused");
        }
    });
}

// -------------------------------------------------------------- addresses --

/// Where the reserve might start (any address that leaves room for it).
const BASES: [usize; 3] = [0, 0x4400_0000, usize::MAX - SEGS * SEG];

#[test]
fn a_block_of_one_segment_is_at_addresses_of_that_segment_only() {
    for base in BASES {
        for s in 0..SEGS {
            for (off, size) in [(0, 1), (0, SEG), (SEG - 1, 1), (4096, 4096)] {
                let a = seg_addr(base, s, off, size);
                assert_eq!(a, base + s * SEG + off);
                assert_eq!(seg_of(base, a), Some(s), "the first byte of the block");
                assert_eq!(seg_of(base, a + size - 1), Some(s), "the last byte of the block");
            }
        }
    }
}

#[test]
fn an_address_is_in_one_segment_or_outside_the_reserve() {
    for base in BASES {
        if base > 0 {
            assert_eq!(seg_of(base, base - 1), None, "just below the reserve");
            assert_eq!(seg_of(base, 0), None);
        }
        for s in 0..SEGS {
            assert_eq!(seg_of(base, base + s * SEG), Some(s), "the first address of segment {s}");
            assert_eq!(seg_of(base, base + s * SEG + SEG - 1), Some(s), "the last address of segment {s}");
        }
        let end = base + SEGS * SEG;
        assert_eq!(seg_of(base, end), None, "just past the reserve");
        assert_eq!(seg_of(base, usize::MAX), None, "the last address there is");
    }
}
