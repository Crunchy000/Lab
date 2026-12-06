//! `chunks.rs`: which container owns which 2 MiB chunk of RAM.
//!
//! Proven (ASSURANCE.md): one owner per chunk; `claim` grants only a free
//! chunk; `release_owner` frees exactly the dead container's chunks;
//! `may_map` is true only for the owner; and a chunk is handed over only
//! when its memory is all zeros at that moment (zero on transfer).
//!
//! Added here: the same against a plain model, with the one trusted step
//! (the wipe, `Ram::zero`) watched from outside: every grant has a wipe of
//! exactly that chunk since its last owner let go, no chunk is wiped while
//! someone owns it, and a wipe the machine refuses means no grant.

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
fn a_chunk_has_one_owner() {
    let mut t = ChunkTable::new();
    assert!(t.claim(7, 1));
    assert!(!t.claim(7, 2), "another container cannot take it");
    assert!(!t.claim(7, 1), "and its owner cannot take it twice");
    assert!(t.may_map(7, 1));
    assert!(!t.may_map(7, 2), "only its owner may map it");
    assert!(!t.may_map(8, 1), "a chunk it does not own");
}

#[test]
fn a_chunk_number_from_outside_names_a_chunk_or_nothing() {
    let mut t = ChunkTable::new();
    assert!(t.claim(MAX_CHUNKS - 1, 1), "the last chunk");
    for c in [MAX_CHUNKS, MAX_CHUNKS + 1, usize::MAX] {
        assert!(!t.claim(c, 1), "chunk {c}");
        assert!(!t.may_map(c, 1));
    }
    assert_eq!(wiped(), [MAX_CHUNKS - 1], "and nothing outside the table was wiped");
}

/// What the last owner left in a chunk is gone before the next owner can
/// look: the chunk is wiped between the two.
#[test]
fn a_chunk_is_wiped_before_it_changes_hands() {
    let mut t = ChunkTable::new();
    assert!(t.claim(7, 1));
    assert_eq!(wiped(), [7], "what was in memory at boot is unknown: wiped before the first owner");
    t.release_owner(1);
    assert!(t.claim(7, 2));
    assert_eq!(wiped(), [7], "wiped again before the second");
    assert!(!t.claim(7, 3));
    assert_eq!(wiped(), [], "a refused claim wipes nothing: the chunk is its owner's");
}

/// The wipe is the core's `memset`, which refuses memory outside a
/// process's region. No wipe, no grant.
#[test]
fn a_chunk_that_cannot_be_wiped_is_not_handed_over() {
    let mut t = ChunkTable::new();
    machine::refuse_wipes(true);
    assert!(!t.claim(7, 1));
    assert!(!t.may_map(7, 1), "it stays free");
    assert_eq!(t.claim_any(1), None, "nor is another chunk picked in its place");
    assert!(!t.may_map(0, 1));
    machine::refuse_wipes(false);
    assert!(t.claim(7, 1));
    assert_eq!(wiped(), [7]);
}

#[test]
fn any_free_chunk_is_the_lowest_free_one_and_never_an_owned_one() {
    let mut t = ChunkTable::new();
    assert!(t.claim(0, 1) && t.claim(1, 2) && t.claim(3, 1));
    wiped();
    assert_eq!(t.claim_any(5), Some(2));
    assert_eq!(t.claim_any(5), Some(4));
    assert_eq!(wiped(), [2, 4], "each wiped on the way");
    assert!(t.may_map(2, 5) && t.may_map(4, 5));
    assert!(t.may_map(0, 1) && t.may_map(1, 2) && t.may_map(3, 1), "nobody's chunk was touched");
}

#[test]
fn a_container_that_ends_frees_every_chunk_and_nobody_elses() {
    let mut t = ChunkTable::new();
    for c in 0..96 {
        assert!(t.claim(c, (c % 3) as u8));
    }
    t.release_owner(1);
    for c in 0..96 {
        let owner = (c % 3) as u8;
        assert_eq!(t.may_map(c, owner), owner != 1, "chunk {c}");
        assert!(!t.may_map(c, 1), "the container that ended maps nothing");
    }
    t.release_owner(9);
    assert!(t.may_map(0, 0), "ending a container that owns nothing changes nothing");
}

/// With every chunk owned there is none to give, and none is taken away.
#[test]
fn a_full_machine_has_no_chunk_to_give() {
    let mut t = ChunkTable::new();
    for c in 0..MAX_CHUNKS {
        assert!(t.claim(c, (c % 2) as u8));
    }
    assert_eq!(wiped().len(), MAX_CHUNKS);
    assert_eq!(t.claim_any(3), None);
    assert_eq!(wiped(), []);
    assert!(t.may_map(0, 0) && t.may_map(MAX_CHUNKS - 1, 1));
}

/// Any mix of calls on a few chunks and owners. `dirty` is what memory
/// would be: a chunk is dirty from boot and from the moment it is granted
/// (its owner may write anything), and clean only after a wipe.
#[test]
fn the_table_agrees_with_a_plain_model_and_every_grant_is_of_wiped_memory() {
    // One table for every case (it is two million slots): each case starts
    // with the chunks in play free and, like memory at boot, not known clean.
    let mut t = ChunkTable::new();
    let n = 12usize;
    // Chunks past the ones in play are taken, so `claim_any` stays among them.
    for c in n..n + 4 {
        assert!(t.claim(c, 200));
    }
    // (A container ending is a pass over the whole table, so it is the rare
    // step: about ten in a case, each followed by the chunks filling up again.)
    cases(25, |r: &mut Rng| {
        machine::refuse_wipes(false);
        for who in 0..4 {
            t.release_owner(who);
        }
        wiped();
        let mut owner: Vec<Option<u8>> = vec![None; n];
        let mut dirty = vec![true; n];
        for _ in 0..240 {
            let c = r.below(n as u64 + 1) as usize;
            let who = r.below(4) as u8;
            let refuse = r.chance(1, 5);
            machine::refuse_wipes(refuse);
            let granted = match r.below(24) {
                0..=13 => {
                    let free = c < n && owner[c].is_none();
                    let got = t.claim(c, who);
                    assert_eq!(got, free && !refuse, "claim({c}, {who}), wipes refused: {refuse}");
                    got.then_some(c)
                }
                14..=22 if owner.iter().any(Option::is_none) => {
                    let lowest = owner.iter().position(Option::is_none);
                    let got = t.claim_any(who);
                    assert_eq!(got, if refuse { None } else { lowest }, "claim_any({who}), wipes refused: {refuse}");
                    got
                }
                14..=22 => None,
                _ => {
                    t.release_owner(who);
                    for o in owner.iter_mut().filter(|o| **o == Some(who)) {
                        *o = None;
                    }
                    None
                }
            };
            for w in wiped() {
                assert!(w < n && owner[w].is_none(), "chunk {w} was wiped while a container owned it");
                dirty[w] = false;
            }
            if let Some(c) = granted {
                assert!(!dirty[c], "chunk {c} was handed over with its last owner's bytes in it");
                owner[c] = Some(who);
                dirty[c] = true;
            }
            for (c, o) in owner.iter().enumerate() {
                for p in 0..4u8 {
                    assert_eq!(t.may_map(c, p), *o == Some(p), "may_map({c}, {p})");
                }
            }
        }
    });
    machine::refuse_wipes(false);
}
