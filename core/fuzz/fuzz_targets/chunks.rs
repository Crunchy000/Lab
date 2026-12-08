//! Who owns each 2 MiB chunk of memory (`chunks.rs`) against a plain map:
//! `claim`, `claim_any` (the lowest free chunk), `release_owner` and
//! `may_map` give the model's answers; a chunk is wiped (the host model's
//! `zero_phys`, which can be told to refuse) exactly when it changes hands
//! and is not known clean, and a refused wipe hands nothing out and changes
//! nothing. The table covers all 2^21 chunks, as in the core.
#![no_main]

use core_fuzz::chunks::{ChunkTable, CHUNK_BYTES, MAX_CHUNKS};
use core_fuzz::machine::{refuse_wipes, take_wipes};
use core_fuzz::Input;
use libfuzzer_sys::fuzz_target;
use std::collections::{BTreeMap, BTreeSet};

fn chunk(i: &mut Input, m: &BTreeMap<usize, u8>) -> usize {
    match i.below(6) {
        0 => i.below(8),
        1 => MAX_CHUNKS - 1 - i.below(2),
        2 => MAX_CHUNKS + i.below(2),
        3 => usize::MAX,
        4 => *m.keys().nth(i.below(m.len().max(1))).unwrap_or(&0),
        _ => i.u64() as usize % (MAX_CHUNKS + 4),
    }
}

fuzz_target!(|data: &[u8]| {
    let mut i = Input(data);
    let mut t = ChunkTable::new();
    let _ = take_wipes();
    refuse_wipes(false);
    let mut own: BTreeMap<usize, u8> = BTreeMap::new();
    // Chunks known to hold zeros and owned by no one (`clean`). The core
    // never marks one (memory at boot is unknown), but the table allows it.
    let mut clean: BTreeSet<usize> = BTreeSet::new();
    let mut steps = 0;
    while !i.done() && steps < 64 {
        steps += 1;
        let o = i.u8() % 4;
        let refuse = i.below(5) == 0;
        refuse_wipes(refuse);
        match i.u8() % 8 {
            0 | 1 => {
                let c = chunk(&mut i, &own);
                let free = c < MAX_CHUNKS && !own.contains_key(&c);
                let wipe = free && !clean.contains(&c);
                let ok = free && !(wipe && refuse);
                assert_eq!(t.claim(c, o), ok, "claim {c} for {o}");
                let w = take_wipes();
                assert_eq!(w, if wipe && !refuse { vec![(c as u64 * CHUNK_BYTES, CHUNK_BYTES)] } else { vec![] });
                if ok {
                    own.insert(c, o);
                    clean.remove(&c);
                }
            }
            2 | 3 => {
                let c = (0..).find(|c| !own.contains_key(c)).unwrap();
                let wipe = !clean.contains(&c);
                let ok = !(wipe && refuse);
                assert_eq!(t.claim_any(o), if ok { Some(c) } else { None }, "claim_any for {o}");
                assert_eq!(take_wipes(), if wipe && !refuse { vec![(c as u64 * CHUNK_BYTES, CHUNK_BYTES)] } else { vec![] });
                if ok {
                    own.insert(c, o);
                    clean.remove(&c);
                }
            }
            4 => {
                t.release_owner(o);
                own.retain(|_, w| *w != o);
                assert!(take_wipes().is_empty(), "release wipes nothing");
            }
            5 => {
                // Mark a free chunk clean, as if it were known to hold zeros.
                let c = chunk(&mut i, &own);
                if c < MAX_CHUNKS && !own.contains_key(&c) {
                    t.clean[c] = true;
                    clean.insert(c);
                }
            }
            _ => {
                let c = chunk(&mut i, &own);
                assert_eq!(t.may_map(c, o), own.get(&c) == Some(&o));
            }
        }
        // Spot checks of the whole table against the model.
        for (&c, &w) in &own {
            assert_eq!(t.e[c], Some(w));
            assert!(!t.clean[c]);
        }
        assert_eq!(t.e.iter().take(64).filter(|e| e.is_some()).count(), own.range(..64).count());
    }
    refuse_wipes(false);
    assert_eq!(t.e.iter().filter(|e| e.is_some()).count(), own.len());
});
