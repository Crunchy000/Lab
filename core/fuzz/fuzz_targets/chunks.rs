//! Each container's chunk table (`chunks.rs`) against a plain map: a fuzzed
//! layout of up to four regions, which `all_apart` accepts exactly when no
//! chunk is in two of them; then `claim`, `release` and `may_map` on the
//! regions' tables give the model's answers, a chunk is wiped (the host
//! model's `zero_phys`, which can be told to refuse) exactly when it is
//! granted (no chunk is ever known clean in a fresh table), a refused wipe
//! hands nothing out, and no chunk is ever held by two tables.
#![no_main]

use core_fuzz::chunks::{all_apart, Region, CHUNK_BYTES, MAX_CHUNKS};
use core_fuzz::machine::{refuse_wipes, take_wipes};
use core_fuzz::Input;
use libfuzzer_sys::fuzz_target;
use std::collections::BTreeMap;

fn start(i: &mut Input) -> usize {
    match i.below(5) {
        0 => MAX_CHUNKS - i.below(8),
        1 => MAX_CHUNKS + i.below(2),
        2 => usize::MAX - i.below(2),
        _ => i.below(24),
    }
}

fuzz_target!(|data: &[u8]| {
    let mut i = Input(data);
    let _ = take_wipes();
    refuse_wipes(false);
    // The layout.
    let n = i.below(5);
    let rs: Vec<(usize, usize)> = (0..n).map(|_| (start(&mut i), i.below(10))).collect();
    let fits = rs.iter().all(|&(f, l)| f.checked_add(l).is_some_and(|e| e <= MAX_CHUNKS));
    let mut count: BTreeMap<usize, u32> = BTreeMap::new();
    if fits {
        for &(f, l) in &rs {
            for c in f..f + l {
                *count.entry(c).or_default() += 1;
            }
        }
    }
    let apart = all_apart(&rs);
    if apart {
        assert!(fits && count.values().all(|&k| k == 1), "accepted overlapping or oversized regions {rs:?}");
    } else if fits && count.values().all(|&k| k == 1) {
        // Refused although no chunk is shared: only for an empty region
        // lying inside another (stricter than needed, never looser).
        assert!(rs.iter().any(|&(f, l)| l == 0 && rs.iter().any(|&(g, m)| g < f && f < g + m)), "refused {rs:?}");
    }
    let mut ts: Vec<Option<Region>> = rs.iter().map(|&(f, l)| Region::new(f, l)).collect();
    for (t, &(f, l)) in ts.iter().zip(&rs) {
        assert_eq!(t.is_some(), f.checked_add(l).is_some_and(|e| e <= MAX_CHUNKS));
    }
    if !apart {
        return;
    }
    // Who holds each chunk, by table.
    let mut held: BTreeMap<usize, usize> = BTreeMap::new();
    let mut steps = 0;
    while !i.done() && steps < 64 && n > 0 {
        steps += 1;
        let k = i.below(n);
        let (f, l) = rs[k];
        let refuse = i.below(5) == 0;
        refuse_wipes(refuse);
        let Some(t) = ts[k].as_mut() else { return };
        match i.u8() % 4 {
            0 | 1 => {
                let c = match i.below(4) {
                    0 => f.wrapping_sub(1),
                    1 => f + l,
                    _ => f + i.below(l.max(1)),
                };
                let ok = c >= f && c < f + l && !held.contains_key(&c) && !refuse;
                assert_eq!(t.claim(c), ok, "claim {c} in table {k}");
                let w = take_wipes();
                let wiped = c >= f && c < f + l && !held.contains_key(&c) && !refuse;
                assert_eq!(w, if wiped { vec![(c as u64 * CHUNK_BYTES, CHUNK_BYTES)] } else { vec![] });
                if ok {
                    held.insert(c, k);
                }
            }
            2 => {
                t.release();
                held.retain(|_, w| *w != k);
                assert!(take_wipes().is_empty(), "release wipes nothing");
            }
            _ => {
                let c = f + i.below(l + 2);
                assert_eq!(t.may_map(c), held.get(&c) == Some(&k));
            }
        }
        // No chunk in two tables, and each table agrees with the model.
        for (j, t) in ts.iter().enumerate() {
            let Some(t) = t else { continue };
            let (f, l) = rs[j];
            for c in f..f + l {
                assert_eq!(t.may_map(c), held.get(&c) == Some(&j), "chunk {c} in table {j}");
            }
        }
    }
    refuse_wipes(false);
});
