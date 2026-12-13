//! The registry's layer ids (`regids.rs`) against a plain model: any
//! sequence of claims, builds, runs started and ended, drops and frees, on
//! any id and for any tenant, including ones not in the file.
//!
//! * an id holds a tenant exactly when it is not free, a process slot's id
//!   never does, and no tenant holds two;
//! * a run starts only on a built layer not being dropped, and a layer is
//!   dropped only with no run under way, and freed only once dropped;
//! * each claim gives its id a generation it never had: whoever saw a
//!   tenant at (id, generation) never sees another one there.
#![no_main]

use core_fuzz::regids::{Ids, BUILDING, DROPPING, FREE, NONE, QUEUED, READY};
use core_fuzz::Input;
use libfuzzer_sys::fuzz_target;
use std::collections::HashMap;

const N: usize = 12;
const FIRST: usize = 4;
const ENTRIES: u32 = 10;

#[derive(Clone, Copy, PartialEq, Debug)]
struct M {
    state: u8,
    entry: u32,
    refs: u32,
}

fuzz_target!(|data: &[u8]| {
    let mut i = Input(data);
    let mut t = Ids::new(N, FIRST, ENTRIES);
    let mut m = [M { state: FREE, entry: NONE, refs: 0 }; N];
    // Every (id, generation) given out, and to whom.
    let mut seen: HashMap<(usize, u64), u32> = HashMap::new();
    let mut step = 0;
    while !i.done() && step < 400 {
        step += 1;
        let s = i.below(N + 2);
        match i.u8() % 8 {
            0 | 1 => {
                let e = i.below(ENTRIES as usize + 2) as u32;
                let holds = m.iter().any(|d| d.entry == e);
                let free = (FIRST..N).any(|x| m[x].state == FREE);
                match t.claim(e) {
                    Some(x) => {
                        assert!(e < ENTRIES && !holds, "tenant {e} given id {x} (it held one: {holds})");
                        assert!((FIRST..N).contains(&x) && m[x].state == FREE, "id {x} given out: {:?}", m[x]);
                        let g = t.get(x).unwrap().gen;
                        assert!(seen.insert((x, g), e).is_none(), "id {x} given out again at generation {g}");
                        m[x] = M { state: QUEUED, entry: e, refs: 0 };
                    }
                    None => assert!(e >= ENTRIES || holds || !free, "tenant {e} refused an id with one free"),
                }
            }
            2 => {
                let q = (0..N).find(|&x| m[x].state == QUEUED);
                let r = t.start_build();
                assert_eq!(r, q, "the first waiting id");
                if let Some(x) = r {
                    m[x].state = BUILDING;
                }
            }
            3 => {
                let ok = s < N && m[s].state == BUILDING;
                assert_eq!(t.built(s), ok);
                if ok {
                    m[s].state = READY;
                }
            }
            4 | 5 => {
                let ok = s < N && m[s].state == READY;
                match t.take(s) {
                    Some((e, g)) => {
                        assert!(ok, "a run of id {s} started: {:?}", m.get(s));
                        assert_eq!(seen.get(&(s, g)), Some(&e), "id {s} at generation {g} is another tenant's");
                        m[s].refs += 1;
                    }
                    None => assert!(!ok, "a run of ready id {s} refused"),
                }
            }
            6 => {
                let ok = s < N && m[s].refs > 0;
                assert_eq!(t.put_back(s), ok);
                if ok {
                    m[s].refs -= 1;
                }
            }
            _ => {
                if i.bool() {
                    let fail = i.bool();
                    let ok = s < N && m[s].refs == 0 && (m[s].state == READY || (fail && m[s].state == BUILDING));
                    assert_eq!(t.drop_start(s, fail), ok, "drop of id {s}: {:?}", m.get(s));
                    if ok {
                        m[s].state = DROPPING;
                    }
                } else {
                    let ok = s < N && m[s].state == DROPPING;
                    assert_eq!(t.release(s), ok);
                    if ok {
                        m[s] = M { state: FREE, entry: NONE, refs: 0 };
                    }
                }
            }
        }
        // The table and the model agree, and what each id holds is what it
        // was given at its generation.
        for x in 0..N {
            let d = t.get(x).unwrap();
            assert_eq!((d.state, d.entry, d.refs), (m[x].state, m[x].entry, m[x].refs), "id {x}");
            assert_eq!(t.entry(x), (d.entry != NONE).then_some(d.entry));
            if d.entry != NONE {
                assert_eq!(seen.get(&(x, d.gen)), Some(&d.entry));
                assert_eq!(t.holder(d.entry), Some(x));
            }
        }
        assert!((0..FIRST).all(|x| m[x].state == FREE));
        assert!(t.get(s).is_some() == (s < N) && t.holder(NONE).is_none());
        assert_eq!(t.any_free(), (FIRST..N).any(|x| m[x].state == FREE));
        let of: Vec<u32> = (0..ENTRIES).filter(|_| i.bool()).collect();
        let runs: u64 = (0..N).filter(|&x| m[x].entry != NONE && of.contains(&m[x].entry)).map(|x| m[x].refs as u64).sum();
        assert_eq!(t.runs_of(&of), runs);
    }
});
