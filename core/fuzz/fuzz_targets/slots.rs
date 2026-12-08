//! The slot table behind every descriptor, socket and process table
//! (`slots.rs`) against a plain model: insert takes the lowest free slot or
//! appends below the cap and never overwrites a live one; remove, get,
//! get_mut, is_live and clear do exactly what they say to that slot and
//! nothing to the others; the table never grows past its cap. `get_mut` is
//! trusted (`external_body`), so here it is the one that must keep every
//! other slot as it was.
#![no_main]

use core_fuzz::slots::Slots;
use core_fuzz::Input;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut i = Input(data);
    let cap = [0, 1, 2, 7, 32][i.below(5)];
    let mut s: Slots<u32> = Slots::new(cap);
    let mut m: Vec<Option<u32>> = Vec::new();
    let mut step = 0;
    while !i.done() && step < 300 {
        step += 1;
        let k = match i.below(4) {
            0 => i.below(m.len() + 1),
            1 => i.below(cap + 3),
            2 => usize::MAX,
            _ => m.len().saturating_sub(1),
        };
        match i.u8() % 7 {
            0 | 1 => {
                let x = i.u16() as u32;
                let want = match m.iter().position(|e| e.is_none()) {
                    Some(f) => Some(f),
                    None if m.len() < cap => Some(m.len()),
                    None => None,
                };
                match (s.insert(x), want) {
                    (Ok(got), Some(w)) => {
                        assert_eq!(got, w, "insert took slot {got}, not {w}");
                        if w == m.len() {
                            m.push(Some(x));
                        } else {
                            m[w] = Some(x);
                        }
                    }
                    (Err(back), None) => assert_eq!(back, x, "a refused insert gave back something else"),
                    (got, want) => panic!("insert: {got:?}, the model {want:?}"),
                }
            }
            2 => {
                let want = m.get_mut(k).and_then(|e| e.take());
                assert_eq!(s.remove(k), want, "remove({k})");
            }
            3 => {
                let x = i.u16() as u32;
                match (s.get_mut(k), m.get_mut(k).and_then(|e| e.as_mut())) {
                    (Some(a), Some(b)) => {
                        assert_eq!(*a, *b, "get_mut({k})");
                        *a = x;
                        *b = x;
                    }
                    (None, None) => {}
                    (a, b) => panic!("get_mut({k}): {a:?}, the model {b:?}"),
                }
            }
            4 => {
                assert_eq!(s.is_live(k), matches!(m.get(k), Some(Some(_))), "is_live({k})");
                assert_eq!(s.get(k), m.get(k).and_then(|e| e.as_ref()), "get({k})");
            }
            5 => {
                if i.u8() % 8 == 0 {
                    s.clear();
                    m.clear();
                }
            }
            _ => {}
        }
        assert_eq!(s.len(), m.len());
        assert!(s.len() <= cap, "the table grew past its cap");
        for (j, e) in m.iter().enumerate() {
            assert_eq!(s.get(j), e.as_ref(), "slot {j}");
            assert_eq!(s.is_live(j), e.is_some(), "slot {j}");
        }
    }
});
