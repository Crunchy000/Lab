//! `slots.rs`: the capped table behind every descriptor and socket table.
//!
//! Proven (ASSURANCE.md): never more than `cap` slots; `insert` fills the
//! lowest vacant slot and touches no other; a full table refuses and
//! changes nothing; `remove` empties exactly one slot. Trusted: `get_mut`.
//!
//! Added here: the same against a plain model, including the trusted
//! `get_mut`, and that a refused value comes back to the caller.

use crate::slots::Slots;
use crate::support::{cases, Rng};

#[test]
fn a_new_entry_takes_the_lowest_vacant_slot() {
    let mut s: Slots<&str> = Slots::new(4);
    assert_eq!(s.insert("a"), Ok(0));
    assert_eq!(s.insert("b"), Ok(1));
    assert_eq!(s.insert("c"), Ok(2));
    assert_eq!(s.remove(1), Some("b"));
    assert_eq!(s.remove(0), Some("a"));
    assert_eq!(s.insert("d"), Ok(0), "the lowest of the two vacant slots");
    assert_eq!(s.insert("e"), Ok(1));
    assert_eq!(s.insert("f"), Ok(3), "then a new slot");
    assert_eq!(s.get(2), Some(&"c"), "the entry that stayed was never moved");
}

#[test]
fn a_full_table_refuses_and_gives_the_value_back() {
    let mut s: Slots<String> = Slots::new(2);
    assert_eq!(s.insert("a".into()), Ok(0));
    assert_eq!(s.insert("b".into()), Ok(1));
    assert_eq!(s.insert("c".into()), Err("c".into()), "the caller keeps what did not fit");
    assert_eq!(s.len(), 2);
    assert_eq!((s.get(0).map(String::as_str), s.get(1).map(String::as_str)), (Some("a"), Some("b")), "nothing was overwritten");
    assert_eq!(s.remove(0), Some("a".into()));
    assert_eq!(s.insert("c".into()), Ok(0), "room again after a remove");
}

#[test]
fn a_table_with_no_room_at_all_holds_nothing() {
    let mut s: Slots<u8> = Slots::new(0);
    assert_eq!(s.insert(1), Err(1));
    assert_eq!(s.len(), 0);
    assert_eq!(s.get(0), None);
}

#[test]
fn a_slot_number_from_outside_names_a_live_entry_or_nothing() {
    let mut s: Slots<u8> = Slots::new(8);
    assert_eq!(s.insert(7), Ok(0));
    assert_eq!(s.insert(8), Ok(1));
    assert_eq!(s.remove(0), Some(7));
    for i in [0usize, 2, 8, 1 << 20, usize::MAX] {
        assert!(!s.is_live(i), "slot {i}");
        assert_eq!(s.get(i), None);
        assert!(s.get_mut(i).is_none());
        assert_eq!(s.remove(i), None);
    }
    assert!(s.is_live(1));
    assert_eq!(s.get(1), Some(&8), "removing nothing removed nothing");
}

#[test]
fn an_entry_changed_in_place_stays_in_its_slot() {
    let mut s: Slots<u32> = Slots::new(4);
    assert_eq!(s.insert(10), Ok(0));
    assert_eq!(s.insert(20), Ok(1));
    *s.get_mut(1).expect("live") += 5;
    assert_eq!((s.get(0), s.get(1)), (Some(&10), Some(&25)));
    assert_eq!(s.len(), 2);
}

#[test]
fn clearing_empties_every_slot() {
    let mut s: Slots<u8> = Slots::new(3);
    for x in 0..3 {
        assert!(s.insert(x).is_ok());
    }
    s.clear();
    assert_eq!(s.len(), 0);
    assert!((0..3).all(|i| !s.is_live(i)));
    assert_eq!(s.insert(9), Ok(0), "and the table starts again from slot 0");
}

/// Any mix of calls against a plain vector of options with the same cap.
#[test]
fn the_table_agrees_with_a_plain_model() {
    cases(500, |r: &mut Rng| {
        let cap = r.below(9) as usize;
        let mut s: Slots<u64> = Slots::new(cap);
        let mut model: Vec<Option<u64>> = Vec::new();
        for step in 0..200u64 {
            let i = r.below(cap as u64 + 2) as usize;
            match r.below(8) {
                0..=3 => {
                    let want = match model.iter().position(Option::is_none) {
                        Some(k) => {
                            model[k] = Some(step);
                            Ok(k)
                        }
                        None if model.len() < cap => {
                            model.push(Some(step));
                            Ok(model.len() - 1)
                        }
                        None => Err(step),
                    };
                    assert_eq!(s.insert(step), want);
                }
                4 | 5 => {
                    let want = model.get_mut(i).and_then(Option::take);
                    assert_eq!(s.remove(i), want);
                }
                6 => {
                    if let Some(x) = s.get_mut(i) {
                        *x += 1000;
                    }
                    if let Some(Some(x)) = model.get_mut(i) {
                        *x += 1000;
                    }
                }
                _ if r.chance(1, 10) => {
                    s.clear();
                    model.clear();
                }
                _ => {}
            }
            assert!(s.len() <= cap, "never more slots than the cap");
            assert_eq!(s.len(), model.len());
            for k in 0..cap + 2 {
                let want = model.get(k).and_then(Option::as_ref);
                assert_eq!(s.get(k), want, "slot {k}");
                assert_eq!(s.is_live(k), want.is_some());
            }
        }
    });
}
