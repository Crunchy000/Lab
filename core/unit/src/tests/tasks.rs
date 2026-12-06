//! `tasks.rs`: the table of tasks, each named by a slot and a generation.
//!
//! Proven (ASSURANCE.md): lookup is exact; starting, ending or changing one
//! task leaves every other as it was; an id is never reused; the table never
//! holds more than `cap` slots. Trusted: `get_mut`.
//!
//! Added here: the same against a plain model that remembers every id ever
//! handed out, so a stale id reaching a later task would show.

use std::collections::BTreeSet;

use crate::support::{cases, Rng};
use crate::tasks::Tasks;

#[test]
fn a_task_is_reached_only_by_its_own_id() {
    let mut t: Tasks<&str> = Tasks::new(4);
    let a = t.start("a").expect("room");
    let b = t.start("b").expect("room");
    assert_ne!(a, b);
    assert_eq!(t.get(a.0, a.1), Some(&"a"));
    assert_eq!(t.get(b.0, b.1), Some(&"b"));
    assert_eq!(t.get(a.0, a.1 + 1), None, "the right slot with the wrong generation");
    assert_eq!(t.get(b.0, a.1 + 7), None);
    assert_eq!(t.get(9, 0), None, "a slot that does not exist");
    assert_eq!(t.get(u32::MAX, u32::MAX), None);
}

/// The id of a task that has ended names nothing, even after another task
/// takes its slot: the newcomer has another generation.
#[test]
fn an_ended_tasks_id_never_reaches_the_task_that_takes_its_slot() {
    let mut t: Tasks<&str> = Tasks::new(1);
    let old = t.start("old").expect("room");
    assert_eq!(t.end(old.0, old.1), Some("old"));
    assert_eq!(t.get(old.0, old.1), None);

    let new = t.start("new").expect("the slot is free again");
    assert_eq!(new.0, old.0, "the same slot");
    assert_ne!(new.1, old.1, "another generation");
    assert_eq!(t.get(old.0, old.1), None, "the stale id still names nothing");
    assert!(t.get_mut(old.0, old.1).is_none());
    assert_eq!(t.end(old.0, old.1), None, "and cannot end the new task");
    assert_eq!(t.get(new.0, new.1), Some(&"new"));
}

#[test]
fn ending_a_task_twice_ends_it_once() {
    let mut t: Tasks<u8> = Tasks::new(2);
    let a = t.start(1).expect("room");
    let b = t.start(2).expect("room");
    assert_eq!(t.end(a.0, a.1), Some(1));
    assert_eq!(t.end(a.0, a.1), None);
    assert_eq!(t.end(a.0, a.1 + 1), None, "the vacant slot's new generation names no task either");
    assert_eq!(t.get(b.0, b.1), Some(&2), "the other task never noticed");
}

#[test]
fn a_full_table_refuses_and_gives_the_state_back() {
    let mut t: Tasks<String> = Tasks::new(2);
    let a = t.start("a".into()).expect("room");
    let _b = t.start("b".into()).expect("room");
    assert_eq!(t.start("c".into()), Err("c".into()));
    assert_eq!(t.len(), 2);
    assert_eq!(t.get(a.0, a.1).map(String::as_str), Some("a"), "nothing was overwritten");
    assert_eq!(Tasks::<u8>::new(0).start(1), Err(1), "a table with no room holds nothing");
}

#[test]
fn a_task_changed_in_place_keeps_its_id() {
    let mut t: Tasks<u32> = Tasks::new(2);
    let a = t.start(1).expect("room");
    let b = t.start(2).expect("room");
    *t.get_mut(a.0, a.1).expect("live") = 100;
    assert_eq!(t.get(a.0, a.1), Some(&100));
    assert_eq!(t.get(b.0, b.1), Some(&2));
}

/// Any mix of calls. The model remembers every id ever handed out: a live
/// id must find its own state, and every other id ever seen must find
/// nothing.
#[test]
fn every_id_ever_handed_out_names_its_own_task_or_nothing() {
    cases(400, |r: &mut Rng| {
        let cap = 1 + r.below(5) as usize;
        let mut t: Tasks<u64> = Tasks::new(cap);
        let mut live: Vec<((u32, u32), u64)> = Vec::new();
        let mut ever: BTreeSet<(u32, u32)> = BTreeSet::new();
        for step in 0..300u64 {
            match r.below(5) {
                0 | 1 => match t.start(step) {
                    Ok(id) => {
                        assert!(live.len() < cap, "a full table took one more");
                        assert!(ever.insert(id), "id {id:?} was handed out twice");
                        assert!((id.0 as usize) < cap);
                        live.push((id, step));
                    }
                    Err(back) => {
                        assert_eq!(back, step);
                        assert_eq!(live.len(), cap, "refused with room to spare");
                    }
                },
                2 if !live.is_empty() => {
                    let (id, state) = live.swap_remove(r.below(live.len() as u64) as usize);
                    assert_eq!(t.end(id.0, id.1), Some(state));
                }
                3 if !live.is_empty() => {
                    let k = r.below(live.len() as u64) as usize;
                    let (id, state) = &mut live[k];
                    *state += 1_000_000;
                    *t.get_mut(id.0, id.1).expect("live") += 1_000_000;
                }
                _ => {
                    // An id made up from nothing: it ends a task only if it is that task's id.
                    let id = (r.below(cap as u64 + 1) as u32, r.below(4) as u32);
                    let want = live.iter().position(|(l, _)| *l == id).map(|k| live.swap_remove(k).1);
                    assert_eq!(t.end(id.0, id.1), want);
                }
            }
            assert!(t.len() <= cap);
            for &id in &ever {
                let want = live.iter().find(|(l, _)| *l == id).map(|(_, s)| s);
                assert_eq!(t.get(id.0, id.1), want, "id {id:?}");
            }
        }
    });
}

/// A slot's generation only goes up, so a slot that has been through every
/// generation is retired: handing it out once more would repeat an id.
/// (Four billion starts and ends of one slot, which is why this is not in the
/// default run: `cargo test -- --ignored`, as the nightly job does.)
#[test]
#[ignore = "four billion task starts, about a quarter of a minute"]
fn a_slot_that_has_used_every_generation_is_never_handed_out_again() {
    let mut t: Tasks<u8> = Tasks::new(2);
    let mut generation = 0u32;
    while generation < u32::MAX {
        let id = t.start(7).expect("slot 0 is vacant and has generations left");
        assert_eq!(id, (0, generation));
        assert_eq!(t.end(id.0, id.1), Some(7));
        generation += 1;
    }
    // Slot 0 has no generation left. The next task gets a new slot,
    assert_eq!(t.start(8), Ok((1, 0)));
    // and with every other slot taken there is no room, though slot 0 is vacant.
    assert_eq!(t.start(9), Err(9));
    assert_eq!(t.len(), 2);
    for stale in [0, 1, u32::MAX - 1, u32::MAX] {
        assert_eq!(t.get(0, stale), None, "slot 0, generation {stale}");
    }
}
