//! The ownership tables as state machines against plain models, under random
//! sequences of operations: the port table (one owner per port, allow-lists,
//! release only your own, release everything on restart), the slot table
//! behind descriptors and sockets (lowest free slot, never overwrite a live
//! one, cap), the core table (exclusive cores, placement in a range), and the
//! budgets (never over the cap, exact give-backs).
#![no_main]

use core_fuzz::{cores, policy, slots::Slots, Input};
use libfuzzer_sys::fuzz_target;
use std::collections::BTreeMap;

fuzz_target!(|data: &[u8]| {
    let mut i = Input(data);
    let mut ports = policy::PortTable::new();
    let mut pm: BTreeMap<u16, u8> = BTreeMap::new();
    let allow: [&[u16]; 4] = [&[80, 8080], &[9000], &[], &[1, 2, 3, 80]];
    let mut slots: Slots<u32> = Slots::new(1 + i.below(20));
    let mut zero: Slots<u32> = Slots::new(0);
    assert!(zero.insert(1).is_err(), "a zero-cap table took an entry");
    let mut sm: Vec<Option<u32>> = Vec::new();
    let mut ct = cores::CoreTable::new();
    let mut cm: BTreeMap<usize, u8> = BTreeMap::new();
    let mut b = policy::Budget::new(i.u64() % 10_000);
    let (bcap, mut bused) = (b.cap, 0u64);
    let mut scap_known: Option<usize> = None;
    let mut step = 0u32;
    while !i.done() && step < 400 {
        step += 1;
        match i.u8() % 12 {
            0 | 1 => {
                let port = [80, 8080, 9000, 1, 2, 3, 0, 65535][i.below(8)];
                let owner = i.below(4) as u8;
                let restricted = i.bool();
                let al = allow[owner as usize];
                let g = ports.claim(port, owner, restricted, al);
                let want = if restricted && !al.contains(&port) {
                    policy::Grant::NotAllowed
                } else if pm.contains_key(&port) {
                    policy::Grant::InUse
                } else if pm.len() >= policy::MAX_PORTS {
                    policy::Grant::Full
                } else {
                    policy::Grant::Granted
                };
                assert!(g == want, "claim({port}, {owner}, {restricted})");
                if g == policy::Grant::Granted {
                    pm.insert(port, owner);
                }
            }
            2 => {
                let port = [80, 8080, 9000, 1, 2, 3, 0, 65535][i.below(8)];
                let owner = i.below(4) as u8;
                ports.release(port, owner);
                if pm.get(&port) == Some(&owner) {
                    pm.remove(&port);
                }
            }
            3 => {
                let owner = i.below(4) as u8;
                ports.release_owner(owner);
                pm.retain(|_, o| *o != owner);
            }
            4 | 5 => {
                let x = i.u16() as u32;
                let r = slots.insert(x);
                let free = sm.iter().position(|s| s.is_none());
                match (r, free) {
                    (Ok(k), Some(f)) => {
                        assert_eq!(k, f, "insert did not take the lowest free slot");
                        sm[k] = Some(x);
                    }
                    (Ok(k), None) => {
                        assert_eq!(k, sm.len(), "insert appended somewhere else");
                        sm.push(Some(x));
                    }
                    (Err(_), Some(_)) => panic!("insert refused with a free slot"),
                    (Err(_), None) => {
                        // Full: the cap is the number of slots; it must never change.
                        assert!(*scap_known.get_or_insert(sm.len()) == sm.len(), "cap changed");
                    }
                }
            }
            6 => {
                let k = i.below(24);
                let r = slots.remove(k);
                let want = sm.get_mut(k).and_then(|s| s.take());
                assert_eq!(r, want, "remove({k})");
            }
            7 => {
                let c = i.below(cores::MAX_CORES + 2);
                let o = i.below(4) as u8;
                let r = ct.claim(c, o);
                let want = c < cores::MAX_CORES && !cm.contains_key(&c);
                assert_eq!(r, want, "core claim({c}, {o})");
                if r {
                    cm.insert(c, o);
                }
            }
            8 => {
                let (lo, hi) = (i.below(8), i.below(10));
                let o = i.below(4) as u8;
                match ct.claim_in(lo, hi, o) {
                    Some(c) => {
                        assert!(lo <= c && c < hi && !cm.contains_key(&c), "claim_in gave core {c} of [{lo}, {hi})");
                        cm.insert(c, o);
                    }
                    None => assert!((lo..hi.min(cores::MAX_CORES)).all(|c| cm.contains_key(&c)), "claim_in refused with a free core"),
                }
            }
            9 => {
                let o = i.below(4) as u8;
                ct.release_owner(o);
                cm.retain(|_, x| *x != o);
            }
            10 => {
                let n = i.u64() % 5000;
                if b.take(n) {
                    bused += n;
                } else {
                    assert!(bused + n > bcap, "take({n}) refused with room");
                }
                assert!(b.used == bused && b.used <= b.cap);
            }
            _ => {
                let n = i.u64() % 5000;
                if n <= bused {
                    b.give(n);
                    bused -= n;
                } else {
                    let (o, nn) = (n % (bused + 1), i.u64() % 5000);
                    if b.resize(o, nn) {
                        bused = bused - o + nn;
                    } else {
                        assert!(bused - o + nn > bcap, "resize refused with room");
                    }
                }
                assert!(b.used == bused && b.used <= b.cap);
            }
        }
        // The tables agree with the models after every step.
        for port in [80u16, 8080, 9000, 1, 2, 3, 0, 65535] {
            assert_eq!(ports.owner_of(port), pm.get(&port).copied(), "owner of port {port}");
        }
        for c in 0..10 {
            assert_eq!(ct.owner(c), cm.get(&c).copied(), "owner of core {c}");
            for o in 0..4u8 {
                assert_eq!(ct.may_run(c, o), cm.get(&c) == Some(&o));
            }
        }
        for o in 0..4u8 {
            assert_eq!(ct.holds_none(o), !cm.values().any(|x| *x == o), "holds_none({o})");
        }
        assert_eq!(slots.len(), sm.len());
        for (k, s) in sm.iter().enumerate() {
            assert_eq!(slots.get(k), s.as_ref());
        }
    }
});
