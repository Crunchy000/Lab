//! The ownership tables as state machines against plain models, under random
//! sequences of operations: the port table (one owner per port, allow-lists,
//! release only your own, release everything on restart), the slot table
//! behind descriptors and sockets (lowest free slot, never overwrite a live
//! one, cap), the thread table on a pool of cores (one thread per core, each
//! under its own task's page tables, tables switched only on an empty core
//! and only to a task pinned there, a task pinned only while it has no
//! thread), and the budgets (never over the cap, exact give-backs).
#![no_main]

use core_fuzz::{policy, slots::Slots, threads, Input};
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
    let mut tt = threads::ThreadTable::new();
    // Each task's core (`pin`): placed at the start, moved only while the
    // task has no thread.
    let mut pinm: Vec<Option<usize>> = vec![None; threads::PROCS];
    for o in 0..4u8 {
        if i.bool() {
            let c = i.below(6);
            assert!(tt.pin(o, c), "pin({o}, {c}) at the start");
            pinm[o as usize] = Some(c);
        }
    }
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
                // A core switches tables: only with no thread on it, and only
                // to a task pinned to it.
                let c = i.below(6);
                let o = i.below(4) as u8;
                let empty = !tt.t.iter().any(|t| matches!(t.st, threads::St::Running(x) | threads::St::Dying(x) if x == c));
                let here = pinm[o as usize] == Some(c);
                let was = tt.sp.get(c).copied();
                let r = tt.install(c, o);
                assert_eq!(r, empty && here, "install({c}, {o}) with the core empty: {empty}, the task pinned there: {here}");
                assert_eq!(tt.sp[c], if r { Some(o) } else { was.flatten() });
            }
            8 => {
                // A task gets a thread, and a core tries to run one.
                if i.bool() {
                    tt.spawn_in(i.below(4) as u8);
                }
                let (t, c) = (i.below(threads::MAX_THREADS), i.below(6));
                let ok = matches!(tt.t[t].st, threads::St::Ready) && tt.sp[c] == Some(tt.t[t].owner)
                    && pinm.get(tt.t[t].owner as usize) == Some(&Some(c))
                    && !tt.t.iter().any(|x| matches!(x.st, threads::St::Running(y) | threads::St::Dying(y) if y == c));
                assert_eq!(tt.dispatch(t, c), ok, "dispatch({t}, {c})");
            }
            9 => {
                let (t, c) = (i.below(threads::MAX_THREADS), i.below(6));
                match i.below(5) {
                    0 => { tt.park(t, c); }
                    1 => { tt.exit(t, c); }
                    2 => tt.kill(i.below(4) as u8),
                    3 => {
                        let o = i.below(4) as u8;
                        let quiet = !tt.t.iter().any(|x| x.owner == o && !matches!(x.st, threads::St::Free));
                        assert_eq!(tt.pin(o, c), quiet, "pin({o}, {c}) with the task quiet: {quiet}");
                        if quiet {
                            pinm[o as usize] = Some(c);
                        }
                    }
                    _ => { tt.wait(t, c, 0x1000); }
                }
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
        // Every thread on a core is under its own task's tables, one per core.
        for c in 0..6 {
            let on: Vec<_> = tt.t.iter().filter(|t| matches!(t.st, threads::St::Running(x) | threads::St::Dying(x) if x == c)).collect();
            assert!(on.len() <= 1, "two threads on core {c}");
            if let Some(t) = on.first() {
                assert_eq!(tt.sp[c], Some(t.owner), "core {c} runs a thread under another task's tables");
                assert_eq!(pinm[t.owner as usize], Some(c), "core {c} runs a thread of a task pinned elsewhere");
            }
        }
        assert_eq!(slots.len(), sm.len());
        for (k, s) in sm.iter().enumerate() {
            assert_eq!(slots.get(k), s.as_ref());
        }
    }
});
