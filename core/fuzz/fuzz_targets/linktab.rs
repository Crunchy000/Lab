//! The link table (`linktab.rs`) against what ASSURANCE.md claims of it,
//! checked here from a record of what each task was given, not from the
//! table's own specs. Tasks: 0 the gateway, 1 a plain handler, 2 a
//! template with runs 3 and 4, 5 another tenant's template with run 6, 7 a
//! registry runner, 8 a stranger, 9 the egress task, 10 the objects task,
//! 11 the db task.
//! Any sequence of connects (and tagged connects to the services), placements
//! (`warm`, `bind`, `queue`, `refuse`, `oldest_queued`), accepts, reads,
//! writes, polls, shutdowns, retirements and task ends, by any task, on any
//! link number, end or listener:
//!
//! * an end answers only the task that holds it: a read, write, poll or
//!   shutdown by any other task is refused and changes nothing;
//! * a link is made only by a task its listener grants, and its connecting
//!   end is that task's;
//! * a request for a template is accepted only by a run of that template
//!   (`tpl_of`), never by the template, nor another tenant's run; one for a
//!   plain listener only by its task;
//! * what one end writes the other reads, in order, nothing else;
//! * a task that ended holds nothing;
//! * a listener the registry makes (`registry_listener`, only for a task
//!   the table names a registry relay) that reuses a retired one's slot
//!   never gets a request made for the one before it, and `find` answers
//!   only a task the listener grants, with a listener of that name;
//! * a service's listener (the egress, objects or db task's) is
//!   reached only by `connect_tagged` for that service (by any task: the
//!   core counts those before it calls), never by name, by `connect`, or
//!   for another service; the first bytes its acceptor reads are the tag,
//!   and `tagged_of` counts the connecting ends each task holds to it.
#![no_main]

use core_fuzz::linktab::{Listener, Read, Table, ACCEPTOR, CONNECTOR, MAX_TAG, NOBODY, SVC_DB, SVC_EGRESS, SVC_NONE, SVC_OBJECTS};
use core_fuzz::Input;
use libfuzzer_sys::fuzz_target;
use std::collections::HashMap;

const TASKS: u8 = 12;
/// The egress task's listener (task 9's), the objects task's (10's) and
/// the db task's (11's).
const EGRESS: usize = 7;
const OBJECTS: usize = 8;
const DB: usize = 9;
/// Each service: its kind, its listener, its task.
const SERVICES: [(u8, usize, u8); 3] = [(SVC_EGRESS, EGRESS, 9), (SVC_OBJECTS, OBJECTS, 10), (SVC_DB, DB, 11)];

/// What the record says of a link: who holds each end (if anyone), the
/// listener it was made for, and the bytes written each way not yet read.
struct L {
    holder: [Option<u8>; 2],
    lis: usize,
    /// The step it was made at.
    made: usize,
    /// [connector to acceptor, acceptor to connector]
    bytes: [Vec<u8>; 2],
}

fn tpl_of() -> Vec<u8> {
    let mut v = vec![NOBODY; 16];
    v[3] = 2;
    v[4] = 2;
    v[6] = 5;
    v
}

fuzz_target!(|data: &[u8]| {
    let mut i = Input(data);
    let mut t = Table::new(vec![0]);
    // 0: plain (task 1); 1: template 2's; 2, 3: runs 3 and 4's copies of it;
    // 4: template 5's; 5: run 6's copy; 6: runner 7's; 7: the egress
    // task's (9); 8: the objects task's (10); 9: the db task's (11).
    t.add(Listener::new(b"plain".to_vec(), 1, vec![0]));
    t.add(Listener::new(b"api".to_vec(), 2, vec![0]));
    t.add(Listener::copy(b"api".to_vec(), 3, vec![0], 1));
    t.add(Listener::copy(b"api".to_vec(), 4, vec![0], 1));
    t.add(Listener::new(b"other".to_vec(), 5, vec![0]));
    t.add(Listener::copy(b"other".to_vec(), 6, vec![0], 4));
    t.add(Listener::runner(7, vec![0]));
    t.add(Listener::service(b"egress".to_vec(), 9, SVC_EGRESS));
    t.add(Listener::service(b"objects".to_vec(), 10, SVC_OBJECTS));
    t.add(Listener::service(b"db".to_vec(), 11, SVC_DB));
    let mut owner = vec![1u8, 2, 3, 4, 5, 6, 7, 9, 10, 11];
    let mut template = vec![false, true, false, false, true, false, false, false, false, false];
    // Names `find` may answer with (the copies and the runner are not found
    // by name), and the step each listener was last made at.
    let mut names: Vec<Option<&[u8]>> = vec![Some(b"plain"), Some(b"api"), None, None, Some(b"other"), None, None, None, None, None];
    let mut born = vec![0usize; 10];
    // Each service's slot is still its listener (the registry has not made
    // one of its own there).
    let mut live = [true, true, true];
    const POOL: [&[u8]; 9] = [b"plain", b"api", b"other", b"reg-a", b"reg-b", b"", b"egress", b"objects", b"db"];
    let tpl = tpl_of();
    let home = vec![0u8; 16];
    let mut rec: HashMap<usize, L> = HashMap::new();
    let mut step = 0;
    while !i.done() && step < 300 {
        step += 1;
        let caller = i.below(TASKS as usize) as u8;
        let ids: Vec<usize> = rec.keys().copied().collect();
        let id = match i.below(4) {
            0 => i.below(8),
            _ if !ids.is_empty() => ids[i.below(ids.len())],
            _ => i.below(4),
        };
        let side = if i.bool() { CONNECTOR } else { ACCEPTOR };
        match i.u8() % 15 {
            0 | 1 => {
                let j = i.below(10);
                let tm = j < owner.len() && template[j];
                if let Some(id) = t.connect(caller, j, tm) {
                    assert!(j < owner.len() && caller == 0, "task {caller} connected to listener {j}, which does not grant it");
                    assert!(j != EGRESS || !live[0], "connect reached the egress task's listener");
                    assert!(j != OBJECTS || !live[1], "connect reached the objects task's listener");
                    assert!(j != DB || !live[2], "connect reached the db task's listener");
                    // A number names a new link only once neither end of the
                    // old one is held.
                    if let Some(old) = rec.get(&id) {
                        assert!(old.holder == [None, None], "link {id} given out again while held: {:?}", old.holder);
                    }
                    rec.insert(id, L { holder: [Some(caller), None], lis: j, made: step, bytes: [Vec::new(), Vec::new()] });
                }
            }
            2 => {
                let k = i.below(TASKS as usize) as u8;
                let _ = t.bind(id, k, &tpl, 1 + i.below(3) as u32);
            }
            3 => {
                let _ = t.warm(id, 0, i.below(TASKS as usize) as u8, &tpl, &home);
            }
            4 => {
                let _ = t.queue(id, i.bool());
            }
            5 => {
                if i.bool() {
                    t.refuse(id);
                } else {
                    let _ = t.oldest_queued(i.below(8));
                }
            }
            6 | 7 => {
                let j = i.below(10);
                if let Some(id) = t.accept(caller, j) {
                    let l = rec.get_mut(&id).expect("accepted a link never made");
                    assert!(l.holder[ACCEPTOR].is_none(), "link {id} accepted twice");
                    assert!(l.made > born[l.lis], "task {caller} accepted link {id}, made for listener {} before it was made again for another tenant", l.lis);
                    assert!(j < owner.len() && owner[j] == caller, "task {caller} accepted on listener {j}, not its own");
                    let made_for = l.lis;
                    if template[made_for] {
                        assert!(tpl[caller as usize] == owner[made_for], "task {caller} accepted a request for template {} (it runs {})", owner[made_for], tpl[caller as usize]);
                        assert!(caller != owner[made_for], "a template accepted a request meant for its runs");
                    } else {
                        assert_eq!(j, made_for, "a plain listener's request accepted elsewhere");
                    }
                    l.holder[ACCEPTOR] = Some(caller);
                }
            }
            8 => {
                let max = i.below(40);
                let holds = rec.get(&id).is_some_and(|l| l.holder[side] == Some(caller));
                match t.read(caller, id, side, max) {
                    Read::Data(d) => {
                        assert!(holds, "task {caller} read link {id}'s end {side}, which it does not hold");
                        assert!(d.len() <= max && (max == 0 || !d.is_empty()), "read {} bytes for at most {max}", d.len());
                        let l = rec.get_mut(&id).unwrap();
                        let q = &mut l.bytes[1 - side];
                        assert!(q.starts_with(&d), "read {:?} from link {id}, but {:?} was written", d, q);
                        q.drain(..d.len());
                    }
                    Read::Bad => {}
                    _ => assert!(holds, "task {caller} got an answer on link {id}'s end {side}, which it does not hold"),
                }
            }
            9 => {
                let b = i.some(64).to_vec();
                let holds = rec.get(&id).is_some_and(|l| l.holder[side] == Some(caller));
                if let Some(n) = t.write(caller, id, side, &b) {
                    assert!(holds, "task {caller} wrote to link {id}'s end {side}, which it does not hold");
                    assert!(n <= b.len());
                    rec.get_mut(&id).unwrap().bytes[side].extend_from_slice(&b[..n]);
                }
                let (rd, rm) = (t.ready(caller, id, side), t.room(caller, id, side));
                if rd.is_some() || rm.is_some() {
                    assert!(holds, "task {caller} polled link {id}'s end {side}, which it does not hold");
                }
            }
            10 => {
                let close = i.bool();
                let holds = rec.get(&id).is_some_and(|l| l.holder[side] == Some(caller));
                if t.shut(caller, id, side, close) {
                    assert!(holds, "task {caller} shut link {id}'s end {side}, which it does not hold");
                    if close {
                        rec.get_mut(&id).unwrap().holder[side] = None;
                    }
                }
            }
            12 => {
                // The registry makes a listener for a tenant's layer.
                let name = POOL[i.below(POOL.len())];
                let k = i.below(TASKS as usize) as u8;
                let n = t.n_listeners();
                let before: Vec<Option<u8>> = (0..n).map(|j| t.owner_of(j)).collect();
                if let Some(j) = t.registry_listener(caller, name, k) {
                    assert!(caller == 0 && !name.is_empty(), "task {caller} made a registry listener {name:?}");
                    assert!(j <= n && t.owner_of(j) == Some(k));
                    for (n, &(_, slot, _)) in SERVICES.iter().enumerate() {
                        if j == slot {
                            live[n] = false;
                        }
                    }
                    if j < n {
                        assert!(before[j] == Some(NOBODY), "registry listener took slot {j}, held by task {:?}", before[j]);
                        owner[j] = k;
                        template[j] = k == 2 || k == 5;
                        names[j] = Some(name);
                        born[j] = step;
                    } else {
                        owner.push(k);
                        template.push(k == 2 || k == 5);
                        names.push(Some(name));
                        born.push(step);
                    }
                }
            }
            13 => {
                let name = POOL[i.below(POOL.len())];
                if let Some(j) = t.find(caller, name) {
                    assert!(caller == 0, "task {caller} found listener {j}, which does not grant it");
                    assert!(j < names.len() && names[j] == Some(name), "find {name:?} gave listener {j} ({:?})", names.get(j));
                }
                let j = i.below(owner.len() + 1);
                if t.has_pending(caller, j) || t.spent(caller, j) {
                    assert!(t.owner_of(j) == Some(caller));
                }
                for j in t.listeners_of(caller) {
                    assert!(t.owner_of(j) == Some(caller));
                }
                if let Some(c) = t.copy_of(j, caller) {
                    assert!(t.owner_of(c) == Some(caller));
                }
                let _ = (t.queued_at(), t.has_queued(j), t.left_of(j), t.is_registry_relay(caller));
            }
            14 => {
                // A tagged link to a service (an outgoing request, an object
                // call, a database call), or asked for no service or one
                // with no listener.
                let svc = i.below(5) as u8;
                let j = match i.below(5) {
                    0 => i.below(11),
                    1 => EGRESS,
                    2 => DB,
                    _ => OBJECTS,
                };
                let tag = i.some(MAX_TAG + 8).to_vec();
                let before = t.tagged_of(caller, svc);
                if let Some(id) = t.connect_tagged(caller, j, svc, &tag) {
                    assert!(svc != SVC_NONE, "a tagged link for no service, to listener {j}");
                    let ok = SERVICES.iter().any(|&(k, slot, task)| k == svc && j == slot && t.owner_of(j) == Some(task));
                    assert!(ok, "a tagged link for service {svc} to listener {j}, not that service's");
                    assert!(tag.len() <= MAX_TAG, "a tag of {} bytes", tag.len());
                    if let Some(old) = rec.get(&id) {
                        assert!(old.holder == [None, None], "link {id} given out again while held: {:?}", old.holder);
                    }
                    rec.insert(id, L { holder: [Some(caller), None], lis: j, made: step, bytes: [tag, Vec::new()] });
                    assert_eq!(t.tagged_of(caller, svc), before + 1);
                }
                // While a service's slot is its own (not retired, nor made
                // again by the registry), every connecting end held to it.
                for (n, &(k, slot, task)) in SERVICES.iter().enumerate() {
                    if live[n] && t.owner_of(slot) == Some(task) {
                        for c in 0..TASKS {
                            let held = rec.values().filter(|l| l.lis == slot && l.holder[CONNECTOR] == Some(c)).count();
                            assert_eq!(t.tagged_of(c, k), held, "task {c}'s open links to service {k}");
                        }
                    }
                }
            }
            _ => {
                if i.bool() {
                    // A task ends: it holds nothing after.
                    let k = i.below(TASKS as usize) as u8;
                    let _ = t.drop_owner(k);
                    for l in rec.values_mut() {
                        for s in 0..2 {
                            if l.holder[s] == Some(k) {
                                l.holder[s] = None;
                            }
                        }
                    }
                    for (&id, _) in rec.iter() {
                        for s in 0..2 {
                            assert!(t.ready(k, id, s).is_none(), "task {k} ended but still holds link {id}'s end {s}");
                        }
                    }
                } else {
                    let s = i.below(TASKS as usize) as u8;
                    let _ = t.retire(s, i.bool(), i.bool());
                    // A retired listener's slot is free: no task, no name.
                    for (j, nm) in names.iter_mut().enumerate() {
                        if nm.is_some() && t.owner_of(j) == Some(NOBODY) {
                            *nm = None;
                        }
                    }
                }
            }
        }
    }
});
