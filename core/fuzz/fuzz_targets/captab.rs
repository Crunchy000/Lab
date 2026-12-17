//! The capability ABI's descriptor table (`captab.rs`) against a plain
//! model and a path resolver written here. Every call does to the table
//! what the model does, slot for slot (the lowest free slot for a new
//! descriptor; only the named slot otherwise). `beneath` gives the path a
//! plain resolver gives: the directory, then the asked path with `.`, `..`
//! and empty components resolved as if the directory were the root. And
//! after every step, every directory and file in the table is checked
//! here to be canonical and at or beneath a directory that was granted:
//! whatever was asked, through `grant_dir`, `grant_tmp`, `open`,
//! `for_clone` or `restore` from any bytes; and every one with the write
//! right is at or beneath a directory granted writable (`grant_tmp`), never
//! only a read-only one.
#![no_main]

use core_fuzz::captab::{Caps, Fd};
use core_fuzz::Input;
use libfuzzer_sys::fuzz_target;

#[derive(Clone, Debug, PartialEq)]
enum M {
    Stdin,
    Stdout,
    Stderr,
    Listener(usize, bool),
    Link(usize, bool),
    Conn(usize),
    Net,
    Dir(Vec<u8>, Option<Vec<u8>>, bool),
    File(Vec<u8>, u64, bool, bool),
}

fn view(f: &Fd) -> M {
    match f {
        Fd::Stdin => M::Stdin,
        Fd::Stdout => M::Stdout,
        Fd::Stderr => M::Stderr,
        Fd::Listener { li, nonblock } => M::Listener(*li, *nonblock),
        Fd::Link { id, nonblock } => M::Link(*id, *nonblock),
        Fd::Conn { id } => M::Conn(*id),
        Fd::Net => M::Net,
        Fd::Dir { path, name, write } => M::Dir(path.clone(), name.clone(), *write),
        Fd::File { path, pos, write, append } => M::File(path.clone(), *pos, *write, *append),
    }
}

/// Canonical: `/`, or `/a/b` with no empty, `.` or `..` component.
fn canonical(p: &[u8]) -> bool {
    if p == b"/" {
        return true;
    }
    p.first() == Some(&b'/') && p[1..].split(|&c| c == b'/').all(|c| !c.is_empty() && c != b"." && c != b"..")
}

fn under(p: &[u8], r: &[u8]) -> bool {
    r == b"/" || p == r || (p.len() > r.len() && p.starts_with(r) && p[r.len()] == b'/')
}

/// `rel` from `base` as if `base` were the root.
fn resolve(base: &[u8], rel: &[u8]) -> Vec<u8> {
    let mut stack: Vec<&[u8]> = Vec::new();
    for c in rel.split(|&c| c == b'/') {
        match c {
            b"" | b"." => {}
            b".." => {
                stack.pop();
            }
            c => stack.push(c),
        }
    }
    if stack.is_empty() {
        return base.to_vec();
    }
    let mut out = if base == b"/" { Vec::new() } else { base.to_vec() };
    for c in stack {
        out.push(b'/');
        out.extend_from_slice(c);
    }
    out
}

const PARTS: [&[u8]; 10] = [b"..", b".", b"", b"etc", b"a", b"b", b"etc2", b"secret", b"x.y", b"..."];

fn path(i: &mut Input, lead: bool) -> Vec<u8> {
    let mut p = Vec::new();
    if lead || i.bool() {
        p.push(b'/');
    }
    for k in 0..i.below(5) {
        if k > 0 {
            p.push(b'/');
        }
        p.extend_from_slice(PARTS[i.below(PARTS.len())]);
    }
    p
}

/// The table as a saved layer keeps it (cap.rs's `saved`, independently).
fn saved(m: &[Option<M>], listeners: &[usize]) -> Option<Vec<u8>> {
    let mut v = Vec::new();
    v.extend_from_slice(&(m.len() as u16).to_le_bytes());
    let text = |v: &mut Vec<u8>, s: &[u8]| {
        v.extend_from_slice(&(s.len() as u16).to_le_bytes());
        v.extend_from_slice(s);
    };
    for e in m {
        match e {
            None => v.push(0),
            Some(M::Stdin) => v.push(1),
            Some(M::Stdout) => v.push(2),
            Some(M::Stderr) => v.push(3),
            Some(M::Listener(li, nb)) => {
                let ord = listeners.iter().position(|l| l == li)?;
                v.extend_from_slice(&[4, ord as u8, *nb as u8]);
            }
            Some(M::Dir(p, n, w)) => {
                v.push(if *w { 7 } else { 5 });
                text(&mut v, p);
                match n {
                    Some(n) => {
                        v.push(1);
                        text(&mut v, n);
                    }
                    None => v.push(0),
                }
            }
            Some(M::File(_, _, true, _)) => return None,
            Some(M::File(p, pos, ..)) => {
                v.push(6);
                text(&mut v, p);
                v.extend_from_slice(&pos.to_le_bytes());
            }
            Some(M::Link(..) | M::Conn(..) | M::Net) => return None,
        }
    }
    Some(v)
}

fn put(m: &mut Vec<Option<M>>, x: M) -> Option<usize> {
    match m.iter().position(|e| e.is_none()) {
        Some(f) => {
            m[f] = Some(x);
            Some(f)
        }
        None if m.len() < 256 => {
            m.push(Some(x));
            Some(m.len() - 1)
        }
        None => None,
    }
}

fn check(t: &Caps, m: &[Option<M>], roots: &[Vec<u8>], wroots: &[Vec<u8>], own: bool) {
    assert!(own || !m.iter().any(|e| matches!(e, Some(M::Net))), "a network descriptor in a table that runs no TCP");
    assert_eq!(t.len(), m.len(), "the table's length");
    for (k, e) in m.iter().enumerate() {
        assert_eq!(t.get(k as u64).map(view), *e, "slot {k}");
        if let Some(M::Dir(p, _, w) | M::File(p, _, w, _)) = e {
            assert!(canonical(p), "slot {k}: {:?} is not canonical", String::from_utf8_lossy(p));
            assert!(roots.iter().any(|r| under(p, r)), "slot {k}: {:?} is beneath no granted directory", String::from_utf8_lossy(p));
            assert!(!*w || wroots.iter().any(|r| under(p, r)), "slot {k}: {:?} has the write right beneath no writable directory", String::from_utf8_lossy(p));
        }
    }
    assert!(t.get(m.len() as u64).is_none() && t.get(u64::MAX).is_none());
}

fuzz_target!(|data: &[u8]| {
    let mut i = Input(data);
    // Does the task run its own TCP (the gateway)? Only then a network
    // descriptor.
    let mut own = i.bool();
    let mut t = Caps::new(own);
    let mut m: Vec<Option<M>> = vec![Some(M::Stdin), Some(M::Stdout), Some(M::Stderr)];
    let mut roots: Vec<Vec<u8>> = Vec::new();
    let mut wroots: Vec<Vec<u8>> = Vec::new();
    let mut step = 0;
    while !i.done() && step < 200 {
        step += 1;
        let fd = match i.below(4) {
            0 => i.u64(),
            _ => i.below(m.len() + 2) as u64,
        };
        match i.u8() % 10 {
            0 => {
                let li = i.below(8);
                assert_eq!(t.grant_listener(li), put(&mut m, M::Listener(li, false)));
            }
            1 => {
                // Granted, read-only or writable: canonical paths only.
                let p = path(&mut i, false);
                let name = i.some(8).to_vec();
                let w = i.u8() % 4 == 0;
                let got = if w { t.grant_tmp(p.clone(), name.clone()) } else { t.grant_dir(p.clone(), name.clone()) };
                if canonical(&p) {
                    let want = put(&mut m, M::Dir(p.clone(), Some(name), w));
                    assert_eq!(got, want, "grant_dir, writable {w}");
                    if want.is_some() {
                        roots.push(p.clone());
                        if w {
                            wroots.push(p);
                        }
                    }
                } else {
                    assert_eq!(got, None, "a path that is not canonical was granted: {:?}", String::from_utf8_lossy(&p));
                }
            }
            2 => {
                let nb = i.bool();
                let got = t.set_nonblock(fd, nb);
                let e = usize::try_from(fd).ok().and_then(|k| m.get_mut(k)).and_then(|e| e.as_mut());
                let want = match e {
                    Some(M::Listener(_, b) | M::Link(_, b)) => {
                        *b = nb;
                        Some(true)
                    }
                    Some(_) => Some(false),
                    None => None,
                };
                assert_eq!(got, want, "set_nonblock({fd})");
            }
            3 => {
                let pos = i.u64();
                let e = usize::try_from(fd).ok().and_then(|k| m.get_mut(k)).and_then(|e| e.as_mut());
                let want = match e {
                    Some(M::File(_, p, ..)) => {
                        *p = pos;
                        true
                    }
                    _ => false,
                };
                assert_eq!(t.set_pos(fd, pos), want, "set_pos({fd})");
            }
            4 => match i.below(3) {
                0 => {
                    let (id, nb) = (i.below(64), i.bool());
                    assert_eq!(t.accepted(id, nb), put(&mut m, M::Link(id, nb)));
                }
                1 => {
                    let id = i.below(64);
                    assert_eq!(t.connected(id), put(&mut m, M::Conn(id)));
                }
                _ => {
                    let want = if own { put(&mut m, M::Net) } else { None };
                    assert_eq!(t.net(), want, "net, own {own}");
                }
            },
            5 | 6 => {
                // An open: beneath a descriptor, then open what it names.
                let rel = path(&mut i, false);
                let dir = i.bool();
                let (w, ap) = (i.bool(), i.bool());
                let base = usize::try_from(fd).ok().and_then(|k| m.get(k)).cloned().flatten();
                match (t.beneath(fd, &rel), base) {
                    (Ok(p), Some(M::Dir(b, _, _))) => {
                        assert_eq!(p, resolve(&b, &rel), "beneath {:?} of {:?}", String::from_utf8_lossy(&rel), String::from_utf8_lossy(&b));
                        let wok = wroots.iter().any(|r| under(&p, r));
                        let got = t.open(p.clone(), dir, w, ap);
                        if w && !wok {
                            assert_eq!(got, Err(true), "an open for writing beneath no writable directory");
                        } else {
                            let want = put(&mut m, if dir { M::Dir(p, None, w) } else { M::File(p, 0, w, w && ap) });
                            assert_eq!(got.ok(), want, "an open beneath a held directory");
                        }
                    }
                    (Err(true), Some(e)) => assert!(!matches!(e, M::Dir(..))),
                    (Err(false), None) => {}
                    (got, base) => panic!("beneath({fd}): {got:?}, the model {base:?}"),
                }
            }
            7 => {
                // An open of any path at all: taken only if beneath a root.
                let lead = i.bool();
                let p = path(&mut i, lead);
                let dir = i.bool();
                let (w, ap) = (i.bool(), i.bool());
                let ok = canonical(&p) && roots.iter().any(|r| under(&p, r)) && (!w || wroots.iter().any(|r| under(&p, r)));
                match t.open(p.clone(), dir, w, ap) {
                    Ok(k) => {
                        assert!(ok, "opened {:?} (write {w}), beneath no directory granted for it", String::from_utf8_lossy(&p));
                        assert_eq!(Some(k), put(&mut m, if dir { M::Dir(p, None, w) } else { M::File(p, 0, w, w && ap) }));
                    }
                    Err(true) => assert!(!ok, "refused {:?}, beneath a granted directory", String::from_utf8_lossy(&p)),
                    Err(false) => assert!(ok && put(&mut m.clone(), M::Stdin).is_none()),
                }
            }
            8 => {
                let want = usize::try_from(fd).ok().and_then(|k| m.get_mut(k)).and_then(|e| e.take());
                assert_eq!(t.close(fd).as_ref().map(view), want, "close({fd})");
                if i.u8() % 16 == 0 {
                    // Fill the table: every new descriptor is then refused.
                    while put(&mut m, M::Link(7, false)).is_some() {
                        assert!(t.accepted(7, false).is_some());
                    }
                    assert_eq!(t.accepted(7, false), None, "a full table took a link");
                }
                let ids: Vec<usize> = m.iter().filter_map(|e| match e {
                    Some(M::Listener(li, _)) => Some(*li),
                    _ => None,
                }).collect();
                assert_eq!(t.listener_ids(), ids, "listener_ids");
                if i.u8() % 64 == 0 {
                    // A task between runs holds nothing.
                    let z = Caps::none();
                    assert_eq!(z.len(), 0);
                    assert!(z.get(0).is_none());
                }
            }
            _ => {
                if i.bool() {
                    // A clone: each listener to its copy, if it has one.
                    let copies: Vec<(usize, usize)> = (0..i.below(6)).map(|_| (i.below(8), 100 + i.below(8))).collect();
                    own = i.bool();
                    t = t.for_clone(&copies, own);
                    for e in m.iter_mut() {
                        *e = match e.take() {
                            Some(M::Link(..) | M::Conn(..) | M::Net) | None => None,
                            Some(M::Listener(li, nb)) => copies.iter().find(|c| c.0 == li).map(|c| M::Listener(c.1, nb)),
                            x => x,
                        };
                    }
                } else {
                    // A restore: of the model's own table (taken as it is, but for
                    // what it may not hold), or of any bytes (refused, or a table
                    // that passes the checks below).
                    let listeners: Vec<usize> = (0..i.below(5)).map(|_| i.below(8)).collect();
                    let b = if i.bool() { saved(&m, &listeners) } else { Some(i.some(200).to_vec()) };
                    if let Some(b) = b {
                        if let Some(r) = t.restore(&b, &listeners) {
                            let n = r.len();
                            let mut rm = Vec::new();
                            for k in 0..n {
                                let e = r.get(k as u64).map(view);
                                match &e {
                                    Some(M::Link(..) | M::Conn(..) | M::Net) => panic!("a restored table holds a link end or its own frames"),
                                    Some(M::Listener(li, _)) => assert!(listeners.contains(li), "a restored listener not the layer's"),
                                    _ => {}
                                }
                                rm.push(e);
                            }
                            check(&r, &rm, &roots, &wroots, own);
                            if i.bool() {
                                t = r;
                                m = rm;
                            }
                        } else if saved(&m, &listeners).as_deref() == Some(&b[..]) {
                            panic!("the table's own saved bytes were refused");
                        }
                    }
                }
            }
        }
        check(&t, &m, &roots, &wroots, own);
    }
});
