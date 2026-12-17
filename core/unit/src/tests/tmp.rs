//! `guest/tmp.rs`: a run's ephemeral files, the names and directory tree
//! over the verified `files::Store`.
//!
//! Proven underneath (`files.rs`): the cap, the entry limit, every read and
//! write within its file. Unverified, and so the subject here: the map from
//! names to file numbers, the directory tree, rename (a directory moves
//! with everything beneath it), and the count of descriptors that keeps a
//! removed file's bytes until the last is closed.
//!
//! Added here: random sequences of calls on a small namespace, each
//! answered as a plain model of POSIX's files answers it (the same result
//! or error, and the same names, kinds and bytes after every call); a
//! removed file read through its descriptor and its bytes freed only at the
//! last close; the cap and the entry limit met, and nothing changed past
//! them; nothing outside `/tmp` is taken.

use crate::support::{cases, Rng};
use crate::tmp::*;
use std::collections::BTreeMap;

const ENOENT: i64 = 2;
const EEXIST: i64 = 17;
const ENOTDIR: i64 = 20;
const EISDIR: i64 = 21;
const EINVAL: i64 = 22;
const ENOTEMPTY: i64 = 39;
const EBUSY: i64 = 16;

// ---------------------------------------------------------------- model --

#[derive(Clone, Debug, PartialEq)]
enum Ent {
    Dir,
    File(u32),
}

/// POSIX's files, plainly: names to entries, files by number, how many
/// descriptors hold each.
#[derive(Clone, Default)]
struct Model {
    names: BTreeMap<String, Ent>,
    data: BTreeMap<u32, Vec<u8>>,
    opens: BTreeMap<u32, u32>,
    next: u32,
}

fn parent(p: &str) -> &str {
    &p[..p.rfind('/').unwrap()]
}

fn under(p: &str, d: &str) -> bool {
    p.len() > d.len() && p.starts_with(d) && p.as_bytes()[d.len()] == b'/'
}

impl Model {
    fn new() -> Model {
        let mut m = Model::default();
        m.names.insert(ROOT.into(), Ent::Dir);
        m
    }

    fn parent_ok(&self, p: &str) -> Result<(), i64> {
        match self.names.get(parent(p)) {
            Some(Ent::Dir) => Ok(()),
            Some(_) => Err(ENOTDIR),
            None => Err(ENOENT),
        }
    }

    fn empty(&self, d: &str) -> bool {
        !self.names.keys().any(|k| under(k, d))
    }

    fn reap(&mut self, n: u32) {
        let named = self.names.values().any(|e| *e == Ent::File(n));
        if !named && !self.opens.contains_key(&n) {
            self.data.remove(&n);
        }
    }

    fn open(&mut self, p: &str, how: How) -> Result<Option<u32>, i64> {
        let n = match self.names.get(p).cloned() {
            Some(Ent::Dir) => {
                if how.create && how.excl {
                    return Err(EEXIST);
                }
                if how.trunc {
                    return Err(EISDIR);
                }
                return Ok(None);
            }
            Some(Ent::File(n)) => {
                if how.create && how.excl {
                    return Err(EEXIST);
                }
                if how.dir {
                    return Err(ENOTDIR);
                }
                if how.trunc {
                    self.data.insert(n, Vec::new());
                }
                n
            }
            None => {
                if !how.create {
                    return Err(ENOENT);
                }
                if how.dir {
                    return Err(EINVAL);
                }
                self.parent_ok(p)?;
                let n = self.next;
                self.next += 1;
                self.data.insert(n, Vec::new());
                self.names.insert(p.into(), Ent::File(n));
                n
            }
        };
        *self.opens.entry(n).or_insert(0) += 1;
        Ok(Some(n))
    }

    fn close(&mut self, n: u32) {
        let c = self.opens.get_mut(&n).unwrap();
        *c -= 1;
        if *c == 0 {
            self.opens.remove(&n);
            self.reap(n);
        }
    }

    fn mkdir(&mut self, p: &str) -> Result<(), i64> {
        if self.names.contains_key(p) {
            return Err(EEXIST);
        }
        self.parent_ok(p)?;
        self.names.insert(p.into(), Ent::Dir);
        Ok(())
    }

    fn unlink(&mut self, p: &str) -> Result<(), i64> {
        match self.names.get(p).cloned() {
            Some(Ent::Dir) => Err(EISDIR),
            None => Err(ENOENT),
            Some(Ent::File(n)) => {
                self.names.remove(p);
                self.reap(n);
                Ok(())
            }
        }
    }

    fn rmdir(&mut self, p: &str) -> Result<(), i64> {
        if p == ROOT {
            return Err(EBUSY);
        }
        match self.names.get(p) {
            Some(Ent::File(_)) => Err(ENOTDIR),
            None => Err(ENOENT),
            Some(Ent::Dir) if !self.empty(p) => Err(ENOTEMPTY),
            Some(Ent::Dir) => {
                self.names.remove(p);
                Ok(())
            }
        }
    }

    fn rename(&mut self, from: &str, to: &str) -> Result<(), i64> {
        if from == ROOT || to == ROOT {
            return Err(EBUSY);
        }
        let src = self.names.get(from).cloned().ok_or(ENOENT)?;
        self.parent_ok(to)?;
        if from == to {
            return Ok(());
        }
        match src {
            Ent::Dir => {
                if under(to, from) {
                    return Err(EINVAL);
                }
                match self.names.get(to) {
                    Some(Ent::File(_)) => return Err(ENOTDIR),
                    Some(Ent::Dir) if !self.empty(to) => return Err(ENOTEMPTY),
                    _ => {}
                }
                self.names.remove(to);
                let moving: Vec<(String, Ent)> = self.names.iter().filter(|(k, _)| *k == from || under(k, from)).map(|(k, v)| (k.clone(), v.clone())).collect();
                for (k, _) in &moving {
                    self.names.remove(k);
                }
                for (k, v) in moving {
                    self.names.insert(format!("{to}{}", &k[from.len()..]), v);
                }
                Ok(())
            }
            Ent::File(n) => {
                if self.names.get(to) == Some(&Ent::Dir) {
                    return Err(EISDIR);
                }
                self.names.remove(from);
                if let Some(Ent::File(old)) = self.names.insert(to.into(), Ent::File(n)) {
                    if old != n {
                        self.reap(old);
                    }
                }
                Ok(())
            }
        }
    }

    fn bytes(&self) -> u64 {
        self.data.values().map(|v| v.len() as u64).sum()
    }
}

// ------------------------------------------------------------ comparing --

/// Every name's kind and bytes, as `Tmp` shows them through `stat`,
/// `list` and a read by number.
fn view(t: &Tmp) -> BTreeMap<String, Option<Vec<u8>>> {
    let mut out = BTreeMap::new();
    let mut todo = vec![String::from(ROOT)];
    while let Some(d) = todo.pop() {
        out.insert(d.clone(), None);
        for (name, dir) in t.list(&d) {
            let p = format!("{d}/{name}");
            let st = t.stat(&p).expect("a listed name stats");
            assert_eq!(st.dir, dir, "list and stat agree on {p}");
            if dir {
                todo.push(p);
            } else {
                let b = t.read(st.id, 0, st.size as usize).expect("a named file reads");
                assert_eq!(b.len() as u64, st.size);
                out.insert(p, Some(b));
            }
        }
    }
    out
}

fn model_view(m: &Model) -> BTreeMap<String, Option<Vec<u8>>> {
    m.names
        .iter()
        .map(|(k, v)| {
            (
                k.clone(),
                match v {
                    Ent::Dir => None,
                    Ent::File(n) => Some(m.data[n].clone()),
                },
            )
        })
        .collect()
}

const PARTS: [&str; 4] = ["a", "b", "c", "d"];

fn path(r: &mut Rng) -> String {
    let mut p = String::from(ROOT);
    for _ in 0..r.below(4) {
        p.push('/');
        p.push_str(PARTS[r.below(PARTS.len() as u64) as usize]);
    }
    p
}

fn how(r: &mut Rng) -> How {
    How { create: r.below(2) == 0, excl: r.below(4) == 0, trunc: r.below(4) == 0, dir: r.below(6) == 0 }
}

// ---------------------------------------------------------------- tests --

#[test]
fn random_calls_do_what_posix_files_do() {
    cases(300, |r| {
        let mut t = Tmp::new(1 << 20);
        let mut m = Model::new();
        // Open descriptors: (Tmp's number, the model's).
        let mut held: Vec<(usize, u32)> = Vec::new();
        for _ in 0..60 {
            match r.below(9) {
                0 | 1 => {
                    let (p, h) = (path(r), how(r));
                    let got = t.open(&p, h);
                    let want = m.open(&p, h);
                    match (got, want) {
                        (Ok(Node::Dir), Ok(None)) => {}
                        (Ok(Node::File(id)), Ok(Some(n))) => held.push((id, n)),
                        (Err(g), Err(w)) if g == w => {}
                        (g, w) => panic!("open {p} {h:?}: {g:?}, the model {w:?}"),
                    }
                }
                2 if !held.is_empty() => {
                    let (id, n) = held.swap_remove(r.below(held.len() as u64) as usize);
                    t.close(id);
                    m.close(n);
                }
                3 if !held.is_empty() => {
                    let (id, n) = held[r.below(held.len() as u64) as usize];
                    let off = r.below(64);
                    let data: Vec<u8> = (0..r.below(40)).map(|_| r.below(256) as u8).collect();
                    assert_eq!(t.write(id, off, &data), Ok(data.len()));
                    let f = m.data.get_mut(&n).unwrap();
                    let end = off as usize + data.len();
                    if f.len() < end {
                        f.resize(end, 0);
                    }
                    f[off as usize..end].copy_from_slice(&data);
                    // A held file reads the same, named or not.
                    assert_eq!(t.read(id, 0, 1 << 20).unwrap(), m.data[&n]);
                }
                4 if !held.is_empty() => {
                    let (id, n) = held[r.below(held.len() as u64) as usize];
                    let len = r.below(80);
                    assert_eq!(t.truncate(id, len), Ok(()));
                    m.data.get_mut(&n).unwrap().resize(len as usize, 0);
                }
                5 => {
                    let p = path(r);
                    assert_eq!(t.mkdir(&p), m.mkdir(&p), "mkdir {p}");
                }
                6 => {
                    let p = path(r);
                    assert_eq!(t.unlink(&p), m.unlink(&p), "unlink {p}");
                }
                7 => {
                    let p = path(r);
                    assert_eq!(t.rmdir(&p), m.rmdir(&p), "rmdir {p}");
                }
                _ => {
                    let (a, b) = (path(r), path(r));
                    assert_eq!(t.rename(&a, &b), m.rename(&a, &b), "rename {a} {b}");
                }
            }
            assert_eq!(view(&t), model_view(&m));
            assert_eq!(t.used(), m.bytes(), "the bytes held: every named or open file's, and no more");
        }
        for (id, n) in held.drain(..) {
            t.close(id);
            m.close(n);
        }
        assert_eq!(t.used(), m.bytes());
    });
}

#[test]
fn a_removed_file_lives_while_a_descriptor_holds_it() {
    let mut t = Tmp::new(1 << 20);
    let Ok(Node::File(id)) = t.open("/tmp/x", How { create: true, ..How::default() }) else { panic!() };
    let Ok(Node::File(id2)) = t.open("/tmp/x", How::default()) else { panic!() };
    assert_eq!(id, id2, "one file, opened twice");
    assert_eq!(t.write(id, 0, b"kept"), Ok(4));
    assert_eq!(t.unlink("/tmp/x"), Ok(()));
    assert_eq!(t.stat("/tmp/x"), None, "its name is gone");
    assert_eq!(t.read(id, 0, 10).as_deref(), Some(&b"kept"[..]), "it reads through its descriptor");
    assert_eq!(t.used(), 4, "and its bytes still count");
    t.close(id);
    assert_eq!(t.read(id2, 0, 10).as_deref(), Some(&b"kept"[..]), "while one descriptor holds it");
    t.close(id2);
    assert_eq!(t.used(), 0, "the last close frees it");
    assert_eq!(t.read(id, 0, 10), None);
}

#[test]
fn a_file_replaced_by_rename_lives_while_held() {
    let mut t = Tmp::new(1 << 20);
    let c = How { create: true, ..How::default() };
    let Ok(Node::File(a)) = t.open("/tmp/a", c) else { panic!() };
    let Ok(Node::File(b)) = t.open("/tmp/b", c) else { panic!() };
    t.write(a, 0, b"aa").unwrap();
    t.write(b, 0, b"bbb").unwrap();
    t.close(a);
    assert_eq!(t.rename("/tmp/a", "/tmp/b"), Ok(()));
    assert_eq!(t.read(b, 0, 10).as_deref(), Some(&b"bbb"[..]), "the replaced file, through its descriptor");
    assert_eq!(t.stat("/tmp/b").map(|s| s.size), Some(2), "the name is the moved file's");
    t.close(b);
    assert_eq!(t.used(), 2);
}

#[test]
fn a_directory_moves_with_what_is_beneath_it() {
    let mut t = Tmp::new(1 << 20);
    t.mkdir("/tmp/d").unwrap();
    t.mkdir("/tmp/d/e").unwrap();
    let Ok(Node::File(f)) = t.open("/tmp/d/e/f", How { create: true, ..How::default() }) else { panic!() };
    t.write(f, 0, b"x").unwrap();
    t.mkdir("/tmp/dd").unwrap();
    assert_eq!(t.rename("/tmp/d", "/tmp/d/e/g"), Err(EINVAL), "not beneath itself");
    assert_eq!(t.rename("/tmp/d", "/tmp/dd"), Ok(()), "over an empty directory");
    assert!(t.stat("/tmp/d").is_none() && t.stat("/tmp/dd/e/f").is_some_and(|s| s.size == 1));
    assert_eq!(t.read(f, 0, 1).as_deref(), Some(&b"x"[..]), "a descriptor follows its file");
    assert_eq!(t.rename("/tmp/dd", "/tmp/ddx"), Ok(()));
    // `/tmp/dd` is not a prefix of `/tmp/ddx`'s children's old names.
    assert!(t.stat("/tmp/ddx/e/f").is_some() && t.list("/tmp").iter().map(|(n, _)| n.as_str()).collect::<Vec<_>>() == ["ddx"]);
}

#[test]
fn the_cap_holds_and_a_refused_write_changes_nothing() {
    let mut t = Tmp::new(64 * 1024);
    assert_eq!(t.cap(), 64 * 1024);
    let Ok(Node::File(f)) = t.open("/tmp/big", How { create: true, ..How::default() }) else { panic!() };
    assert_eq!(t.write(f, 0, &[7u8; 60 * 1024]), Ok(60 * 1024));
    assert!(t.write(f, 60 * 1024, &[7u8; 8 * 1024]).is_err(), "past 64 KiB");
    assert!(t.truncate(f, 1 << 20).is_err());
    assert_eq!(t.size(f), Some(60 * 1024), "nothing changed");
    let Ok(Node::File(g)) = t.open("/tmp/g", How { create: true, ..How::default() }) else { panic!() };
    assert!(t.write(g, 0, &[1u8; 8 * 1024]).is_err(), "nor in another file");
    assert_eq!(t.write(g, 0, &[1u8; 4 * 1024]), Ok(4 * 1024), "up to the cap");
    t.close(f);
    t.unlink("/tmp/big").unwrap();
    assert_eq!(t.used(), 4 * 1024, "removed and closed, its bytes are free");
}

#[test]
fn files_and_directories_stop_at_the_entry_limit() {
    let mut t = Tmp::new(1 << 20);
    let mut made = 0;
    for i in 0..1000 {
        let r = if i % 2 == 0 { t.mkdir(&format!("/tmp/d{i}")) } else { t.open(&format!("/tmp/f{i}"), How { create: true, ..How::default() }).map(|_| ()) };
        if r.is_err() {
            assert_eq!(r, Err(ENOSPC));
            break;
        }
        made += 1;
    }
    assert_eq!(made as u64, crate::files::MAX_ENTRIES);
    assert_eq!(t.list("/tmp").len() as u64, crate::files::MAX_ENTRIES, "and none was half made");
}

#[test]
fn nothing_outside_tmp_is_taken() {
    let mut t = Tmp::new(1 << 20);
    let c = How { create: true, ..How::default() };
    assert_eq!(t.open("/etc/x", c), Err(EINVAL));
    assert_eq!(t.open("/tmpx", c), Err(EINVAL));
    assert_eq!(t.mkdir("/tmpx"), Err(EINVAL));
    assert_eq!(t.rename("/tmp/a", "/etc/a"), Err(EINVAL));
    assert_eq!(t.rmdir("/tmp"), Err(EBUSY));
    assert_eq!(t.rename("/tmp", "/tmp/x"), Err(EBUSY));
    assert!(within("/tmp") && within("/tmp/a") && !within("/tmpa") && !within("/") && !within("/etc/tmp"));
}

#[test]
fn the_cap_is_at_most_three_quarters_of_the_slots_share() {
    assert_eq!(cap_for(64, 8 << 20), 64 * 1024);
    assert_eq!(cap_for(1 << 20, 8 << 20), 6 << 20);
    assert_eq!(cap_for(u64::MAX, u64::MAX), crate::files::MAX_BYTES);
    assert_eq!(cap_for(1, 0), 0);
}
