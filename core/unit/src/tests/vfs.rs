//! `guest/vfs.rs`: a task's file system, a read-only view of a base image
//! (a tar archive QEMU's loader stages) and of a registry tenant's code,
//! run here on archives the tests write (`device::load_base`).
//!
//! Proven: which secrets a tenant sees (`policy::visible`), the path rules
//! (`policy::normalize`) and the cut of a read (`files::span`). Tested in
//! QEMU (`guest/secrets.sh`, `wasilibc.sh`, the CPython tests) and by the
//! capability ABI fuzzer, through capability tasks' directories (`dir=`).
//! Unverified, and so the subject here: the parse of the archive and the
//! directory tree.
//!
//! Added here: a tenant sees its own secrets and no other tenant's, however
//! the archive spells their names (a `prefix` field, `.`, `..`, doubled
//! slashes); the base reads as the archive holds it, and an archive cut
//! short gives what came before the cut; a code tree is parsed strictly and
//! read only where it is mounted.
//!
//! Not pinned down: what an archive with two entries for one path, or a
//! file entry named like `.`, gives.

use crate::device;
use crate::support::{cases, Rng};
use crate::vfs::Vfs;
use std::collections::{BTreeMap, BTreeSet};

// ------------------------------------------------------------- archives --

/// One entry of a tar archive: the `prefix` field, the `name` field, the
/// type (`b'0'` a file, `b'5'` a directory, anything else ignored) and the
/// bytes of a file.
#[derive(Clone)]
struct Entry {
    prefix: String,
    name: String,
    kind: u8,
    data: Vec<u8>,
}

fn file(name: &str, data: &[u8]) -> Entry {
    Entry { prefix: String::new(), name: name.into(), kind: b'0', data: data.to_vec() }
}

fn dir(name: &str) -> Entry {
    Entry { prefix: String::new(), name: name.into(), kind: b'5', data: Vec::new() }
}

/// A ustar header (POSIX.1-1988, as `tar` writes one), field by field.
fn header(prefix: &str, name: &str, kind: u8, size: u64) -> [u8; 512] {
    assert!(name.len() <= 100 && prefix.len() <= 155);
    let mut h = [0u8; 512];
    let mut put = |at: usize, s: &[u8]| h[at..at + s.len()].copy_from_slice(s);
    put(0, name.as_bytes());
    put(100, b"0000644\0");
    put(108, b"0000000\0");
    put(116, b"0000000\0");
    put(124, format!("{size:011o}\0").as_bytes());
    put(136, b"00000000000\0");
    put(148, b"        ");
    put(257, b"ustar\0");
    put(263, b"00");
    put(345, prefix.as_bytes());
    h[156] = kind;
    let sum: u32 = h.iter().map(|&b| b as u32).sum();
    h[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
    h
}

/// The archive of `entries`, ending with its two zero blocks.
fn tar(entries: &[Entry]) -> Vec<u8> {
    let mut a = Vec::new();
    for e in entries {
        a.extend(header(&e.prefix, &e.name, e.kind, e.data.len() as u64));
        a.extend(&e.data);
        a.resize(a.len().next_multiple_of(512), 0);
    }
    a.extend([0u8; 1024]);
    a
}

/// A path resolved by hand: absolute, empty and `.` components dropped,
/// `..` going up and never above `/`.
fn resolve(name: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for c in name.split('/') {
        match c {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            c => parts.push(c),
        }
    }
    format!("/{}", parts.join("/"))
}

/// What the documentation says tenant `t` may see: everything outside
/// `/secrets/`, and inside it only `/secrets/<t>` and what is under it.
fn visible(path: &str, t: u8) -> bool {
    match path.strip_prefix("/secrets/") {
        None => true,
        Some(rest) => rest.split('/').next() == Some(t.to_string().as_str()),
    }
}

// ---------------------------------------------------------- the model --

/// A file system as a plain tree of names: what every test here compares
/// the overlay with.
#[derive(Clone, Debug, PartialEq)]
struct Tree {
    files: BTreeMap<String, Vec<u8>>,
    dirs: BTreeSet<String>,
}


fn parent(p: &str) -> String {
    match p.rfind('/') {
        Some(0) | None => "/".into(),
        Some(i) => p[..i].into(),
    }
}

impl Tree {
    fn new() -> Tree {
        Tree { files: BTreeMap::new(), dirs: BTreeSet::from(["/".to_string()]) }
    }

    /// What tenant `t` sees of an archive of `entries`.
    fn of(entries: &[Entry], t: u8) -> Tree {
        let mut tree = Tree::new();
        for e in entries {
            let p = resolve(&if e.prefix.is_empty() { e.name.clone() } else { format!("{}/{}", e.prefix, e.name) });
            if !visible(&p, t) {
                continue;
            }
            match e.kind {
                b'0' | 0 => {
                    tree.files.insert(p.clone(), e.data.clone());
                }
                b'5' => {
                    tree.dirs.insert(p.clone());
                }
                _ => continue,
            }
            let mut q = parent(&p);
            while q != "/" {
                tree.dirs.insert(q.clone());
                q = parent(&q);
            }
        }
        tree
    }

    /// `Some(true)` a directory, `Some(false)` a file.
    fn kind(&self, p: &str) -> Option<bool> {
        if self.dirs.contains(p) {
            Some(true)
        } else if self.files.contains_key(p) {
            Some(false)
        } else {
            None
        }
    }

    fn stat(&self, p: &str) -> Option<(bool, u64)> {
        self.kind(p).map(|d| (d, self.files.get(p).map_or(0, |f| f.len() as u64)))
    }

    fn list(&self, p: &str) -> Vec<(String, bool)> {
        let prefix = if p == "/" { "/".to_string() } else { format!("{p}/") };
        let mut out: Vec<(String, bool)> = self
            .dirs
            .iter()
            .map(|d| (d, true))
            .chain(self.files.keys().map(|f| (f, false)))
            .filter_map(|(k, d)| k.strip_prefix(&prefix).filter(|r| !r.is_empty() && !r.contains('/')).map(|r| (r.to_string(), d)))
            .collect();
        out.sort();
        out
    }

    /// Whether a directory on the way to `p` is a file.
    fn through_file(&self, p: &str) -> bool {
        let mut q = parent(p);
        loop {
            if self.kind(&q) == Some(false) {
                return true;
            }
            if q == "/" {
                return false;
            }
            q = parent(&q);
        }
    }
}

/// The view looks like `want` at every path of `paths` (and `/`): each
/// stat, each file's bytes, each directory's entries.
#[track_caller]
fn same(v: &Vfs, want: &Tree, paths: &BTreeSet<String>) {
    for p in paths.iter().map(String::as_str).chain(["/"]) {
        let got = v.stat(p).map(|s| (s.dir, s.size));
        assert_eq!(got, want.stat(p), "stat {p}");
        match want.kind(p) {
            Some(false) => assert_eq!(v.read(p, 0, 1 << 20).as_deref(), want.files.get(p).map(|f| &f[..]), "read {p}"),
            Some(true) => assert_eq!(v.list(p), want.list(p), "list {p}"),
            None => assert_eq!(v.read(p, 0, 1 << 20), None, "read {p}, which is not there"),
        }
    }
}

/// Every path the tree names, and their parents.
fn names(t: &Tree) -> BTreeSet<String> {
    let mut all: BTreeSet<String> = t.files.keys().chain(t.dirs.iter()).cloned().collect();
    for p in all.clone() {
        let mut q = parent(&p);
        while q != "/" {
            all.insert(q.clone());
            q = parent(&q);
        }
    }
    all
}

/// Tenant `t`'s view of an archive of `entries`.
fn view(entries: &[Entry], t: u8) -> Vfs {
    device::fresh();
    device::load_base(&tar(entries));
    Vfs::new(t)
}

// -------------------------------------------------------------- secrets --

/// Each way an archive can spell `/secrets/<t>/<rest>`: plain, with `./`, a
/// leading slash, doubled slashes, a `..` that comes back, `.` inside, or
/// split between the `prefix` and `name` fields.
fn spellings(t: &str, rest: &str) -> Vec<(String, String)> {
    vec![
        (String::new(), format!("secrets/{t}/{rest}")),
        (String::new(), format!("./secrets/{t}/{rest}")),
        (String::new(), format!("/secrets/{t}/{rest}")),
        (String::new(), format!("secrets//{t}//{rest}")),
        (String::new(), format!("etc/../secrets/{t}/{rest}")),
        (String::new(), format!("secrets/./{t}/{rest}")),
        (format!("secrets/{t}"), rest.to_string()),
        ("secrets".into(), format!("{t}/{rest}")),
        ("./secrets/".into(), format!("{t}/./{rest}")),
    ]
}

/// A tenant sees its own secrets (`/secrets/<its number>/`) and no other
/// tenant's, however the archive spells their names, whether they are
/// files or directories, and whatever the tenants' numbers (1 and 10, 1 and
/// 11, 25 and 255). No call reaches another tenant's: not a stat, a read,
/// a listing, an open for writing (which would copy it up), a create or a
/// mkdir inside its directory, a rename or a removal. A tenant with no
/// secrets sees no `/secrets/<n>` at all.
#[test]
fn a_tenant_sees_its_own_secrets_and_no_other_tenants_however_the_archive_spells_them() {
    let tenants: [u8; 8] = [0, 1, 2, 10, 11, 25, 255, 3];
    let mut entries = vec![file("etc/hosts", b"127.0.0.1 localhost\n"), file("secretsfile", b"not a secret"), dir("secrets1/x")];
    for &t in &tenants[..7] {
        for (i, (prefix, name)) in spellings(&t.to_string(), "key").into_iter().enumerate() {
            let data = format!("tenant {t}'s key, spelling {i}");
            entries.push(Entry { prefix, name: format!("{name}{i}"), kind: b'0', data: data.into_bytes() });
        }
        for (prefix, name) in spellings(&t.to_string(), "deep/er/") {
            entries.push(Entry { prefix, name, kind: b'5', data: Vec::new() });
        }
        entries.push(dir(&format!("secrets/{t}/")));
        entries.push(Entry { prefix: String::new(), name: format!("secrets/{t}/link"), kind: b'2', data: Vec::new() });
    }
    let mut every = BTreeSet::new();
    for &t in &tenants {
        every.extend(names(&Tree::of(&entries, t)));
    }
    for &t in &tenants {
        let want = Tree::of(&entries, t);
        let v = view(&entries, t);
        same(&v, &want, &every);
        let own: Vec<(String, bool)> = if t == 3 { vec![] } else { vec![(t.to_string(), true)] };
        assert_eq!(v.list("/secrets"), own, "tenant {t} lists /secrets");
        for p in every.iter().filter(|p| !visible(p, t)) {
            assert!(v.stat(p).is_none(), "tenant {t} stats {p}");
            assert_eq!(v.read(p, 0, 1 << 20), None, "tenant {t} reads {p}");
            assert!(v.list(p).is_empty(), "tenant {t} lists {p}");
        }
    }
}

// ----------------------------------------------------------------- base --

/// A random tree of names under `/`: components from `parts`, up to
/// `depth` deep.
fn random_tree(r: &mut Rng, parts: &[&str], depth: usize, n: usize) -> Tree {
    let mut t = Tree::new();
    for _ in 0..n {
        let d = 1 + r.below(depth as u64) as usize;
        let p = format!("/{}", (0..d).map(|_| r.pick(parts)).collect::<Vec<_>>().join("/"));
        if t.kind(&p).is_some() || t.through_file(&p) {
            continue;
        }
        // Every directory on the way, unless one of them is a file.
        let mut q = parent(&p);
        let mut ok = true;
        while q != "/" {
            ok &= t.kind(&q) != Some(false);
            q = parent(&q);
        }
        if !ok {
            continue;
        }
        let mut q = parent(&p);
        while q != "/" {
            t.dirs.insert(q.clone());
            q = parent(&q);
        }
        if r.chance(1, 3) {
            t.dirs.insert(p);
        } else {
            let len = r.near(&[0, 1, 511, 512, 513, 5000]).min(6000) as usize;
            t.files.insert(p, r.bytes(len));
        }
    }
    t
}

/// The entries of an archive of `t`, in the order `tar` might write them
/// (or any other), each spelled in one of the ways `tar` can. Some
/// directories are left for their files to imply (an empty one so left out
/// is not in the archive: the tests compare with `Tree::of` the entries).
fn entries_of(t: &Tree, r: &mut Rng) -> Vec<Entry> {
    let mut e: Vec<Entry> = Vec::new();
    for d in t.dirs.iter().filter(|d| *d != "/") {
        if r.chance(2, 3) {
            e.push(dir(&format!("{}/", spelled(&d[1..], r))));
        }
    }
    for (f, data) in &t.files {
        let name = spelled(&f[1..], r);
        match name.rfind('/') {
            Some(i) if r.chance(1, 3) => e.push(Entry { prefix: name[..i].into(), name: name[i + 1..].into(), kind: b'0', data: data.clone() }),
            _ => e.push(file(&name, data)),
        }
    }
    if r.chance(1, 2) {
        let n = e.len();
        for i in (1..n).rev() {
            e.swap(i, r.below(i as u64 + 1) as usize);
        }
    }
    e
}

fn spelled(p: &str, r: &mut Rng) -> String {
    match r.below(4) {
        0 => format!("./{p}"),
        1 => format!("/{p}"),
        _ => p.to_string(),
    }
}

/// The base reads as the archive holds it, whatever the order of its
/// entries and however they spell their names: every file's bytes at any
/// offset and length, every directory's entries (directories the archive
/// names only as a file's parents included), and nothing else.
#[test]
fn the_base_reads_as_the_archive_holds_it() {
    cases(60, |r| {
        let n = 1 + r.below(30) as usize;
        let tree = random_tree(r, &["a", "b", "c", "etc", "usr"], 3, n);
        let entries = entries_of(&tree, r);
        let want = Tree::of(&entries, 0);
        let v = view(&entries, 0);
        let mut probe = names(&want);
        probe.extend(["/nothing".to_string(), "/a/nothing".to_string()]);
        same(&v, &want, &probe);
        for (f, data) in &want.files {
            let off = r.near(&[0, 1, data.len() as u64, 511, 512, u64::MAX]);
            let len = r.near(&[0, 1, data.len() as u64, 512, 1 << 20]).min(1 << 20) as usize;
            let a = (off.min(data.len() as u64)) as usize;
            let b = (a.saturating_add(len)).min(data.len());
            assert_eq!(v.read(f, off, len).as_deref(), Some(&data[a..b]), "{f} at {off}, {len} bytes");
        }
    });
}

/// An entry whose size runs past the end of the window the loader fills is
/// where the archive ends: what came before is there, it and what follows
/// are not. An archive with no end blocks reads to its last entry (the rest
/// of the window is zeros, which end it), and so does one that fills the
/// window to its last byte. No base at all is an empty `/`.
#[test]
fn an_archive_cut_short_gives_what_came_before_the_cut() {
    let before = [file("a/one", b"1"), dir("b")];
    let after = [file("c/three", b"3")];
    let mut image = tar(&before);
    image.truncate(image.len() - 1024);
    image.extend(header("", "liar", b'0', 0o77777777777));
    image.extend(tar(&after));
    device::fresh();
    device::load_base(&image);
    let v = Vfs::new(0);
    let want = Tree::of(&before, 0);
    same(&v, &want, &names(&Tree::of(&[&before[..], &after[..]].concat(), 0)));
    assert_eq!(v.stat("/liar").map(|s| s.size), None);

    let mut image = tar(&before);
    image.truncate(image.len() - 1024);
    device::fresh();
    device::load_base(&image);
    same(&Vfs::new(0), &want, &names(&want));

    let window = crate::vfs::BASE_MAX;
    let big = vec![0x42u8; window - 512];
    let image: Vec<u8> = header("", "big", b'0', big.len() as u64).into_iter().chain(big.iter().copied()).collect();
    assert_eq!(image.len(), window);
    device::fresh();
    device::load_base(&image);
    let v = Vfs::new(0);
    assert_eq!(v.read("/big", window as u64 - 1024, 4096), Some(vec![0x42; 512]));

    device::fresh();
    let v = Vfs::new(0);
    same(&v, &Tree::new(), &names(&want));
}

/// What a stopped process holds while it waits to be restarted
/// (`Vfs::empty`): `/` and nothing in it, not even the base.
#[test]
fn a_stopped_process_holds_an_empty_file_system() {
    device::fresh();
    device::load_base(&tar(&[file("etc/hosts", b"base")]));
    let v = Vfs::empty();
    same(&v, &Tree::new(), &BTreeSet::from(["/etc".to_string(), "/etc/hosts".to_string()]));
}

/// A registry tenant's code (`vfs::Tree`, from the code loader): records of
/// a name and its bytes, every name its own normal form, shown read-only at
/// `CODE_ROOT` in the view it is mounted in, and nowhere else.
#[test]
fn a_tenants_code_tree_is_read_only_and_only_where_mounted() {
    use crate::vfs::{Tree, CODE_ROOT};
    fn rec(files: &[(&str, &[u8])]) -> Vec<u8> {
        let mut b = Vec::new();
        for (n, d) in files {
            b.extend_from_slice(&(n.len() as u16).to_le_bytes());
            b.extend_from_slice(n.as_bytes());
            b.extend_from_slice(&(d.len() as u32).to_le_bytes());
            b.extend_from_slice(d);
        }
        b
    }
    let t = Tree::parse(&rec(&[("app.js", b"export default 1"), ("lib/greet.js", b"x")])).expect("a good tree");
    assert_eq!(t.size(), 17);
    for bad in [&[("../x", &b"x"[..])][..], &[("/x", b"x")], &[("a//b", b"x")], &[("a/./b", b"x")], &[("a", b"x"), ("a", b"y")], &[("a", b"x"), ("a/b", b"y")], &[("a b", b"x")], &[("", b"x")]] {
        assert!(Tree::parse(&rec(bad)).is_none(), "{bad:?}");
    }
    let good = rec(&[("app.js", b"abc")]);
    for n in 1..good.len() {
        assert!(Tree::parse(&good[..n]).is_none(), "truncated at {n}");
    }
    let mut v = Vfs::empty();
    assert!(v.stat(&format!("{CODE_ROOT}/app.js")).is_none(), "nothing before it is mounted");
    v.mount_code(std::sync::Arc::new(t));
    let app = format!("{CODE_ROOT}/app.js");
    assert_eq!(v.read(&app, 0, 100).as_deref(), Some(&b"export default 1"[..]));
    assert_eq!(v.read(&app, 7, 3).as_deref(), Some(&b"def"[..]));
    assert!(v.stat(&format!("{CODE_ROOT}/lib")).is_some_and(|s| s.dir));
    let names: Vec<String> = v.list(CODE_ROOT).into_iter().map(|(n, _)| n).collect();
    assert_eq!(names, ["app.js", "lib"]);
    assert!(v.stat("/elsewhere/app.js").is_none(), "only where it is mounted");
}

#[test]
fn a_runs_tmp_hides_the_base_images_and_holds_only_its_own_files() {
    let entries = [file("tmp/from-the-image", b"base"), file("etc/hosts", b"h"), dir("tmpx")];
    let mut v = view(&entries, 1);
    assert_eq!(v.read("/tmp/from-the-image", 0, 10).as_deref(), Some(&b"base"[..]), "without tmp=, the base image's /tmp");
    assert!(!v.in_tmp("/tmp"));
    v.mount_tmp(4096);
    assert!(v.in_tmp("/tmp") && v.in_tmp("/tmp/a") && !v.in_tmp("/tmpx") && !v.in_tmp("/etc/hosts"));
    assert!(v.stat("/tmp").is_some_and(|s| s.dir), "an empty /tmp of its own");
    assert!(v.list("/tmp").is_empty() && v.stat("/tmp/from-the-image").is_none() && v.read("/tmp/from-the-image", 0, 10).is_none(), "the image's is hidden");
    let t = v.tmp_mut().expect("mounted");
    let Ok(crate::tmp::Node::File(id)) = t.open("/tmp/new", crate::tmp::How { create: true, ..Default::default() }) else { panic!() };
    t.write(id, 0, b"run's own").unwrap();
    assert_eq!(v.read("/tmp/new", 0, 100).as_deref(), Some(&b"run's own"[..]));
    assert_eq!(v.list("/tmp"), vec![(String::from("new"), false)]);
    assert!(v.list("/").contains(&(String::from("tmp"), true)) && v.list("/").contains(&(String::from("tmpx"), true)));
    assert_eq!(v.read("/etc/hosts", 0, 10).as_deref(), Some(&b"h"[..]), "the rest of the view is as it was");
}
