//! `guest/vfs.rs`: a container's file system, a read-only base image (a tar
//! archive QEMU's loader stages) under an in-memory overlay, run here on
//! archives the tests write (`device::load_base`).
//!
//! Proven: the overlay's bytes and limits (`files.rs`, the `Store`), which
//! secrets a tenant sees (`policy::visible`) and the path rules
//! (`policy::normalize`). Tested in QEMU (`guest/secrets.sh`, `wasilibc.sh`,
//! the CPython tests) and by the capability ABI fuzzer, through
//! capability tasks' directories (`dir=`). Unverified, and so the subject here: the parse of the archive,
//! the map from names to the store's files, the whiteouts that delete base
//! files, the directory tree, and the `/data` snapshot a volume holds.
//!
//! Added here: a tenant sees its own secrets and no other tenant's, however
//! the archive spells their names (a `prefix` field, `.`, `..`, doubled
//! slashes), and no call reaches one; the base reads as the archive holds
//! it, and an archive cut short gives what came before the cut; through any
//! mix of calls the file system behaves as one plain tree of names, with
//! Linux's answers where Linux gives one; a descriptor follows its name, so
//! a base file deleted or renamed away is not brought back through one; a
//! change refused for space changes nothing; `/data` saved and mounted
//! again is the same tree, and a snapshot outside the rules is refused,
//! with nothing made outside `/data`.
//!
//! Not pinned down: which error a path through a file gets (Linux says
//! ENOTDIR; ENOENT is also taken); which error `rmdir("/")` and a rename of
//! or onto `/` get; what an archive with two entries for one path, or a
//! file entry named like `.`, gives; what a snapshot naming a file whose
//! directory it does not list gives (the core never writes one).

use crate::device;
use crate::files::{MAX_BYTES, MAX_ENTRIES};
use crate::support::{cases, Rng};
use crate::vfs::{Vfs, DATA, EEXIST, EISDIR, ENOENT, ENOSPC, ENOTDIR, ENOTEMPTY, EXDEV, O_CREAT, O_DIRECTORY, O_EXCL, O_RDWR, O_TRUNC, O_WRONLY};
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

/// An answer the model allows: the value, or any of the errors listed
/// (any error at all if none is).
type Want<T> = Result<T, Vec<i64>>;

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

    /// The errors a path that does not exist may get: ENOENT, and ENOTDIR
    /// as well when a directory on the way is a file.
    fn missing(&self, p: &str) -> Vec<i64> {
        let mut q = parent(p);
        loop {
            if self.kind(&q) == Some(false) {
                return vec![ENOENT, ENOTDIR];
            }
            if q == "/" {
                return vec![ENOENT];
            }
            q = parent(&q);
        }
    }

    /// The parent of a path about to be made must be a directory.
    fn room_in(&self, p: &str) -> Want<()> {
        match self.kind(&parent(p)) {
            Some(true) => Ok(()),
            Some(false) => Err(vec![ENOTDIR]),
            None => Err(self.missing(&parent(p))),
        }
    }

    fn open(&mut self, p: &str, flags: u64) -> Want<bool> {
        let write = flags & (O_WRONLY | O_RDWR) != 0;
        match self.kind(p) {
            Some(_) if flags & O_CREAT != 0 && flags & O_EXCL != 0 => Err(vec![EEXIST]),
            Some(true) if write => Err(vec![EISDIR]),
            Some(true) => Ok(true),
            Some(false) if flags & O_DIRECTORY != 0 => Err(vec![ENOTDIR]),
            Some(false) => {
                if write && flags & O_TRUNC != 0 {
                    self.files.get_mut(p).unwrap().clear();
                }
                Ok(false)
            }
            None if flags & O_CREAT == 0 => Err(self.missing(p)),
            None => {
                self.room_in(p)?;
                self.files.insert(p.into(), Vec::new());
                Ok(false)
            }
        }
    }

    /// A write through a descriptor opened on `p` earlier: it follows the
    /// name, so it writes the file the name is now, if it is one.
    fn write(&mut self, p: &str, off: u64, data: &[u8]) -> Want<usize> {
        let Some(f) = self.files.get_mut(p) else { return Err(vec![]) };
        let end = off as usize + data.len();
        if f.len() < end {
            f.resize(end, 0);
        }
        f[off as usize..end].copy_from_slice(data);
        Ok(data.len())
    }

    fn truncate(&mut self, p: &str, len: u64) -> Want<()> {
        let Some(f) = self.files.get_mut(p) else { return Err(vec![]) };
        f.resize(len as usize, 0);
        Ok(())
    }

    fn mkdir(&mut self, p: &str) -> Want<()> {
        if self.kind(p).is_some() {
            return Err(vec![EEXIST]);
        }
        self.room_in(p)?;
        self.dirs.insert(p.into());
        Ok(())
    }

    fn remove(&mut self, p: &str, dir: bool) -> Want<()> {
        let Some(is_dir) = self.kind(p) else { return Err(self.missing(p)) };
        if p == "/" {
            return Err(vec![]);
        }
        if is_dir != dir {
            return Err(vec![if is_dir { EISDIR } else { ENOTDIR }]);
        }
        if dir && !self.list(p).is_empty() {
            return Err(vec![ENOTEMPTY]);
        }
        self.dirs.remove(p);
        self.files.remove(p);
        Ok(())
    }

    fn rename(&mut self, from: &str, to: &str) -> Want<()> {
        let Some(is_dir) = self.kind(from) else { return Err(self.missing(from)) };
        if from == "/" || to == "/" {
            return Err(vec![]);
        }
        if is_dir {
            return Err(vec![EXDEV]);
        }
        if from == to {
            return Ok(());
        }
        self.room_in(to)?;
        if self.kind(to) == Some(true) {
            return Err(vec![EISDIR]);
        }
        let data = self.files.remove(from).unwrap();
        self.files.insert(to.into(), data);
        Ok(())
    }
}

/// The answer agrees with the model's.
#[track_caller]
fn agree<T: PartialEq + std::fmt::Debug>(got: Result<T, i64>, want: Want<T>, what: &str) {
    match (&got, &want) {
        (Ok(g), Ok(w)) => assert_eq!(g, w, "{what}"),
        (Err(e), Err(allowed)) => assert!(allowed.is_empty() || allowed.contains(e), "{what}: error {e}, not one of {allowed:?}"),
        _ => panic!("{what}: got {got:?}, the model says {want:?}"),
    }
}

/// The overlay looks like `want` at every path of `paths` (and `/`): each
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

/// The overlay of tenant `t` over an archive of `entries`, with room for
/// as much as any overlay holds.
fn over(entries: &[Entry], t: u8) -> Vfs {
    device::fresh();
    device::load_base(&tar(entries));
    Vfs::new(MAX_BYTES, t)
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

/// The open flags are Linux's (include/uapi/asm-generic/fcntl.h, in octal
/// there). `O_DIRECTORY` is one of the four whose value depends on the
/// architecture: 0o40000 on aarch64, which these tests build the file
/// system for (0o200000 on x86-64, where 0o40000 is `O_DIRECT`).
#[test]
fn the_open_flags_have_linuxs_values() {
    use crate::vfs::O_APPEND;
    assert_eq!((O_WRONLY, O_RDWR, O_CREAT, O_EXCL, O_TRUNC, O_APPEND), (0o1, 0o2, 0o100, 0o200, 0o1000, 0o2000));
    assert_eq!(O_DIRECTORY, 0o40000);
    // A file opened with aarch64's O_DIRECT (0o200000) is not asked to be
    // a directory.
    let mut v = over(&[], 0);
    assert!(v.open("/f", O_CREAT | O_WRONLY).is_ok());
    assert_eq!(v.open("/f", 0o200000), Ok(false));
    assert_eq!(v.open("/f", 0o40000), Err(ENOTDIR));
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
        let mut v = over(&entries, t);
        same(&v, &want, &every);
        let own: Vec<(String, bool)> = if t == 3 { vec![] } else { vec![(t.to_string(), true)] };
        assert_eq!(v.list("/secrets"), own, "tenant {t} lists /secrets");
        for p in every.iter().filter(|p| !visible(p, t)) {
            assert_eq!(v.open(p, 0), Err(ENOENT), "tenant {t} opens {p}");
            assert_eq!(v.open(p, O_WRONLY), Err(ENOENT), "tenant {t} opens {p} to write");
            assert!(v.open(&format!("{p}/new"), O_CREAT | O_WRONLY).is_err(), "tenant {t} creates in {p}");
            assert!(v.mkdir(&format!("{p}/new")).is_err(), "tenant {t} makes a directory in {p}");
            assert_eq!(v.rename(p, "/etc/stolen"), Err(ENOENT), "tenant {t} renames {p}");
            assert_eq!((v.remove(p, false), v.remove(p, true)), (Err(ENOENT), Err(ENOENT)), "tenant {t} removes {p}");
            assert_eq!(v.read(p, 0, 1 << 20), None, "tenant {t} reads {p}");
            assert!(v.write(p, 0, b"x").is_err(), "tenant {t} writes {p}");
            assert!(v.truncate(p, 0).is_err(), "tenant {t} truncates {p}");
        }
        same(&v, &want, &every);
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
        if t.kind(&p).is_some() || t.missing(&p).len() > 1 {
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
        let v = over(&entries, 0);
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
    let v = Vfs::new(MAX_BYTES, 0);
    let want = Tree::of(&before, 0);
    same(&v, &want, &names(&Tree::of(&[&before[..], &after[..]].concat(), 0)));
    assert_eq!(v.stat("/liar").map(|s| s.size), None);

    let mut image = tar(&before);
    image.truncate(image.len() - 1024);
    device::fresh();
    device::load_base(&image);
    same(&Vfs::new(MAX_BYTES, 0), &want, &names(&want));

    let window = crate::vfs::BASE_MAX;
    let big = vec![0x42u8; window - 512];
    let image: Vec<u8> = header("", "big", b'0', big.len() as u64).into_iter().chain(big.iter().copied()).collect();
    assert_eq!(image.len(), window);
    device::fresh();
    device::load_base(&image);
    let v = Vfs::new(MAX_BYTES, 0);
    assert_eq!(v.read("/big", window as u64 - 1024, 4096), Some(vec![0x42; 512]));

    device::fresh();
    let v = Vfs::new(MAX_BYTES, 0);
    same(&v, &Tree::new(), &names(&want));
}

// ------------------------------------------------------------- overlay --

/// One call, as `r` picks it, on the overlay and on the model, which must
/// agree. `paths` are the names calls are made on.
fn step(v: &mut Vfs, m: &mut Tree, paths: &[String], r: &mut Rng) -> String {
    let p = paths[r.below(paths.len() as u64) as usize].as_str();
    match r.below(9) {
        0 | 1 => {
            let flags = r.pick(&[0, O_WRONLY, O_RDWR, O_DIRECTORY, O_CREAT | O_WRONLY, O_CREAT | O_EXCL | O_WRONLY, O_WRONLY | O_TRUNC, O_RDWR | O_TRUNC | O_CREAT, O_CREAT]);
            let what = format!("open {p} {flags:#x}");
            agree(v.open(p, flags), m.open(p, flags), &what);
            what
        }
        2 | 3 => {
            let off = r.near(&[0, 1, 511, 512, 4096]).min(5000);
            let n = r.below(700) as usize;
            let data = r.bytes(n);
            let what = format!("write {} bytes at {off} through a descriptor of {p}", data.len());
            agree(v.write(p, off, &data), m.write(p, off, &data), &what);
            what
        }
        4 => {
            let len = r.near(&[0, 1, 512, 4096]).min(5000);
            let what = format!("truncate {p} to {len}");
            agree(v.truncate(p, len), m.truncate(p, len), &what);
            what
        }
        5 => {
            let what = format!("mkdir {p}");
            agree(v.mkdir(p), m.mkdir(p), &what);
            what
        }
        6 => {
            let d = r.chance(1, 2);
            let what = format!("remove {p} (as a directory: {d})");
            agree(v.remove(p, d), m.remove(p, d), &what);
            what
        }
        _ => {
            let to = if r.chance(1, 8) { p } else { paths[r.below(paths.len() as u64) as usize].as_str() };
            let what = format!("rename {p} to {to}");
            agree(v.rename(p, to), m.rename(p, to), &what);
            what
        }
    }
}

/// Through any mix of opens (with any of Linux's flags), writes and
/// truncates through descriptors opened earlier, mkdirs, removals and
/// renames, over a base of files and directories, the file system behaves
/// as one plain tree of names: every call answers as the tree says (with
/// Linux's error), and after every call every name stats, reads and lists
/// as in the tree. A changed base file is the changed one from then on; a
/// deleted one stays deleted, however its name was reached before.
#[test]
fn the_file_system_behaves_as_one_tree_of_names_through_any_mix_of_calls() {
    cases(80, |r| {
        let parts = ["a", "b", "data", "etc"];
        let n = r.below(25) as usize;
        let tree = random_tree(r, &parts, 3, n);
        let entries = entries_of(&tree, r);
        let mut m = Tree::of(&entries, 0);
        let mut v = over(&entries, 0);
        let mut paths: Vec<String> = vec!["/".into()];
        for a in parts {
            paths.push(format!("/{a}"));
            for b in parts {
                paths.push(format!("/{a}/{b}"));
                for c in parts {
                    paths.push(format!("/{a}/{b}/{c}"));
                }
            }
        }
        let all: BTreeSet<String> = paths.iter().cloned().collect();
        let mut done = Vec::new();
        for _ in 0..60 {
            done.push(step(&mut v, &mut m, &paths, r));
            same(&v, &m, &all);
        }
    });
}

/// A descriptor follows its name, not the file it was opened on (files are
/// tracked by path). So once a base file is deleted, renamed away or
/// replaced by a directory, writing or truncating through a descriptor of
/// its name is refused and the name stays as it is; reading through one
/// gives nothing. A file the overlay made itself is the same.
#[test]
fn a_descriptor_cannot_bring_back_a_deleted_file() {
    let entries = [file("etc/config", b"the base's bytes"), file("etc/other", b"x")];
    for how in ["unlinked", "renamed away", "replaced by a directory"] {
        for made in [false, true] {
            let mut v = over(&entries, 0);
            let p = if made { "/etc/made" } else { "/etc/config" };
            if made {
                assert_eq!(v.open(p, O_CREAT | O_WRONLY), Ok(false));
                assert_eq!(v.write(p, 0, b"made here"), Ok(9));
            }
            assert_eq!(v.open(p, O_RDWR), Ok(false), "a descriptor of {p}");
            match how {
                "unlinked" => assert_eq!(v.remove(p, false), Ok(())),
                "renamed away" => assert_eq!(v.rename(p, "/etc/moved"), Ok(())),
                _ => {
                    assert_eq!(v.remove(p, false), Ok(()));
                    assert_eq!(v.mkdir(p), Ok(()));
                }
            }
            let was = v.stat(p).map(|s| (s.dir, s.size));
            assert!(v.write(p, 0, b"through the old descriptor").is_err(), "{p} {how}: write");
            assert!(v.truncate(p, 3).is_err(), "{p} {how}: truncate");
            assert_eq!(v.read(p, 0, 100), None, "{p} {how}: read");
            assert_eq!(v.stat(p).map(|s| (s.dir, s.size)), was, "{p} {how}: the name is as it was");
            assert_eq!(v.list("/etc").iter().filter(|(n, d)| n == &p[5..] && !d).count(), 0, "{p} {how}: no file of that name listed");
        }
    }
}

/// What a stopped process holds while it waits to be restarted
/// (`Vfs::empty`): `/` and nothing in it, not even the base, and no `/data`.
/// A name's last component (`base_name`) is what follows its last slash.
#[test]
fn a_stopped_process_holds_an_empty_file_system() {
    device::fresh();
    device::load_base(&tar(&[file("etc/hosts", b"base")]));
    let v = Vfs::empty();
    same(&v, &Tree::new(), &BTreeSet::from(["/etc".to_string(), "/etc/hosts".to_string(), DATA.to_string()]));
    assert_eq!(v.data_snapshot(), Some(b"LABDATA1".to_vec()));
    for (p, name) in [("/", ""), ("/a", "a"), ("/a/b.c", "b.c"), ("/data/x/y", "y")] {
        assert_eq!(crate::vfs::base_name(p), name);
    }
}

// --------------------------------------------------------------- limits --

/// A container's overlay holds `MAX_ENTRIES` files and directories, and as
/// many bytes as its cap. A create, mkdir or copy-up past either is refused
/// (ENOSPC) and changes nothing: the base file stays readable as it was,
/// and removing an entry makes room for one more.
#[test]
fn a_change_refused_for_space_changes_nothing() {
    let entries = [file("big", &[7u8; 3000]), file("small", b"s")];
    device::fresh();
    device::load_base(&tar(&entries));
    let mut v = Vfs::new(2000, 0);
    assert_eq!(v.open("/big", O_WRONLY), Err(ENOSPC), "a copy-up past the cap");
    assert_eq!(v.read("/big", 0, 4000), Some(vec![7u8; 3000]));
    assert_eq!(v.open("/big", O_WRONLY | O_TRUNC), Err(ENOSPC), "copied whole before it is cut");
    assert_eq!(v.open("/small", O_WRONLY), Ok(false));
    assert_eq!(v.write("/small", 0, &[1u8; 2001]), Err(ENOSPC), "a write past the cap");
    assert_eq!(v.read("/small", 0, 10), Some(b"s".to_vec()));

    let mut v = over(&entries, 0);
    let mut made = 0u64;
    loop {
        let p = format!("/d{made}");
        let r = if made % 2 == 0 { v.mkdir(&p) } else { v.open(&p, O_CREAT | O_WRONLY).map(|_| ()) };
        match r {
            Ok(()) => made += 1,
            Err(e) => {
                assert_eq!(e, ENOSPC, "entry {made}");
                assert_eq!(v.stat(&p).map(|s| s.dir), None);
                break;
            }
        }
        assert!(made <= MAX_ENTRIES, "more than MAX_ENTRIES entries");
    }
    assert_eq!(made, MAX_ENTRIES);
    assert_eq!(v.open("/small", O_WRONLY), Err(ENOSPC), "a copy-up is an entry");
    assert_eq!(v.read("/small", 0, 10), Some(b"s".to_vec()));
    assert_eq!(v.remove("/d0", true), Ok(()));
    assert_eq!(v.open("/small", O_WRONLY), Ok(false));
}

// ------------------------------------------------------- /data snapshot --

/// A snapshot in the format `data_snapshot` documents, written by hand:
/// `LABDATA1`, then per entry its kind (0 a file, 1 a directory), the
/// name's length (u16), the name, the data's length (u32) and the data.
fn snapshot(entries: &[(u8, &[u8], &[u8])]) -> Vec<u8> {
    let mut s = b"LABDATA1".to_vec();
    for &(kind, name, data) in entries {
        s.push(kind);
        s.extend((name.len() as u16).to_le_bytes());
        s.extend(name);
        s.extend((data.len() as u32).to_le_bytes());
        s.extend(data);
    }
    s
}

/// What is under `/data` in the model.
fn data_part(t: &Tree) -> Tree {
    let under = |p: &String| p == DATA || p.starts_with(&format!("{DATA}/"));
    Tree { files: t.files.iter().filter(|(p, _)| under(p)).map(|(p, d)| (p.clone(), d.clone())).collect(), dirs: t.dirs.iter().filter(|p| *p == "/" || under(p)).cloned().collect() }
}

/// `/data` saved (`data_snapshot`) and mounted in a fresh overlay is the
/// same tree, whatever was made, changed and removed under it, with names
/// that sort around `/` (`a-b`, `a.b`, `a/b`); what lies outside `/data` is
/// not saved. `data_snapshot_len` is the snapshot's length, known before it
/// is built. An empty snapshot is a new volume: an empty `/data`.
#[test]
fn data_saved_and_mounted_again_is_the_same_tree() {
    cases(60, |r| {
        let mut v = over(&[file("etc/hosts", b"base")], 0);
        assert!(v.mount_data(&[]));
        let mut m = Tree::of(&[file("etc/hosts", b"base")], 0);
        m.dirs.insert(DATA.into());
        let parts = ["a", "a-b", "a.b", "b"];
        let mut paths: Vec<String> = vec!["/etc/x".into()];
        for a in parts {
            paths.push(format!("{DATA}/{a}"));
            for b in parts {
                paths.push(format!("{DATA}/{a}/{b}"));
            }
        }
        for _ in 0..r.below(50) {
            step(&mut v, &mut m, &paths, r);
        }
        let snap = v.data_snapshot().expect("the heap holds it");
        assert_eq!(v.data_snapshot_len(), snap.len());
        let mut w = over(&[file("etc/hosts", b"base")], 0);
        assert!(w.mount_data(&snap));
        let all: BTreeSet<String> = paths.iter().cloned().chain([DATA.to_string()]).collect();
        let mut want = data_part(&m);
        want.files.insert("/etc/hosts".into(), b"base".to_vec());
        want.dirs.insert("/etc".into());
        same(&w, &want, &all);
    });
}

/// A snapshot outside the rules is refused (`mount_data` is false): another
/// magic, an entry cut short anywhere, an unknown kind, a name that is not
/// UTF-8, and a name that is not a normal path under `/data` (`/data`
/// itself, a trailing or doubled slash, `.`, `..`, or anywhere else). The
/// entries before the bad one are mounted, none after it, and nothing is
/// made outside `/data`, whatever the snapshot names. A snapshot cut
/// between two entries is a shorter good one.
#[test]
fn a_snapshot_outside_the_rules_is_refused_and_makes_nothing_outside_data() {
    let good = [(1u8, &b"/data/d"[..], &b""[..]), (0, b"/data/d/f", b"bytes of f"), (0, b"/data/g", b"")];
    let bad: [(&str, &[u8], u8); 12] = [
        ("/data itself", b"/data", 1),
        ("/data/ with a slash", b"/data/", 1),
        ("a trailing slash", b"/data/x/", 0),
        ("a doubled slash", b"/data//x", 0),
        ("a dot", b"/data/./x", 0),
        ("a dot-dot out", b"/data/../etc/passwd", 0),
        ("a dot-dot in", b"/data/d/../x", 0),
        ("elsewhere", b"/etc/passwd", 0),
        ("no leading slash", b"data/x", 0),
        ("a secret", b"/secrets/1/key", 0),
        ("not UTF-8", b"/data/\xff", 0),
        ("an unknown kind", b"/data/x", 2),
    ];
    let outside = ["/etc", "/etc/passwd", "/x", "/secrets", "/secrets/1", "/secrets/1/key", "/data/x"];
    let check = |snap: &[u8], ok: bool, entries_in: usize, what: &str| {
        let mut v = over(&[file("etc/hosts", b"base")], 0);
        assert_eq!(v.mount_data(snap), ok, "{what}");
        for (i, (kind, name, data)) in good.iter().enumerate() {
            let name = std::str::from_utf8(name).unwrap();
            let got = v.stat(name).map(|s| s.dir);
            if i < entries_in {
                assert_eq!(got, Some(*kind == 1), "{what}: {name} is mounted");
                if *kind == 0 {
                    assert_eq!(v.read(name, 0, 100).as_deref(), Some(*data));
                }
            } else {
                assert_eq!(got, None, "{what}: {name} is not mounted");
            }
        }
        for p in outside {
            assert_eq!(v.stat(p).map(|s| s.dir), if p == "/etc" { Some(true) } else { None }, "{what}: {p}");
        }
        assert_eq!(v.read("/etc/hosts", 0, 10), Some(b"base".to_vec()), "{what}");
    };
    check(&snapshot(&good), true, 3, "a good snapshot");
    device::fresh();
    let mut small = Vfs::new(100, 0);
    assert!(!small.mount_data(&snapshot(&[good[0], (0, b"/data/big", &[9u8; 101]), good[1]])), "a file over the overlay's room");
    assert_eq!((small.stat("/data/d").map(|s| s.dir), small.stat("/data/big").map(|s| s.dir)), (Some(true), None), "what fitted stays");
    check(b"LABDATA2", false, 0, "another magic");
    check(b"", true, 0, "a new volume");
    for (what, name, kind) in bad {
        let snap = snapshot(&[good[0], (kind, name, b"x"), good[1]]);
        check(&snap, false, 1, what);
    }
    let whole = snapshot(&good);
    let bounds: Vec<usize> = (0..=3).map(|n| snapshot(&good[..n]).len()).collect();
    for cut in 0..whole.len() {
        let ok = bounds.contains(&cut) || cut == 0;
        let entries_in = bounds.iter().rposition(|&b| b <= cut).unwrap_or(0);
        if cut < 8 {
            check(&whole[..cut], cut == 0, 0, &format!("cut at {cut}"));
        } else {
            check(&whole[..cut], ok, entries_in, &format!("cut at {cut}"));
        }
    }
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
    assert!(v.open(&app, O_RDWR).is_err() && v.open(&format!("{CODE_ROOT}/new"), O_CREAT | O_WRONLY).is_err());
    assert!(v.write(&app, 0, b"x").is_err() && v.truncate(&app, 0).is_err() && v.remove(&app, false).is_err());
    assert!(v.mkdir(&format!("{CODE_ROOT}/d")).is_err() && v.rename(&app, "/elsewhere").is_err() && v.rename("/x", &app).is_err());
    assert_eq!(v.read(&app, 0, 100).as_deref(), Some(&b"export default 1"[..]), "unchanged");
}
