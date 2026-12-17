//! A task's filesystem: a read-only view of the base image, and of a
//! registry tenant's code at `CODE_ROOT`, which nothing a task does
//! changes; and, for a task granted `tmp=`, its run's ephemeral files at
//! `tmp::ROOT` (`guest/tmp.rs`), the only place it writes.
//!
//! * **Base.** A tar archive QEMU stages at `BASE_ADDR`
//!   (`-device loader,...,force-raw=on`). The core parses it once per view
//!   and never writes to it. No archive staged means an empty base.
//! * **Secrets.** `/secrets/<T>/` in the base image belongs to tenant `T`
//!   (its number): every other process sees no such directory, as if the
//!   archive did not hold it. The decision is the verified
//!   `policy::visible`; the parse below drops what it refuses, so no later
//!   lookup or listing can reach it.
//! * **Paths** are resolved lexically against `/` by the verified
//!   `policy::normalize`, which can never produce a path above the root:
//!   there is nothing to escape to.
//! * **Reads** are cut by the verified `files::span`: exactly
//!   `[off, off + len)` of the file, cut at its end.
//!
//! Unverified here: the tar parse and the directory tree.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::vec::Vec;

use crate::files;
use crate::tmp::{self, Tmp};

pub const BASE_ADDR: usize = 0x4600_0000;
pub const BASE_MAX: usize = 0x0100_0000;

/// Resolve `path` (absolute, or relative to `/`) without `.` or `..`.
/// The result is always absolute and never climbs above the root.
pub fn normalize(path: &str) -> String {
    let out = crate::policy::normalize(path.as_bytes());
    // Whole components of a `str`, cut at ASCII '/', stay valid UTF-8.
    String::from_utf8(out).unwrap_or_else(|_| String::from("/"))
}

fn parent(path: &str) -> &str {
    match path.rfind('/') {
        Some(0) | None => "/",
        Some(i) => &path[..i],
    }
}

#[derive(Clone, Copy)]
pub struct Stat {
    pub dir: bool,
    pub size: u64,
}

/// The parsed archive: file name -> (offset, length) in the archive.
struct Base {
    files: BTreeMap<String, (usize, usize)>,
    dirs: BTreeSet<String>,
}

#[cfg(not(test))]
fn archive() -> &'static [u8] {
    // SAFETY: QEMU's loader (or zeroed RAM) backs this range; the core only reads it.
    unsafe { core::slice::from_raw_parts(BASE_ADDR as *const u8, BASE_MAX) }
}

/// In the unit tests (`../unit`, the only build with `cfg(test)`), the
/// archive the test staged in its model of the machine.
#[cfg(test)]
fn archive() -> &'static [u8] {
    crate::device::base()
}

fn octal(b: &[u8]) -> usize {
    b.iter().take_while(|&&c| c != 0 && c != b' ').fold(0usize, |a, &c| a * 8 + (c.wrapping_sub(b'0') & 7) as usize)
}

impl Base {
    /// The archive as tenant `tenant` sees it: without any other tenant's
    /// `/secrets/<T>`.
    fn parse(tenant: u8) -> Base {
        let own = alloc::format!("{tenant}");
        let a = archive();
        let mut base = Base { files: BTreeMap::new(), dirs: BTreeSet::new() };
        base.dirs.insert(String::from("/"));
        let mut off = 0;
        while off + 512 <= a.len() && a[off] != 0 {
            let h = &a[off..off + 512];
            let nm = |b: &[u8]| String::from_utf8_lossy(&b[..b.iter().position(|&c| c == 0).unwrap_or(b.len())]).into_owned();
            let (n, prefix) = (nm(&h[..100]), nm(&h[345..500]));
            let full = if prefix.is_empty() { n } else { alloc::format!("{prefix}/{n}") };
            let path = normalize(&full);
            let size = octal(&h[124..136]);
            let data = off + 512;
            if data.checked_add(size).map_or(true, |e| e > a.len()) {
                break; // truncated archive
            }
            if !crate::policy::visible(path.as_bytes(), own.as_bytes()) {
                off = data + (size + 511) / 512 * 512;
                continue; // another tenant's secret: not in this view
            }
            match h[156] {
                b'0' | 0 => {
                    base.files.insert(path.clone(), (data, size));
                    base.add_parents(&path);
                }
                b'5' => {
                    base.dirs.insert(path.clone());
                    base.add_parents(&path);
                }
                _ => {}
            }
            off = data + (size + 511) / 512 * 512;
        }
        base
    }

    fn add_parents(&mut self, path: &str) {
        let mut p = parent(path);
        while p != "/" {
            self.dirs.insert(String::from(p));
            p = parent(p);
        }
    }
}

/// Where a registry tenant's code (`Tree`) appears in the view of the
/// layer built from it and of that layer's runs. Nothing else is there: the
/// base image's own `/.code`, if any, is hidden behind it.
pub const CODE_ROOT: &str = "/.code";

/// A registry tenant's code, fetched from object storage by the code loader
/// (`core_code`): its files, read-only, by full path under `CODE_ROOT`.
pub struct Tree {
    files: BTreeMap<String, (usize, usize)>,
    dirs: BTreeSet<String>,
    bytes: Vec<u8>,
}

impl Tree {
    /// The most files a tree holds.
    pub const MAX_FILES: usize = crate::codetree::MAX_FILES;

    /// Parse `b`: records of a name's length (u16 LE), the name (a relative
    /// path), the file's length (u32 LE), the file's bytes, read by the
    /// verified `codetree::records` (every record inside `b`, tiling it;
    /// each name 1 to 255 bytes of `a-z A-Z 0-9 . _ - /`; at most
    /// `MAX_FILES`). Each name must also be its own normal form (no `.`,
    /// `..`, empty part, or leading `/`), there once, and not also a
    /// directory of another. `None` if any is not.
    pub fn parse(b: &[u8]) -> Option<Tree> {
        let mut t = Tree { files: BTreeMap::new(), dirs: BTreeSet::new(), bytes: Vec::new() };
        t.dirs.insert(String::from(CODE_ROOT));
        for r in crate::codetree::records(b)? {
            let name = b.get(r.name..r.name.checked_add(r.nlen)?)?;
            let data = b.get(r.data..r.data.checked_add(r.dlen)?)?;
            let size = r.dlen;
            let name = core::str::from_utf8(name).ok()?;
            let full = alloc::format!("{CODE_ROOT}/{name}");
            if normalize(&full) != full || t.files.contains_key(&full) || t.dirs.contains(&full) {
                return None;
            }
            let off = t.bytes.len();
            t.bytes.extend_from_slice(data);
            let mut p = parent(&full);
            while p != CODE_ROOT && p != "/" {
                if t.files.contains_key(p) {
                    return None;
                }
                t.dirs.insert(String::from(p));
                p = parent(p);
            }
            t.files.insert(full, (off, size));
        }
        Some(t)
    }

    /// Its files' bytes in all.
    pub fn size(&self) -> u64 {
        self.bytes.len() as u64
    }

    fn stat(&self, path: &str) -> Option<Stat> {
        if let Some(&(_, n)) = self.files.get(path) {
            return Some(Stat { dir: false, size: n as u64 });
        }
        self.dirs.contains(path).then_some(Stat { dir: true, size: 0 })
    }

    fn bytes_of(&self, path: &str) -> Option<&[u8]> {
        let &(o, n) = self.files.get(path)?;
        self.bytes.get(o..o.checked_add(n)?)
    }
}

/// Is `path` (normalized) `CODE_ROOT` or beneath it?
fn in_code(path: &str) -> bool {
    path.strip_prefix(CODE_ROOT).is_some_and(|r| r.is_empty() || r.starts_with('/'))
}

pub struct Vfs {
    base: Base,
    /// A registry tenant's code, for its layer and the layer's runs
    /// (`mount_code`): read-only, at `CODE_ROOT`.
    code: Option<alloc::sync::Arc<Tree>>,
    /// The run's ephemeral files (`tmp=`, `mount_tmp`), at `tmp::ROOT`:
    /// the base image's own `/tmp`, if any, is hidden behind them.
    tmp: Option<Tmp>,
}

impl Vfs {
    /// A filesystem with nothing in it, which allocates nothing: what a
    /// stopped process holds while it waits to be restarted.
    pub fn empty() -> Vfs {
        Vfs { base: Base { files: BTreeMap::new(), dirs: BTreeSet::new() }, code: None, tmp: None }
    }

    /// The base image as tenant `tenant` sees it.
    pub fn new(tenant: u8) -> Vfs {
        Vfs { base: Base::parse(tenant), code: None, tmp: None }
    }

    /// Show `tree` at `CODE_ROOT`, read-only (a registry tenant's layer
    /// and its runs).
    pub fn mount_code(&mut self, tree: alloc::sync::Arc<Tree>) {
        self.code = Some(tree);
    }

    /// Give the task an empty `/tmp` of at most `cap` bytes (its run's
    /// ephemeral files; `tmp::Tmp`).
    pub fn mount_tmp(&mut self, cap: u64) {
        self.tmp = Some(Tmp::new(cap));
    }

    /// Its ephemeral files, if it has any.
    pub fn tmp(&self) -> Option<&Tmp> {
        self.tmp.as_ref()
    }

    pub fn tmp_mut(&mut self) -> Option<&mut Tmp> {
        self.tmp.as_mut()
    }

    /// Is `path` (normalized) one of the run's ephemeral files' paths?
    pub fn in_tmp(&self, path: &str) -> bool {
        self.tmp.is_some() && tmp::within(path)
    }

    pub fn stat(&self, path: &str) -> Option<Stat> {
        if let Some(t) = self.tmp.as_ref().filter(|_| tmp::within(path)) {
            return t.stat(path).map(|s| Stat { dir: s.dir, size: s.size });
        }
        if in_code(path) {
            return self.code.as_ref()?.stat(path);
        }
        if path == "/" {
            return Some(Stat { dir: true, size: 0 });
        }
        if let Some(&(_, n)) = self.base.files.get(path) {
            return Some(Stat { dir: false, size: n as u64 });
        }
        self.base.dirs.contains(path).then_some(Stat { dir: true, size: 0 })
    }

    /// Up to `len` bytes of the file at offset `off` (verified: exactly
    /// `[off, off + len)` cut at the end, whatever `off` and `len` are).
    /// `None` unless `path` names a file.
    pub fn read(&self, path: &str, off: u64, len: usize) -> Option<Vec<u8>> {
        if let Some(t) = self.tmp.as_ref().filter(|_| tmp::within(path)) {
            let st = t.stat(path).filter(|s| !s.dir)?;
            return t.read(st.id, off, len);
        }
        if in_code(path) {
            let data = self.code.as_ref()?.bytes_of(path)?;
            let (a, b) = files::span(off, len, data.len());
            return Some(data.get(a..b)?.to_vec());
        }
        let data = self.base_bytes(path)?;
        let (a, b) = files::span(off, len, data.len());
        Some(data.get(a..b)?.to_vec())
    }

    /// The bytes of `path` in the base image (the archive built into the
    /// core; its index, made at build time, points inside it).
    fn base_bytes(&self, path: &str) -> Option<&'static [u8]> {
        let &(o, n) = self.base.files.get(path)?;
        archive().get(o..o.checked_add(n)?)
    }

    /// The directory's entries (name, is_dir), without `.` and `..`.
    pub fn list(&self, path: &str) -> Vec<(String, bool)> {
        let prefix = if path == "/" { String::from("/") } else { alloc::format!("{path}/") };
        let mut out: BTreeMap<String, bool> = BTreeMap::new();
        if let Some(t) = self.tmp.as_ref().filter(|_| tmp::within(path)) {
            return t.list(path);
        }
        if in_code(path) {
            if let Some(t) = &self.code {
                for (k, dir) in t.files.keys().map(|k| (k, false)).chain(t.dirs.iter().map(|k| (k, true))) {
                    if let Some(rest) = k.strip_prefix(prefix.as_str()) {
                        if !rest.is_empty() && !rest.contains('/') {
                            out.insert(String::from(rest), dir);
                        }
                    }
                }
            }
            return out.into_iter().collect();
        }
        let mut add = |k: &String, dir: bool| {
            if let Some(rest) = k.strip_prefix(prefix.as_str()) {
                if !rest.is_empty() && !rest.contains('/') {
                    out.insert(String::from(rest), dir);
                }
            }
        };
        for k in self.base.files.keys() {
            add(k, false);
        }
        for k in &self.base.dirs {
            add(k, true);
        }
        if self.tmp.is_some() {
            if let Some(name) = tmp::ROOT.strip_prefix(prefix.as_str()) {
                out.insert(String::from(name), true);
            }
        }
        out.into_iter().collect()
    }
}
