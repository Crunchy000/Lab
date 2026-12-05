//! The container's filesystem: a read-only base image with an ephemeral,
//! in-memory writable overlay on top.
//!
//! * **Base.** A tar archive QEMU stages at `BASE_ADDR`
//!   (`-device loader,...,force-raw=on`). The core parses it once and never
//!   writes to it. No archive staged means an empty base.
//! * **Overlay.** Everything the app creates or changes lives in the core's
//!   heap: a changed base file is copied up first, a deleted base file gets a
//!   whiteout. The overlay is part of the per-run state, so it is dropped
//!   whenever the app is restarted: every run starts from the pristine image.
//! * **Limits.** At most `MAX_ENTRIES` files and directories, `MAX_FILE` bytes
//!   per file and `MAX_BYTES` in total. A write over a limit fails with
//!   `ENOSPC`/`EFBIG`; the app cannot use up the core's memory. The overlay's
//!   bytes, and the limits, live in the verified `files::Store` (proven: the
//!   limits always hold, reads and writes stay inside the file).
//! * **Paths** are resolved lexically against `/` by the verified
//!   `policy::normalize`, which can never produce a path above the root:
//!   there is nothing to escape to.
//!
//! Unverified here: the map from names to the store's file numbers, the
//! whiteouts and the directory tree.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::vec::Vec;

use crate::files::{self, Store};

pub const BASE_ADDR: usize = 0x4600_0000;
pub const BASE_MAX: usize = 0x0100_0000;

pub const ENOENT: i64 = 2;
pub const EEXIST: i64 = 17;
pub const ENOTDIR: i64 = 20;
pub const EISDIR: i64 = 21;
pub const EFBIG: i64 = 27;
pub const ENOSPC: i64 = 28;
pub const ENOTEMPTY: i64 = 39;

pub const O_WRONLY: u64 = 0x1;
pub const O_RDWR: u64 = 0x2;
pub const O_CREAT: u64 = 0x40;
pub const O_EXCL: u64 = 0x80;
pub const O_TRUNC: u64 = 0x200;
pub const O_APPEND: u64 = 0x400;
pub const O_DIRECTORY: u64 = 0x10000;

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

fn name(path: &str) -> &str {
    &path[path.rfind('/').map_or(0, |i| i + 1)..]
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

fn archive() -> &'static [u8] {
    // SAFETY: QEMU's loader (or zeroed RAM) backs this range; the core only reads it.
    unsafe { core::slice::from_raw_parts(BASE_ADDR as *const u8, BASE_MAX) }
}

fn octal(b: &[u8]) -> usize {
    b.iter().take_while(|&&c| c != 0 && c != b' ').fold(0usize, |a, &c| a * 8 + (c.wrapping_sub(b'0') & 7) as usize)
}

impl Base {
    fn parse() -> Base {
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

pub struct Vfs {
    base: Base,
    /// Overlay files: name -> file number in `store`.
    over: BTreeMap<String, usize>,
    odirs: BTreeSet<String>,
    gone: BTreeSet<String>,
    /// Verified: the overlay's bytes, its limits, every read and write.
    store: Store,
}

impl Vfs {
    /// A filesystem with nothing in it, which allocates nothing: what a
    /// stopped process holds while it waits to be restarted.
    pub fn empty() -> Vfs {
        Vfs {
            base: Base { files: BTreeMap::new(), dirs: BTreeSet::new() },
            over: BTreeMap::new(),
            odirs: BTreeSet::new(),
            gone: BTreeSet::new(),
            store: Store::new(),
        }
    }

    /// A fresh filesystem: the base image and an empty overlay that holds at
    /// most `cap` bytes (the verified `Store::with_cap` clamps it to
    /// `files::MAX_BYTES`).
    pub fn new(cap: u64) -> Vfs {
        Vfs { base: Base::parse(), over: BTreeMap::new(), odirs: BTreeSet::new(), gone: BTreeSet::new(), store: Store::with_cap(cap) }
    }

    fn is_gone(&self, path: &str) -> bool {
        let mut p = path;
        loop {
            if self.gone.contains(p) {
                return true;
            }
            if p == "/" {
                return false;
            }
            p = parent(p);
        }
    }

    pub fn stat(&self, path: &str) -> Option<Stat> {
        if path == "/" {
            return Some(Stat { dir: true, size: 0 });
        }
        if self.is_gone(path) && !self.over.contains_key(path) && !self.odirs.contains(path) {
            return None;
        }
        if let Some(&id) = self.over.get(path) {
            return Some(Stat { dir: false, size: self.store.size(id).unwrap_or(0) as u64 });
        }
        if self.odirs.contains(path) {
            return Some(Stat { dir: true, size: 0 });
        }
        if self.is_gone(path) {
            return None;
        }
        if let Some(&(_, n)) = self.base.files.get(path) {
            return Some(Stat { dir: false, size: n as u64 });
        }
        self.base.dirs.contains(path).then_some(Stat { dir: true, size: 0 })
    }

    /// Up to `len` bytes of the file at offset `off`.
    /// Up to `len` bytes of the file at offset `off` (verified: exactly
    /// `[off, off + len)` cut at the end, whatever `off` and `len` are).
    pub fn read(&self, path: &str, off: u64, len: usize) -> Option<Vec<u8>> {
        if let Some(&id) = self.over.get(path) {
            return self.store.read(id, off, len);
        }
        if self.is_gone(path) {
            return None;
        }
        let data = self.base_bytes(path)?;
        let (a, b) = files::span(off, len, data.len());
        Some(data.get(a..b)?.to_vec())
    }

    /// The overlay file `path`'s number in the store.
    fn id(&self, path: &str) -> Result<usize, i64> {
        self.over.get(path).copied().ok_or(ENOENT)
    }

    /// Open (and maybe create or truncate) a file. Ok(true) if it is a directory.
    pub fn open(&mut self, path: &str, flags: u64) -> Result<bool, i64> {
        let write = flags & (O_WRONLY | O_RDWR) != 0;
        match self.stat(path) {
            Some(s) => {
                if flags & O_CREAT != 0 && flags & O_EXCL != 0 {
                    return Err(EEXIST);
                }
                if s.dir {
                    return if write { Err(EISDIR) } else { Ok(true) };
                }
                if flags & O_DIRECTORY != 0 {
                    return Err(ENOTDIR);
                }
                if write {
                    self.copy_up(path)?;
                    if flags & O_TRUNC != 0 {
                        self.truncate(path, 0)?;
                    }
                }
                Ok(false)
            }
            None => {
                if flags & O_CREAT == 0 {
                    return Err(ENOENT);
                }
                match self.stat(parent(path)) {
                    Some(Stat { dir: true, .. }) => {}
                    Some(_) => return Err(ENOTDIR),
                    None => return Err(ENOENT),
                }
                let id = self.store.create(&[])?;
                self.gone.remove(path);
                self.over.insert(String::from(path), id);
                Ok(false)
            }
        }
    }

    /// The bytes of `path` in the base image (the archive built into the
    /// core; its index, made at build time, points inside it).
    fn base_bytes(&self, path: &str) -> Option<&'static [u8]> {
        let &(o, n) = self.base.files.get(path)?;
        archive().get(o..o.checked_add(n)?)
    }

    /// Make sure `path` (an existing file) is in the overlay.
    fn copy_up(&mut self, path: &str) -> Result<(), i64> {
        if self.over.contains_key(path) {
            return Ok(());
        }
        let data = self.base_bytes(path).ok_or(ENOENT)?;
        let id = self.store.create(data)?;
        self.over.insert(String::from(path), id);
        Ok(())
    }

    pub fn truncate(&mut self, path: &str, len: u64) -> Result<(), i64> {
        self.copy_up(path)?;
        self.store.truncate(self.id(path)?, len)
    }

    pub fn write(&mut self, path: &str, off: u64, data: &[u8]) -> Result<usize, i64> {
        self.copy_up(path)?;
        self.store.write(self.id(path)?, off, data)
    }

    pub fn mkdir(&mut self, path: &str) -> Result<(), i64> {
        if self.stat(path).is_some() {
            return Err(EEXIST);
        }
        match self.stat(parent(path)) {
            Some(Stat { dir: true, .. }) => {}
            Some(_) => return Err(ENOTDIR),
            None => return Err(ENOENT),
        }
        if !self.store.add_dir() {
            return Err(ENOSPC);
        }
        self.gone.remove(path);
        self.odirs.insert(String::from(path));
        Ok(())
    }

    /// unlink (`dir` false) or rmdir (`dir` true).
    pub fn remove(&mut self, path: &str, dir: bool) -> Result<(), i64> {
        let s = self.stat(path).ok_or(ENOENT)?;
        if path == "/" {
            return Err(EISDIR);
        }
        if s.dir != dir {
            return Err(if s.dir { EISDIR } else { ENOTDIR });
        }
        if dir && !self.list(path).is_empty() {
            return Err(ENOTEMPTY);
        }
        if let Some(id) = self.over.remove(path) {
            self.store.remove(id);
        }
        if self.odirs.remove(path) {
            self.store.drop_dir();
        }
        if self.base.files.contains_key(path) || self.base.dirs.contains(path) {
            self.gone.insert(String::from(path));
        }
        Ok(())
    }

    /// The directory's entries (name, is_dir), without `.` and `..`.
    pub fn list(&self, path: &str) -> Vec<(String, bool)> {
        let prefix = if path == "/" { String::from("/") } else { alloc::format!("{path}/") };
        let mut out: BTreeMap<String, bool> = BTreeMap::new();
        let mut add = |k: &String, dir: bool| {
            if let Some(rest) = k.strip_prefix(prefix.as_str()) {
                if !rest.is_empty() && !rest.contains('/') {
                    out.insert(String::from(rest), dir);
                }
            }
        };
        for k in self.base.files.keys() {
            if !self.is_gone(k) {
                add(k, false);
            }
        }
        for k in &self.base.dirs {
            if !self.is_gone(k) {
                add(k, true);
            }
        }
        for k in self.over.keys() {
            add(k, false);
        }
        for k in &self.odirs {
            add(k, true);
        }
        out.into_iter().collect()
    }
}

pub fn base_name(path: &str) -> &str {
    name(path)
}
