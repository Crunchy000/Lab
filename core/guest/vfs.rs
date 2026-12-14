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
//! * **Secrets.** `/secrets/<T>/` in the base image belongs to tenant `T`
//!   (its number): every other process sees no such directory, as if the
//!   archive did not hold it. The decision is the verified
//!   `policy::visible`; the parse below drops what it refuses, so no later
//!   lookup, listing or copy-up can reach it.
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
pub const EXDEV: i64 = 18;
pub const EINVAL: i64 = 22;

/// Where a process's persistent volume appears (`guest/vol.rs`).
pub const DATA: &str = "/data";
const DATA_MAGIC: &[u8; 8] = b"LABDATA1";
/// The most of one file a step of `data_snapshot` copies (as a read does).
const SNAP_PIECE: usize = 64 * 1024;

pub const O_WRONLY: u64 = 0x1;
pub const O_RDWR: u64 = 0x2;
pub const O_CREAT: u64 = 0x40;
pub const O_EXCL: u64 = 0x80;
pub const O_TRUNC: u64 = 0x200;
pub const O_APPEND: u64 = 0x400;
/// `O_DIRECTORY` is one of the few flags whose value depends on the
/// architecture: 0o40000 on aarch64, 0o200000 on x86-64 (where 0o40000 is
/// `O_DIRECT`, and the other way round).
#[cfg(not(all(target_os = "none", target_arch = "x86_64")))]
pub const O_DIRECTORY: u64 = 0x4000;
#[cfg(all(target_os = "none", target_arch = "x86_64"))]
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
    pub const MAX_FILES: usize = 4096;

    /// Parse `b`: records of a name's length (u16 LE), the name (a relative
    /// path), the file's length (u32 LE), the file's bytes. Each name must
    /// be its own normal form (no `.`, `..`, empty part, or leading `/`) of
    /// `a-z A-Z 0-9 . _ - /`, at most 255 bytes, there once, and not also a
    /// directory of another. `None` if any is not.
    pub fn parse(b: &[u8]) -> Option<Tree> {
        let mut t = Tree { files: BTreeMap::new(), dirs: BTreeSet::new(), bytes: Vec::new() };
        t.dirs.insert(String::from(CODE_ROOT));
        let mut at = 0usize;
        while at < b.len() {
            let nl = u16::from_le_bytes(b.get(at..at.checked_add(2)?)?.try_into().ok()?) as usize;
            let name = b.get(at.checked_add(2)?..at.checked_add(2)?.checked_add(nl)?)?;
            let sat = at.checked_add(2)?.checked_add(nl)?;
            let size = u32::from_le_bytes(b.get(sat..sat.checked_add(4)?)?.try_into().ok()?) as usize;
            let data = b.get(sat.checked_add(4)?..sat.checked_add(4)?.checked_add(size)?)?;
            at = sat.checked_add(4)?.checked_add(size)?;
            if name.is_empty() || name.len() > 255 || !name.iter().all(|&c| c.is_ascii_alphanumeric() || b"._-/".contains(&c)) {
                return None;
            }
            let name = core::str::from_utf8(name).ok()?;
            let full = alloc::format!("{CODE_ROOT}/{name}");
            if normalize(&full) != full || t.files.contains_key(&full) || t.dirs.contains(&full) || t.files.len() >= Tree::MAX_FILES {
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
            code: None,
            over: BTreeMap::new(),
            odirs: BTreeSet::new(),
            gone: BTreeSet::new(),
            store: Store::new(),
        }
    }

    /// A fresh filesystem: the base image and an empty overlay that holds at
    /// most `cap` bytes (the verified `Store::with_cap` clamps it to
    /// `files::MAX_BYTES`), as tenant `tenant` sees it.
    pub fn new(cap: u64, tenant: u8) -> Vfs {
        Vfs { base: Base::parse(tenant), code: None, over: BTreeMap::new(), odirs: BTreeSet::new(), gone: BTreeSet::new(), store: Store::with_cap(cap) }
    }

    /// Show `tree` at `CODE_ROOT`, read-only (a registry tenant's layer
    /// and its runs).
    pub fn mount_code(&mut self, tree: alloc::sync::Arc<Tree>) {
        self.code = Some(tree);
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
        if in_code(path) {
            return self.code.as_ref()?.stat(path);
        }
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

    /// Up to `len` bytes of the file at offset `off` (verified: exactly
    /// `[off, off + len)` cut at the end, whatever `off` and `len` are).
    /// `None` unless `path` names a file now: a descriptor follows its name,
    /// so a base file deleted since, or whose name is now a directory, is
    /// not read through it.
    pub fn read(&self, path: &str, off: u64, len: usize) -> Option<Vec<u8>> {
        if in_code(path) {
            let data = self.code.as_ref()?.bytes_of(path)?;
            let (a, b) = files::span(off, len, data.len());
            return Some(data.get(a..b)?.to_vec());
        }
        if let Some(&id) = self.over.get(path) {
            return self.store.read(id, off, len);
        }
        if self.is_gone(path) || self.odirs.contains(path) {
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
        // A tenant's code is read-only: nothing is created or written there.
        if in_code(path) && (write || flags & O_CREAT != 0) {
            return Err(EINVAL);
        }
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
        // Only a base file that is there now. A write or truncate through a
        // descriptor follows its name, and the name may have been deleted
        // or renamed away since it was opened (or be a directory now): that
        // does not bring the base file back. (It used to, with its original
        // bytes; an overlay file in the same place was already refused.)
        match self.stat(path) {
            Some(Stat { dir: false, .. }) => {}
            Some(_) => return Err(EISDIR),
            None => return Err(ENOENT),
        }
        let data = self.base_bytes(path).ok_or(ENOENT)?;
        let id = self.store.create(data)?;
        self.over.insert(String::from(path), id);
        Ok(())
    }

    pub fn truncate(&mut self, path: &str, len: u64) -> Result<(), i64> {
        if in_code(path) {
            return Err(EINVAL); // a tenant's code is read-only
        }
        self.copy_up(path)?;
        self.store.truncate(self.id(path)?, len)
    }

    pub fn write(&mut self, path: &str, off: u64, data: &[u8]) -> Result<usize, i64> {
        if in_code(path) {
            return Err(EINVAL); // a tenant's code is read-only
        }
        self.copy_up(path)?;
        self.store.write(self.id(path)?, off, data)
    }

    pub fn mkdir(&mut self, path: &str) -> Result<(), i64> {
        if in_code(path) {
            return Err(EINVAL); // a tenant's code is read-only
        }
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
        if in_code(path) {
            return Err(EINVAL); // a tenant's code is read-only
        }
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

    /// Rename the file `from` to `to`, replacing a file there. A directory
    /// is not moved (`EXDEV`, which tells programs like `mv` to copy instead).
    /// An open descriptor follows the name, not the file (files are tracked
    /// by path).
    pub fn rename(&mut self, from: &str, to: &str) -> Result<(), i64> {
        if in_code(from) || in_code(to) {
            return Err(EINVAL); // a tenant's code is read-only
        }
        let s = self.stat(from).ok_or(ENOENT)?;
        if from == "/" || to == "/" {
            return Err(EINVAL);
        }
        if s.dir {
            return Err(EXDEV);
        }
        if from == to {
            return Ok(());
        }
        match self.stat(parent(to)) {
            Some(Stat { dir: true, .. }) => {}
            Some(_) => return Err(ENOTDIR),
            None => return Err(ENOENT),
        }
        if let Some(t) = self.stat(to) {
            if t.dir {
                return Err(EISDIR);
            }
        }
        self.copy_up(from)?;
        let id = self.over.remove(from).ok_or(ENOENT)?;
        if self.base.files.contains_key(from) {
            self.gone.insert(String::from(from));
        }
        if let Some(old) = self.over.insert(String::from(to), id) {
            self.store.remove(old);
        }
        self.gone.remove(to);
        Ok(())
    }

    /// The files and directories under `/data`, as bytes for the volume:
    /// `LABDATA1`, then per entry its kind (0 file, 1 directory), name
    /// length (u16), name, data length (u32) and data. Parents come before
    /// their children (sorted names).
    ///
    /// `None` if the heap cannot hold it. The snapshot is as large as `/data`
    /// itself, which can be most of the process's share of the core's heap,
    /// so its one buffer is asked for in a way that can fail and is filled
    /// in `SNAP_PIECE` steps: no step of this allocates more than a piece.
    /// (It used to grow a `Vec` file by whole file; a process with a full
    /// `/data` then stopped the machine with one `fsync`, `guest/hostile.sh`.)
    pub fn data_snapshot(&self) -> Option<Vec<u8>> {
        let entries = self.data_entries();
        let mut out: Vec<u8> = Vec::new();
        out.try_reserve_exact(self.snapshot_len(&entries)).ok()?;
        out.extend_from_slice(&DATA_MAGIC[..]);
        for (name, id) in entries {
            let len = self.entry_len(id);
            out.push(id.is_none() as u8);
            out.extend_from_slice(&(name.len().min(u16::MAX as usize) as u16).to_le_bytes());
            out.extend_from_slice(name.as_bytes().get(..name.len().min(u16::MAX as usize)).unwrap_or(&[]));
            out.extend_from_slice(&(len as u32).to_le_bytes());
            let Some(id) = id else { continue };
            let mut off = 0usize;
            while off < len {
                let piece = self.store.read(id, off as u64, len.saturating_sub(off).min(SNAP_PIECE))?;
                if piece.is_empty() {
                    return None; // not reached: `off` is inside the file
                }
                out.extend_from_slice(&piece);
                off = off.saturating_add(piece.len());
            }
        }
        Some(out)
    }

    /// How many bytes `data_snapshot` makes of `/data` as it is now, without
    /// building it (so a sync larger than the volume is refused first).
    pub fn data_snapshot_len(&self) -> usize {
        self.snapshot_len(&self.data_entries())
    }

    /// What is under `/data`, by name: a file's number, `None` for a directory.
    fn data_entries(&self) -> BTreeMap<&str, Option<usize>> {
        let prefix = alloc::format!("{DATA}/");
        let mut entries: BTreeMap<&str, Option<usize>> = BTreeMap::new();
        for d in self.odirs.iter().filter(|d| d.starts_with(prefix.as_str())) {
            entries.insert(d.as_str(), None);
        }
        for (f, &id) in self.over.iter().filter(|(f, _)| f.starts_with(prefix.as_str())) {
            entries.insert(f.as_str(), Some(id));
        }
        entries
    }

    /// The data bytes a snapshot holds for an entry (none for a directory).
    fn entry_len(&self, id: Option<usize>) -> usize {
        id.and_then(|id| self.store.size(id)).unwrap_or(0).min(u32::MAX as usize)
    }

    fn snapshot_len(&self, entries: &BTreeMap<&str, Option<usize>>) -> usize {
        entries.iter().fold(DATA_MAGIC.len(), |n, (name, &id)| {
            // kind, name length, name, data length, data
            n.saturating_add(1 + 2 + 4).saturating_add(name.len().min(u16::MAX as usize)).saturating_add(self.entry_len(id))
        })
    }

    /// Make `/data` and fill it from a saved snapshot (empty: a new volume).
    /// False if the snapshot is malformed or does not fit; what fitted stays.
    pub fn mount_data(&mut self, saved: &[u8]) -> bool {
        if self.stat(DATA).is_none() {
            if !self.store.add_dir() {
                return false;
            }
            self.odirs.insert(String::from(DATA));
        }
        if saved.is_empty() {
            return true;
        }
        let Some(mut rest) = saved.strip_prefix(&DATA_MAGIC[..]) else { return false };
        let prefix = alloc::format!("{DATA}/");
        while !rest.is_empty() {
            let Some((&kind, r)) = rest.split_first() else { return false };
            let Some((nl, r)) = r.split_first_chunk::<2>() else { return false };
            let Some((name, r)) = r.split_at_checked(u16::from_le_bytes(*nl) as usize) else { return false };
            let Some((dl, r)) = r.split_first_chunk::<4>() else { return false };
            let Some((data, r)) = r.split_at_checked(u32::from_le_bytes(*dl) as usize) else { return false };
            rest = r;
            let Ok(name) = core::str::from_utf8(name) else { return false };
            // Only names under /data, already normal (no `.`, `..` or `//`).
            if !name.starts_with(prefix.as_str()) || normalize(name) != name {
                return false;
            }
            let ok = match kind {
                1 => self.mkdir(name).is_ok(),
                0 => match self.store.create(data) {
                    Ok(id) => {
                        self.over.insert(String::from(name), id);
                        true
                    }
                    Err(_) => false,
                },
                _ => false,
            };
            if !ok {
                return false;
            }
        }
        true
    }

    /// The directory's entries (name, is_dir), without `.` and `..`.
    pub fn list(&self, path: &str) -> Vec<(String, bool)> {
        let prefix = if path == "/" { String::from("/") } else { alloc::format!("{path}/") };
        let mut out: BTreeMap<String, bool> = BTreeMap::new();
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
