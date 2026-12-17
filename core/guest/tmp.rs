//! A run's ephemeral files: the writable directory `tmp=KiB` grants a
//! capability task (a registry tenant's line, a template's or a task's
//! command line), shown to it as `/tmp` (`ROOT`).
//!
//! * **Ephemeral.** The files belong to the run (`linux::Proc`): a fresh
//!   clone for each request starts with an empty `/tmp`, a warm clone
//!   (`reuse=N`) keeps its files for the requests it serves, and a task's
//!   restart, or the end of its run, drops them all. A template's or
//!   layer's own files are not its clones'.
//! * **Bounded.** The bytes and the limits are the verified `files::Store`:
//!   never more than the run's cap in all (`tmp=`, and at most three
//!   quarters of the slot's share of the core's heap, where the bytes
//!   live), at most `files::MAX_ENTRIES` files and directories, each file
//!   at most `files::SMALL_FILE` (or `MAX_FILE` in a store over
//!   `SMALL_BYTES`). Past a limit a call fails (`ENOSPC`, `EFBIG`) and
//!   changes nothing; a full `/tmp` never stops the task.
//! * **A file is its number, not its name.** An open descriptor holds the
//!   store's number for the file (`open`), so it follows the file through
//!   a rename, and a file removed while it is open stays readable and
//!   writable through its descriptors (`mkstemp` then `unlink`, as
//!   Python's `tempfile.TemporaryFile` does) until the last one is closed
//!   (`close`); its bytes count against the cap until then.
//! * **Nothing outside it.** Every path here is a normalized path at or
//!   beneath `ROOT` (the caller's: `vfs::Vfs` routes only those here, and
//!   the verified descriptor table, `src/captab.rs`, gives the write right
//!   only beneath a directory granted writable).
//!
//! Unverified here, and tested against a plain model in
//! `unit/src/tests/tmp.rs`: the names and the directory tree over the
//! store's file numbers, and how many descriptors hold each file.
//! Errors are Linux's numbers, positive, as `files.rs` gives them.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::vec::Vec;

use crate::files::{self, Store};

/// Where a run sees its ephemeral files.
pub const ROOT: &str = "/tmp";

pub const ENOENT: i64 = 2;
pub const EBUSY: i64 = 16;
pub const EEXIST: i64 = 17;
pub const ENOTDIR: i64 = 20;
pub const EISDIR: i64 = 21;
pub const EINVAL: i64 = 22;
pub const ENOSPC: i64 = 28;
pub const ENOTEMPTY: i64 = 39;

/// Is `path` (normalized) `ROOT` or beneath it?
pub fn within(path: &str) -> bool {
    path.strip_prefix(ROOT).is_some_and(|r| r.is_empty() || r.starts_with('/'))
}

fn parent(path: &str) -> &str {
    match path.rfind('/') {
        Some(0) | None => "/",
        Some(i) => path.get(..i).unwrap_or("/"),
    }
}

/// Is `p` strictly beneath `dir`?
fn beneath(p: &str, dir: &str) -> bool {
    p.len() > dir.len() && p.starts_with(dir) && p.as_bytes().get(dir.len()) == Some(&b'/')
}

/// What `open` found or made.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Node {
    Dir,
    /// A file: its number, held open once more until `close`.
    File(usize),
}

/// How `open` treats what is there.
#[derive(Clone, Copy, Debug, Default)]
pub struct How {
    /// Make a file if there is none (`O_CREAT`).
    pub create: bool,
    /// ... and only then (`O_EXCL`).
    pub excl: bool,
    /// Cut the file to nothing (`O_TRUNC`).
    pub trunc: bool,
    /// Only a directory (`O_DIRECTORY`).
    pub dir: bool,
}

pub struct Tmp {
    /// Every file's path, and its number in `store`.
    names: BTreeMap<String, usize>,
    /// Every directory beneath `ROOT` (`ROOT` itself always is one).
    dirs: BTreeSet<String>,
    /// How many descriptors hold each file open.
    opens: BTreeMap<usize, u32>,
    /// Verified: the bytes, the limits, every read and write.
    store: Store,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stat {
    pub dir: bool,
    pub size: u64,
    /// The file's number (for its inode); 0 for a directory.
    pub id: usize,
}

impl Tmp {
    /// An empty `/tmp` of at most `cap` bytes (clamped to
    /// `files::MAX_BYTES` by the verified `Store::with_cap`).
    pub fn new(cap: u64) -> Tmp {
        Tmp { names: BTreeMap::new(), dirs: BTreeSet::new(), opens: BTreeMap::new(), store: Store::with_cap(cap) }
    }

    /// Its cap in bytes.
    #[allow(dead_code)] // the unit tests'
    pub fn cap(&self) -> u64 {
        self.store.cap_bytes()
    }

    /// The bytes its files hold, open removed ones included.
    #[allow(dead_code)] // the unit tests'
    pub fn used(&self) -> u64 {
        self.store.used()
    }

    fn is_dir(&self, path: &str) -> bool {
        path == ROOT || self.dirs.contains(path)
    }

    pub fn stat(&self, path: &str) -> Option<Stat> {
        if self.is_dir(path) {
            return Some(Stat { dir: true, size: 0, id: 0 });
        }
        let &id = self.names.get(path)?;
        Some(Stat { dir: false, size: self.store.size(id)? as u64, id })
    }

    /// Size of file `id` (open, or named).
    pub fn size(&self, id: usize) -> Option<u64> {
        self.store.size(id).map(|n| n as u64)
    }

    /// `path`'s parent is a directory: Ok, or why not.
    fn parent_ok(&self, path: &str) -> Result<(), i64> {
        let p = parent(path);
        if self.is_dir(p) {
            Ok(())
        } else if self.names.contains_key(p) {
            Err(ENOTDIR)
        } else {
            Err(ENOENT)
        }
    }

    /// Open (and maybe create or truncate) `path`. A file is held open
    /// once more (`close` lets go).
    pub fn open(&mut self, path: &str, how: How) -> Result<Node, i64> {
        if !within(path) {
            return Err(EINVAL);
        }
        if self.is_dir(path) {
            if how.create && how.excl {
                return Err(EEXIST);
            }
            if how.trunc {
                return Err(EISDIR);
            }
            return Ok(Node::Dir);
        }
        let id = match self.names.get(path) {
            Some(&id) => {
                if how.create && how.excl {
                    return Err(EEXIST);
                }
                if how.dir {
                    return Err(ENOTDIR);
                }
                if how.trunc {
                    self.store.truncate(id, 0)?;
                }
                id
            }
            None => {
                if !how.create {
                    return Err(ENOENT);
                }
                if how.dir {
                    return Err(EINVAL);
                }
                self.parent_ok(path)?;
                let id = self.store.create(&[])?;
                self.names.insert(String::from(path), id);
                id
            }
        };
        *self.opens.entry(id).or_insert(0) = self.opens.get(&id).copied().unwrap_or(0).saturating_add(1);
        Ok(Node::File(id))
    }

    fn linked(&self, id: usize) -> bool {
        self.names.values().any(|&v| v == id)
    }

    /// Drop the file's bytes if nothing names it and nothing holds it.
    fn reap(&mut self, id: usize) {
        if !self.opens.contains_key(&id) && !self.linked(id) {
            self.store.remove(id);
        }
    }

    /// A descriptor of file `id` is closed.
    pub fn close(&mut self, id: usize) {
        match self.opens.get(&id).copied() {
            Some(n) if n > 1 => {
                self.opens.insert(id, n.saturating_sub(1));
            }
            Some(_) => {
                self.opens.remove(&id);
                self.reap(id);
            }
            None => {}
        }
    }

    /// Up to `len` bytes of file `id` at `off` (verified: exactly
    /// `[off, off + len)` cut at its end).
    pub fn read(&self, id: usize, off: u64, len: usize) -> Option<Vec<u8>> {
        self.store.read(id, off, len)
    }

    /// Write `data` at `off` of file `id` (verified: exactly those bytes,
    /// a gap zero-filled, within the limits or nothing).
    pub fn write(&mut self, id: usize, off: u64, data: &[u8]) -> Result<usize, i64> {
        self.store.write(id, off, data)
    }

    /// Cut or extend (with zeros) file `id` to `len`.
    pub fn truncate(&mut self, id: usize, len: u64) -> Result<(), i64> {
        self.store.truncate(id, len)
    }

    pub fn mkdir(&mut self, path: &str) -> Result<(), i64> {
        if !within(path) {
            return Err(EINVAL);
        }
        if self.is_dir(path) || self.names.contains_key(path) {
            return Err(EEXIST);
        }
        self.parent_ok(path)?;
        if !self.store.add_dir() {
            return Err(ENOSPC);
        }
        self.dirs.insert(String::from(path));
        Ok(())
    }

    fn empty_dir(&self, path: &str) -> bool {
        !self.names.keys().any(|k| beneath(k, path)) && !self.dirs.iter().any(|k| beneath(k, path))
    }

    /// Remove file `path` (its bytes stay while a descriptor holds it).
    pub fn unlink(&mut self, path: &str) -> Result<(), i64> {
        if self.is_dir(path) {
            return Err(EISDIR);
        }
        let id = self.names.remove(path).ok_or(ENOENT)?;
        self.reap(id);
        Ok(())
    }

    /// Remove empty directory `path`. `ROOT` stays.
    pub fn rmdir(&mut self, path: &str) -> Result<(), i64> {
        if path == ROOT {
            return Err(EBUSY);
        }
        if self.names.contains_key(path) {
            return Err(ENOTDIR);
        }
        if !self.dirs.contains(path) {
            return Err(ENOENT);
        }
        if !self.empty_dir(path) {
            return Err(ENOTEMPTY);
        }
        self.dirs.remove(path);
        self.store.drop_dir();
        Ok(())
    }

    /// Rename `from` to `to`, as POSIX `rename`: a file replaces a file
    /// there, a directory an empty directory; a directory is not moved
    /// beneath itself. Descriptors follow their files.
    pub fn rename(&mut self, from: &str, to: &str) -> Result<(), i64> {
        if !within(from) || !within(to) {
            return Err(EINVAL);
        }
        if from == ROOT || to == ROOT {
            return Err(EBUSY);
        }
        let dir = self.dirs.contains(from);
        if !dir && !self.names.contains_key(from) {
            return Err(ENOENT);
        }
        self.parent_ok(to)?;
        if from == to {
            return Ok(());
        }
        if dir {
            if beneath(to, from) {
                return Err(EINVAL);
            }
            if self.names.contains_key(to) {
                return Err(ENOTDIR);
            }
            if self.dirs.contains(to) {
                if !self.empty_dir(to) {
                    return Err(ENOTEMPTY);
                }
                self.dirs.remove(to);
                self.store.drop_dir();
            }
            // Every name beneath `from` moves beneath `to`.
            let moved = |k: &str| -> String { alloc::format!("{to}{}", k.get(from.len()..).unwrap_or_default()) };
            let mut files: Vec<(String, usize)> = Vec::new();
            for (k, &v) in &self.names {
                if beneath(k, from) {
                    files.push((k.clone(), v));
                }
            }
            let mut dirs: Vec<String> = Vec::new();
            for k in &self.dirs {
                if k == from || beneath(k, from) {
                    dirs.push(k.clone());
                }
            }
            for (k, _) in &files {
                self.names.remove(k);
            }
            for k in &dirs {
                self.dirs.remove(k);
            }
            for (k, v) in files {
                self.names.insert(moved(&k), v);
            }
            for k in dirs {
                self.dirs.insert(moved(&k));
            }
            return Ok(());
        }
        if self.is_dir(to) {
            return Err(EISDIR);
        }
        let id = self.names.remove(from).ok_or(ENOENT)?;
        if let Some(old) = self.names.insert(String::from(to), id) {
            if old != id {
                self.reap(old);
            }
        }
        Ok(())
    }

    /// The directory's entries (name, is_dir), without `.` and `..`.
    pub fn list(&self, path: &str) -> Vec<(String, bool)> {
        let prefix = alloc::format!("{path}/");
        let mut out: BTreeMap<String, bool> = BTreeMap::new();
        let names = self.names.keys().map(|k| (k, false)).chain(self.dirs.iter().map(|k| (k, true)));
        for (k, dir) in names {
            if let Some(rest) = k.strip_prefix(prefix.as_str()) {
                if !rest.is_empty() && !rest.contains('/') {
                    out.insert(String::from(rest), dir);
                }
            }
        }
        out.into_iter().collect()
    }
}

/// The cap a run's `/tmp` gets for `tmp=KiB`, in a slot whose share of the
/// core's heap is `share` bytes: three quarters of the share at most, so
/// that a full `/tmp` leaves room for the rest of the run's records.
pub fn cap_for(kib: u64, share: u64) -> u64 {
    kib.saturating_mul(1024).min(share / 4 * 3).min(files::MAX_BYTES)
}
