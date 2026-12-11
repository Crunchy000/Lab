//! SQLite straight on a raw disk region: a SQLite VFS ("region") that keeps
//! the database, its WAL and the node's two small side files (`meta`,
//! `chain`) in one fixed-size file, with no filesystem in between.
//!
//! On the core the file is `/dev/region`, the process's own region of the
//! disk (`region=<MiB>` on its boot line): pread and pwrite reach the device,
//! fsync is the device's flush. On Linux it is any file or block device of
//! the size wanted (the tests use a plain file). Either way a commit costs
//! the WAL's new 4 KiB blocks, perhaps one superblock, and one flush: not a
//! copy of every file, as the core's `/data` volume does.
//!
//! Layout (4 KiB blocks):
//!
//! ```text
//!   0      superblock copy 0
//!   4 KiB  superblock copy 1
//!   64 KiB the rollback journal (used only while a new database turns to WAL)
//!          the WAL
//!          the database, to the end of the region
//! ```
//!
//! The superblock holds the layout, each file's size and whether it exists,
//! and the side files, ending in a SHA-256 of the rest. A new one is always
//! written to the copy that was *not* the last one flushed, so a crash,
//! which may lose or tear any write not yet flushed, always leaves a whole
//! one: the newest good copy (highest sequence number) is used at open.
//!
//! What SQLite needs from a file, and how each is kept:
//!
//! * **Bytes written before a sync are on the disk after it.** Writes are
//!   gathered in a block cache and written, whole 4 KiB blocks, contiguous
//!   runs as one request, at the next sync (or earlier, when the cache is
//!   full); then the superblock if it changed; then one flush (`fsync`).
//! * **Sizes.** The database's size is saved exactly at each sync. The WAL's
//!   saved size only ever runs ahead of what has been written (in 1 MiB
//!   steps), so most commits do not touch the superblock: frames past the
//!   WAL's real end are stale or garbage, which SQLite already tells apart
//!   (salts and checksums), exactly as for a WAL file that a checkpoint
//!   restarted without truncating it.
//! * **Torn writes.** Only 512-byte sectors are atomic. The WAL's checksums
//!   catch a torn frame; the database is written only by checkpoints, which
//!   the WAL replays if one is cut short; the superblock is covered above.
//!   Writes never change bytes outside their range (POWERSAFE_OVERWRITE):
//!   a block that is partly written is first read, so its other bytes are
//!   written back as they are.
//!
//! One process owns the region and one connection the database
//! (`locking_mode=EXCLUSIVE`, no shared memory): there are no locks. Temporary
//! files (sorts, statement journals) go to the default VFS.
//!
//! Testing crashes: with `SQLREP_CRASH_AT=N` (and `SQLREP_CRASH_SEED`), the
//! process stops during its Nth write to the region as a power cut would:
//! each 512-byte sector written since the last flush, that write's
//! included, is kept or put back as it was, at random, so unflushed writes
//! are lost, torn and reordered
//! (`test/region.py`).

use libsql_ffi as f;
use sha2::{Digest, Sha256};
use std::collections::{BTreeSet, HashMap};
use std::ffi::{CStr, CString};
use std::fs::File;
use std::io::{Seek, SeekFrom};
use std::os::raw::{c_char, c_int, c_void};
use std::os::unix::fs::FileExt;
use std::ptr;
use std::sync::Mutex;

pub const VFS_NAME: &str = "region";
const BLOCK: u64 = 4096;
const SB_SIZE: usize = 4096;
const DATA_START: u64 = 64 << 10;
const MAGIC: &[u8; 8] = b"SQLRGN01";
const VERSION: u32 = 1;
/// The WAL's saved size runs ahead of its end in steps of this much.
const WAL_STEP: u64 = 1 << 20;
/// Dirty blocks held before they are written out without a flush.
const MAX_DIRTY: usize = 1024;
/// Blocks held in all (dirty and clean) before the clean ones are dropped.
const MAX_CACHED: usize = 2048;
/// The most one write request carries.
const MAX_RUN: u64 = 256;

const DB: usize = 0;
const WAL: usize = 1;
const JOURNAL: usize = 2;
const NFILES: usize = 3;

const AUX_N: usize = 3;
const AUX_NAME: usize = 16;
const AUX_MAX: usize = 1000;
const AUX_AT: usize = 128;
const AUX_SLOT: usize = AUX_NAME + 4 + AUX_MAX + 4; // 1024
const SUM_AT: usize = SB_SIZE - 32;

#[derive(Clone, Copy, Default, Debug, PartialEq)]
struct FileRec {
    start: u64,
    cap: u64,
    /// The size saved for it (the WAL's may run ahead of its end).
    size: u64,
    exists: bool,
}

#[derive(Clone, Debug, PartialEq)]
struct Super {
    seq: u64,
    region: u64,
    files: [FileRec; NFILES],
    aux: Vec<(String, Vec<u8>)>,
}

fn le(b: &[u8], i: usize) -> u64 {
    u64::from_le_bytes(b[i..i + 8].try_into().unwrap())
}

impl Super {
    fn encode(&self) -> Vec<u8> {
        let mut b = vec![0u8; SB_SIZE];
        b[0..8].copy_from_slice(MAGIC);
        b[8..16].copy_from_slice(&self.seq.to_le_bytes());
        b[16..24].copy_from_slice(&self.region.to_le_bytes());
        b[24..28].copy_from_slice(&VERSION.to_le_bytes());
        b[28..32].copy_from_slice(&(NFILES as u32).to_le_bytes());
        for (i, r) in self.files.iter().enumerate() {
            let at = 32 + i * 32;
            b[at..at + 8].copy_from_slice(&r.start.to_le_bytes());
            b[at + 8..at + 16].copy_from_slice(&r.cap.to_le_bytes());
            b[at + 16..at + 24].copy_from_slice(&r.size.to_le_bytes());
            b[at + 24..at + 32].copy_from_slice(&(r.exists as u64).to_le_bytes());
        }
        for (j, (name, data)) in self.aux.iter().enumerate().take(AUX_N) {
            let at = AUX_AT + j * AUX_SLOT;
            b[at..at + name.len()].copy_from_slice(name.as_bytes());
            b[at + AUX_NAME..at + AUX_NAME + 4].copy_from_slice(&(data.len() as u32).to_le_bytes());
            b[at + AUX_NAME + 4..at + AUX_NAME + 4 + data.len()].copy_from_slice(data);
        }
        let sum = Sha256::digest(&b[..SUM_AT]);
        b[SUM_AT..].copy_from_slice(&sum);
        b
    }

    /// `Ok(None)`: no superblock was ever written here (no magic).
    /// `Err`: one was, but it is torn or damaged.
    fn decode(b: &[u8]) -> Result<Option<Super>, String> {
        if &b[0..8] != MAGIC {
            return Ok(None);
        }
        if Sha256::digest(&b[..SUM_AT])[..] != b[SUM_AT..] {
            return Err("checksum does not match".into());
        }
        let ver = u32::from_le_bytes(b[24..28].try_into().unwrap());
        let n = u32::from_le_bytes(b[28..32].try_into().unwrap()) as usize;
        if ver != VERSION || n != NFILES {
            return Err(format!("version {ver} with {n} files: not this program's"));
        }
        let mut files = [FileRec::default(); NFILES];
        for (i, r) in files.iter_mut().enumerate() {
            let at = 32 + i * 32;
            *r = FileRec { start: le(b, at), cap: le(b, at + 8), size: le(b, at + 16), exists: le(b, at + 24) != 0 };
        }
        let mut aux = Vec::new();
        for j in 0..AUX_N {
            let at = AUX_AT + j * AUX_SLOT;
            let name = &b[at..at + AUX_NAME];
            let end = name.iter().position(|&c| c == 0).unwrap_or(AUX_NAME);
            if end == 0 {
                continue;
            }
            let len = u32::from_le_bytes(b[at + AUX_NAME..at + AUX_NAME + 4].try_into().unwrap()) as usize;
            if len > AUX_MAX {
                return Err("a side file is too long".into());
            }
            let name = String::from_utf8(name[..end].to_vec()).map_err(|_| "a side file's name is not UTF-8")?;
            aux.push((name, b[at + AUX_NAME + 4..at + AUX_NAME + 4 + len].to_vec()));
        }
        Ok(Some(Super { seq: le(b, 8), region: le(b, 16), files, aux }))
    }
}

/// Simulated power cut (`SQLREP_CRASH_AT`): the old bytes of every sector
/// written since the last flush.
struct Crash {
    at: u64,
    writes: u64,
    rng: u64,
    undo: Vec<(u64, Vec<u8>)>,
}

impl Crash {
    fn from_env() -> Option<Crash> {
        let at = std::env::var("SQLREP_CRASH_AT").ok()?.parse().ok()?;
        let seed: u64 = std::env::var("SQLREP_CRASH_SEED").ok().and_then(|s| s.parse().ok()).unwrap_or(1);
        Some(Crash { at, writes: 0, rng: seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1, undo: Vec::new() })
    }

    fn next(&mut self) -> u64 {
        // xorshift64
        self.rng ^= self.rng << 13;
        self.rng ^= self.rng >> 7;
        self.rng ^= self.rng << 17;
        self.rng
    }
}

pub struct Region {
    file: File,
    size: u64,
    sb: Super,
    /// The superblock copy (0 or 1) that was last flushed: never written
    /// until another one has been flushed.
    durable: usize,
    /// The in-memory superblock differs from the last one written.
    sb_dirty: bool,
    /// Each file's size as SQLite sees it now.
    len: [u64; NFILES],
    /// The main database's name as SQLite opened it.
    db_name: Option<String>,
    cache: HashMap<u64, Box<[u8]>>,
    dirty: BTreeSet<u64>,
    crash: Option<Crash>,
    pub stats: Stats,
}

#[derive(Default, Clone, Copy)]
pub struct Stats {
    pub syncs: u64,
    pub requests: u64,
    pub bytes: u64,
    pub sb_writes: u64,
}

static REGION: Mutex<Option<Region>> = Mutex::new(None);

fn region() -> std::sync::MutexGuard<'static, Option<Region>> {
    REGION.lock().unwrap_or_else(|e| e.into_inner())
}

fn io<T>(what: &str, r: std::io::Result<T>) -> Result<T, String> {
    r.map_err(|e| format!("region {what}: {e}"))
}

impl Region {
    /// Open the region at `path` (a file or device of fixed size), laying it
    /// out on first use with a WAL of `wal_mib` MiB (0: an eighth of it,
    /// from 4 to 256 MiB).
    pub fn open(path: &str, wal_mib: u64) -> Result<Region, String> {
        let file = io(path, std::fs::OpenOptions::new().read(true).write(true).open(path))?;
        let mut size = io(path, file.metadata())?.len();
        if size == 0 {
            // A block device reports its size only by seeking.
            size = io(path, (&file).seek(SeekFrom::End(0)))?;
        }
        size -= size % BLOCK;
        if size < DATA_START + (8 << 20) {
            return Err(format!("{path}: {size} bytes; a region needs at least {} KiB", (DATA_START + (8 << 20)) / 1024));
        }
        let mut copies = Vec::new();
        for k in 0..2u64 {
            let mut b = vec![0u8; SB_SIZE];
            io(path, file.read_exact_at(&mut b, k * BLOCK))?;
            copies.push(Super::decode(&b));
        }
        let best = copies.iter().enumerate().filter_map(|(k, c)| c.as_ref().ok().and_then(|s| s.as_ref()).map(|s| (k, s.clone()))).max_by_key(|(_, s)| s.seq);
        let crash = Crash::from_env();
        let (sb, durable, fresh) = match best {
            Some((k, mut sb)) => {
                if sb.region > size {
                    return Err(format!("{path}: laid out for {} bytes, now {size}", sb.region));
                }
                // The database is last: it takes a region that has grown.
                sb.files[DB].cap = size - sb.files[DB].start;
                sb.region = size;
                (sb, k, false)
            }
            None => {
                if let Some(Err(e)) = copies.iter().find(|c| c.is_err()) {
                    return Err(format!("{path}: both superblocks are damaged ({e}); refusing to lay the region out again over them"));
                }
                (Self::layout(size, wal_mib), 1, true)
            }
        };
        let len = [sb.files[DB].size, sb.files[WAL].size, sb.files[JOURNAL].size];
        let mut r = Region { file, size, sb, durable, sb_dirty: fresh, len, db_name: None, cache: HashMap::new(), dirty: BTreeSet::new(), crash, stats: Stats::default() };
        if fresh {
            r.sync()?;
        }
        Ok(r)
    }

    fn layout(size: u64, wal_mib: u64) -> Super {
        let wal = if wal_mib > 0 { wal_mib << 20 } else { (size / 8).clamp(4 << 20, 256 << 20) };
        let journal = (size / 32).clamp(1 << 20, 16 << 20);
        let wal = wal.min((size - DATA_START - journal) / 2) / BLOCK * BLOCK;
        let j = FileRec { start: DATA_START, cap: journal, size: 0, exists: false };
        let w = FileRec { start: j.start + journal, cap: wal, size: 0, exists: false };
        let d = FileRec { start: w.start + wal, cap: size - w.start - wal, size: 0, exists: false };
        Super { seq: 0, region: size, files: [d, w, j], aux: Vec::new() }
    }

    pub fn describe(&self) -> String {
        let f = &self.sb.files;
        format!(
            "{} MiB: database {} of {} MiB, WAL {} MiB",
            self.size >> 20,
            human(self.len[DB]),
            f[DB].cap >> 20,
            f[WAL].cap >> 20
        )
    }

    // ---------------------------------------------------------- the device

    fn dev_write(&mut self, at: u64, data: &[u8]) -> Result<(), String> {
        let mut cut = false;
        if let Some(c) = &mut self.crash {
            c.writes += 1;
            cut = c.writes >= c.at;
            let mut old = vec![0u8; data.len()];
            io("read", self.file.read_exact_at(&mut old, at))?;
            c.undo.push((at, old));
        }
        self.stats.requests += 1;
        self.stats.bytes += data.len() as u64;
        io("write", self.file.write_all_at(data, at))?;
        if cut {
            // The power fails during this write: its sectors are as much at
            // risk as every other one not yet flushed.
            self.power_cut();
        }
        Ok(())
    }

    fn dev_flush(&mut self) -> Result<(), String> {
        io("flush", self.file.sync_data())?;
        if let Some(c) = &mut self.crash {
            c.undo.clear();
        }
        Ok(())
    }

    /// Lose, at random, each 512-byte sector written since the last flush,
    /// and stop.
    fn power_cut(&mut self) -> ! {
        let mut c = self.crash.take().unwrap();
        let undo = std::mem::take(&mut c.undo);
        let (mut kept, mut lost) = (0, 0);
        for (at, old) in undo.iter().rev() {
            for (k, s) in old.chunks(512).enumerate() {
                if c.next() % 2 == 0 {
                    let _ = self.file.write_all_at(s, at + 512 * k as u64);
                    lost += 1;
                } else {
                    kept += 1;
                }
            }
        }
        let _ = self.file.sync_data();
        eprintln!("sqlrep: simulated power cut at write {}: {kept} unflushed sectors kept, {lost} lost", c.writes);
        std::process::exit(99)
    }

    // ---------------------------------------------------------- block cache

    /// Read `buf.len()` bytes at region offset `at`: cached blocks from the
    /// cache, the runs between them straight from the device.
    fn read(&mut self, mut at: u64, mut buf: &mut [u8]) -> Result<(), String> {
        while !buf.is_empty() {
            let blk = at / BLOCK;
            let off = (at % BLOCK) as usize;
            if let Some(b) = self.cache.get(&blk) {
                let n = buf.len().min(BLOCK as usize - off);
                buf[..n].copy_from_slice(&b[off..off + n]);
                buf = &mut buf[n..];
                at += n as u64;
                continue;
            }
            // Uncached from here up to the next cached block.
            let mut end = at + buf.len() as u64;
            let mut nb = blk + 1;
            while nb * BLOCK < end {
                if self.cache.contains_key(&nb) {
                    end = nb * BLOCK;
                    break;
                }
                nb += 1;
            }
            let n = (end - at) as usize;
            io("read", self.file.read_exact_at(&mut buf[..n], at))?;
            buf = &mut buf[n..];
            at += n as u64;
        }
        Ok(())
    }

    fn write(&mut self, mut at: u64, mut data: &[u8]) -> Result<(), String> {
        while !data.is_empty() {
            let blk = at / BLOCK;
            let off = (at % BLOCK) as usize;
            let n = data.len().min(BLOCK as usize - off);
            if !self.cache.contains_key(&blk) {
                let mut b = vec![0u8; BLOCK as usize].into_boxed_slice();
                if n < BLOCK as usize {
                    io("read", self.file.read_exact_at(&mut b, blk * BLOCK))?;
                }
                self.cache.insert(blk, b);
            }
            self.cache.get_mut(&blk).unwrap()[off..off + n].copy_from_slice(&data[..n]);
            self.dirty.insert(blk);
            data = &data[n..];
            at += n as u64;
        }
        if self.dirty.len() > MAX_DIRTY {
            self.write_back()?;
        }
        Ok(())
    }

    /// Write every dirty block, contiguous runs as one request; no flush.
    fn write_back(&mut self) -> Result<(), String> {
        let dirty: Vec<u64> = std::mem::take(&mut self.dirty).into_iter().collect();
        let mut i = 0;
        let mut buf = Vec::new();
        while i < dirty.len() {
            let first = dirty[i];
            buf.clear();
            while i < dirty.len() && dirty[i] == first + (buf.len() as u64 / BLOCK) && (buf.len() as u64 / BLOCK) < MAX_RUN {
                buf.extend_from_slice(&self.cache[&dirty[i]]);
                i += 1;
            }
            let b = std::mem::take(&mut buf);
            let r = self.dev_write(first * BLOCK, &b);
            buf = b;
            r?;
        }
        if self.cache.len() > MAX_CACHED {
            self.cache.clear();
        }
        Ok(())
    }

    /// Everything written so far, and the sizes, on the disk.
    pub fn sync(&mut self) -> Result<(), String> {
        self.write_back()?;
        // The sizes to save: the database's exactly, the WAL's ahead of it.
        for (k, rec) in self.sb.files.iter_mut().enumerate() {
            let want = match k {
                WAL if !rec.exists => 0,
                WAL if self.len[k] > rec.size => self.len[k].next_multiple_of(WAL_STEP).min(rec.cap),
                WAL => rec.size,
                _ => self.len[k],
            };
            if want != rec.size {
                rec.size = want;
                self.sb_dirty = true;
            }
        }
        let mut wrote = None;
        if self.sb_dirty {
            self.sb.seq += 1;
            let slot = 1 - self.durable;
            let b = self.sb.encode();
            self.dev_write(slot as u64 * BLOCK, &b)?;
            self.stats.sb_writes += 1;
            self.sb_dirty = false;
            wrote = Some(slot);
        }
        self.dev_flush()?;
        if let Some(s) = wrote {
            self.durable = s;
        }
        self.stats.syncs += 1;
        Ok(())
    }

    // ---------------------------------------------------------- files

    fn file_read(&mut self, k: usize, off: u64, buf: &mut [u8]) -> c_int {
        let have = self.len[k].saturating_sub(off).min(buf.len() as u64) as usize;
        let at = self.sb.files[k].start + off;
        if have > 0 {
            if let Err(e) = self.read(at, &mut buf[..have]) {
                eprintln!("sqlrep: {e}");
                return f::SQLITE_IOERR_READ;
            }
        }
        if have < buf.len() {
            buf[have..].fill(0);
            return f::SQLITE_IOERR_SHORT_READ;
        }
        f::SQLITE_OK
    }

    fn file_write(&mut self, k: usize, off: u64, data: &[u8]) -> c_int {
        let end = off + data.len() as u64;
        if end > self.sb.files[k].cap {
            return f::SQLITE_FULL;
        }
        if let Err(e) = self.write(self.sb.files[k].start + off, data) {
            eprintln!("sqlrep: {e}");
            return f::SQLITE_IOERR_WRITE;
        }
        self.len[k] = self.len[k].max(end);
        if !self.sb.files[k].exists {
            self.sb.files[k].exists = true;
            self.sb_dirty = true;
        }
        f::SQLITE_OK
    }

    fn file_delete(&mut self, k: usize) {
        self.len[k] = 0;
        if self.sb.files[k].exists {
            self.sb.files[k].exists = false;
            self.sb_dirty = true;
        }
    }

    fn slot_of(&self, name: &str) -> Option<usize> {
        let db = self.db_name.as_deref()?;
        if name == db {
            Some(DB)
        } else if name.strip_prefix(db) == Some("-wal") {
            Some(WAL)
        } else if name.strip_prefix(db) == Some("-journal") {
            Some(JOURNAL)
        } else {
            None
        }
    }

    // ---------------------------------------------------------- side files

    fn aux_get(&self, name: &str) -> Option<Vec<u8>> {
        self.sb.aux.iter().find(|(n, _)| n == name).map(|(_, d)| d.clone())
    }

    fn aux_put(&mut self, name: &str, data: &[u8]) -> Result<(), String> {
        if name.is_empty() || name.len() >= AUX_NAME || name.contains('\0') {
            return Err(format!("side file name {name:?}: 1 to {} bytes", AUX_NAME - 1));
        }
        if data.len() > AUX_MAX {
            return Err(format!("side file {name}: {} bytes, at most {AUX_MAX}", data.len()));
        }
        if let Some((_, d)) = self.sb.aux.iter_mut().find(|(n, _)| n == name) {
            *d = data.to_vec();
        } else if self.sb.aux.len() < AUX_N {
            self.sb.aux.push((name.into(), data.to_vec()));
        } else {
            return Err(format!("side file {name}: no room for more than {AUX_N}"));
        }
        self.sb_dirty = true;
        Ok(())
    }
}

fn human(b: u64) -> String {
    if b >= 1 << 20 {
        format!("{} MiB", b >> 20)
    } else {
        format!("{} KiB", b >> 10)
    }
}

// -------------------------------------------------------------- public API

/// Open the region at `path` and register the "region" VFS over it. Once
/// per process.
pub fn init(path: &str, wal_mib: u64) -> Result<String, String> {
    let r = Region::open(path, wal_mib)?;
    let d = r.describe();
    *region() = Some(r);
    register()?;
    Ok(d)
}

/// A side file (`meta`, `chain`): small, kept in the superblock.
pub fn side_read(name: &str) -> Option<Vec<u8>> {
    region().as_ref()?.aux_get(name)
}

/// Replace a side file. It reaches the disk with the next sync, of the WAL
/// or of this call (`sync`).
pub fn side_write(name: &str, data: &[u8], sync: bool) -> Result<(), String> {
    let mut g = region();
    let r = g.as_mut().ok_or("no region")?;
    r.aux_put(name, data)?;
    if sync {
        r.sync()?;
    }
    Ok(())
}

/// Replace the database with `bytes` (a whole database file, as
/// `sqlite3_serialize` gives it), its WAL gone. The database must be
/// closed. First an empty database, no WAL and no chain are made durable,
/// so that a crash part way leaves an empty database (which a replica
/// refills from the primary), never a mix of two.
pub fn install(bytes: &[u8]) -> Result<(), String> {
    let mut g = region();
    let r = g.as_mut().ok_or("no region")?;
    if bytes.len() as u64 > r.sb.files[DB].cap {
        return Err(format!("a {} database does not fit in the region's {} MiB", human(bytes.len() as u64), r.sb.files[DB].cap >> 20));
    }
    r.file_delete(WAL);
    r.file_delete(JOURNAL);
    r.len[DB] = 0;
    r.sb.files[DB].exists = true;
    r.sb.aux.retain(|(n, _)| n != "chain");
    r.sb_dirty = true;
    r.sync()?;
    let start = r.sb.files[DB].start;
    for (k, c) in bytes.chunks((MAX_RUN * BLOCK) as usize).enumerate() {
        r.write(start + k as u64 * MAX_RUN * BLOCK, c)?;
    }
    r.len[DB] = bytes.len() as u64;
    r.sync()
}

pub fn stats() -> Option<(Stats, String)> {
    let g = region();
    let r = g.as_ref()?;
    Some((r.stats, r.describe()))
}

/// Read or replace a side file of a region that no process has open
/// (`sqlrep side`).
pub fn offline_side(path: &str, name: &str, value: Option<&str>) -> Result<Option<Vec<u8>>, String> {
    let mut r = Region::open(path, 0)?;
    match value {
        None => Ok(r.aux_get(name)),
        Some(v) => {
            r.aux_put(name, v.as_bytes())?;
            r.sync()?;
            Ok(None)
        }
    }
}

// -------------------------------------------------------------- the VFS

#[repr(C)]
struct RFile {
    base: f::sqlite3_file,
    slot: usize,
    delete_on_close: bool,
}

static mut BASE: *mut f::sqlite3_vfs = ptr::null_mut();

fn base() -> &'static mut f::sqlite3_vfs {
    // SAFETY: set once in `register`, before the VFS can be used.
    unsafe { &mut *BASE }
}

fn register() -> Result<(), String> {
    unsafe {
        if !BASE.is_null() {
            return Ok(());
        }
        let b = f::sqlite3_vfs_find(ptr::null());
        if b.is_null() {
            return Err("no default VFS".into());
        }
        BASE = b;
        let name = CString::new(VFS_NAME).unwrap().into_raw();
        let vfs = Box::new(f::sqlite3_vfs {
            iVersion: 2,
            szOsFile: (std::mem::size_of::<RFile>() as c_int).max((*b).szOsFile),
            mxPathname: (*b).mxPathname,
            pNext: ptr::null_mut(),
            zName: name,
            pAppData: ptr::null_mut(),
            xOpen: Some(x_open),
            xDelete: Some(x_delete),
            xAccess: Some(x_access),
            xFullPathname: Some(x_full_pathname),
            xDlOpen: (*b).xDlOpen,
            xDlError: (*b).xDlError,
            xDlSym: (*b).xDlSym,
            xDlClose: (*b).xDlClose,
            xRandomness: (*b).xRandomness,
            xSleep: (*b).xSleep,
            xCurrentTime: (*b).xCurrentTime,
            xGetLastError: (*b).xGetLastError,
            xCurrentTimeInt64: (*b).xCurrentTimeInt64,
            xSetSystemCall: None,
            xGetSystemCall: None,
            xNextSystemCall: None,
        });
        let rc = f::sqlite3_vfs_register(Box::into_raw(vfs), 0);
        if rc != f::SQLITE_OK {
            return Err(format!("sqlite3_vfs_register: {rc}"));
        }
    }
    Ok(())
}

static METHODS: f::sqlite3_io_methods = f::sqlite3_io_methods {
    iVersion: 1,
    xClose: Some(x_close),
    xRead: Some(x_read),
    xWrite: Some(x_write),
    xTruncate: Some(x_truncate),
    xSync: Some(x_sync),
    xFileSize: Some(x_file_size),
    xLock: Some(x_lock),
    xUnlock: Some(x_lock),
    xCheckReservedLock: Some(x_check_reserved),
    xFileControl: Some(x_file_control),
    xSectorSize: Some(x_sector_size),
    xDeviceCharacteristics: Some(x_device_characteristics),
    xShmMap: None,
    xShmLock: None,
    xShmBarrier: None,
    xShmUnmap: None,
    xFetch: None,
    xUnfetch: None,
};

unsafe fn name_of(z: *const c_char) -> Option<String> {
    (!z.is_null()).then(|| CStr::from_ptr(z).to_string_lossy().into_owned())
}

const TEMP: c_int = f::SQLITE_OPEN_TEMP_DB | f::SQLITE_OPEN_TEMP_JOURNAL | f::SQLITE_OPEN_SUBJOURNAL | f::SQLITE_OPEN_TRANSIENT_DB | f::SQLITE_OPEN_SUPER_JOURNAL;

unsafe extern "C" fn x_open(_vfs: *mut f::sqlite3_vfs, z: f::sqlite3_filename, file: *mut f::sqlite3_file, flags: c_int, out: *mut c_int) -> c_int {
    let kind = if flags & f::SQLITE_OPEN_MAIN_DB != 0 {
        Some(DB)
    } else if flags & f::SQLITE_OPEN_WAL != 0 {
        Some(WAL)
    } else if flags & f::SQLITE_OPEN_MAIN_JOURNAL != 0 {
        Some(JOURNAL)
    } else {
        None
    };
    let name = name_of(z);
    let (Some(kind), Some(name), true) = (kind, name, flags & TEMP == 0) else {
        let b = base();
        return (b.xOpen.unwrap())(b, z, file, flags, out);
    };
    let mut g = region();
    let Some(r) = g.as_mut() else { return f::SQLITE_CANTOPEN };
    if kind == DB {
        match &r.db_name {
            None => r.db_name = Some(name.clone()),
            Some(n) if *n == name => {}
            Some(n) => {
                eprintln!("sqlrep: the region holds one database ({n}); {name} cannot be opened on it");
                return f::SQLITE_CANTOPEN;
            }
        }
    }
    if r.slot_of(&name) != Some(kind) {
        return f::SQLITE_CANTOPEN;
    }
    if !r.sb.files[kind].exists {
        if flags & f::SQLITE_OPEN_CREATE == 0 {
            return f::SQLITE_CANTOPEN;
        }
        r.sb.files[kind].exists = true;
        r.sb_dirty = true;
    }
    let rf = file as *mut RFile;
    ptr::write(rf, RFile { base: f::sqlite3_file { pMethods: &METHODS }, slot: kind, delete_on_close: flags & f::SQLITE_OPEN_DELETEONCLOSE != 0 });
    if !out.is_null() {
        *out = flags;
    }
    f::SQLITE_OK
}

unsafe extern "C" fn x_delete(_vfs: *mut f::sqlite3_vfs, z: *const c_char, sync_dir: c_int) -> c_int {
    let name = name_of(z).unwrap_or_default();
    let mut g = region();
    match g.as_mut().and_then(|r| r.slot_of(&name).map(|k| (r, k))) {
        Some((r, k)) => {
            r.file_delete(k);
            if sync_dir != 0 {
                if let Err(e) = r.sync() {
                    eprintln!("sqlrep: {e}");
                    return f::SQLITE_IOERR_DELETE;
                }
            }
            f::SQLITE_OK
        }
        None => {
            drop(g);
            let b = base();
            (b.xDelete.unwrap())(b, z, sync_dir)
        }
    }
}

unsafe extern "C" fn x_access(_vfs: *mut f::sqlite3_vfs, z: *const c_char, flags: c_int, out: *mut c_int) -> c_int {
    let name = name_of(z).unwrap_or_default();
    let g = region();
    match g.as_ref().and_then(|r| r.slot_of(&name).map(|k| (r, k))) {
        Some((r, k)) => {
            *out = r.sb.files[k].exists as c_int;
            f::SQLITE_OK
        }
        None => {
            drop(g);
            let b = base();
            (b.xAccess.unwrap())(b, z, flags, out)
        }
    }
}

unsafe extern "C" fn x_full_pathname(_vfs: *mut f::sqlite3_vfs, z: *const c_char, n: c_int, out: *mut c_char) -> c_int {
    let s = CStr::from_ptr(z).to_bytes();
    if s.len() + 1 > n as usize {
        return f::SQLITE_CANTOPEN;
    }
    ptr::copy_nonoverlapping(s.as_ptr() as *const c_char, out, s.len());
    *out.add(s.len()) = 0;
    f::SQLITE_OK
}

unsafe fn slot(file: *mut f::sqlite3_file) -> usize {
    (*(file as *mut RFile)).slot
}

unsafe extern "C" fn x_close(file: *mut f::sqlite3_file) -> c_int {
    let rf = &*(file as *mut RFile);
    if rf.delete_on_close {
        if let Some(r) = region().as_mut() {
            r.file_delete(rf.slot);
        }
    }
    f::SQLITE_OK
}

unsafe extern "C" fn x_read(file: *mut f::sqlite3_file, buf: *mut c_void, n: c_int, off: i64) -> c_int {
    let k = slot(file);
    let buf = std::slice::from_raw_parts_mut(buf as *mut u8, n as usize);
    match region().as_mut() {
        Some(r) => r.file_read(k, off as u64, buf),
        None => f::SQLITE_IOERR_READ,
    }
}

unsafe extern "C" fn x_write(file: *mut f::sqlite3_file, buf: *const c_void, n: c_int, off: i64) -> c_int {
    let k = slot(file);
    let data = std::slice::from_raw_parts(buf as *const u8, n as usize);
    match region().as_mut() {
        Some(r) => r.file_write(k, off as u64, data),
        None => f::SQLITE_IOERR_WRITE,
    }
}

unsafe extern "C" fn x_truncate(file: *mut f::sqlite3_file, size: i64) -> c_int {
    let k = slot(file);
    if let Some(r) = region().as_mut() {
        r.len[k] = (size as u64).min(r.sb.files[k].cap);
    }
    f::SQLITE_OK
}

unsafe extern "C" fn x_sync(_file: *mut f::sqlite3_file, _flags: c_int) -> c_int {
    match region().as_mut().map(|r| r.sync()) {
        Some(Ok(())) => f::SQLITE_OK,
        Some(Err(e)) => {
            eprintln!("sqlrep: {e}");
            f::SQLITE_IOERR_FSYNC
        }
        None => f::SQLITE_IOERR_FSYNC,
    }
}

unsafe extern "C" fn x_file_size(file: *mut f::sqlite3_file, out: *mut i64) -> c_int {
    let k = slot(file);
    *out = region().as_ref().map(|r| r.len[k] as i64).unwrap_or(0);
    f::SQLITE_OK
}

unsafe extern "C" fn x_lock(_file: *mut f::sqlite3_file, _level: c_int) -> c_int {
    f::SQLITE_OK
}

unsafe extern "C" fn x_check_reserved(_file: *mut f::sqlite3_file, out: *mut c_int) -> c_int {
    *out = 0;
    f::SQLITE_OK
}

unsafe extern "C" fn x_file_control(_file: *mut f::sqlite3_file, _op: c_int, _arg: *mut c_void) -> c_int {
    f::SQLITE_NOTFOUND
}

unsafe extern "C" fn x_sector_size(_file: *mut f::sqlite3_file) -> c_int {
    BLOCK as c_int
}

unsafe extern "C" fn x_device_characteristics(_file: *mut f::sqlite3_file) -> c_int {
    f::SQLITE_IOCAP_POWERSAFE_OVERWRITE
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn superblock_round_trip() {
        let mut sb = Region::layout(64 << 20, 0);
        sb.seq = 7;
        sb.files[WAL].size = 3 << 20;
        sb.files[WAL].exists = true;
        sb.aux.push(("chain".into(), b"12 abcd\n".to_vec()));
        let b = sb.encode();
        assert_eq!(Super::decode(&b).unwrap(), Some(sb));
        let mut torn = b.clone();
        torn[600] ^= 1;
        assert!(Super::decode(&torn).is_err());
        assert_eq!(Super::decode(&vec![0u8; SB_SIZE]).unwrap(), None);
    }

    #[test]
    fn layout_fits() {
        for mib in [9u64, 64, 1024, 65536] {
            let s = Region::layout(mib << 20, 0);
            let f = &s.files;
            assert_eq!(f[JOURNAL].start, DATA_START);
            assert_eq!(f[WAL].start, f[JOURNAL].start + f[JOURNAL].cap);
            assert_eq!(f[DB].start, f[WAL].start + f[WAL].cap);
            assert_eq!(f[DB].start + f[DB].cap, mib << 20);
            assert!(f.iter().all(|r| r.start % BLOCK == 0 && r.cap % BLOCK == 0 && r.cap > 0));
        }
    }
}
