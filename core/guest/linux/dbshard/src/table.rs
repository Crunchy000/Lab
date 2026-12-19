//! A database bigger than RAM (`core/SQLSHARD.md`, "Databases bigger than
//! RAM"): its pages in object storage as a two-level page table, and in
//! memory only the pages changed since that table and a cache of chunks.
//!
//! ```text
//! db/NAME/snap/SEQ      the root (inside the snapshot): the size, each leaf's SHA-256
//! db/NAME/table/HASH    a leaf: the SHA-256 of each of 1024 chunks (zeros: none)
//! db/NAME/chunk/HASH    a chunk: 64 pages of 4 KiB, by the SHA-256 of its bytes
//! ```
//!
//! ```text
//! root  "LABDBROT" 1 SIZE(u64) COUNT(u32) LEAF_SHA256*COUNT
//! leaf  "LABDBLEF" 1 CHUNK_SHA256*1024
//! chunk 262144 bytes
//! ```
//!
//! Every object below the root is named by its own SHA-256 and checked
//! against it when read, so the root (which the snapshot's own sum and the
//! log's chain cover) decides every byte; a damaged, swapped or missing
//! object is refused and named. A chunk of zeros, and a leaf of none, are
//! never stored.
//!
//! [`Image`] is what the db task's VFS reads and writes. A read of a page
//! that is neither changed (the overlay) nor in a cached chunk is a
//! **fault**: it answers no bytes and notes the chunk, which the task
//! fetches ([`fetch`]) and hands back ([`Image::fill`]) before it runs
//! the batch again. A **checkpoint** folds the overlay into a new table
//! ([`Image::plan`], [`Plan::build`], [`Image::adopt`]) while batches go
//! on: pages written after the plan stay in the overlay.

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use crate::log::{join_all, Error};
use crate::{sha256, Cond, Env, PutErr};

/// A page: SQLite's, the VFS's piece and a record's.
pub const PAGE: usize = 4096;
/// Pages in a chunk.
pub const CHUNK_PAGES: u64 = 64;
/// A chunk: what is read from the store and cached, 256 KiB.
pub const CHUNK: usize = PAGE * CHUNK_PAGES as usize;
/// Chunks a leaf lists: 256 MiB of the database.
pub const LEAF_CHUNKS: u64 = 1024;
/// The most leaves a root lists: 64 GiB.
pub const MAX_LEAVES: usize = 256;
/// How much more than its cache a running batch may hold.
pub const HOLD_FACTOR: usize = 4;
/// Leaves fetched at once when a table is loaded.
pub const LOAD_WINDOW: usize = 16;

pub type Hash = [u8; 32];
/// No chunk (all zeros), or no leaf (no chunks).
pub const NONE: Hash = [0; 32];

const ROOT: &[u8; 8] = b"LABDBROT";
const LEAF: &[u8; 8] = b"LABDBLEF";
const VERSION: u8 = 1;
const LEAF_LEN: usize = 9 + 32 * LEAF_CHUNKS as usize;

pub fn hex(h: &Hash) -> String {
    let mut s = String::with_capacity(64);
    for b in h {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

/// `PREFIX/chunk/HASH`, `prefix` ending in `/` (`db/NAME/`).
pub fn chunk_key(prefix: &str, h: &Hash) -> String {
    format!("{prefix}chunk/{}", hex(h))
}

/// `PREFIX/table/HASH`.
pub fn leaf_key(prefix: &str, h: &Hash) -> String {
    format!("{prefix}table/{}", hex(h))
}

/// Chunks a database of `size` bytes spans.
pub fn chunks_for(size: u64) -> u64 {
    size.div_ceil(CHUNK as u64)
}

/// Leaves a table of `size` bytes lists.
pub fn leaves_for(size: u64) -> usize {
    chunks_for(size).div_ceil(LEAF_CHUNKS) as usize
}

/// Whether a snapshot's image is a root (else a whole database, as
/// snapshots were before page tables).
pub fn is_root(image: &[u8]) -> bool {
    image.starts_with(ROOT)
}

/// The root: the database's size, and the SHA-256 of each leaf.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Root {
    pub size: u64,
    pub leaves: Vec<Hash>,
}

impl Root {
    pub fn encode(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(21 + 32 * self.leaves.len());
        v.extend_from_slice(ROOT);
        v.push(VERSION);
        v.extend_from_slice(&self.size.to_le_bytes());
        v.extend_from_slice(&(self.leaves.len() as u32).to_le_bytes());
        for l in &self.leaves {
            v.extend_from_slice(l);
        }
        v
    }

    pub fn decode(b: &[u8]) -> Result<Root, String> {
        let bad = |w: &str| Err(format!("a page table's root: {w}"));
        if b.len() < 21 || &b[..8] != ROOT {
            return bad("not one");
        }
        if b[8] != VERSION {
            return bad("another version");
        }
        let size = u64::from_le_bytes(b[9..17].try_into().unwrap());
        let n = u32::from_le_bytes(b[17..21].try_into().unwrap()) as usize;
        if n > MAX_LEAVES || n != leaves_for(size) {
            return bad("its leaves do not fit its size");
        }
        if b.len() != 21 + 32 * n {
            return bad("its length");
        }
        Ok(Root { size, leaves: b[21..].chunks(32).map(|c| c.try_into().unwrap()).collect() })
    }
}

fn encode_leaf(l: &[Hash]) -> Vec<u8> {
    let mut v = Vec::with_capacity(LEAF_LEN);
    v.extend_from_slice(LEAF);
    v.push(VERSION);
    for h in l {
        v.extend_from_slice(h);
    }
    v
}

/// Leaf `b`, which must be the object whose SHA-256 is `want` (named `key`).
fn decode_leaf(b: &[u8], want: &Hash, key: &str) -> Result<Vec<Hash>, String> {
    if &sha256(&[b]) != want {
        return Err(format!("{key}: not the leaf of that name (its SHA-256 differs)"));
    }
    if b.len() != LEAF_LEN || &b[..8] != LEAF || b[8] != VERSION {
        return Err(format!("{key}: not a leaf"));
    }
    Ok(b[9..].chunks(32).map(|c| c.try_into().unwrap()).collect())
}

/// Whether `b` is the chunk named `h`.
pub fn chunk_ok(b: &[u8], h: &Hash) -> bool {
    b.len() == CHUNK && &sha256(&[b]) == h
}

/// The page table in memory: which chunk holds each 256 KiB of the
/// database as of the root.
#[derive(Clone, Debug, Default)]
pub struct Table {
    size: u64,
    leaves: Vec<Vec<Hash>>,
    sums: Vec<Hash>,
}

impl Table {
    pub fn empty() -> Table {
        Table::default()
    }

    pub fn size(&self) -> u64 {
        self.size
    }

    /// Chunk `c`'s SHA-256 (`NONE`: zeros).
    pub fn chunk(&self, c: u64) -> Hash {
        self.leaves.get((c / LEAF_CHUNKS) as usize).map_or(NONE, |l| l[(c % LEAF_CHUNKS) as usize])
    }

    pub fn root(&self) -> Root {
        Root { size: self.size, leaves: self.sums.clone() }
    }

    /// The table `root` names: each leaf fetched (`LOAD_WINDOW` at once)
    /// and checked.
    pub async fn load<E: Env>(env: &E, prefix: &str, root: &Root) -> Result<Table, Error> {
        let mut leaves = Vec::with_capacity(root.leaves.len());
        for w in root.leaves.chunks(LOAD_WINDOW) {
            let got = join_all(w.iter().map(|h| async move {
                if *h == NONE {
                    return Ok(vec![NONE; LEAF_CHUNKS as usize]);
                }
                let key = leaf_key(prefix, h);
                match env.get(&key).await {
                    Ok(Some((b, _))) => decode_leaf(&b, h, &key).map_err(Error::Broken),
                    Ok(None) => Err(Error::Broken(format!("{key}: missing"))),
                    Err(e) => Err(Error::Store(e)),
                }
            }).collect()).await;
            for l in got {
                leaves.push(l?);
            }
        }
        Ok(Table { size: root.size, leaves, sums: root.leaves.clone() })
    }
}

/// Why a read or write could not be done now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Miss {
    /// A chunk it needs is not in memory: noted, to fetch ([`Image::faults`]).
    Fault,
    /// Past the database's largest size.
    Full,
}

/// A second, larger cache under the one in memory: the node's disk
/// (`SQLSHARD.md`, "The local disk cache"), shared by its databases. Not
/// trusted: what `get` gives is checked against the chunk's name before it
/// is used.
pub trait Lower: Send + Sync {
    /// Chunk `h` into `out` (`CHUNK` bytes), if it holds it.
    fn get(&self, h: &Hash, out: &mut [u8]) -> bool;
    /// Keep chunk `h` (checked), if it can.
    fn put(&self, h: &Hash, b: &[u8]);
}

struct Cached {
    bytes: Box<[u8]>,
    tick: u64,
}

/// A database's pages: the table, the pages changed since it, and a cache
/// of chunks.
pub struct Image {
    table: Table,
    size: u64,
    /// The smallest size since the table: the table's bytes from here on
    /// are not the database's (zeros, unless the overlay has them).
    low: u64,
    /// The smallest size since the plan in flight.
    plan_low: Option<u64>,
    max_size: u64,
    /// Pages changed since the table, each with the number of the write
    /// that last set it.
    overlay: BTreeMap<u64, (u64, Box<[u8]>)>,
    writes: u64,
    cache: BTreeMap<Hash, Cached>,
    lru: BTreeMap<u64, Hash>,
    tick: u64,
    cache_max: usize,
    /// While set, no chunk leaves the cache (a batch is running, and may
    /// need every chunk it read so far when it runs again).
    hold: bool,
    /// Chunks reads needed and did not find: SHA-256 to its index.
    faults: BTreeMap<Hash, u64>,
    lower: Option<Arc<dyn Lower>>,
    /// Chunks read from `lower`, and those it gave that were not theirs.
    lower_hits: u64,
    lower_bad: u64,
}

fn page_box(b: &[u8]) -> Box<[u8]> {
    let mut v = vec![0u8; PAGE];
    v[..b.len()].copy_from_slice(b);
    v.into_boxed_slice()
}

impl Image {
    /// The database `table` describes, with `cache_bytes` of chunks kept
    /// in memory (at least two) and at most `max_size` bytes.
    pub fn new(table: Table, cache_bytes: usize, max_size: u64) -> Image {
        let size = table.size;
        Image {
            table,
            size,
            low: size,
            plan_low: None,
            max_size,
            overlay: BTreeMap::new(),
            writes: 0,
            cache: BTreeMap::new(),
            lru: BTreeMap::new(),
            tick: 0,
            cache_max: (cache_bytes / CHUNK).max(2),
            hold: false,
            faults: BTreeMap::new(),
            lower: None,
            lower_hits: 0,
            lower_bad: 0,
        }
    }

    /// Read chunks missing from memory from `l` first, and keep there
    /// every chunk fetched or written.
    pub fn set_lower(&mut self, l: Arc<dyn Lower>) {
        self.lower = Some(l);
    }

    /// Chunks read from the lower cache so far, and those it gave that
    /// were not the chunk asked for (fetched from the store instead).
    pub fn lower_counts(&self) -> (u64, u64) {
        (self.lower_hits, self.lower_bad)
    }

    /// Chunk `h` into the cache from the lower one, if it has it right.
    fn from_lower(&mut self, h: &Hash) -> bool {
        let Some(l) = self.lower.clone() else { return false };
        let mut b = vec![0u8; CHUNK];
        if !l.get(h, &mut b) {
            return false;
        }
        if !chunk_ok(&b, h) {
            self.lower_bad += 1;
            return false;
        }
        self.lower_hits += 1;
        self.keep(h, b);
        true
    }

    pub fn size(&self) -> u64 {
        self.size
    }

    pub fn table(&self) -> &Table {
        &self.table
    }

    /// Bytes held as pages changed since the table.
    pub fn overlay_bytes(&self) -> usize {
        self.overlay.len() * PAGE
    }

    /// Bytes of chunks in the cache.
    pub fn cached_bytes(&self) -> usize {
        self.cache.len() * CHUNK
    }

    /// Byte `at` of page `p`'s base (the table's, before the overlay) is
    /// still the database's.
    fn from_table(&self, p: u64) -> usize {
        let start = p * PAGE as u64;
        self.low.min(self.table.size).saturating_sub(start).min(PAGE as u64) as usize
    }

    /// Page `p` as it is now, into `out` (PAGE bytes); `Err` if its chunk
    /// is not in memory (noted).
    fn page(&mut self, p: u64, out: &mut [u8]) -> Result<(), Miss> {
        if let Some((_, b)) = self.overlay.get(&p) {
            out.copy_from_slice(b);
            return Ok(());
        }
        let keep = self.from_table(p);
        out.fill(0);
        if keep == 0 {
            return Ok(());
        }
        let c = p / CHUNK_PAGES;
        let h = self.table.chunk(c);
        if h == NONE {
            return Ok(());
        }
        if !self.cache.contains_key(&h) && !self.from_lower(&h) {
            self.faults.insert(h, c);
            return Err(Miss::Fault);
        }
        let e = self.cache.get_mut(&h).expect("just cached");
        self.lru.remove(&e.tick);
        self.tick += 1;
        e.tick = self.tick;
        self.lru.insert(self.tick, h);
        let at = ((p % CHUNK_PAGES) as usize) * PAGE;
        out[..keep].copy_from_slice(&e.bytes[at..at + keep]);
        Ok(())
    }

    /// `buf.len()` bytes at `off`; past the size, zeros. A fault notes
    /// every chunk the read needs that is not in memory.
    pub fn read(&mut self, off: u64, buf: &mut [u8]) -> Result<(), Miss> {
        let end = off + buf.len() as u64;
        let mut page = [0u8; PAGE];
        let mut miss = Ok(());
        let mut p = off / PAGE as u64;
        while p * (PAGE as u64) < end {
            let ps = p * PAGE as u64;
            let (from, to) = (off.max(ps), end.min(ps + PAGE as u64));
            let dst = &mut buf[(from - off) as usize..(to - off) as usize];
            if ps >= self.size {
                dst.fill(0);
            } else {
                match self.page(p, &mut page) {
                    Ok(()) => dst.copy_from_slice(&page[(from - ps) as usize..(to - ps) as usize]),
                    Err(m) => miss = Err(m),
                }
            }
            p += 1;
        }
        // Bytes past the size within the last page are zeros already
        // (the overlay's pages are cut at a shrink, the table's by `low`).
        miss
    }

    /// Write `data` at `off`. A page written only in part needs the rest
    /// of it: if that is not in memory, nothing is written (a fault).
    pub fn write(&mut self, off: u64, data: &[u8]) -> Result<(), Miss> {
        let end = off + data.len() as u64;
        if end > self.max_size {
            return Err(Miss::Full);
        }
        let (first, last) = (off / PAGE as u64, (end.max(1) - 1) / PAGE as u64);
        // The pages written in part, as they are now: first, so a fault
        // writes nothing.
        let mut base: BTreeMap<u64, Vec<u8>> = BTreeMap::new();
        let mut miss = Ok(());
        for p in [first, last] {
            let ps = p * PAGE as u64;
            let whole = off <= ps && end >= ps + PAGE as u64;
            if !whole && !base.contains_key(&p) && !data.is_empty() {
                let mut b = vec![0u8; PAGE];
                if ps < self.size {
                    if let Err(m) = self.page(p, &mut b) {
                        miss = Err(m);
                    }
                }
                base.insert(p, b);
            }
        }
        miss?;
        for p in first..=last {
            if data.is_empty() {
                break;
            }
            let ps = p * PAGE as u64;
            let (from, to) = (off.max(ps), end.min(ps + PAGE as u64));
            let mut b = base.remove(&p).unwrap_or_else(|| vec![0u8; PAGE]);
            b[(from - ps) as usize..(to - ps) as usize].copy_from_slice(&data[(from - off) as usize..(to - off) as usize]);
            self.writes += 1;
            self.overlay.insert(p, (self.writes, b.into_boxed_slice()));
        }
        self.size = self.size.max(end);
        Ok(())
    }

    /// Page `p` set to `b` (at most PAGE bytes, the rest zeros), as a
    /// log record carries it: never a fault.
    pub fn put_page(&mut self, p: u64, b: &[u8]) -> Result<(), Miss> {
        if p * PAGE as u64 + b.len() as u64 > self.max_size {
            return Err(Miss::Full);
        }
        self.writes += 1;
        self.overlay.insert(p, (self.writes, page_box(&b[..b.len().min(PAGE)])));
        Ok(())
    }

    /// The database's size set to `n`: shrunk, its pages past `n` dropped
    /// (and the bytes past it in its last page zeroed); grown, zeros.
    pub fn set_size(&mut self, n: u64) -> Result<(), Miss> {
        if n > self.max_size {
            return Err(Miss::Full);
        }
        if n < self.size {
            let keep = n.div_ceil(PAGE as u64);
            self.overlay.retain(|&p, _| p < keep);
            if n % PAGE as u64 != 0 {
                let p = n / PAGE as u64;
                if let Some((w, b)) = self.overlay.get_mut(&p) {
                    b[(n % PAGE as u64) as usize..].fill(0);
                    self.writes += 1;
                    *w = self.writes;
                }
            }
            self.low = self.low.min(n);
            self.plan_low = self.plan_low.map(|l| l.min(n));
        }
        self.size = n;
        Ok(())
    }

    /// The chunks reads needed and did not find since the last call: each
    /// one's index and SHA-256.
    pub fn faults(&mut self) -> Vec<(u64, Hash)> {
        core::mem::take(&mut self.faults).into_iter().map(|(h, c)| (c, h)).collect()
    }

    /// Keep every chunk in the cache until `hold(false)` (then the least
    /// recently used go, down to the cache's size): a batch that faults
    /// runs again with every chunk it read the first time. Up to
    /// `HOLD_FACTOR` times the cache's size: a batch that reads more than
    /// that faults on, and is given up.
    pub fn hold(&mut self, on: bool) {
        self.hold = on;
        if !on {
            self.trim();
        }
    }

    fn trim(&mut self) {
        let max = if self.hold { self.cache_max * HOLD_FACTOR } else { self.cache_max };
        while self.cache.len() > max {
            let Some((_, old)) = self.lru.pop_first() else { break };
            self.cache.remove(&old);
        }
    }

    /// The SHA-256 of the chunk that holds page `p` in the table (`NONE`:
    /// zeros, nothing to fetch).
    pub fn chunk_of_page(&self, p: u64) -> Hash {
        self.table.chunk(p / CHUNK_PAGES)
    }

    /// Whether the chunk named `h` is in memory.
    pub fn has(&self, h: &Hash) -> bool {
        self.cache.contains_key(h)
    }

    /// A chunk fetched for a fault (or a prefetch): kept if it is the
    /// chunk of that name; the least recently used chunk goes past the
    /// cache's size.
    pub fn fill(&mut self, h: &Hash, bytes: Vec<u8>) -> Result<(), String> {
        if !chunk_ok(&bytes, h) {
            return Err(format!("chunk {}: not the chunk of that name", hex(h)));
        }
        if let Some(l) = &self.lower {
            l.put(h, &bytes);
        }
        self.keep(h, bytes);
        Ok(())
    }

    fn keep(&mut self, h: &Hash, bytes: Vec<u8>) {
        if let Some(e) = self.cache.remove(h) {
            self.lru.remove(&e.tick);
        }
        self.tick += 1;
        self.cache.insert(*h, Cached { bytes: bytes.into_boxed_slice(), tick: self.tick });
        self.lru.insert(self.tick, *h);
        self.trim();
    }

    /// Chunk `h` as cached.
    pub fn cached(&self, h: &Hash) -> Option<&[u8]> {
        self.cache.get(h).map(|e| &e.bytes[..])
    }

    /// Chunk `h`, from memory or the lower cache (checked).
    pub fn chunk_bytes(&mut self, h: &Hash) -> Option<Vec<u8>> {
        if !self.cache.contains_key(h) && !self.from_lower(h) {
            return None;
        }
        self.cached(h).map(|b| b.to_vec())
    }

    /// What a checkpoint folds: the overlay and the size as they are now.
    /// Batches may go on writing while it is built; [`Image::adopt`] keeps
    /// what they changed.
    pub fn plan(&mut self) -> Plan {
        self.plan_low = Some(self.size);
        Plan {
            base: self.table.clone(),
            size: self.size,
            low: self.low,
            pages: self.overlay.iter().map(|(&p, (w, b))| (p, (*w, b.clone()))).collect(),
        }
    }

    /// A plan's table, once its root has stored: the pages it folded that
    /// no write has changed since leave the overlay; its new chunks go in
    /// the cache.
    pub fn adopt(&mut self, plan: &Plan, built: Built) {
        self.overlay.retain(|p, (w, _)| plan.pages.get(p).map_or(true, |(pw, _)| pw != w));
        self.table = built.table;
        self.low = self.plan_low.take().unwrap_or(self.size).min(self.size);
        for (h, b) in built.chunks {
            let _ = self.fill(&h, b);
        }
    }

    /// A plan that did not store: nothing changes.
    pub fn abandon(&mut self) {
        self.plan_low = None;
    }
}

/// A checkpoint in the making.
pub struct Plan {
    base: Table,
    size: u64,
    low: u64,
    pages: BTreeMap<u64, (u64, Box<[u8]>)>,
}

/// A plan's result: the new table (stored but for its root) and the
/// chunks it wrote.
pub struct Built {
    pub table: Table,
    pub chunks: Vec<(Hash, Vec<u8>)>,
}

impl Plan {
    /// The chunks this plan rewrites: each the overlay touches, and each
    /// the table has past where the database shrank to.
    pub fn touched(&self) -> BTreeSet<u64> {
        let mut t: BTreeSet<u64> = self.pages.keys().map(|p| p / CHUNK_PAGES).collect();
        let cut = self.low.min(self.base.size);
        for c in cut / CHUNK as u64..chunks_for(self.base.size) {
            if self.base.chunk(c) != NONE {
                t.insert(c);
            }
        }
        t
    }

    /// Chunk `c` as the plan leaves it, from its base (the table's chunk
    /// bytes, `None` for zeros).
    fn fold(&self, c: u64, base: Option<&[u8]>) -> Vec<u8> {
        let mut v = vec![0u8; CHUNK];
        let cs = c * CHUNK as u64;
        if let Some(b) = base {
            let keep = self.low.min(self.base.size).min(self.size).saturating_sub(cs).min(CHUNK as u64) as usize;
            v[..keep].copy_from_slice(&b[..keep]);
        }
        for p in c * CHUNK_PAGES..(c + 1) * CHUNK_PAGES {
            if let Some((_, b)) = self.pages.get(&p) {
                let at = ((p % CHUNK_PAGES) as usize) * PAGE;
                v[at..at + PAGE].copy_from_slice(b);
            }
        }
        // Nothing past the size.
        let end = self.size.saturating_sub(cs).min(CHUNK as u64) as usize;
        v[end..].fill(0);
        v
    }

    /// Build the plan's table: each touched chunk from its base (`cached`
    /// if the caller holds it, else fetched and checked) with the overlay
    /// on it, put by its SHA-256; then each changed leaf. Not the root:
    /// the caller stores it in the snapshot, after which the table is the
    /// database's.
    pub async fn build<E: Env>(&self, env: &E, prefix: &str, cached: impl Fn(&Hash) -> Option<Vec<u8>>) -> Result<Built, Error> {
        if leaves_for(self.size) > MAX_LEAVES {
            return Err(Error::Broken(format!("{} bytes: past the largest table", self.size)));
        }
        let n = chunks_for(self.size);
        let mut leaves = self.base.leaves.clone();
        let mut sums = self.base.sums.clone();
        leaves.resize(leaves_for(self.size), vec![NONE; LEAF_CHUNKS as usize]);
        sums.resize(leaves_for(self.size), NONE);
        let mut changed: BTreeSet<usize> = BTreeSet::new();
        let mut chunks = Vec::new();
        let touched: Vec<u64> = self.touched().into_iter().collect();
        for w in touched.chunks(LOAD_WINDOW) {
            let built = join_all(w.iter().map(|&c| {
                let cached = &cached;
                async move {
                    let old = self.base.chunk(c);
                    if c >= n {
                        return Ok((c, NONE, None));
                    }
                    let base = if old == NONE || self.low.min(self.base.size) <= c * CHUNK as u64 {
                        None
                    } else if let Some(b) = cached(&old) {
                        Some(b)
                    } else {
                        Some(fetch(env, prefix, &old).await?)
                    };
                    let v = self.fold(c, base.as_deref());
                    if v.iter().all(|&b| b == 0) {
                        return Ok((c, NONE, None));
                    }
                    let h = sha256(&[&v]);
                    if h != old {
                        put_absent(env, &chunk_key(prefix, &h), &v).await?;
                    }
                    Ok::<_, Error>((c, h, Some(v)))
                }
            }).collect()).await;
            for r in built {
                let (c, h, v) = r?;
                let (l, i) = ((c / LEAF_CHUNKS) as usize, (c % LEAF_CHUNKS) as usize);
                if l < leaves.len() && leaves[l][i] != h {
                    leaves[l][i] = h;
                    changed.insert(l);
                }
                if let Some(v) = v {
                    chunks.push((h, v));
                }
            }
        }
        // A last leaf cut short by a shrink lists nothing past the size.
        if let Some(last) = leaves.last_mut() {
            let first = (leaves_for(self.size) as u64 - 1) * LEAF_CHUNKS;
            for c in n.max(first)..first + LEAF_CHUNKS {
                if last[(c - first) as usize] != NONE {
                    last[(c - first) as usize] = NONE;
                    changed.insert(leaves_for(self.size) - 1);
                }
            }
        }
        for &l in &changed {
            if l >= leaves.len() {
                continue;
            }
            if leaves[l].iter().all(|h| *h == NONE) {
                sums[l] = NONE;
                continue;
            }
            let b = encode_leaf(&leaves[l]);
            let h = sha256(&[&b]);
            if h != sums[l] {
                put_absent(env, &leaf_key(prefix, &h), &b).await?;
                sums[l] = h;
            }
        }
        Ok(Built { table: Table { size: self.size, leaves, sums }, chunks })
    }
}

/// Put `b` as `key` if there is none. One already there is as good: the
/// name is its SHA-256, and whoever reads it checks.
async fn put_absent<E: Env>(env: &E, key: &str, b: &[u8]) -> Result<(), Error> {
    let mut wait = 20;
    for _ in 0..6 {
        match env.put(key, b, Cond::Absent).await {
            Ok(_) | Err(PutErr::Conflict) => return Ok(()),
            Err(PutErr::Other(e)) if wait >= 640 => return Err(Error::Store(e)),
            Err(PutErr::Other(_)) => {}
        }
        env.sleep_ms(wait).await;
        wait *= 2;
    }
    Err(Error::Store(format!("{key}: the store did not take it")))
}

/// The chunk named `h`, from the store, checked.
pub async fn fetch<E: Env>(env: &E, prefix: &str, h: &Hash) -> Result<Vec<u8>, Error> {
    let key = chunk_key(prefix, h);
    match env.get(&key).await {
        Ok(Some((b, _))) if chunk_ok(&b, h) => Ok(b),
        Ok(Some(_)) => Err(Error::Broken(format!("{key}: not the chunk of that name (its SHA-256 differs)"))),
        Ok(None) => Err(Error::Broken(format!("{key}: missing"))),
        Err(e) => Err(Error::Store(e)),
    }
}
