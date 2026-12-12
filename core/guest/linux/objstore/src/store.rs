//! The object store's disk: immutable records appended to fixed-size
//! extents on one raw region (`/dev/region` on the core, a file on Linux).
//!
//! Layout. Two superblock copies (blocks 0 and 1) hold the extent size,
//! the boot epoch and a 32-byte note (a cluster's removed nodes); extents
//! start at 1 MiB. An extent begins with an
//! `Extent` record that names its generation; every record after it is a
//! 128-byte header (its own check, the payload's SHA-256, the extent's
//! generation, a write sequence) and its payload, padded to 4 KiB.
//!
//! * **Chunk**: up to 1 MiB of object data, named by its SHA-256 (the same
//!   bytes are stored once).
//! * **Version**: one version of one key: size, ETag, content type, user
//!   metadata, and either its bytes inline (objects up to `INLINE`) or the
//!   list of its chunks. Delete markers are versions too.
//! * **Forget**: a version is gone (overwritten in an unversioned bucket,
//!   deleted by version id).
//! * **Bucket**: a bucket made, deleted, or its versioning set.
//! * **Upload**, **Part**, **UploadEnd**: multipart uploads.
//! * **Fence**: the highest writer epoch seen for a key prefix of a bucket
//!   (`x-objstore-fence`); a put under that prefix with a lower one is
//!   refused, so a database primary that lost its term cannot write to its
//!   archive.
//!
//! Nothing is edited in place. Durability: a version is acknowledged only
//! after a sync, and the chunks it names were synced before the version
//! record was written, so a version on the disk always has its chunks. A
//! scan at start rebuilds the index from the records: an extent is read up
//! to the first record that is torn, from another generation, or not newer
//! than the one before it (each start bumps the epoch, the top bits of the
//! sequence, so a record left past the tail by a crash never looks newer
//! than one written after it).
//!
//! Garbage collection: a record is live while the index needs it (chunks
//! named by a live version or an open upload, the latest record of each
//! bucket, a Forget while the version it forgets is still on the disk...).
//! A sealed extent whose live bytes fall under half is compacted: its live
//! records are copied to the open extent, synced, and its header zeroed and
//! synced, after which it is free.

use sha2::{Digest, Sha256};
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::File;
use std::io;
use std::os::unix::fs::{FileExt, FileTypeExt};

pub const BLOCK: u64 = 4096;

/// Journal item tags (what the peers are sent: `cluster.rs`).
pub const J_CHUNK: u8 = 1;
pub const J_VERSION: u8 = 2;
pub const J_FORGET: u8 = 3;
pub const J_BUCKET: u8 = 4;
pub const J_FENCE: u8 = 5;
pub const HDR: usize = 128;
/// The most bytes of object data one chunk holds.
pub const CHUNK: usize = 1 << 20;
/// Objects up to this size are stored inside their version record.
pub const INLINE: usize = 1 << 20;
/// Where the first extent starts.
const EXT0: u64 = 1 << 20;
const MAGIC: &[u8; 4] = b"OBJ1";
const SUPER: &[u8; 8] = b"OBJSUPR1";
/// The bytes of the superblock's note (`Store::set_super_note`).
pub const NOTE: usize = 32;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    Extent = 0,
    Chunk = 1,
    Version = 2,
    Forget = 3,
    Bucket = 4,
    Upload = 5,
    Part = 6,
    UploadEnd = 7,
    Fence = 8,
}

impl Kind {
    fn from(b: u8) -> Option<Kind> {
        Some(match b {
            0 => Kind::Extent,
            1 => Kind::Chunk,
            2 => Kind::Version,
            3 => Kind::Forget,
            4 => Kind::Bucket,
            5 => Kind::Upload,
            6 => Kind::Part,
            7 => Kind::UploadEnd,
            8 => Kind::Fence,
            _ => return None,
        })
    }
}

pub type Hash = [u8; 32];

pub fn sha(b: &[u8]) -> Hash {
    Sha256::digest(b).into()
}

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn align(n: u64) -> u64 {
    n.div_ceil(BLOCK) * BLOCK
}

/// A record's place: byte offset of its header in the region, and its
/// size on the disk (header, payload, padding).
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash, PartialOrd, Ord)]
pub struct Loc {
    pub at: u64,
    pub size: u64,
}

struct Hdr {
    kind: Kind,
    gen: u32,
    seq: u64,
    len: u64,
    sha: Hash,
}

fn enc_hdr(h: &Hdr) -> [u8; HDR] {
    let mut b = [0u8; HDR];
    b[0..4].copy_from_slice(MAGIC);
    b[4] = h.kind as u8;
    b[8..12].copy_from_slice(&h.gen.to_le_bytes());
    b[16..24].copy_from_slice(&h.seq.to_le_bytes());
    b[24..32].copy_from_slice(&h.len.to_le_bytes());
    b[32..64].copy_from_slice(&h.sha);
    let c = sha(&b[..120]);
    b[120..128].copy_from_slice(&c[..8]);
    b
}

fn dec_hdr(b: &[u8]) -> Option<Hdr> {
    if b.len() < HDR || &b[0..4] != MAGIC || sha(&b[..120])[..8] != b[120..128] {
        return None;
    }
    Some(Hdr {
        kind: Kind::from(b[4])?,
        gen: u32::from_le_bytes(b[8..12].try_into().ok()?),
        seq: u64::from_le_bytes(b[16..24].try_into().ok()?),
        len: u64::from_le_bytes(b[24..32].try_into().ok()?),
        sha: b[32..64].try_into().ok()?,
    })
}

// ------------------------------------------------------------ payloads --

#[derive(Default)]
pub struct Enc(pub Vec<u8>);

impl Enc {
    pub fn u8(&mut self, v: u8) -> &mut Self {
        self.0.push(v);
        self
    }
    pub fn u32(&mut self, v: u32) -> &mut Self {
        self.0.extend_from_slice(&v.to_le_bytes());
        self
    }
    pub fn u64(&mut self, v: u64) -> &mut Self {
        self.0.extend_from_slice(&v.to_le_bytes());
        self
    }
    pub fn bytes(&mut self, v: &[u8]) -> &mut Self {
        self.u32(v.len() as u32);
        self.0.extend_from_slice(v);
        self
    }
    pub fn str(&mut self, v: &str) -> &mut Self {
        self.bytes(v.as_bytes())
    }
}

pub struct Dec<'a>(pub &'a [u8]);

impl<'a> Dec<'a> {
    pub fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        if self.0.len() < n {
            return None;
        }
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Some(a)
    }
    pub fn u8(&mut self) -> Option<u8> {
        Some(self.take(1)?[0])
    }
    pub fn u32(&mut self) -> Option<u32> {
        Some(u32::from_le_bytes(self.take(4)?.try_into().ok()?))
    }
    pub fn u64(&mut self) -> Option<u64> {
        Some(u64::from_le_bytes(self.take(8)?.try_into().ok()?))
    }
    pub fn bytes(&mut self) -> Option<&'a [u8]> {
        let n = self.u32()? as usize;
        self.take(n)
    }
    pub fn str(&mut self) -> Option<String> {
        String::from_utf8(self.bytes()?.to_vec()).ok()
    }
}

/// A chunk of an object: its SHA-256 and length.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ChunkRef {
    pub hash: Hash,
    pub len: u32,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Body {
    /// In the version record itself: the payload's bytes from `off`.
    Inline { off: u64, len: u64 },
    Chunks(Vec<ChunkRef>),
}

/// One version of a key.
#[derive(Clone, Debug)]
pub struct Version {
    pub vid: u64,
    pub bucket: String,
    pub key: String,
    pub delete_marker: bool,
    /// S3's "null" version: made while the bucket's versioning was off or
    /// suspended; a newer null version replaces it.
    pub null: bool,
    pub size: u64,
    pub mtime_ms: u64,
    pub etag: String,
    pub ctype: String,
    pub meta: Vec<(String, String)>,
    pub body: Body,
    /// Every copy of its record on the disk (the first is read for inline bytes).
    pub recs: Vec<Loc>,
}

/// The chunks a version record's payload names (none if inline).
pub fn version_chunks(p: &[u8]) -> Option<Vec<ChunkRef>> {
    match dec_version(p, Loc { at: 0, size: 0 })?.body {
        Body::Chunks(cs) => Some(cs),
        Body::Inline { .. } => None,
    }
}

/// Encode a version record. `inline`: the object's bytes, when small.
fn enc_version(v: &Version, inline: Option<&[u8]>) -> Vec<u8> {
    let mut e = Enc::default();
    e.u64(v.vid).str(&v.bucket).str(&v.key);
    e.u8(v.delete_marker as u8 | if inline.is_some() { 2 } else { 0 } | if v.null { 4 } else { 0 });
    e.u64(v.size).u64(v.mtime_ms).str(&v.etag).str(&v.ctype);
    e.u32(v.meta.len() as u32);
    for (k, val) in &v.meta {
        e.str(k).str(val);
    }
    match (inline, &v.body) {
        (Some(b), _) => {
            e.bytes(b);
        }
        (None, Body::Chunks(cs)) => {
            e.u32(cs.len() as u32);
            for c in cs {
                e.0.extend_from_slice(&c.hash);
                e.u32(c.len);
            }
        }
        (None, Body::Inline { .. }) => {
            e.bytes(&[]);
        }
    }
    e.0
}

/// Decode a version record's payload found at `loc`.
fn dec_version(p: &[u8], loc: Loc) -> Option<Version> {
    let mut d = Dec(p);
    let vid = d.u64()?;
    let bucket = d.str()?;
    let key = d.str()?;
    let flags = d.u8()?;
    let size = d.u64()?;
    let mtime_ms = d.u64()?;
    let etag = d.str()?;
    let ctype = d.str()?;
    let n = d.u32()? as usize;
    let mut meta = Vec::with_capacity(n.min(64));
    for _ in 0..n {
        meta.push((d.str()?, d.str()?));
    }
    let body = if flags & 2 != 0 {
        let b = d.bytes()?;
        // Where the bytes sit in the payload: after everything above.
        let off = (p.len() - d.0.len() - b.len()) as u64;
        Body::Inline { off, len: b.len() as u64 }
    } else {
        let n = d.u32()? as usize;
        let mut cs = Vec::with_capacity(n.min(1 << 16));
        for _ in 0..n {
            let hash: Hash = d.take(32)?.try_into().ok()?;
            cs.push(ChunkRef { hash, len: d.u32()? });
        }
        Body::Chunks(cs)
    };
    Some(Version { vid, bucket, key, delete_marker: flags & 1 != 0, null: flags & 4 != 0, size, mtime_ms, etag, ctype, meta, body, recs: vec![loc] })
}

#[derive(Clone, Debug)]
pub struct BucketRec {
    pub name: String,
    pub stamp: u64,
    pub exists: bool,
    /// 0: never enabled, 1: enabled, 2: suspended.
    pub versioning: u8,
    pub created_ms: u64,
}

fn enc_bucket(b: &BucketRec) -> Vec<u8> {
    let mut e = Enc::default();
    e.str(&b.name).u64(b.stamp).u8(b.exists as u8 | (b.versioning & 3) << 1).u64(b.created_ms);
    e.0
}

fn dec_bucket(p: &[u8]) -> Option<BucketRec> {
    let mut d = Dec(p);
    let name = d.str()?;
    let stamp = d.u64()?;
    let f = d.u8()?;
    Some(BucketRec { name, stamp, exists: f & 1 != 0, versioning: (f >> 1) & 3, created_ms: d.u64()? })
}

#[derive(Clone, Debug)]
pub struct Upload {
    pub id: u64,
    pub bucket: String,
    pub key: String,
    pub ctype: String,
    pub meta: Vec<(String, String)>,
    pub created_ms: u64,
    /// part number -> (stamp, etag, size, chunks, record)
    pub parts: BTreeMap<u32, Part>,
    pub rec: Option<Loc>,
}

#[derive(Clone, Debug)]
pub struct Part {
    pub stamp: u64,
    pub etag: String,
    pub size: u64,
    pub chunks: Vec<ChunkRef>,
    pub recs: Vec<Loc>,
}

// --------------------------------------------------------------- disk ---

/// Where the region's bytes are.
pub struct Disk {
    f: File,
    size: u64,
    /// Writes not yet sent, one run of bytes from the offset: appends are
    /// gathered into one write each (on the core every write is one disk
    /// request, so a write per record made copying thousands of versions
    /// crawl). Sent before a read that overlaps them, a write elsewhere,
    /// once `PEND_MAX` is held, and by `sync`.
    pend: RefCell<(u64, Vec<u8>)>,
}

const PEND_MAX: usize = 4 << 20;

impl Disk {
    /// `/dev/region` (its size is the file's), a block device on Linux (its
    /// whole size; `size=` may only ask for less), or a file on Linux of
    /// `size` bytes (made if missing).
    pub fn open(path: &str, size: Option<u64>) -> io::Result<Disk> {
        let f = std::fs::OpenOptions::new().read(true).write(true).create(size.is_some()).truncate(false).open(path)?;
        let mut len = f.metadata()?.len();
        if f.metadata()?.file_type().is_block_device() {
            // A block device's metadata says 0 bytes: its end says how big it is.
            use std::io::Seek;
            len = (&f).seek(io::SeekFrom::End(0))?;
            if let Some(s) = size {
                if s > len {
                    return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("{path} holds {len} bytes, not the {s} asked for")));
                }
                len = s;
            }
            return Ok(Disk { f, size: len, pend: RefCell::new((0, Vec::new())) });
        }
        if let Some(s) = size {
            if len < s {
                f.set_len(s)?;
                len = s;
            }
        }
        Ok(Disk { f, size: len, pend: RefCell::new((0, Vec::new())) })
    }

    fn read(&self, off: u64, buf: &mut [u8]) -> io::Result<()> {
        let (at, len) = {
            let p = self.pend.borrow();
            (p.0, p.1.len() as u64)
        };
        if len > 0 && off < at + len && at < off + buf.len() as u64 {
            self.send()?;
        }
        self.f.read_exact_at(buf, off)
    }

    fn write(&self, off: u64, buf: &[u8]) -> io::Result<()> {
        let follows = {
            let p = self.pend.borrow();
            p.1.is_empty() || p.0 + p.1.len() as u64 == off
        };
        if !follows {
            self.send()?;
        }
        let full = {
            let mut p = self.pend.borrow_mut();
            if p.1.is_empty() {
                p.0 = off;
            }
            p.1.extend_from_slice(buf);
            p.1.len() >= PEND_MAX
        };
        if full {
            self.send()?;
        }
        Ok(())
    }

    /// Send the writes held.
    fn send(&self) -> io::Result<()> {
        let mut p = self.pend.borrow_mut();
        if !p.1.is_empty() {
            self.f.write_all_at(&p.1, p.0)?;
            p.1.clear();
            if p.1.capacity() > PEND_MAX {
                p.1 = Vec::new();
            }
        }
        Ok(())
    }

    fn sync(&self) -> io::Result<()> {
        self.send()?;
        self.f.sync_data()
    }
}

impl Drop for Disk {
    fn drop(&mut self) {
        let _ = self.send();
    }
}

// -------------------------------------------------------------- store ---

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum State {
    Free,
    Open,
    Sealed,
}

struct Extent {
    state: State,
    gen: u32,
    /// Next free byte (relative to the extent's start).
    tail: u64,
}

#[derive(Clone, Copy, Debug)]
pub struct ChunkLoc {
    pub loc: Loc,
    pub len: u32,
}

#[derive(Default, Debug, Clone)]
pub struct Stats {
    pub extents: usize,
    pub free: usize,
    pub sealed: usize,
    pub live_bytes: u64,
    pub used_bytes: u64,
    pub compacted: u64,
    pub versions: usize,
    pub chunks: usize,
}

pub struct Store {
    disk: Disk,
    ext_size: u64,
    exts: Vec<Extent>,
    open: Option<usize>,
    epoch: u64,
    counter: u64,
    /// Up to 32 bytes the cluster keeps in the superblock (the nodes it
    /// has removed from a write-all set): `super_note`, `set_super_note`.
    note: [u8; NOTE],
    next_gen: u32,
    /// Bucket name -> its latest record and where it is.
    pub buckets: BTreeMap<String, (BucketRec, Loc)>,
    /// (bucket, key) -> versions, oldest first (by version id).
    pub objects: BTreeMap<(String, String), Vec<Version>>,
    /// Chunks by hash: where one copy is.
    pub chunks: HashMap<Hash, ChunkLoc>,
    /// Forgotten version id -> (the Forget record, copies of the version still on the disk).
    forgotten: HashMap<u64, (Loc, Vec<Loc>)>,
    /// (bucket, key) -> forgotten version ids (from the Forget records
    /// that name their key): what a peer compares against.
    pub tombs: BTreeMap<(String, String), BTreeSet<u64>>,
    /// In a cluster: this node's id (the low bits of every stamp it makes)
    /// and tombstones kept for good, so that a version deleted here is not
    /// copied back from a peer that has not heard of the delete yet.
    node: u64,
    keep_tombs: bool,
    /// What was written since the last `take_journal`, for the peers.
    pub journal: Option<Vec<u8>>,
    /// Chunks a peer sent ahead of the version that will name them: live
    /// until then, or for a day.
    staged: HashMap<Hash, std::time::Instant>,
    pub uploads: BTreeMap<u64, Upload>,
    /// (bucket, prefix) -> the highest fence epoch and its record.
    pub fences: BTreeMap<(String, String), (u64, Loc)>,
    /// Ended upload id -> (the UploadEnd record, its other records still on the disk).
    ended: HashMap<u64, (Loc, Vec<Loc>)>,
    /// Chunks of requests in progress: live whatever the index says.
    pub pinned: HashMap<Hash, u32>,
    /// How many live versions and open uploads' parts name each chunk.
    refs: HashMap<Hash, u32>,
    /// Written since the last sync.
    dirty: bool,
    last_stamp: u64,
    pub compacted: u64,
}

pub enum Err {
    Io(io::Error),
    Full,
    Corrupt(String),
}

impl From<io::Error> for Err {
    fn from(e: io::Error) -> Err {
        Err::Io(e)
    }
}

impl std::fmt::Display for Err {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Err::Io(e) => write!(f, "{e}"),
            Err::Full => write!(f, "the region is full"),
            Err::Corrupt(s) => write!(f, "{s}"),
        }
    }
}

pub fn now_ms() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

impl Store {
    /// Open the store on `disk`, formatting it with extents of `ext_size`
    /// bytes if it holds none, and rebuild the index from its records.
    pub fn open(disk: Disk, ext_size: u64) -> Result<Store, Err> {
        let mut s = Store {
            disk,
            ext_size,
            exts: Vec::new(),
            open: None,
            epoch: 1,
            counter: 0,
            note: [0; NOTE],
            next_gen: 1,
            buckets: BTreeMap::new(),
            objects: BTreeMap::new(),
            chunks: HashMap::new(),
            forgotten: HashMap::new(),
            tombs: BTreeMap::new(),
            node: 0,
            keep_tombs: false,
            journal: None,
            staged: HashMap::new(),
            uploads: BTreeMap::new(),
            fences: BTreeMap::new(),
            ended: HashMap::new(),
            pinned: HashMap::new(),
            refs: HashMap::new(),
            dirty: false,
            last_stamp: 0,
            compacted: 0,
        };
        // The newer good superblock, or none (a new region).
        let mut best: Option<(u64, u64, [u8; NOTE])> = None;
        for c in 0..2u64 {
            let mut b = [0u8; 64];
            s.disk.read(c * BLOCK, &mut b)?;
            if &b[..8] == SUPER && sha(&b[..56])[..8] == b[56..64] {
                let es = u64::from_le_bytes(b[8..16].try_into().unwrap());
                let ep = u64::from_le_bytes(b[16..24].try_into().unwrap());
                if best.is_none_or(|(_, e, _)| ep > e) {
                    best = Some((es, ep, b[24..56].try_into().unwrap()));
                }
            }
        }
        if let Some((es, ep, note)) = best {
            s.ext_size = es;
            s.epoch = ep + 1;
            s.note = note;
        }
        if s.ext_size < 4 * CHUNK as u64 || s.ext_size % BLOCK != 0 {
            return Err(Err::Corrupt(format!("extent size {} must be a multiple of 4 KiB and at least 4 MiB", s.ext_size)));
        }
        let n = s.disk.size.saturating_sub(EXT0) / s.ext_size;
        if n < 2 {
            return Err(Err::Corrupt(format!("a region of {} bytes holds fewer than two extents of {}", s.disk.size, s.ext_size)));
        }
        // This start's epoch, in the copy that is not the newest.
        s.write_super(s.epoch, s.note)?;
        for _ in 0..n {
            s.exts.push(Extent { state: State::Free, gen: 0, tail: 0 });
        }
        s.scan()?;
        Ok(s)
    }

    /// Superblock copy `epoch % 2` (the one not the newest): the extent
    /// size, `epoch` and `note`, synced.
    fn write_super(&mut self, epoch: u64, note: [u8; NOTE]) -> Result<(), Err> {
        let mut b = [0u8; BLOCK as usize];
        b[..8].copy_from_slice(SUPER);
        b[8..16].copy_from_slice(&self.ext_size.to_le_bytes());
        b[16..24].copy_from_slice(&epoch.to_le_bytes());
        b[24..56].copy_from_slice(&note);
        let c = sha(&b[..56]);
        b[56..64].copy_from_slice(&c[..8]);
        self.disk.write((epoch % 2) * BLOCK, &b)?;
        self.disk.sync()?;
        Ok(())
    }

    /// The note kept in the superblock (zeros if none was ever set).
    pub fn super_note(&self) -> [u8; NOTE] {
        self.note
    }

    /// Keep `note` in the superblock, synced. It goes in the copy that is
    /// not the newest, under the next epoch (records written after carry
    /// it, still newer than every one before): torn, the other copy holds
    /// the note before.
    pub fn set_super_note(&mut self, note: [u8; NOTE]) -> Result<(), Err> {
        if note == self.note {
            return Ok(());
        }
        self.write_super(self.epoch + 1, note)?;
        self.epoch += 1;
        self.note = note;
        Ok(())
    }

    fn ext_at(&self, i: usize) -> u64 {
        EXT0 + i as u64 * self.ext_size
    }

    fn ext_of(&self, at: u64) -> usize {
        ((at - EXT0) / self.ext_size) as usize
    }

    fn seq(&mut self) -> u64 {
        self.counter += 1;
        self.epoch << 40 | self.counter
    }

    /// A version id or stamp: milliseconds, then a counter, always
    /// increasing on this node.
    pub fn stamp(&mut self) -> u64 {
        self.stamp_after(0)
    }

    /// A stamp above `min` too (the newest version of a key, maybe made
    /// on another node). In a cluster the low 4 bits are the node's id, so
    /// no two nodes make the same one.
    pub fn stamp_after(&mut self, min: u64) -> u64 {
        let mut s = (now_ms() << 16).max(self.last_stamp + 1).max(min + 1);
        if self.keep_tombs {
            s = ((s + 15) & !15) | self.node;
        }
        self.last_stamp = s;
        s
    }

    /// Run as node `node` of a cluster (0 to 15).
    pub fn set_cluster(&mut self, node: u64) {
        self.node = node & 15;
        self.keep_tombs = true;
    }

    // ---------------------------------------------------------- scan --

    fn scan(&mut self) -> Result<(), Err> {
        let mut versions: Vec<Version> = Vec::new();
        let mut forgets: Vec<(u64, Loc, Option<(String, String)>)> = Vec::new();
        let mut parts: Vec<(u64, u32, Part)> = Vec::new();
        let mut ends: Vec<(u64, Loc)> = Vec::new();
        let mut upload_recs: Vec<(u64, Loc)> = Vec::new();
        let mut hb = [0u8; HDR];
        for i in 0..self.exts.len() {
            let base = self.ext_at(i);
            self.disk.read(base, &mut hb)?;
            let Some(h) = dec_hdr(&hb).filter(|h| h.kind == Kind::Extent) else { continue };
            let gen = h.gen;
            self.next_gen = self.next_gen.max(gen + 1);
            let mut prev = h.seq;
            let mut off = BLOCK;
            while off + HDR as u64 <= self.ext_size {
                self.disk.read(base + off, &mut hb)?;
                let Some(h) = dec_hdr(&hb) else { break };
                let size = align(HDR as u64 + h.len);
                if h.gen != gen || h.seq <= prev || h.kind == Kind::Extent || off + size > self.ext_size {
                    break;
                }
                let loc = Loc { at: base + off, size };
                if h.kind != Kind::Chunk {
                    let mut p = vec![0u8; h.len as usize];
                    self.disk.read(base + off + HDR as u64, &mut p)?;
                    if sha(&p) != h.sha {
                        break; // torn: the tail of this extent
                    }
                    match h.kind {
                        Kind::Version => {
                            if let Some(v) = dec_version(&p, loc) {
                                versions.push(v);
                            }
                        }
                        Kind::Forget => {
                            let mut d = Dec(&p);
                            if let Some(vid) = d.u64() {
                                let bk = d.str().and_then(|b| Some((b, d.str()?)));
                                forgets.push((vid, loc, bk));
                            }
                        }
                        Kind::Fence => {
                            let mut d = Dec(&p);
                            if let (Some(b), Some(pre), Some(e)) = (d.str(), d.str(), d.u64()) {
                                let k = (b, pre);
                                if self.fences.get(&k).is_none_or(|(o, _)| e > *o) {
                                    self.fences.insert(k, (e, loc));
                                }
                            }
                        }
                        Kind::Bucket => {
                            if let Some(b) = dec_bucket(&p) {
                                let newer = self.buckets.get(&b.name).is_none_or(|(o, _)| b.stamp > o.stamp);
                                if newer {
                                    self.buckets.insert(b.name.clone(), (b, loc));
                                }
                            }
                        }
                        Kind::Upload => {
                            if let Some(u) = dec_upload(&p, loc) {
                                upload_recs.push((u.id, loc));
                                self.uploads.entry(u.id).or_insert(u);
                            }
                        }
                        Kind::Part => {
                            if let Some((id, n, part)) = dec_part(&p, loc) {
                                parts.push((id, n, part));
                            }
                        }
                        Kind::UploadEnd => {
                            let mut d = Dec(&p);
                            if let Some(id) = d.u64() {
                                ends.push((id, loc));
                            }
                        }
                        Kind::Chunk | Kind::Extent => {}
                    }
                } else {
                    self.chunks.insert(h.sha, ChunkLoc { loc, len: h.len as u32 });
                }
                prev = h.seq;
                off += size;
            }
            self.exts[i] = Extent { state: State::Sealed, gen, tail: off };
        }
        // Versions: one entry per id, with every copy's record.
        let mut by_vid: HashMap<u64, Version> = HashMap::new();
        for v in versions {
            match by_vid.get_mut(&v.vid) {
                Some(o) => o.recs.extend(v.recs),
                None => {
                    by_vid.insert(v.vid, v);
                }
            }
        }
        for (vid, loc, bk) in forgets {
            if let Some(bk) = bk {
                self.tombs.entry(bk).or_default().insert(vid);
            }
            let copies = by_vid.remove(&vid).map(|v| v.recs).unwrap_or_default();
            let e = self.forgotten.entry(vid).or_insert((loc, Vec::new()));
            e.1.extend(copies);
        }
        for (_, v) in by_vid {
            self.objects.entry((v.bucket.clone(), v.key.clone())).or_default().push(v);
        }
        for vs in self.objects.values_mut() {
            vs.sort_by_key(|v| v.vid);
        }
        for (id, loc) in ends {
            let mut copies: Vec<Loc> = upload_recs.iter().filter(|(u, _)| *u == id).map(|(_, l)| *l).collect();
            if let Some(u) = self.uploads.remove(&id) {
                copies.extend(u.parts.values().flat_map(|p| p.recs.clone()));
            }
            copies.extend(parts.iter().filter(|(u, _, _)| *u == id).flat_map(|(_, _, p)| p.recs.clone()));
            self.ended.insert(id, (loc, copies));
        }
        for (id, n, part) in parts {
            if let Some(u) = self.uploads.get_mut(&id) {
                match u.parts.get_mut(&n) {
                    Some(o) if o.stamp == part.stamp => o.recs.extend(part.recs),
                    Some(o) if o.stamp > part.stamp => {}
                    _ => {
                        u.parts.insert(n, part);
                    }
                }
            }
        }
        let all: Vec<Vec<ChunkRef>> = self.objects.values().flatten().filter_map(|v| match &v.body {
            Body::Chunks(cs) => Some(cs.clone()),
            _ => None,
        }).chain(self.uploads.values().flat_map(|u| u.parts.values().map(|p| p.chunks.clone()))).collect();
        for cs in all {
            self.addref(&cs, 1);
        }
        // Stamps continue past everything on the disk.
        let top = self.objects.values().flatten().map(|v| v.vid).chain(self.buckets.values().map(|(b, _)| b.stamp)).chain(self.forgotten.keys().copied()).max().unwrap_or(0);
        self.last_stamp = self.last_stamp.max(top);
        Ok(())
    }

    // ---------------------------------------------------------- write --

    /// Append a record; where it went.
    fn append(&mut self, kind: Kind, payload: &[u8], hash: Option<Hash>) -> Result<Loc, Err> {
        let size = align(HDR as u64 + payload.len() as u64);
        if size > self.ext_size - BLOCK {
            return Err(Err::Corrupt(format!("a record of {size} bytes does not fit an extent")));
        }
        let i = match self.open {
            Some(i) if self.exts[i].tail + size <= self.ext_size => i,
            _ => self.new_extent()?,
        };
        let seq = self.seq();
        let h = Hdr { kind, gen: self.exts[i].gen, seq, len: payload.len() as u64, sha: hash.unwrap_or_else(|| sha(payload)) };
        let at = self.ext_at(i) + self.exts[i].tail;
        let mut buf = Vec::with_capacity(size as usize);
        buf.extend_from_slice(&enc_hdr(&h));
        buf.extend_from_slice(payload);
        buf.resize(size as usize, 0);
        self.disk.write(at, &buf)?;
        self.exts[i].tail += size;
        self.dirty = true;
        Ok(Loc { at, size })
    }

    fn new_extent(&mut self) -> Result<usize, Err> {
        if let Some(o) = self.open.take() {
            self.exts[o].state = State::Sealed;
        }
        let i = self.exts.iter().position(|e| e.state == State::Free).ok_or(Err::Full)?;
        let gen = self.next_gen;
        self.next_gen += 1;
        let seq = self.seq();
        let mut b = vec![0u8; BLOCK as usize];
        b[..HDR].copy_from_slice(&enc_hdr(&Hdr { kind: Kind::Extent, gen, seq, len: 0, sha: sha(&[]) }));
        self.disk.write(self.ext_at(i), &b)?;
        self.exts[i] = Extent { state: State::Open, gen, tail: BLOCK };
        self.open = Some(i);
        self.dirty = true;
        Ok(i)
    }

    /// Make everything written so far stable.
    pub fn sync(&mut self) -> Result<(), Err> {
        if self.dirty {
            self.disk.sync()?;
            self.dirty = false;
        }
        Ok(())
    }

    /// Store one chunk of object data (at most `CHUNK` bytes), unless a
    /// copy is already known good (named by a live version or pinned). The
    /// chunk is pinned until `unpin`.
    pub fn put_chunk(&mut self, data: &[u8]) -> Result<ChunkRef, Err> {
        let hash = sha(data);
        let known = self.chunks.contains_key(&hash) && (self.pinned.contains_key(&hash) || self.refs.contains_key(&hash));
        if !known {
            let loc = self.append(Kind::Chunk, data, Some(hash))?;
            self.chunks.insert(hash, ChunkLoc { loc, len: data.len() as u32 });
        }
        *self.pinned.entry(hash).or_insert(0) += 1;
        Ok(ChunkRef { hash, len: data.len() as u32 })
    }

    pub fn unpin(&mut self, cs: &[ChunkRef]) {
        for c in cs {
            if let Some(n) = self.pinned.get_mut(&c.hash) {
                *n -= 1;
                if *n == 0 {
                    self.pinned.remove(&c.hash);
                }
            }
        }
    }

    fn addref(&mut self, cs: &[ChunkRef], d: i32) {
        for c in cs {
            let n = self.refs.entry(c.hash).or_insert(0);
            *n = (*n as i64 + d as i64).max(0) as u32;
            if *n == 0 {
                self.refs.remove(&c.hash);
            }
        }
    }

    fn body_ref(&mut self, b: &Body, d: i32) {
        if let Body::Chunks(cs) = b {
            let cs = cs.clone();
            self.addref(&cs, d);
        }
    }

    /// Write a new version (its chunks already stored and synced, or
    /// `inline` its bytes). Not stable until `sync`.
    pub fn put_version(&mut self, mut v: Version, inline: Option<&[u8]>) -> Result<Version, Err> {
        let p = enc_version(&v, inline);
        let loc = self.append(Kind::Version, &p, None)?;
        self.note(J_VERSION, &p);
        if let Some(b) = inline {
            let off = (p.len() - b.len()) as u64;
            v.body = Body::Inline { off, len: b.len() as u64 };
        }
        v.recs = vec![loc];
        self.body_ref(&v.body, 1);
        let vs = self.objects.entry((v.bucket.clone(), v.key.clone())).or_default();
        vs.push(v.clone());
        vs.sort_by_key(|x| x.vid);
        Ok(v)
    }

    /// Forget version `vid` of `(bucket, key)`.
    pub fn forget(&mut self, bucket: &str, key: &str, vid: u64) -> Result<bool, Err> {
        let k = (bucket.to_string(), key.to_string());
        let Some(vs) = self.objects.get(&k) else { return Ok(false) };
        let Some(i) = vs.iter().position(|v| v.vid == vid) else { return Ok(false) };
        let loc = self.write_forget(bucket, key, vid)?;
        let vs = self.objects.get_mut(&k).unwrap();
        let v = vs.remove(i);
        if vs.is_empty() {
            self.objects.remove(&k);
        }
        self.body_ref(&v.body, -1);
        self.forgotten.insert(vid, (loc, v.recs));
        Ok(true)
    }

    /// A Forget record (journaled for the peers), and its tombstone.
    fn write_forget(&mut self, bucket: &str, key: &str, vid: u64) -> Result<Loc, Err> {
        let mut e = Enc::default();
        e.u64(vid).str(bucket).str(key);
        let loc = self.append(Kind::Forget, &e.0, None)?;
        self.note(J_FORGET, &e.0);
        self.tombs.entry((bucket.to_string(), key.to_string())).or_default().insert(vid);
        Ok(loc)
    }

    /// Add one item to the journal, if one is being kept.
    fn note(&mut self, tag: u8, payload: &[u8]) {
        if let Some(j) = self.journal.as_mut() {
            let mut e = Enc(std::mem::take(j));
            e.u8(tag).bytes(payload);
            *j = e.0;
        }
    }

    pub fn put_bucket(&mut self, mut b: BucketRec) -> Result<(), Err> {
        b.stamp = self.stamp();
        self.note(J_BUCKET, &enc_bucket(&b));
        let loc = self.append(Kind::Bucket, &enc_bucket(&b), None)?;
        self.buckets.insert(b.name.clone(), (b, loc));
        Ok(())
    }

    /// The fence epoch of `prefix` in `bucket`: 0 if none was ever raised.
    pub fn fence(&self, bucket: &str, prefix: &str) -> u64 {
        self.fences.get(&(bucket.to_string(), prefix.to_string())).map_or(0, |(e, _)| *e)
    }

    /// Raise the fence of `prefix` in `bucket` to `epoch` (higher than its
    /// current one). Durable at the next sync, as a version is.
    pub fn put_fence(&mut self, bucket: &str, prefix: &str, epoch: u64) -> Result<(), Err> {
        let mut e = Enc::default();
        e.str(bucket).str(prefix).u64(epoch);
        if epoch > self.fence(bucket, prefix) {
            let loc = self.append(Kind::Fence, &e.0, None)?;
            self.fences.insert((bucket.to_string(), prefix.to_string()), (epoch, loc));
        }
        // The peers check it whether or not it raised anything here.
        self.note(J_FENCE, &e.0);
        Ok(())
    }

    pub fn bucket(&self, name: &str) -> Option<&BucketRec> {
        self.buckets.get(name).map(|(b, _)| b).filter(|b| b.exists)
    }

    pub fn create_upload(&mut self, bucket: &str, key: &str, ctype: &str, meta: Vec<(String, String)>) -> Result<u64, Err> {
        let id = self.stamp();
        let mut u = Upload { id, bucket: bucket.into(), key: key.into(), ctype: ctype.into(), meta, created_ms: now_ms(), parts: BTreeMap::new(), rec: None };
        let loc = self.append(Kind::Upload, &enc_upload(&u), None)?;
        u.rec = Some(loc);
        self.uploads.insert(id, u);
        Ok(id)
    }

    /// Record part `n` of upload `id` (its chunks stored and synced).
    pub fn put_part(&mut self, id: u64, n: u32, etag: &str, size: u64, chunks: Vec<ChunkRef>) -> Result<(), Err> {
        if !self.uploads.contains_key(&id) {
            return Err(Err::Corrupt("no such upload".into()));
        }
        let stamp = self.stamp();
        let mut part = Part { stamp, etag: etag.into(), size, chunks, recs: Vec::new() };
        let loc = self.append(Kind::Part, &enc_part(id, n, &part), None)?;
        part.recs.push(loc);
        let cs = part.chunks.clone();
        let u = self.uploads.get_mut(&id).unwrap();
        let old = u.parts.insert(n, part);
        self.addref(&cs, 1);
        if let Some(old) = old {
            // The part it replaces is dead; its records stay until GC.
            self.addref(&old.chunks, -1);
        }
        Ok(())
    }

    /// End upload `id` (completed into a version, or aborted).
    pub fn end_upload(&mut self, id: u64) -> Result<(), Err> {
        let Some(u) = self.uploads.remove(&id) else { return Ok(()) };
        let mut e = Enc::default();
        e.u64(id);
        let loc = self.append(Kind::UploadEnd, &e.0, None)?;
        let mut copies: Vec<Loc> = u.rec.into_iter().collect();
        copies.extend(u.parts.values().flat_map(|p| p.recs.clone()));
        for p in u.parts.values() {
            self.addref(&p.chunks, -1);
        }
        self.ended.insert(id, (loc, copies));
        Ok(())
    }

    // ----------------------------------------------------------- read --

    /// The whole inline object, checked against its record's SHA-256.
    pub fn read_inline_checked(&self, v: &Version) -> Result<Vec<u8>, Err> {
        let rec = v.recs.first().ok_or_else(|| Err::Corrupt("no record".into()))?;
        let mut hb = [0u8; HDR];
        self.disk.read(rec.at, &mut hb)?;
        let h = dec_hdr(&hb).ok_or_else(|| Err::Corrupt("version record header".into()))?;
        let mut p = vec![0u8; h.len as usize];
        self.disk.read(rec.at + HDR as u64, &mut p)?;
        if sha(&p) != h.sha {
            return Err(Err::Corrupt(format!("version {} of {}: its record fails its checksum", v.vid, v.key)));
        }
        let Body::Inline { off, len } = v.body else { return Err(Err::Corrupt("not inline".into())) };
        Ok(p[off as usize..(off + len) as usize].to_vec())
    }

    /// A version record's whole payload (inline bytes included), checked.
    pub fn read_version_payload(&self, v: &Version) -> Result<Vec<u8>, Err> {
        let rec = v.recs.first().ok_or_else(|| Err::Corrupt("no record".into()))?;
        let mut hb = [0u8; HDR];
        self.disk.read(rec.at, &mut hb)?;
        let h = dec_hdr(&hb).ok_or_else(|| Err::Corrupt("version record header".into()))?;
        let mut p = vec![0u8; h.len as usize];
        self.disk.read(rec.at + HDR as u64, &mut p)?;
        if sha(&p) != h.sha {
            return Err(Err::Corrupt(format!("version {} of {}: its record fails its checksum", v.vid, v.key)));
        }
        Ok(p)
    }

    // -------------------------------------------------------- cluster --
    //
    // What a peer sends is applied so that every node ends in the same
    // state whatever order things arrive in: a version is stored unless it
    // is known or forgotten here; of a key's null versions the newest
    // stays; a forget leaves a tombstone even for a version not seen yet;
    // a bucket's newest record wins; a fence only goes up.

    /// Keep a chunk from a peer live until a version names it (a day at
    /// most).
    pub fn stage(&mut self, h: Hash) {
        self.staged.insert(h, std::time::Instant::now());
        if self.staged.len() % 1024 == 0 {
            self.staged.retain(|_, t| t.elapsed().as_secs() < 86400);
        }
    }

    /// A peer's version record. Its chunks must be here already.
    pub fn apply_version(&mut self, p: &[u8]) -> Result<(), Err> {
        let bad = || Err::Corrupt("a peer's version record".into());
        let v = dec_version(p, Loc { at: 0, size: 0 }).ok_or_else(bad)?;
        self.last_stamp = self.last_stamp.max(v.vid);
        let k = (v.bucket.clone(), v.key.clone());
        if self.forgotten.contains_key(&v.vid) || self.objects.get(&k).is_some_and(|vs| vs.iter().any(|o| o.vid == v.vid)) {
            return Ok(());
        }
        if let Body::Chunks(cs) = &v.body {
            if cs.iter().any(|c| !self.chunk_ok(&c.hash)) {
                return Err(Err::Corrupt(format!("version {} of {} came without its chunks", v.vid, v.key)));
            }
        }
        if v.null && self.objects.get(&k).is_some_and(|vs| vs.iter().any(|o| o.null && o.vid > v.vid)) {
            let loc = self.write_forget(&v.bucket, &v.key, v.vid)?;
            self.forgotten.insert(v.vid, (loc, Vec::new()));
            return Ok(());
        }
        let loc = self.append(Kind::Version, p, None)?;
        let v = dec_version(p, loc).ok_or_else(bad)?;
        self.body_ref(&v.body, 1);
        if let Body::Chunks(cs) = &v.body {
            for c in cs {
                self.staged.remove(&c.hash);
            }
        }
        let olds: Vec<u64> = if v.null { self.objects.get(&k).map(|vs| vs.iter().filter(|o| o.null).map(|o| o.vid).collect()).unwrap_or_default() } else { Vec::new() };
        let vs = self.objects.entry(k).or_default();
        vs.push(v.clone());
        vs.sort_by_key(|x| x.vid);
        for o in olds {
            self.forget(&v.bucket, &v.key, o)?;
        }
        Ok(())
    }

    /// A peer's Forget: the version goes, or a tombstone waits for it.
    pub fn apply_forget(&mut self, p: &[u8]) -> Result<(), Err> {
        let mut d = Dec(p);
        let (Some(vid), Some(b), Some(k)) = (d.u64(), d.str(), d.str()) else { return Err(Err::Corrupt("a peer's forget".into())) };
        self.last_stamp = self.last_stamp.max(vid);
        if !self.forget(&b, &k, vid)? && !self.forgotten.contains_key(&vid) {
            let loc = self.write_forget(&b, &k, vid)?;
            self.forgotten.insert(vid, (loc, Vec::new()));
        }
        Ok(())
    }

    /// Forget a version whether or not it is here (a tombstone waits for
    /// it); journaled like any forget.
    pub fn forget_vid(&mut self, p: &[u8]) -> Result<(), Err> {
        self.apply_forget(p)
    }

    /// A peer's bucket record, if newer than this node's.
    pub fn apply_bucket(&mut self, p: &[u8]) -> Result<(), Err> {
        let b = dec_bucket(p).ok_or_else(|| Err::Corrupt("a peer's bucket record".into()))?;
        self.last_stamp = self.last_stamp.max(b.stamp);
        if self.buckets.get(&b.name).is_none_or(|(o, _)| b.stamp > o.stamp) {
            let loc = self.append(Kind::Bucket, p, None)?;
            self.buckets.insert(b.name.clone(), (b, loc));
        }
        Ok(())
    }

    /// A peer's fence: `Some(this node's epoch)` if it is lower (the put
    /// it came with is refused), else raised to it.
    pub fn apply_fence(&mut self, p: &[u8]) -> Result<Option<u64>, Err> {
        let mut d = Dec(p);
        let (Some(b), Some(pre), Some(e)) = (d.str(), d.str(), d.u64()) else { return Err(Err::Corrupt("a peer's fence".into())) };
        let cur = self.fence(&b, &pre);
        if e < cur {
            return Ok(Some(cur));
        }
        if e > cur {
            let loc = self.append(Kind::Fence, p, None)?;
            self.fences.insert((b, pre), (e, loc));
        }
        Ok(None)
    }

    /// Every version and tombstone under `prefix` of `bucket` (the key
    /// itself only, with `exact`): (key, version id) pairs, in order.
    pub fn meta(&self, bucket: &str, prefix: &str, exact: bool) -> (Vec<(String, u64)>, Vec<(String, u64)>) {
        let from = (bucket.to_string(), prefix.to_string());
        let under = |b: &String, k: &String| b == bucket && if exact { k == prefix } else { k.starts_with(prefix) };
        let vs = self.objects.range(from.clone()..).take_while(|((b, k), _)| under(b, k)).flat_map(|((_, k), vs)| vs.iter().map(move |v| (k.clone(), v.vid))).collect();
        let ts = self.tombs.range(from..).take_while(|((b, k), _)| under(b, k)).flat_map(|((_, k), t)| t.iter().map(move |v| (k.clone(), *v))).collect();
        (vs, ts)
    }

    /// The fences of `bucket`, as records.
    pub fn fence_recs(&self, bucket: &str) -> Vec<Vec<u8>> {
        self.fences.iter().filter(|((b, _), _)| b == bucket).map(|((b, p), (e, _))| {
            let mut x = Enc::default();
            x.str(b).str(p).u64(*e);
            x.0
        }).collect()
    }

    /// Every bucket record.
    pub fn bucket_recs(&self) -> Vec<Vec<u8>> {
        self.buckets.values().map(|(b, _)| enc_bucket(b)).collect()
    }

    /// The newest version id of a key, live or forgotten (a new version's
    /// id goes above it).
    pub fn newest_vid(&self, bucket: &str, key: &str) -> u64 {
        let k = (bucket.to_string(), key.to_string());
        let a = self.objects.get(&k).and_then(|vs| vs.last()).map_or(0, |v| v.vid);
        let b = self.tombs.get(&k).and_then(|t| t.last()).copied().unwrap_or(0);
        a.max(b)
    }

    /// Is version `vid` of a key here, or known to be gone?
    pub fn knows(&self, bucket: &str, key: &str, vid: u64) -> bool {
        self.forgotten.contains_key(&vid) || self.objects.get(&(bucket.to_string(), key.to_string())).is_some_and(|vs| vs.iter().any(|v| v.vid == vid))
    }

    /// The version `vid` of a key, if here.
    pub fn version(&self, bucket: &str, key: &str, vid: u64) -> Option<&Version> {
        self.objects.get(&(bucket.to_string(), key.to_string()))?.iter().find(|v| v.vid == vid)
    }

    /// A chunk here that a version may name. The scan at start does not
    /// read chunk payloads, so a chunk record a crash tore part way (a
    /// killed process's last write can be cut short) is in the index too.
    /// A chunk named by a version on the disk, or written since the start
    /// (pinned, staged), is whole; any other is read and checked once, and
    /// dropped from the index if torn, so that it is fetched or written
    /// again instead of trusted.
    pub fn chunk_ok(&mut self, h: &Hash) -> bool {
        let Some(l) = self.chunks.get(h) else { return false };
        if self.refs.contains_key(h) || self.pinned.contains_key(h) || self.staged.contains_key(h) {
            return true;
        }
        let len = l.len;
        if self.read_chunk(&ChunkRef { hash: *h, len }).is_ok() {
            self.stage(*h);
            return true;
        }
        eprintln!("objstore: chunk {} is torn (a crash cut its write short): dropped, to be fetched again", hex(h));
        self.chunks.remove(h);
        false
    }

    /// One chunk's bytes, checked against its hash.
    pub fn read_chunk(&self, c: &ChunkRef) -> Result<Vec<u8>, Err> {
        let l = self.chunks.get(&c.hash).ok_or_else(|| Err::Corrupt(format!("chunk {} is missing", hex(&c.hash))))?;
        let mut b = vec![0u8; l.len as usize];
        self.disk.read(l.loc.at + HDR as u64, &mut b)?;
        if sha(&b) != c.hash {
            return Err(Err::Corrupt(format!("chunk {} fails its checksum", hex(&c.hash))));
        }
        Ok(b)
    }

    /// Read every live chunk and inline object and check it: the ones that
    /// fail.
    pub fn scrub(&self) -> Vec<String> {
        let mut bad = Vec::new();
        let mut seen = HashSet::new();
        for v in self.objects.values().flatten() {
            match &v.body {
                Body::Inline { .. } if !v.delete_marker => {
                    if let Err(e) = self.read_inline_checked(v) {
                        bad.push(e.to_string());
                    }
                }
                Body::Chunks(cs) => {
                    for c in cs {
                        if seen.insert(c.hash) {
                            if let Err(e) = self.read_chunk(c) {
                                bad.push(e.to_string());
                            }
                        }
                    }
                }
                _ => {}
            }
        }
        bad
    }

    // ------------------------------------------------------------- GC --

    /// Every live record, by place.
    fn live(&self) -> BTreeMap<u64, Loc> {
        let mut m = BTreeMap::new();
        let mut add = |l: &Loc| {
            m.insert(l.at, *l);
        };
        for v in self.objects.values().flatten() {
            v.recs.iter().for_each(&mut add);
        }
        for l in self.buckets.values().map(|(_, l)| l).chain(self.fences.values().map(|(_, l)| l)) {
            add(l);
        }
        for (l, copies) in self.forgotten.values() {
            if !copies.is_empty() || self.keep_tombs {
                add(l);
            }
        }
        for u in self.uploads.values() {
            u.rec.iter().for_each(&mut add);
            for p in u.parts.values() {
                p.recs.iter().for_each(&mut add);
            }
        }
        for (l, copies) in self.ended.values() {
            if !copies.is_empty() {
                add(l);
            }
        }
        for (h, c) in &self.chunks {
            if self.refs.contains_key(h) || self.pinned.contains_key(h) || self.staged.contains_key(h) {
                add(&c.loc);
            }
        }
        m
    }

    pub fn stats(&self) -> Stats {
        let live = self.live();
        Stats {
            extents: self.exts.len(),
            free: self.exts.iter().filter(|e| e.state == State::Free).count(),
            sealed: self.exts.iter().filter(|e| e.state == State::Sealed).count(),
            live_bytes: live.values().map(|l| l.size).sum(),
            used_bytes: self.exts.iter().filter(|e| e.state != State::Free).map(|e| e.tail).sum(),
            compacted: self.compacted,
            versions: self.objects.values().map(|v| v.len()).sum(),
            chunks: self.chunks.len(),
        }
    }

    /// Keep free extents for new writes: compact the emptiest sealed
    /// extents when fewer than three are free (and harder when none is).
    pub fn maybe_gc(&mut self) -> Result<(), Err> {
        let free = |s: &Store| s.exts.iter().filter(|e| e.state == State::Free).count();
        if free(self) < 3 {
            self.gc(60, 4)?;
        }
        if free(self) == 0 {
            self.gc(95, self.exts.len())?;
        }
        Ok(())
    }

    /// Compact sealed extents whose live bytes are under `percent` of the
    /// extent (at most `max` of them): copy their live records to the open
    /// extent, sync, zero their headers, sync. The extents freed.
    pub fn gc(&mut self, percent: u64, max: usize) -> Result<usize, Err> {
        let live = self.live();
        let mut per: Vec<u64> = vec![0; self.exts.len()];
        for l in live.values() {
            per[self.ext_of(l.at)] += l.size;
        }
        let mut victims: Vec<usize> = (0..self.exts.len())
            .filter(|&i| self.exts[i].state == State::Sealed && Some(i) != self.open && per[i] * 100 < self.ext_size * percent)
            .collect();
        victims.sort_by_key(|&i| per[i]);
        victims.truncate(max);
        if victims.is_empty() {
            return Ok(0);
        }
        // Room for what moves: the free extents (less one, kept so that a
        // compaction can always start) and the open one's tail.
        let need: u64 = victims.iter().map(|&i| per[i]).sum();
        let free = self.exts.iter().filter(|e| e.state == State::Free).count() as u64;
        let room = free.saturating_sub(1) * (self.ext_size - BLOCK) + self.open.map_or(0, |o| self.ext_size - self.exts[o].tail);
        if need > room {
            victims.retain(|&i| per[i] == 0);
            if victims.is_empty() {
                return Ok(0);
            }
        }
        let set: HashSet<usize> = victims.iter().copied().collect();
        let mut moved: HashMap<u64, Loc> = HashMap::new();
        let todo: Vec<Loc> = live.values().filter(|l| set.contains(&self.ext_of(l.at))).copied().collect();
        for l in &todo {
            let mut b = vec![0u8; l.size as usize];
            self.disk.read(l.at, &mut b)?;
            let h = dec_hdr(&b).ok_or_else(|| Err::Corrupt(format!("live record at {} has a bad header", l.at)))?;
            let payload = &b[HDR..HDR + h.len as usize];
            if sha(payload) != h.sha {
                return Err(Err::Corrupt(format!("live record at {} fails its checksum; not moved", l.at)));
            }
            let n = self.append(h.kind, payload, Some(h.sha))?;
            moved.insert(l.at, n);
        }
        self.sync()?;
        for &i in &victims {
            self.disk.write(self.ext_at(i), &[0u8; BLOCK as usize])?;
        }
        self.disk.sync()?;
        // The index follows the records.
        let ext_size = self.ext_size;
        let gone = |l: &Loc| set.contains(&(((l.at - EXT0) / ext_size) as usize));
        let fix = |l: &mut Loc| {
            if let Some(n) = moved.get(&l.at) {
                *l = *n;
            }
        };
        for vs in self.objects.values_mut() {
            for v in vs.iter_mut() {
                v.recs.iter_mut().for_each(&fix);
                v.recs.retain(|l| !gone(l));
            }
        }
        for l in self.buckets.values_mut().map(|(_, l)| l).chain(self.fences.values_mut().map(|(_, l)| l)) {
            fix(l);
        }
        for c in self.chunks.values_mut() {
            fix(&mut c.loc);
        }
        self.chunks.retain(|_, c| !gone(&c.loc));
        for u in self.uploads.values_mut() {
            if let Some(l) = u.rec.as_mut() {
                fix(l);
            }
            for p in u.parts.values_mut() {
                p.recs.iter_mut().for_each(&fix);
                p.recs.retain(|l| !gone(l));
            }
        }
        // A tombstone with nothing left to hide is dead (its record, if
        // still on the disk, hides nothing at the next scan either).
        for (l, copies) in self.forgotten.values_mut() {
            fix(l);
            copies.retain(|c| !gone(c));
        }
        let keep = self.keep_tombs;
        self.forgotten.retain(|_, (_, c)| keep || !c.is_empty());
        for (l, copies) in self.ended.values_mut() {
            fix(l);
            copies.retain(|c| !gone(c));
        }
        self.ended.retain(|_, (_, c)| !c.is_empty());
        for &i in &victims {
            self.exts[i] = Extent { state: State::Free, gen: 0, tail: 0 };
        }
        self.compacted += victims.len() as u64;
        Ok(victims.len())
    }
}

fn enc_upload(u: &Upload) -> Vec<u8> {
    let mut e = Enc::default();
    e.u64(u.id).str(&u.bucket).str(&u.key).str(&u.ctype).u64(u.created_ms).u32(u.meta.len() as u32);
    for (k, v) in &u.meta {
        e.str(k).str(v);
    }
    e.0
}

fn dec_upload(p: &[u8], loc: Loc) -> Option<Upload> {
    let mut d = Dec(p);
    let id = d.u64()?;
    let bucket = d.str()?;
    let key = d.str()?;
    let ctype = d.str()?;
    let created_ms = d.u64()?;
    let n = d.u32()?;
    let mut meta = Vec::new();
    for _ in 0..n {
        meta.push((d.str()?, d.str()?));
    }
    Some(Upload { id, bucket, key, ctype, meta, created_ms, parts: BTreeMap::new(), rec: Some(loc) })
}

fn enc_part(id: u64, n: u32, p: &Part) -> Vec<u8> {
    let mut e = Enc::default();
    e.u64(id).u32(n).u64(p.stamp).str(&p.etag).u64(p.size).u32(p.chunks.len() as u32);
    for c in &p.chunks {
        e.0.extend_from_slice(&c.hash);
        e.u32(c.len);
    }
    e.0
}

fn dec_part(p: &[u8], loc: Loc) -> Option<(u64, u32, Part)> {
    let mut d = Dec(p);
    let id = d.u64()?;
    let n = d.u32()?;
    let stamp = d.u64()?;
    let etag = d.str()?;
    let size = d.u64()?;
    let k = d.u32()?;
    let mut chunks = Vec::new();
    for _ in 0..k {
        let hash: Hash = d.take(32)?.try_into().ok()?;
        chunks.push(ChunkRef { hash, len: d.u32()? });
    }
    Some((id, n, Part { stamp, etag, size, chunks, recs: vec![loc] }))
}
