//! The objects of a database's log, byte for byte. Each ends in a SHA-256
//! of everything before it, and each record names the SHA-256 of the
//! record before it (`prev`), so a restore that reads them in order checks
//! one unbroken history, and a damaged, missing or swapped object is named
//! rather than skipped.
//!
//! ```text
//! record   "LABDBLOG" 1 KIND EPOCH SEQ PREV LEN PAYLOAD SUM
//! snapshot "LABDBSNP" 1 0    EPOCH SEQ HEAD LEN IMAGE   SUM
//! ```
//!
//! KIND is 0 for a commit's data (the payload is what the db task gave:
//! one group of commits' WAL frames) and 1 for an epoch's start (a seal,
//! no payload). EPOCH and SEQ are little-endian `u64`s, LEN too; PREV, HEAD
//! and SUM are 32 bytes. A snapshot is the database after record SEQ, and
//! HEAD is that record's SHA-256 (zeros for SEQ 0, the empty database).

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::sha256;

const LOG: &[u8; 8] = b"LABDBLOG";
const SNAP: &[u8; 8] = b"LABDBSNP";
const VERSION: u8 = 1;
/// Magic, version, kind, epoch, seq, prev or head, length.
const HEAD: usize = 8 + 1 + 1 + 8 + 8 + 32 + 8;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// One group of commits.
    Data,
    /// An owner's first record in this log: nothing it wrote under an
    /// earlier epoch, and nothing anyone else wrote, can follow.
    Start,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    pub kind: Kind,
    pub epoch: u64,
    pub seq: u64,
    pub prev: [u8; 32],
    pub payload: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Snapshot {
    pub epoch: u64,
    pub seq: u64,
    pub head: [u8; 32],
    pub image: Vec<u8>,
}

fn encode(magic: &[u8; 8], kind: u8, epoch: u64, seq: u64, link: &[u8; 32], body: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(HEAD + body.len() + 32);
    v.extend_from_slice(magic);
    v.push(VERSION);
    v.push(kind);
    v.extend_from_slice(&epoch.to_le_bytes());
    v.extend_from_slice(&seq.to_le_bytes());
    v.extend_from_slice(link);
    v.extend_from_slice(&(body.len() as u64).to_le_bytes());
    v.extend_from_slice(body);
    let sum = sha256(&[&v]);
    v.extend_from_slice(&sum);
    v
}

/// The parts of an object, its sum checked: (kind, epoch, seq, link, body).
fn decode<'a>(magic: &[u8; 8], b: &'a [u8], what: &str) -> Result<(u8, u64, u64, [u8; 32], &'a [u8]), String> {
    if b.len() < HEAD + 32 || &b[..8] != magic {
        return Err(format!("{what}: not a {}", if magic == LOG { "log record" } else { "snapshot" }));
    }
    let (data, sum) = b.split_at(b.len() - 32);
    if sha256(&[data]) != sum {
        return Err(format!("{what}: damaged (its SHA-256 does not match)"));
    }
    if data[8] != VERSION {
        return Err(format!("{what}: version {}, not {VERSION}", data[8]));
    }
    let u64at = |i: usize| u64::from_le_bytes(data[i..i + 8].try_into().unwrap());
    let mut link = [0u8; 32];
    link.copy_from_slice(&data[26..58]);
    let len = u64at(58);
    if len != (data.len() - HEAD) as u64 {
        return Err(format!("{what}: its length says {len} bytes, it holds {}", data.len() - HEAD));
    }
    Ok((data[9], u64at(10), u64at(18), link, &data[HEAD..]))
}

impl Record {
    pub fn encode(&self) -> Vec<u8> {
        let k = match self.kind {
            Kind::Data => 0,
            Kind::Start => 1,
        };
        encode(LOG, k, self.epoch, self.seq, &self.prev, &self.payload)
    }

    pub fn decode(b: &[u8], what: &str) -> Result<Record, String> {
        let (k, epoch, seq, prev, body) = decode(LOG, b, what)?;
        let kind = match k {
            0 => Kind::Data,
            1 if body.is_empty() => Kind::Start,
            _ => return Err(format!("{what}: kind {k}")),
        };
        Ok(Record { kind, epoch, seq, prev, payload: body.to_vec() })
    }
}

impl Snapshot {
    pub fn encode(&self) -> Vec<u8> {
        encode(SNAP, 0, self.epoch, self.seq, &self.head, &self.image)
    }

    pub fn decode(b: &[u8], what: &str) -> Result<Snapshot, String> {
        let (k, epoch, seq, head, body) = decode(SNAP, b, what)?;
        if k != 0 {
            return Err(format!("{what}: kind {k}"));
        }
        Ok(Snapshot { epoch, seq, head, image: body.to_vec() })
    }
}

/// `PREFIXlog/SEQ`, the number zero-padded to 20 digits so that names sort
/// as numbers do.
pub fn log_key(prefix: &str, seq: u64) -> String {
    format!("{prefix}log/{seq:020}")
}

pub fn snap_key(prefix: &str, seq: u64) -> String {
    format!("{prefix}snap/{seq:020}")
}

/// The number at the end of a `log/` or `snap/` name.
pub fn key_seq(key: &str) -> Option<u64> {
    let n = key.rsplit('/').next()?;
    if n.len() != 20 || !n.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    n.parse().ok()
}
