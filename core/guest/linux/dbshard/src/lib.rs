//! One writer per database, with object storage as the only thing the
//! nodes share (`core/SQLSHARD.md`). No I/O here: the db task (`role=db`)
//! gives it a store and a clock (`Env`), and it decides.
//!
//! * **[`lease`]**: which node owns a database. The owner renews a small
//!   object, `db/NAME/lease`, every third of the lease, each time only
//!   if it is still the version it wrote (`If-Match`). Another node takes
//!   the database, with the epoch one higher, only once it has seen that
//!   object stay the same for a whole lease, again only if it is still
//!   that version. Clocks are only compared with themselves, so they need
//!   not agree; their rates may differ by up to an eighth.
//! * **[`log`]**: each database's history, as numbered records
//!   (`db/NAME/log/SEQ`), each written only if absent
//!   (`If-None-Match: *`), and whole snapshots (`db/NAME/snap/SEQ`). A
//!   commit is answered only once its record is stored. A node that takes
//!   a database first **seals** its log: it writes an epoch-start record
//!   at the next number. From then on an old owner's next record finds its
//!   number taken, so it learns it was deposed before it answers anyone,
//!   and two owners' commits can never both be accepted.
//!
//! The lease decides who *should* write, and bounds when an old owner
//! stops answering reads; the conditional writes of the log decide who
//! *can*, whatever the clocks do.

#![no_std]
#![forbid(unsafe_code)]
#![allow(async_fn_in_trait)]

extern crate alloc;
#[cfg(test)]
extern crate std;

#[path = "../../../../src/sha256.rs"]
#[allow(dead_code, unused_imports, unused_variables)]
mod sha256;

pub mod lease;
pub mod log;
pub mod rec;
pub mod table;

#[cfg(test)]
mod tests;
#[cfg(test)]
mod table_tests;

use alloc::string::String;
use alloc::vec::Vec;

/// What a conditional put asks of the object already there.
#[derive(Clone, Copy, Debug)]
pub enum Cond<'a> {
    /// Only if it is the version this `ETag` names (`If-Match`).
    Match(&'a str),
    /// Only if there is none (`If-None-Match: *`).
    Absent,
}

/// Why a put did not store.
#[derive(Debug, PartialEq, Eq)]
pub enum PutErr {
    /// The object was not as asked (412 or 409): someone else wrote first.
    Conflict,
    /// Anything else. The put may or may not have stored.
    Other(String),
}

/// The world as the db task gives it: object storage and a clock.
pub trait Env {
    /// Milliseconds on this node's monotonic clock.
    fn now_ms(&self) -> u64;
    /// Wait `ms` milliseconds.
    async fn sleep_ms(&self, ms: u64);
    /// The object `key` and its `ETag`; `None` if there is none.
    async fn get(&self, key: &str) -> Result<Option<(Vec<u8>, String)>, String>;
    /// Store `body` as `key` if the object there is as `cond` says; the new
    /// object's `ETag`.
    async fn put(&self, key: &str, body: &[u8], cond: Cond<'_>) -> Result<String, PutErr>;
    /// Every object name that starts with `prefix` and sorts after `after`
    /// (if given), sorted.
    async fn list(&self, prefix: &str, after: Option<&str>) -> Result<Vec<String>, String>;
}

/// SHA-256 of the parts, one after the other (verified: `src/sha256.rs`).
pub fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = sha256::Sha256::new();
    for p in parts {
        // Only past 2^61 bytes is anything refused.
        let _ = h.update(p);
    }
    h.finish()
}
