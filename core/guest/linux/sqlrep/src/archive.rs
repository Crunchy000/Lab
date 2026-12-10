//! Restoring a replicated SQLite database from its stream in object storage
//! (`logship.rs`): the snapshot is the database file, each record a
//! commit's WAL frames. The result is checked three ways: the chain hash on
//! every record (in `replay`), SQLite's integrity check, and the position
//! recorded inside the database against the stream's.

use crate::logship::{replay, Record, Sink, Target};
use crate::node::hex;
use crate::objstore::Store;
use crate::sql::{Conn, Value};
use sha2::{Digest, Sha256};

struct Db {
    path: String,
    conn: Option<Conn>,
}

impl Sink for Db {
    fn snapshot(&mut self, _seq: u64, _tag: u64, payload: &[u8]) -> Result<(), String> {
        let _ = std::fs::remove_file(format!("{}-wal", self.path));
        std::fs::write(&self.path, payload).map_err(|e| format!("{}: {e}", self.path))?;
        self.conn = Some(Conn::open(&self.path, false)?);
        Ok(())
    }
    fn record(&mut self, r: &Record) -> Result<(), String> {
        self.conn.as_mut().ok_or("no snapshot")?.apply_frames(&r.payload)
    }
}

pub struct Restored {
    pub lsn: u64,
    pub term: u64,
    pub chain: [u8; 32],
    pub time: u64,
    pub db_sha: [u8; 32],
    pub from_snapshot: u64,
    pub batches: u64,
}

/// Rebuild the database as it was at `target` into `dir` (db, chain, meta:
/// a node can start from it, as a replica).
pub fn restore(store: &Store, target: &Target, dir: &str, log: &mut dyn FnMut(String)) -> Result<Restored, String> {
    std::fs::create_dir_all(dir).map_err(|e| format!("{dir}: {e}"))?;
    let mut sink = Db { path: format!("{dir}/db"), conn: None };
    let r = replay(store, target, &mut sink, log)?;
    let mut db = sink.conn.take().ok_or("no snapshot")?;
    db.checkpoint()?;
    let ic = db.query("PRAGMA integrity_check")?;
    if ic.first().and_then(|r| r.first()) != Some(&Value::Text("ok".into())) {
        return Err(format!("integrity_check: {ic:?}"));
    }
    let rep = db.query("SELECT lsn, term FROM _rep WHERE id = 0")?;
    if rep.first().map(|x| (x[0].clone(), x[1].clone())) != Some((Value::Int(r.seq as i64), Value::Int(r.tag as i64))) {
        return Err(format!("the database says it is at {rep:?}, the stream at ({}, {})", r.seq, r.tag));
    }
    let db_sha: [u8; 32] = Sha256::digest(db.snapshot()?).into();
    drop(db);
    std::fs::write(format!("{dir}/chain"), format!("{} {}\n", r.seq, hex(&r.chain))).map_err(|e| e.to_string())?;
    std::fs::write(format!("{dir}/meta"), format!("{}\n", r.tag)).map_err(|e| e.to_string())?;
    Ok(Restored { lsn: r.seq, term: r.tag, chain: r.chain, time: r.time, db_sha, from_snapshot: r.from_snapshot, batches: r.records })
}
