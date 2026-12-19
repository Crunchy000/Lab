//! A database's history in object storage, under `db/NAME/`:
//!
//! ```text
//! log/00000000000000000001   a record: one group of commits, or an epoch's start
//! log/00000000000000000002   ...
//! snap/00000000000000000002  the whole database after record 2
//! ```
//!
//! Every object is written once, only if there is none of that name
//! (`If-None-Match: *`), so for each number there is one record, whoever
//! tried to write it. The records' numbers have no gaps, and each names the
//! SHA-256 of the one before (`rec`).
//!
//! * **Opening** a database ([`Log::open`]): the newest snapshot that
//!   checks out (an older one if it does not), every record after it in
//!   order, then the **seal**, a `Start` record under this node's epoch at
//!   the next number. If that number is taken (an old owner wrote one
//!   meanwhile) the record there is read too and the seal tried at the
//!   number after. Once a seal stores, no other node can add to the log:
//!   one writes a record only after the one before it, and the one before
//!   the seal was already there.
//! * **A commit** ([`Log::append`]) is a record at the next number. It is
//!   answered only once that stores. If the number is taken by a record
//!   that is not this node's own (a newer owner's seal), this node was
//!   deposed: the commit is refused, and its database is dropped from
//!   memory, so nothing it showed of that commit survives.
//! * **A put whose outcome is not known** is tried again with the same
//!   bytes; if the number is then taken by exactly those bytes, it was
//!   this node's put that stored.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::rec::{key_seq, log_key, snap_key, Kind, Record, Snapshot};
use crate::{sha256, Cond, Env, PutErr};

use core::future::Future;
use core::pin::Pin;
use core::task::Poll;

/// How many records a restore reads from the store at once.
pub const RESTORE_WINDOW: usize = 16;

/// Every future of `futs` run to its end, together; their outputs in order.
pub async fn join_all<F: Future>(futs: Vec<F>) -> Vec<F::Output> {
    let mut futs: Vec<Pin<alloc::boxed::Box<F>>> = futs.into_iter().map(alloc::boxed::Box::pin).collect();
    let mut out: Vec<Option<F::Output>> = futs.iter().map(|_| None).collect();
    core::future::poll_fn(|cx| {
        let mut done = true;
        for (f, o) in futs.iter_mut().zip(out.iter_mut()) {
            if o.is_none() {
                match f.as_mut().poll(cx) {
                    Poll::Ready(v) => *o = Some(v),
                    Poll::Pending => done = false,
                }
            }
        }
        if done { Poll::Ready(()) } else { Poll::Pending }
    })
    .await;
    out.into_iter().flatten().collect()
}

/// What a database is, as restored from the store: a snapshot's image (or
/// none: the empty database), then each later group of commits.
#[derive(Debug, Default)]
pub struct Restored {
    pub image: Option<Vec<u8>>,
    /// The record the image is the database after (0: none).
    pub base: u64,
    /// The payloads of the `Data` records after it, in order.
    pub payloads: Vec<Vec<u8>>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    /// The store did not answer, or not as it should: try again later.
    Store(String),
    /// An object is damaged, missing or out of place. Names it.
    Broken(String),
    /// Another node kept taking the next number (`open`), or took the one
    /// this node's commit needed (`append`): this node is not the owner.
    Deposed,
    /// A commit's put did not answer before its deadline: it may or may not
    /// have stored. The database must be opened again to find out.
    Unknown(String),
}

/// How hard to try.
#[derive(Clone, Copy, Debug)]
pub struct Config {
    /// How long one commit's put is retried before its outcome is called
    /// unknown (5 s).
    pub put_deadline_ms: u64,
    /// How many numbers a seal may find taken before giving up (16).
    pub seal_tries: u32,
}

impl Default for Config {
    fn default() -> Self {
        Config { put_deadline_ms: 5_000, seal_tries: 16 }
    }
}

/// The writer's end of one database's log.
#[derive(Debug, Clone)]
pub struct Log {
    prefix: String,
    epoch: u64,
    /// The number the next record takes.
    next: u64,
    /// The SHA-256 of the last record (zeros before the first).
    head: [u8; 32],
    cfg: Config,
}

/// What the store holds as `key`, which a put just found taken: `None` if
/// exactly `want` (this node's own earlier try stored), else those bytes.
async fn other<E: Env>(env: &E, key: &str, want: &[u8]) -> Result<Option<Vec<u8>>, String> {
    match env.get(key).await? {
        Some((b, _)) if b == want => Ok(None),
        Some((b, _)) => Ok(Some(b)),
        None => Err(format!("{key}: a put found it there, a get did not")),
    }
}

impl Log {
    /// The epoch this log is sealed under.
    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    /// The number of the last record (0: none).
    pub fn last(&self) -> u64 {
        self.next - 1
    }

    /// Restore the database stored under `prefix` (`db/NAME/`) and seal its
    /// log under `epoch`.
    pub async fn open<E: Env>(env: &E, prefix: &str, epoch: u64, cfg: Config) -> Result<(Log, Restored), Error> {
        let (mut log, mut out) = Self::restore(env, prefix, cfg).await?;
        log.seal(env, epoch, &mut out).await?;
        Ok((log, out))
    }

    /// Restore the database stored under `prefix`, and seal nothing: a
    /// node warming up to take its lease (`crate::lease`, "One node warms
    /// up") reads it while the owner may still be writing. Before it
    /// serves, `catch_up` reads what was added since, and `seal` seals it.
    pub async fn restore<E: Env>(env: &E, prefix: &str, cfg: Config) -> Result<(Log, Restored), Error> {
        let mut out = Restored::default();
        let mut head = [0u8; 32];
        // The newest snapshot that checks out.
        let snaps = env.list(&format!("{prefix}snap/"), None).await.map_err(Error::Store)?;
        let mut skipped = Vec::new();
        for key in snaps.iter().rev() {
            let Some(seq) = key_seq(key) else { continue };
            let got = env.get(key).await.map_err(Error::Store)?;
            let snap = match got.ok_or_else(|| format!("{key}: listed, then gone")).and_then(|(b, _)| Snapshot::decode(&b, key)) {
                Ok(s) if s.seq == seq => s,
                Ok(s) => {
                    skipped.push(format!("{key}: holds record {}", s.seq));
                    continue;
                }
                Err(e) => {
                    skipped.push(e);
                    continue;
                }
            };
            out.base = snap.seq;
            head = snap.head;
            out.image = Some(snap.image);
            break;
        }
        // Every record after it, in order, each following the one before.
        let after = log_key(prefix, out.base);
        let keys = env.list(&format!("{prefix}log/"), Some(&after)).await.map_err(Error::Store)?;
        let mut next = out.base + 1;
        if out.image.is_none() && !skipped.is_empty() && keys.first().and_then(|k| key_seq(k)) != Some(1) {
            return Err(Error::Broken(format!("no snapshot checks out ({}) and the log does not start at 1", skipped.join("; "))));
        }
        // Which records follow on, first; then their bodies, `RESTORE_WINDOW`
        // at a time (a restore read them one by one: about 1000 store round
        // trips one after another, with a snapshot every 1000 records), each
        // checked against the one before, in order.
        let mut todo: Vec<(u64, &String)> = Vec::new();
        for key in &keys {
            match key_seq(key) {
                Some(s) if s == next => {}
                Some(s) if s < next => continue,
                Some(_) => return Err(Error::Broken(format!("{}: missing (the next is {key})", log_key(prefix, next)))),
                None => continue,
            }
            todo.push((next, key));
            next += 1;
        }
        for chunk in todo.chunks(RESTORE_WINDOW) {
            let got = join_all(chunk.iter().map(|&(_, key)| env.get(key)).collect()).await;
            for (&(seq, key), g) in chunk.iter().zip(got) {
                let b = g.map_err(Error::Store)?.ok_or_else(|| Error::Broken(format!("{key}: listed, then gone")))?.0;
                head = Self::take(&mut out, &b, key, seq, &head)?;
            }
        }
        Ok((Log { prefix: String::from(prefix), epoch: 0, next, head, cfg }, out))
    }

    /// The records stored after the last one this log has, each checked
    /// against the one before, their payloads added to `out`.
    pub async fn catch_up<E: Env>(&mut self, env: &E, out: &mut Restored) -> Result<(), Error> {
        let after = log_key(&self.prefix, self.next - 1);
        let keys = env.list(&format!("{}log/", self.prefix), Some(&after)).await.map_err(Error::Store)?;
        let mut todo: Vec<(u64, &String)> = Vec::new();
        for key in &keys {
            match key_seq(key) {
                Some(s) if s == self.next + todo.len() as u64 => todo.push((s, key)),
                Some(s) if s < self.next => continue,
                Some(_) => return Err(Error::Broken(format!("{}: missing (the next is {key})", log_key(&self.prefix, self.next + todo.len() as u64)))),
                None => continue,
            }
        }
        for chunk in todo.chunks(RESTORE_WINDOW) {
            let got = join_all(chunk.iter().map(|&(_, key)| env.get(key)).collect()).await;
            for (&(seq, key), g) in chunk.iter().zip(got) {
                let b = g.map_err(Error::Store)?.ok_or_else(|| Error::Broken(format!("{key}: listed, then gone")))?.0;
                self.head = Self::take(out, &b, key, seq, &self.head)?;
                self.next = seq + 1;
            }
        }
        Ok(())
    }

    /// The records after the last this log has, read by their numbers (a
    /// GET each, more at once while they keep coming, up to
    /// `RESTORE_WINDOW`), until one is not there yet: a standby following
    /// the owner (`crate::lease`, "A standby"). How many it read. Cheaper
    /// than `catch_up`'s listing when there is usually nothing new.
    pub async fn follow<E: Env>(&mut self, env: &E, out: &mut Restored) -> Result<usize, Error> {
        let (mut n, mut window) = (0, 1);
        loop {
            let keys: Vec<String> = (0..window as u64).map(|i| log_key(&self.prefix, self.next + i)).collect();
            let got = join_all(keys.iter().map(|k| env.get(k)).collect()).await;
            for (key, g) in keys.iter().zip(got) {
                match g.map_err(Error::Store)? {
                    Some((b, _)) => {
                        self.head = Self::take(out, &b, key, self.next, &self.head)?;
                        self.next += 1;
                        n += 1;
                    }
                    None => return Ok(n),
                }
            }
            window = (window * 2).min(RESTORE_WINDOW);
        }
    }

    /// Seal the log under `epoch` at the next number, after any records
    /// another node takes meanwhile (their payloads added to `out`).
    pub async fn seal<E: Env>(&mut self, env: &E, epoch: u64, out: &mut Restored) -> Result<(), Error> {
        let (prefix, cfg) = (self.prefix.clone(), self.cfg);
        let log = self;
        log.epoch = epoch;
        for _ in 0..cfg.seal_tries {
            let rec = Record { kind: Kind::Start, epoch, seq: log.next, prev: log.head, payload: Vec::new() };
            let b = rec.encode();
            let key = log_key(&prefix, log.next);
            match Self::put_once(env, &key, &b, cfg.put_deadline_ms).await {
                Ok(()) => {
                    log.head = sha256(&[&b]);
                    log.next += 1;
                    return Ok(());
                }
                Err(Taken(other)) => {
                    log.head = Self::take(out, &other, &key, log.next, &log.head)?;
                    log.next += 1;
                }
                Err(NotKnown(e)) => return Err(Error::Store(e)),
            }
        }
        Err(Error::Deposed)
    }

    /// Seal the log again under a new `epoch`, keeping what this node holds
    /// in memory: `Ok(true)` if no one wrote to it since this node's last
    /// record (what it holds is the whole history), `Ok(false)` if someone
    /// did (open it again).
    pub async fn reseal<E: Env>(&mut self, env: &E, epoch: u64) -> Result<bool, Error> {
        let rec = Record { kind: Kind::Start, epoch, seq: self.next, prev: self.head, payload: Vec::new() };
        let b = rec.encode();
        match Self::put_once(env, &log_key(&self.prefix, self.next), &b, self.cfg.put_deadline_ms).await {
            Ok(()) => {
                self.head = sha256(&[&b]);
                self.next += 1;
                self.epoch = epoch;
                Ok(true)
            }
            Err(Taken(_)) => Ok(false),
            Err(NotKnown(e)) => Err(Error::Store(e)),
        }
    }

    /// Store one group of commits. `Ok` only once it is stored.
    pub async fn append<E: Env>(&mut self, env: &E, payload: Vec<u8>) -> Result<(), Error> {
        let rec = Record { kind: Kind::Data, epoch: self.epoch, seq: self.next, prev: self.head, payload };
        let b = rec.encode();
        match Self::put_once(env, &log_key(&self.prefix, self.next), &b, self.cfg.put_deadline_ms).await {
            Ok(()) => {
                self.head = sha256(&[&b]);
                self.next += 1;
                Ok(())
            }
            Err(Taken(_)) => Err(Error::Deposed),
            Err(NotKnown(e)) => Err(Error::Unknown(e)),
        }
    }

    /// The SHA-256 of the last record (zeros before the first).
    pub fn head(&self) -> [u8; 32] {
        self.head
    }

    /// Store `image`, the database after the last record, as a snapshot. A
    /// snapshot already there for that record is as good.
    pub async fn snapshot<E: Env>(&self, env: &E, image: Vec<u8>) -> Result<(), Error> {
        self.snapshot_of(env, self.last(), self.head, image).await
    }

    /// Store `image` as the snapshot after record `seq`, whose SHA-256 is
    /// `head` (as `last` and `head` were when the image was taken).
    pub async fn snapshot_of<E: Env>(&self, env: &E, seq: u64, head: [u8; 32], image: Vec<u8>) -> Result<(), Error> {
        let s = Snapshot { epoch: self.epoch, seq, head, image };
        match env.put(&snap_key(&self.prefix, s.seq), &s.encode(), Cond::Absent).await {
            Ok(_) | Err(PutErr::Conflict) => Ok(()),
            Err(PutErr::Other(e)) => Err(Error::Store(e)),
        }
    }

    /// Check record `b` (named `key`) is number `seq` and follows `prev`;
    /// add its payload to `out`. Its SHA-256, the next record's `prev`.
    fn take(out: &mut Restored, b: &[u8], key: &str, seq: u64, prev: &[u8; 32]) -> Result<[u8; 32], Error> {
        let r = Record::decode(b, key).map_err(Error::Broken)?;
        if r.seq != seq {
            return Err(Error::Broken(format!("{key}: holds record {}", r.seq)));
        }
        if &r.prev != prev {
            return Err(Error::Broken(format!("{key}: does not follow the record before it")));
        }
        if r.kind == Kind::Data {
            out.payloads.push(r.payload);
        }
        Ok(sha256(&[b]))
    }

    /// Put `b` as `key` only if there is none, retrying what fails for
    /// `deadline_ms`.
    async fn put_once<E: Env>(env: &E, key: &str, b: &[u8], deadline_ms: u64) -> Result<(), PutOnce> {
        let start = env.now_ms();
        let mut wait = 20;
        loop {
            let e = match env.put(key, b, Cond::Absent).await {
                Ok(_) => return Ok(()),
                // Exactly these bytes: this node's own earlier try stored
                // (or another wrote the very same record, which is as good).
                Err(PutErr::Conflict) => match other(env, key, b).await {
                    Ok(None) => return Ok(()),
                    Ok(Some(other)) => return Err(Taken(other)),
                    Err(e) => e,
                },
                Err(PutErr::Other(e)) => e,
            };
            if env.now_ms().saturating_sub(start) >= deadline_ms {
                return Err(NotKnown(e));
            }
            env.sleep_ms(wait).await;
            wait = (wait * 2).min(1_000);
        }
    }
}

enum PutOnce {
    /// The name holds another record (these bytes).
    Taken(Vec<u8>),
    NotKnown(String),
}
use PutOnce::{NotKnown, Taken};
