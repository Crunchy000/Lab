//! One database as its owner serves it: restored from the
//! store on the first request under an epoch, then groups of batches, each
//! group's changes stored as one log record before any of its answers go
//! out (group commit).
//!
//! The task keeps one `Shelf` per database and one group in flight for it.
//! Batches that arrive while a group's record is being stored wait, and
//! form the next group. So concurrent requests share one put, and no answer
//! ever shows a change that might yet be refused.
//!
//! * A group that changed nothing (reads, or batches that all failed) is
//!   answered at once, if the node still holds the lease: no other owner
//!   could have committed anything it does not hold.
//! * A group whose record stored is answered as run: storing it proves no
//!   other node wrote to this log since this node's seal.
//! * A group whose record's number was taken (a newer owner's seal) is
//!   refused, every batch `retry` (none applied), and the database dropped.
//! * A group whose put stayed unanswered is `unknown` for the batches that
//!   changed something, and the database dropped: opening it again from
//!   the store finds out what stored.

use alloc::string::{String, ToString};
use alloc::vec::Vec;

use dbshard::log::{self, Error, Log};
use dbshard::Env;

use crate::pages;
use crate::sql::{Db, Limits, Stmt};
use crate::wire::Answer;

#[derive(Clone, Copy, Debug)]
pub struct Config {
    pub log: log::Config,
    pub limits: Limits,
    /// A snapshot after this many records (1000).
    pub snap_every: u64,
}

impl Default for Config {
    fn default() -> Self {
        Config { log: log::Config::default(), limits: Limits::default(), snap_every: 1000 }
    }
}

struct Open {
    db: Db,
    log: Log,
    /// The record the last snapshot is of.
    snapped: u64,
}

pub struct Shelf {
    /// `db/NAME/`.
    prefix: String,
    cfg: Config,
    open: Option<Open>,
    /// What happened worth a line in the task's log (a restore), for the
    /// task to take (`note`).
    note: Option<String>,
}

impl Shelf {
    pub fn new(name: &str, cfg: Config) -> Shelf {
        Shelf { prefix: alloc::format!("db/{name}/"), cfg, open: None, note: None }
    }

    /// The line to log about the last group, if any (a restore).
    pub fn note(&mut self) -> Option<String> {
        self.note.take()
    }

    /// The number of the last record in its log, if it is in memory.
    pub fn last(&self) -> Option<u64> {
        self.open.as_ref().map(|o| o.log.last())
    }

    /// Whether the database is in memory now.
    pub fn is_open(&self) -> bool {
        self.open.is_some()
    }

    /// Drop the database from memory (its lease was lost).
    pub fn drop_db(&mut self) {
        self.open = None;
    }

    /// The database, current under `epoch`: kept if this node held it and
    /// no one wrote since, else restored from the store; its log sealed.
    async fn ensure<E: Env>(&mut self, env: &E, epoch: u64) -> Result<(), String> {
        if let Some(o) = &mut self.open {
            if o.log.epoch() == epoch {
                return Ok(());
            }
            match o.log.reseal(env, epoch).await {
                Ok(true) => return Ok(()),
                Ok(false) => self.open = None,
                Err(e) => {
                    self.open = None;
                    return Err(err(&e));
                }
            }
        }
        let t0 = env.now_ms();
        let (log, r) = Log::open(env, &self.prefix, epoch, self.cfg.log).await.map_err(|e| err(&e))?;
        let snap = r.image.is_some();
        let mut bytes = r.image.unwrap_or_default();
        for p in &r.payloads {
            pages::apply(&mut bytes, p)?;
        }
        self.note = Some(alloc::format!(
            "restored under epoch {epoch}: {}, {} records after it, {} bytes, in {} ms",
            if snap { alloc::format!("the snapshot at record {}", r.base) } else { "no snapshot".to_string() },
            r.payloads.len(),
            bytes.len(),
            env.now_ms().saturating_sub(t0)
        ));
        let db = Db::open(bytes, self.cfg.limits)?;
        // Opening wrote nothing; start the record of changes clean anyway.
        let _ = pages::take(db.file());
        self.open = Some(Open { db, log, snapped: r.base });
        Ok(())
    }

    /// Run one group under `epoch`. `still_owner` is asked before a group
    /// that changed nothing is answered.
    pub async fn group<E: Env>(&mut self, env: &E, epoch: u64, batches: &[Vec<Stmt>], still_owner: impl Fn() -> bool) -> Vec<Answer> {
        if let Err(e) = self.ensure(env, epoch).await {
            return batches.iter().map(|_| Answer::Retry(alloc::format!("the database is not available here now: {e}"))).collect();
        }
        let o = self.open.as_mut().unwrap();
        let mut answers: Vec<Answer> = batches
            .iter()
            .map(|b| match o.db.batch(b) {
                Ok(outs) => Answer::Results(outs),
                Err(e) => Answer::Sql(e),
            })
            .collect();
        let Some(payload) = pages::take(o.db.file()) else {
            if !still_owner() {
                self.open = None;
                return batches.iter().map(|_| Answer::Retry("this node no longer serves the database".into())).collect();
            }
            return answers;
        };
        match o.log.append(env, payload).await {
            Ok(()) => answers,
            Err(e) => {
                self.open = None;
                let unknown = matches!(e, Error::Unknown(_));
                for a in answers.iter_mut() {
                    *a = match a {
                        Answer::Results(_) if unknown => Answer::Unknown(alloc::format!("the store did not confirm the commit: {}", err(&e))),
                        _ => Answer::Retry("another node took the database over; nothing of this was applied".into()),
                    };
                }
                answers
            }
        }
    }

    /// Store a snapshot if enough records have been written since the last.
    pub async fn snapshot_if_due<E: Env>(&mut self, env: &E) -> Result<bool, String> {
        let Some(o) = self.open.as_mut() else { return Ok(false) };
        if o.log.last() < o.snapped + self.cfg.snap_every {
            return Ok(false);
        }
        o.log.snapshot(env, o.db.image()).await.map_err(|e| err(&e))?;
        o.snapped = o.log.last();
        Ok(true)
    }
}

fn err(e: &Error) -> String {
    match e {
        Error::Store(s) | Error::Broken(s) | Error::Unknown(s) => s.clone(),
        Error::Deposed => "deposed".to_string(),
    }
}
