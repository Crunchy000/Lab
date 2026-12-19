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
//!
//! A database bigger than RAM (`SQLSHARD.md`, "Databases bigger than
//! RAM"): restored from its page table's root and leaves and the records
//! after it, no chunk read. A batch that faults (a page whose chunk is not
//! in memory) is run again once its chunks are fetched, at most
//! `MAX_FAULTS` times; the chunks after a faulting one are fetched with
//! it when reads walk forward. A **checkpoint** folds the pages changed
//! since the table into a new one once `snap_every` records or
//! `CHECKPOINT_BYTES` of them have gathered; the database's groups wait
//! while it runs.

use alloc::string::{String, ToString};
use alloc::vec::Vec;

use dbshard::log::{self, Error, Log};
use alloc::sync::Arc;
use dbshard::table::{self, Image, Lower, Root, Table};
use dbshard::Env;

use crate::pages;
use crate::sql::{Db, Limits, Stmt};
use crate::vfs;
use crate::wire::Answer;

/// Runs of one batch that faulted, at most, before it is answered `retry`.
pub const MAX_FAULTS: u32 = 64;
/// Changed pages that start a checkpoint (16 MiB).
pub const CHECKPOINT_BYTES: usize = 16 << 20;
/// Chunks fetched at once.
const FETCH_WINDOW: usize = 16;
/// The most chunks fetched ahead of a read that walks forward (16 MiB).
const MAX_AHEAD: u64 = 64;

#[derive(Clone)]
pub struct Config {
    pub log: log::Config,
    pub limits: Limits,
    /// A snapshot after this many records (1000).
    pub snap_every: u64,
    /// The node's disk cache of chunks, under each database's in memory.
    pub lower: Option<Arc<dyn Lower>>,
}

impl Default for Config {
    fn default() -> Self {
        Config { log: log::Config::default(), limits: Limits::default(), snap_every: 1000, lower: None }
    }
}

struct Open {
    db: Db,
    log: Log,
    /// The record the last snapshot is of.
    snapped: u64,
    /// Chunks to fetch ahead of the next fault that follows the last one.
    ahead: u64,
    /// The last chunk a fault fetched.
    last_fault: Option<u64>,
}

/// A database restored ahead of its lease (`dbshard::lease`, "One node
/// warms up"): its log unsealed, so `ensure` reads what came since, then
/// seals.
struct Warm {
    log: Log,
    img: Image,
    base: u64,
    /// When it was restored, and how long that took.
    at: u64,
    ms: u64,
}

pub struct Shelf {
    /// `db/NAME/`.
    prefix: String,
    cfg: Config,
    open: Option<Open>,
    warm: Option<Warm>,
    /// What happened worth a line in the task's log (a restore), for the
    /// task to take (`note`).
    note: Option<String>,
}

impl Shelf {
    pub fn new(name: &str, cfg: Config) -> Shelf {
        Shelf { prefix: alloc::format!("db/{name}/"), cfg, open: None, warm: None, note: None }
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

    /// Whether it is restored ahead of its lease.
    pub fn is_warm(&self) -> bool {
        self.warm.is_some()
    }

    /// Let go of a restore ahead of a lease (the owner answers after all).
    pub fn drop_warm(&mut self) {
        self.warm = None;
    }

    /// The last record a restore ahead of the lease holds, if there is one.
    pub fn warm_last(&self) -> Option<u64> {
        self.warm.as_ref().map(|w| w.log.last())
    }

    /// A standby's step (`dbshard::lease`, "A standby"): restore the
    /// database ahead of its lease if it is not yet, else read the records
    /// the owner stored since (by number: one read when there are none) and
    /// apply them. Restored again from the newest table once its changes
    /// since the table pass twice a checkpoint's. A line for the log when it
    /// restored.
    pub async fn follow<E: Env>(&mut self, env: &E) -> Result<Option<String>, String> {
        if self.open.is_some() {
            return Ok(None);
        }
        if self.warm.as_ref().is_some_and(|w| w.img.overlay_bytes() > 2 * CHECKPOINT_BYTES) {
            self.warm = None;
        }
        let Some(w) = self.warm.as_mut() else { return self.warm(env).await };
        let mut out = log::Restored::default();
        match w.log.follow(env, &mut out).await {
            // The store did not answer: the same again at the next step.
            Err(Error::Store(e)) => return Err(e),
            Err(e) => {
                // Restored again at the next step.
                self.warm = None;
                return Err(err(&e));
            }
            Ok(_) => {}
        }
        for p in &out.payloads {
            if let Err(e) = pages::apply_image(&mut w.img, p) {
                self.warm = None;
                return Err(e);
            }
        }
        Ok(None)
    }

    /// Restore the database ahead of taking its lease, sealing nothing:
    /// the table's root and leaves, the records after it, page 1's chunk.
    /// Nothing if it is in memory already. Its line for the log, if it ran.
    pub async fn warm<E: Env>(&mut self, env: &E) -> Result<Option<String>, String> {
        if self.open.is_some() || self.warm.is_some() {
            return Ok(None);
        }
        let t0 = env.now_ms();
        let (log, r) = Log::restore(env, &self.prefix, self.cfg.log).await.map_err(|e| err(&e))?;
        let (img, what, changed) = self.image_of(env, &r).await?;
        let ms = env.now_ms().saturating_sub(t0);
        let line = alloc::format!("warmed up ahead of its lease: {what}, {} records after it ({changed} bytes), {} bytes, in {ms} ms", r.payloads.len(), img.size());
        self.warm = Some(Warm { log, img, base: r.base, at: env.now_ms(), ms });
        Ok(Some(line))
    }

    /// The image `r` restores, with the node's disk cache under it and page
    /// 1's chunk in it; what it was restored from, and the records' bytes.
    async fn image_of<E: Env>(&self, env: &E, r: &log::Restored) -> Result<(Image, String, usize), String> {
        let lim = self.cfg.limits;
        let (mut img, what) = match &r.image {
            None => (Image::new(Table::empty(), lim.cache_bytes, lim.max_bytes), "no snapshot".to_string()),
            Some(b) if table::is_root(b) => {
                let root = Root::decode(b)?;
                let t = Table::load(env, &self.prefix, &root).await.map_err(|e| err(&e))?;
                let n = root.leaves.iter().filter(|h| **h != table::NONE).count();
                (Image::new(t, lim.cache_bytes, lim.max_bytes), alloc::format!("the table at record {} ({} leaves)", r.base, n))
            }
            Some(b) => (pages::image_of(b, lim.cache_bytes, lim.max_bytes)?, alloc::format!("the snapshot at record {}", r.base)),
        };
        if let Some(l) = &self.cfg.lower {
            img.set_lower(l.clone());
        }
        let mut changed = 0;
        for p in &r.payloads {
            pages::apply_image(&mut img, p)?;
            changed += p.len();
        }
        // Page 1 (SQLite's header), which every batch reads first.
        let h = img.chunk_of_page(0);
        if h != table::NONE && img.chunk_bytes(&h).is_none() {
            let b = table::fetch(env, &self.prefix, &h).await.map_err(|e| err(&e))?;
            img.fill(&h, b)?;
        }
        Ok((img, what, changed))
    }

    /// The warmed-up database under `epoch`: what came since it was
    /// restored, then the seal. `None` if there was none to use, or using
    /// it failed (restored from the store instead).
    async fn from_warm<E: Env>(&mut self, env: &E, epoch: u64) -> Option<Open> {
        let Warm { mut log, mut img, base, at, ms } = self.warm.take()?;
        let t0 = env.now_ms();
        let mut out = log::Restored::default();
        let done = async {
            log.catch_up(env, &mut out).await.map_err(|e| err(&e))?;
            log.seal(env, epoch, &mut out).await.map_err(|e| err(&e))?;
            let mut changed = 0;
            for p in &out.payloads {
                pages::apply_image(&mut img, p)?;
                changed += p.len();
            }
            Ok::<usize, String>(changed)
        }
        .await;
        let changed = match done {
            Ok(c) => c,
            Err(e) => {
                self.note = Some(alloc::format!("its warm-up could not be used ({e}): restored from the store"));
                return None;
            }
        };
        let size = img.size();
        let db = Db::open_image(img, self.cfg.limits).ok()?;
        let _ = pages::take(db.file());
        self.note = Some(alloc::format!(
            "restored under epoch {epoch}: warmed up {} ms before (in {ms} ms), {} records since ({changed} bytes), {size} bytes, in {} ms",
            t0.saturating_sub(at),
            out.payloads.len(),
            env.now_ms().saturating_sub(t0)
        ));
        Some(Open { db, log, snapped: base, ahead: 0, last_fault: None })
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
        if let Some(o) = self.from_warm(env, epoch).await {
            self.open = Some(o);
            return Ok(());
        }
        let t0 = env.now_ms();
        let (log, r) = Log::open(env, &self.prefix, epoch, self.cfg.log).await.map_err(|e| err(&e))?;
        let lim = self.cfg.limits;
        let (img, what, changed) = self.image_of(env, &r).await?;
        self.note = Some(alloc::format!(
            "restored under epoch {epoch}: {what}, {} records after it ({changed} bytes), {} bytes, in {} ms",
            r.payloads.len(),
            img.size(),
            env.now_ms().saturating_sub(t0)
        ));
        let db = Db::open_image(img, lim)?;
        // Opening wrote nothing; start the record of changes clean anyway.
        let _ = pages::take(db.file());
        self.open = Some(Open { db, log, snapped: r.base, ahead: 0, last_fault: None });
        Ok(())
    }

    /// Run one group under `epoch`. `still_owner` is asked before a group
    /// that changed nothing is answered.
    pub async fn group<E: Env>(&mut self, env: &E, epoch: u64, batches: &[Vec<Stmt>], still_owner: impl Fn() -> bool) -> Vec<Answer> {
        if let Err(e) = self.ensure(env, epoch).await {
            return batches.iter().map(|_| Answer::Retry(alloc::format!("the database is not available here now: {e}"))).collect();
        }
        let prefix = self.prefix.clone();
        let o = self.open.as_mut().unwrap();
        let mut answers: Vec<Answer> = Vec::with_capacity(batches.len());
        for b in batches {
            o.db.file().with(|d| d.img.hold(true));
            let mut runs = 0;
            let a = loop {
                let _ = vfs::faulted();
                let r = o.db.batch(b);
                // A batch that failed on a fault changed nothing: fetch
                // what it needed, and run it again.
                if r.is_err() && vfs::faulted() {
                    runs += 1;
                    if runs > MAX_FAULTS {
                        break Answer::Retry(alloc::format!("the batch needed more of the database than came in {MAX_FAULTS} fetches"));
                    }
                    if let Err(e) = fetch_faults(env, &prefix, o).await {
                        break Answer::Retry(alloc::format!("the database's pages did not come: {e}"));
                    }
                    continue;
                }
                break match r {
                    Ok(outs) => Answer::Results(outs),
                    Err(e) => Answer::Sql(e),
                };
            };
            o.db.file().with(|d| d.img.hold(false));
            answers.push(a);
        }
        let mut taken = pages::take(o.db.file());
        for _ in 0..4 {
            if taken.is_ok() {
                break;
            }
            let _ = fetch_faults(env, &prefix, o).await;
            taken = pages::take(o.db.file());
        }
        let Ok(taken) = taken else {
            // Never: a piece written is in memory. Nothing was answered.
            self.open = None;
            return batches.iter().map(|_| Answer::Retry("the group's pages were not in memory".into())).collect();
        };
        let Some(payload) = taken else {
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

    /// Bytes of pages changed since the table, and of chunks cached.
    pub fn memory(&self) -> Option<(usize, usize)> {
        self.open.as_ref().map(|o| o.db.file().with(|d| (d.img.overlay_bytes(), d.img.cached_bytes())))
    }

    /// A checkpoint, if `snap_every` records or `CHECKPOINT_BYTES` of
    /// changed pages have gathered since the last: the new table's chunks
    /// and leaves, then its root as the snapshot. The record it is of.
    pub async fn snapshot_if_due<E: Env>(&mut self, env: &E) -> Result<Option<u64>, String> {
        let Some(o) = self.open.as_mut() else { return Ok(None) };
        let (seq, head) = (o.log.last(), o.log.head());
        let changed = o.db.file().with(|d| d.img.overlay_bytes());
        if seq == o.snapped || (seq < o.snapped + self.cfg.snap_every && changed < CHECKPOINT_BYTES) {
            return Ok(None);
        }
        let file = o.db.file().clone();
        let plan = file.with(|d| d.img.plan());
        let built = match plan.build(env, &self.prefix, |h| file.with(|d| d.img.chunk_bytes(h))).await {
            Ok(b) => b,
            Err(e) => {
                file.with(|d| d.img.abandon());
                return Err(err(&e));
            }
        };
        if let Err(e) = o.log.snapshot_of(env, seq, head, built.table.root().encode()).await {
            file.with(|d| d.img.abandon());
            return Err(err(&e));
        }
        file.with(|d| d.img.adopt(&plan, built));
        o.snapped = seq;
        Ok(Some(seq))
    }
}

/// Fetch the chunks the last run faulted on, and, when a fault follows the
/// last one's chunk, the chunks after it (twice as many each time, up to
/// `MAX_AHEAD`).
async fn fetch_faults<E: Env>(env: &E, prefix: &str, o: &mut Open) -> Result<(), String> {
    let file = o.db.file().clone();
    let mut want = file.with(|d| d.img.faults());
    if want.is_empty() {
        return Err("a fault named no chunk".into());
    }
    let first = want.iter().map(|(c, _)| *c).min().unwrap_or(0);
    let last = want.iter().map(|(c, _)| *c).max().unwrap_or(0);
    o.ahead = match o.last_fault {
        Some(l) if first > l && first <= l + o.ahead.max(1) + 1 => (o.ahead.max(1) * 2).min(MAX_AHEAD),
        _ => 0,
    };
    file.with(|d| {
        for c in last + 1..=last + o.ahead {
            let h = d.img.table().chunk(c);
            if h != table::NONE && !d.img.has(&h) && !want.iter().any(|(_, w)| *w == h) {
                want.push((c, h));
            }
        }
    });
    o.last_fault = Some(want.iter().map(|(c, _)| *c).max().unwrap_or(last));
    for w in want.chunks(FETCH_WINDOW) {
        let got = dbshard::log::join_all(w.iter().map(|(_, h)| table::fetch(env, prefix, h)).collect()).await;
        for ((_, h), b) in w.iter().zip(got) {
            let b = b.map_err(|e| err(&e))?;
            file.with(|d| d.img.fill(h, b))?;
        }
    }
    Ok(())
}

fn err(e: &Error) -> String {
    match e {
        Error::Store(s) | Error::Broken(s) | Error::Unknown(s) => s.clone(),
        Error::Deposed => "deposed".to_string(),
    }
}
