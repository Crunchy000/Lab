//! Who owns a database: one small object beside its log,
//! `db/NAME/lease`, as text a person can read (`aws s3 cp
//! s3://BUCKET/db/NAME/lease -`):
//!
//! ```text
//! owner=NODE epoch=E renewal=R lease_ms=D [addr=A.B.C.D:PORT] [zone=ZONE]
//! ```
//!
//! `zone` is the owner's availability zone, if it was given one: a node in
//! another zone may stand by for the database (`Lease::standby`, below).
//!
//! A node takes a database's lease on the first request for it and gives
//! it up once the database has been idle a while (`release`), so the
//! leases being renewed are the databases in use, each on the node its
//! requests reached first (`SQLSHARD.md`, "A lease per database").
//!
//! `addr` is where the owner's db task takes other nodes' batches for the
//! database (`SQLSHARD.md`, "Batches from any node"): a node that does not
//! serve it sends a run's batch there, so a function's run can be on any
//! node. It decides nothing about who owns the database.
//!
//! * **The owner** writes it again every third of the lease (`renewal`
//!   one higher), each time only if it is still the version the owner
//!   wrote last (`If-Match`). It counts itself the owner until the lease,
//!   less an eighth, has passed since it *sent* the last renewal that
//!   stored: so for at most that long after its last word, whatever the
//!   network does. A renewal that finds another version there was
//!   deposed: it stops at once.
//! * **Another node** takes the database only when one wants it (a request
//!   for it arrived) and only once it has seen the same version stay there
//!   for a whole lease (`lease_ms` as the owner wrote it) by its own clock:
//!   the owner, whose last renewal stored before that version was first
//!   read, has stopped counting itself the owner by then, if the clocks'
//!   rates differ by less than an eighth. It writes itself in with the
//!   epoch one higher, again only if that version is still there. With no
//!   lease object at all, the first node that wants it writes one,
//!   epoch 1, only if there is still none (`If-None-Match: *`).
//! * **Sooner, when the owner is provably gone.** The wait is skipped when
//!   this node knows the process that wrote the lease no longer runs: the
//!   lease names this node's own address (`addr`) but another node, so it
//!   was an earlier run on this machine (`owner=` has a random suffix per
//!   run, and one db task listens at an address); or another node's db
//!   task, not the owner, answered at the owner's address (`owner_gone`,
//!   from the db task). A silent owner is not gone: it may be cut off and
//!   still serving, so it gets the whole lease. Either way the log's seal,
//!   not this, keeps a deposed owner from committing.
//! * **One node warms up** (`db/NAME/next`, `node=NODE epoch=E`). A node
//!   that must wait for a lease to run out, once it has seen the owner
//!   miss a renewal (the same version for a third of a lease and an
//!   eighth), writes this claim, only
//!   if there is none for epoch E or later (`If-None-Match`, or `If-Match`
//!   on a stale one): the one that wins restores the database into its
//!   memory while it waits (`warming`), and the others give it one more
//!   lease after the lease runs out before they may take it themselves.
//!   The claim is never renewed: one put per takeover. A claim for an
//!   older epoch is stale and replaced.
//! * **A standby** (`db/NAME/standby`, the same body and rules: a lease of
//!   its own, `Lease::standby`). Its holder, a node in another zone than
//!   the owner's, follows the database's log and holds the warm-up claim
//!   for each owner's epoch (`claim_now`), so when the owner stops it takes
//!   the database first, warm, even if the owner's whole zone is gone. A
//!   standby lease makes no warm-up claims of its own.
//! * **A put whose outcome is not known** (a timeout, a dropped
//!   connection) is tried again with the same body. If the body there is
//!   then exactly the one this node tried, it stored, and the node counts
//!   the lease from when it first sent it.
//!
//! The lease never decides whether a commit is accepted: the log's seal
//! does (`crate::log`). It decides which node serves, and makes sure a
//! node that lost the database stops answering reads before another
//! begins.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use crate::{Cond, Env, PutErr};

#[derive(Clone, Copy, Debug)]
pub struct Config {
    /// How long a lease lasts without a renewal (5 s by default).
    pub lease_ms: u64,
}

impl Default for Config {
    fn default() -> Self {
        Config { lease_ms: 5_000 }
    }
}

impl Config {
    /// How often the owner renews, and a watcher reads the lease again.
    pub fn renew_ms(&self) -> u64 {
        (self.lease_ms / 3).max(1)
    }
    /// What the owner leaves off its own count, for clocks whose rates differ.
    pub fn margin_ms(&self) -> u64 {
        self.lease_ms / 8
    }
}

/// The lease object's contents.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Body {
    pub owner: String,
    pub epoch: u64,
    pub renewal: u64,
    pub lease_ms: u64,
    /// Where the owner takes other nodes' batches, if it does.
    pub addr: Option<String>,
    /// The owner's availability zone, if it was given one.
    pub zone: Option<String>,
}

impl Body {
    pub fn encode(&self) -> Vec<u8> {
        let addr = self.addr.as_ref().map_or(String::new(), |a| format!(" addr={a}"));
        let zone = self.zone.as_ref().map_or(String::new(), |z| format!(" zone={z}"));
        format!("owner={} epoch={} renewal={} lease_ms={}{addr}{zone}\n", self.owner, self.epoch, self.renewal, self.lease_ms).into_bytes()
    }

    pub fn parse(b: &[u8]) -> Option<Body> {
        let s = core::str::from_utf8(b).ok()?.trim_end_matches('\n');
        let (mut owner, mut epoch, mut renewal, mut lease_ms, mut addr, mut zone) = (None, None, None, None, None, None);
        for w in s.split(' ') {
            match w.split_once('=')? {
                ("owner", v) if !v.is_empty() => owner = Some(v.to_string()),
                ("epoch", v) => epoch = v.parse().ok(),
                ("renewal", v) => renewal = v.parse().ok(),
                ("lease_ms", v) => lease_ms = v.parse().ok(),
                ("addr", v) if addr.is_none() && is_addr(v) => addr = Some(v.to_string()),
                ("zone", v) if zone.is_none() && is_zone(v) => zone = Some(v.to_string()),
                _ => return None,
            }
        }
        Some(Body { owner: owner?, epoch: epoch?, renewal: renewal?, lease_ms: lease_ms?, addr, zone })
    }
}

/// A zone's name: 1 to 32 letters, digits and `-` (`use1-az4`, `eu-west-2a`).
pub fn is_zone(v: &str) -> bool {
    !v.is_empty() && v.len() <= 32 && v.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
}

/// `A.B.C.D:PORT`, four numbers to 255 and a port from 1, nothing else.
pub fn is_addr(v: &str) -> bool {
    parse_addr(v).is_some()
}

/// `A.B.C.D:PORT` as its address and port.
pub fn parse_addr(v: &str) -> Option<([u8; 4], u16)> {
    let (ip, port) = v.split_once(':')?;
    let mut o = [0u8; 4];
    let mut it = ip.split('.');
    for b in o.iter_mut() {
        let w = it.next()?;
        if w.is_empty() || w.len() > 3 || !w.bytes().all(|c| c.is_ascii_digit()) {
            return None;
        }
        *b = w.parse().ok()?;
    }
    if it.next().is_some() || port.is_empty() || !port.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let port: u16 = port.parse().ok().filter(|&p| p > 0)?;
    Some((o, port))
}

/// Another node that holds a database, as this node last saw its lease
/// (`Lease::elsewhere`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Owner {
    pub node: String,
    pub epoch: u64,
    /// Where it takes other nodes' batches, if its lease says.
    pub addr: Option<String>,
    /// Its zone, if its lease says.
    pub zone: Option<String>,
}

/// The lease object as this node last read it.
#[derive(Clone, Debug)]
pub struct Seen {
    pub etag: String,
    /// When this node first read this version (its own clock).
    pub since: u64,
    /// When it last read it (the same version still there).
    pub read: u64,
    /// `None` if it does not parse (then it counts as lasting a default lease).
    pub body: Option<Body>,
    /// This version's owner is known not to run any more (`owner_gone`).
    pub gone: bool,
}

/// The warm-up claim, `db/NAME/next`: the node that restores the database
/// while a takeover waits, for the lease of epoch `epoch`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Claim {
    pub node: String,
    pub epoch: u64,
}

impl Claim {
    pub fn encode(&self) -> Vec<u8> {
        format!("node={} epoch={}\n", self.node, self.epoch).into_bytes()
    }

    pub fn parse(b: &[u8]) -> Option<Claim> {
        let s = core::str::from_utf8(b).ok()?.trim_end_matches('\n');
        let (n, e) = s.split_once(' ')?;
        let node = n.strip_prefix("node=").filter(|v| !v.is_empty())?.to_string();
        let epoch = e.strip_prefix("epoch=")?.parse().ok()?;
        Some(Claim { node, epoch })
    }
}

#[derive(Clone, Debug)]
enum State {
    /// Not read yet, or the last read failed.
    Unknown,
    /// There is no lease object.
    Absent,
    /// Someone else's (or no longer this node's).
    Other(Seen),
    /// This node's.
    Owned { epoch: u64, renewal: u64, etag: String, valid_until: u64 },
}

/// A put this node sent whose outcome it does not know yet: its body, and
/// when it was first sent.
#[derive(Clone, Debug)]
struct Pending {
    body: Vec<u8>,
    sent: u64,
}

pub struct Lease {
    /// The database's name.
    pub db: String,
    key: String,
    me: String,
    /// Written into each of this node's lease bodies (`Body::addr`, `zone`).
    addr: Option<String>,
    zone: Option<String>,
    /// A standby's lease (`Lease::standby`): no warm-up claims.
    standby: bool,
    /// Take it only from a live owner that stopped (`live_only`).
    live_only: bool,
    cfg: Config,
    state: State,
    pending: Option<Pending>,
    /// When `step` has something to do next.
    next: u64,
    /// The warm-up claim as this node last found it, if it looked.
    claim: Option<Claim>,
}

impl Lease {
    /// The lease on database `db`, as node `me` (a name no other node, and no
    /// earlier run of this one, uses).
    pub fn new(db: &str, me: &str, cfg: Config) -> Lease {
        Lease { db: db.to_string(), key: Self::key_of(db), me: me.to_string(), addr: None, zone: None, standby: false, live_only: false, cfg, state: State::Unknown, pending: None, next: 0, claim: None }
    }

    /// The standby's lease on database `db` (`db/NAME/standby`), as node `me`.
    pub fn standby(db: &str, me: &str, cfg: Config) -> Lease {
        Lease { key: format!("db/{db}/standby"), standby: true, ..Self::new(db, me, cfg) }
    }

    /// The same, saying in each body it writes that this node is in `zone`.
    pub fn with_zone(mut self, zone: Option<String>) -> Lease {
        self.zone = zone;
        self
    }

    /// Wanted by a standby only: take it from an owner that stopped renewing
    /// it, never one that gave it up (the database idle: the standby goes
    /// too) or none at all.
    pub fn live_only(&mut self, on: bool) {
        self.live_only = on;
    }

    /// The lease as last read, if someone else's: its body.
    pub fn seen(&self) -> Option<&Body> {
        match &self.state {
            State::Other(Seen { body: Some(b), .. }) => Some(b),
            _ => None,
        }
    }

    /// A standby's claim: the warm-up claim for the lease as last read (the
    /// owner's epoch), made now rather than once the owner misses a
    /// renewal, so that this node goes first whenever the owner stops.
    pub async fn claim_now<E: Env>(&mut self, env: &E) {
        if let Some(epoch) = self.seen().map(|b| b.epoch) {
            self.claim(env, epoch).await;
        }
    }

    /// The same, saying in each lease body it writes that this node takes
    /// other nodes' batches at `addr` (`A.B.C.D:PORT`).
    pub fn with_addr(mut self, addr: Option<String>) -> Lease {
        self.addr = addr;
        self
    }

    pub fn key_of(db: &str) -> String {
        format!("db/{db}/lease")
    }

    /// The warm-up claim's key.
    pub fn claim_key_of(db: &str) -> String {
        format!("db/{db}/next")
    }

    /// The db task at the address in the lease answered, and is not `node`'s
    /// run: if the lease as last read names `node`, that run is gone, and the
    /// lease may be taken without waiting it out.
    pub fn owner_gone(&mut self, node: &str) {
        if let State::Other(seen) = &mut self.state {
            if seen.body.as_ref().is_some_and(|b| b.owner == node && node != self.me) {
                seen.gone = true;
                self.next = 0;
            }
        }
    }

    /// Whether this node holds the warm-up claim for the lease it waits on:
    /// it should restore the database now, to serve it the moment it takes
    /// the lease.
    pub fn warming(&self) -> bool {
        match (&self.state, &self.claim) {
            (State::Other(Seen { body: Some(b), .. }), Some(c)) => c.node == self.me && c.epoch == b.epoch,
            _ => false,
        }
    }

    /// Whether the lease as last read was written by a run that no longer
    /// runs: told so (`owner_gone`), or it names this node's own address
    /// but not this node.
    fn gone(&self, seen: &Seen) -> bool {
        seen.gone || seen.body.as_ref().is_some_and(|b| b.owner != self.me && self.addr.is_some() && b.addr == self.addr)
    }

    /// The epoch this node serves the database under, while it may.
    pub fn serving(&self, now: u64) -> Option<u64> {
        match &self.state {
            State::Owned { epoch, valid_until, .. } if now < *valid_until => Some(*epoch),
            _ => None,
        }
    }

    /// Another node that holds the database, as this node last read its
    /// lease: its owner, unless this node has seen that same version stay
    /// there for a whole lease (it ran out). `None` if this node serves it,
    /// if no one does (no lease, one that ran out or was released, one that
    /// does not parse), or if the lease was not read yet. The read may be
    /// old: the db task reads a lease only when a request needs it, and
    /// again when the owner it names turns a batch away or cannot be
    /// reached (`SQLSHARD.md`, "Batches from any node"). Its log's seal,
    /// not this view, keeps a deposed owner from accepting a commit.
    pub fn elsewhere(&self) -> Option<Owner> {
        match &self.state {
            State::Other(seen @ Seen { since, read, body: Some(b), .. }) if read.saturating_sub(*since) < b.lease_ms && b.owner != self.me && !self.gone(seen) => Some(Owner { node: b.owner.clone(), epoch: b.epoch, addr: b.addr.clone(), zone: b.zone.clone() }),
            _ => None,
        }
    }

    /// Whether `step` has work whether or not a request wants the database:
    /// a lease this node holds (renewed, or found lapsed), or a put whose
    /// outcome it does not know yet. A lease it does not hold needs a read
    /// only when a request wants it (`SQLSHARD.md`, "Reads only when
    /// asked").
    pub fn busy(&self) -> bool {
        matches!(self.state, State::Owned { .. }) || self.pending.is_some()
    }

    /// A request for the database came in and this node does not serve it:
    /// read the lease at the next `step` rather than wait for its turn.
    pub fn wake(&mut self) {
        if !matches!(self.state, State::Owned { .. }) {
            self.next = 0;
        }
    }

    /// Until when (this node's clock) it counts itself the owner, if it does.
    pub fn valid_until(&self) -> Option<u64> {
        match &self.state {
            State::Owned { valid_until, .. } => Some(*valid_until),
            _ => None,
        }
    }

    /// Whether `step` has work now (a renewal, or a read of the lease).
    pub fn due(&self, now: u64) -> bool {
        now >= self.next
    }

    /// When `step` has work next.
    pub fn next_ms(&self) -> u64 {
        self.next
    }

    /// One line for `/status` and the log.
    pub fn status(&self, now: u64) -> String {
        let s = &self.db;
        match &self.state {
            State::Unknown => format!("db {s}: not read yet"),
            State::Absent => format!("db {s}: no owner"),
            State::Other(seen) => {
                let age = now.saturating_sub(seen.since);
                match &seen.body {
                    Some(b) => {
                        let gone = if self.gone(seen) { ", its run gone" } else { "" };
                        let warm = if self.warming() { "; this node warms up to take it" } else { "" };
                        format!("db {s}: owner {} epoch {} renewal {}, unchanged for {age} ms of {}{gone}{warm}", b.owner, b.epoch, b.renewal, b.lease_ms)
                    }
                    None => format!("db {s}: an unreadable lease, unchanged for {age} ms"),
                }
            }
            State::Owned { epoch, renewal, valid_until, .. } => {
                if now < *valid_until {
                    format!("db {s}: this node, epoch {epoch} renewal {renewal}, {} ms left", valid_until - now)
                } else {
                    format!("db {s}: this node's, epoch {epoch}, lapsed (renewals failing)")
                }
            }
        }
    }

    /// Renew the lease when due, or read it; with `want` (a request for the
    /// database came in), take it when it has run out. An error is only for
    /// the log: the state stays as safe as before.
    pub async fn step<E: Env>(&mut self, env: &E, want: bool) -> Result<(), String> {
        let now = env.now_ms();
        if now < self.next {
            return Ok(());
        }
        self.next = now + self.cfg.renew_ms();
        match self.state.clone() {
            State::Owned { epoch, renewal, etag, .. } => {
                let body = Body { owner: self.me.clone(), epoch, renewal: renewal + 1, lease_ms: self.cfg.lease_ms, addr: self.addr.clone(), zone: self.zone.clone() };
                self.put(env, body, Cond::Match(&etag)).await
            }
            _ => {
                self.read(env).await?;
                if !want {
                    return Ok(());
                }
                let now = env.now_ms();
                match self.state.clone() {
                    State::Absent if self.live_only => Ok(()),
                    State::Other(Seen { body: None, .. }) if self.live_only => Ok(()),
                    State::Other(Seen { body: Some(b), .. }) if self.live_only && b.lease_ms == 0 => Ok(()),
                    State::Absent => {
                        let body = Body { owner: self.me.clone(), epoch: 1, renewal: 0, lease_ms: self.cfg.lease_ms, addr: self.addr.clone(), zone: self.zone.clone() };
                        self.put(env, body, Cond::Absent).await
                    }
                    State::Other(seen) => {
                        let (epoch, lease_ms) = match &seen.body {
                            Some(b) => (b.epoch, b.lease_ms),
                            None => (0, self.cfg.lease_ms),
                        };
                        let mut wait = if self.gone(&seen) { 0 } else { lease_ms };
                        let age = now.saturating_sub(seen.since);
                        if wait > 0 && age < wait && seen.body.is_some() {
                            // The owner looks gone once it has missed a
                            // renewal: then claim the warm-up, not before
                            // (a live owner's lease, read once, wants none).
                            let missed = lease_ms / 3 + lease_ms / 8;
                            if self.standby {
                            } else if age >= missed {
                                self.claim(env, epoch).await;
                            } else {
                                self.next = self.next.min(seen.since + missed);
                            }
                        }
                        // Another node warms up for it: it goes first, for a
                        // lease (not if the owner is gone: no wait to warm in).
                        if wait > 0 && self.claim.as_ref().is_some_and(|c| c.epoch == epoch && c.node != self.me) {
                            wait += self.cfg.lease_ms;
                        }
                        if now.saturating_sub(seen.since) < wait {
                            // Look again once it may have run out.
                            self.next = self.next.min(seen.since + wait);
                            return Ok(());
                        }
                        let body = Body { owner: self.me.clone(), epoch: epoch + 1, renewal: 0, lease_ms: self.cfg.lease_ms, addr: self.addr.clone(), zone: self.zone.clone() };
                        self.put(env, body, Cond::Match(&seen.etag)).await
                    }
                    _ => Ok(()),
                }
            }
        }
    }

    /// Give the database up (idle a while, or a node shutting down): stop
    /// serving at once, then write the lease as lasting 0 ms, so that the
    /// next node to want it takes it without waiting.
    pub async fn release<E: Env>(&mut self, env: &E) -> Result<(), String> {
        if let State::Owned { epoch, renewal, etag, .. } = self.state.clone() {
            self.state = State::Unknown;
            let body = Body { owner: self.me.clone(), epoch, renewal: renewal + 1, lease_ms: 0, addr: self.addr.clone(), zone: self.zone.clone() };
            match env.put(&self.key, &body.encode(), Cond::Match(&etag)).await {
                Ok(_) | Err(PutErr::Conflict) => {}
                Err(PutErr::Other(e)) => return Err(e),
            }
        }
        Ok(())
    }

    /// Find, or make, the warm-up claim for the lease of `epoch`, once a
    /// takeover. An error leaves it unknown: no node warms, or this one
    /// asks again at its next step.
    async fn claim<E: Env>(&mut self, env: &E, epoch: u64) {
        if self.claim.as_ref().is_some_and(|c| c.epoch >= epoch) {
            return;
        }
        let key = Self::claim_key_of(&self.db);
        let mine = Claim { node: self.me.clone(), epoch };
        let found = match env.put(&key, &mine.encode(), Cond::Absent).await {
            Ok(_) => Some(mine.clone()),
            Err(PutErr::Conflict) => match env.get(&key).await {
                Ok(Some((b, etag))) => match Claim::parse(&b) {
                    Some(c) if c.epoch >= epoch => Some(c),
                    // Stale (an earlier takeover's), or not one: replaced.
                    _ => match env.put(&key, &mine.encode(), Cond::Match(&etag)).await {
                        Ok(_) => Some(mine.clone()),
                        _ => None,
                    },
                },
                _ => None,
            },
            Err(PutErr::Other(_)) => None,
        };
        self.claim = found;
    }

    /// Read the lease object, and take it as this node's if it holds the
    /// body of a put this node is not sure of.
    async fn read<E: Env>(&mut self, env: &E) -> Result<(), String> {
        let got = env.get(&self.key).await;
        let now = env.now_ms();
        match got {
            Err(e) => {
                self.state = State::Unknown;
                Err(e)
            }
            Ok(None) => {
                // A put this node was unsure of did not store, or did and
                // was replaced since: either way it is not this node's now.
                self.pending = None;
                self.state = State::Absent;
                Ok(())
            }
            Ok(Some((b, etag))) => {
                if let Some(p) = self.pending.take() {
                    if p.body == b {
                        return self.mine(&b, etag, p.sent);
                    }
                }
                let (since, gone) = match &self.state {
                    State::Other(s) if s.etag == etag => (s.since, s.gone),
                    _ => (now, false),
                };
                self.state = State::Other(Seen { etag, since, read: now, body: Body::parse(&b), gone });
                Ok(())
            }
        }
    }

    /// The lease object now holds `b`, which this node first sent at `sent`.
    fn mine(&mut self, b: &[u8], etag: String, sent: u64) -> Result<(), String> {
        let body = Body::parse(b).ok_or("the lease this node wrote does not parse")?;
        let valid_until = sent + self.cfg.lease_ms - self.cfg.margin_ms();
        self.state = State::Owned { epoch: body.epoch, renewal: body.renewal, etag, valid_until };
        self.next = sent + self.cfg.renew_ms();
        Ok(())
    }

    /// Write `body` if the lease object is as `cond` says.
    async fn put<E: Env>(&mut self, env: &E, body: Body, cond: Cond<'_>) -> Result<(), String> {
        // A put not known to have failed is tried again with the same body,
        // so that finding it there later means it was this node's.
        let b = match &self.pending {
            Some(p) => p.body.clone(),
            None => body.encode(),
        };
        let now = env.now_ms();
        let sent = self.pending.as_ref().map_or(now, |p| p.sent);
        match env.put(&self.key, &b, cond).await {
            Ok(etag) => {
                self.pending = None;
                self.mine(&b, etag, sent)
            }
            Err(PutErr::Conflict) => {
                // Someone else's, or this node's own earlier try: the read
                // tells them apart. Until it does, this node serves nothing.
                self.state = State::Unknown;
                self.pending = Some(Pending { body: b, sent });
                self.read(env).await
            }
            Err(PutErr::Other(e)) => {
                self.pending = Some(Pending { body: b, sent });
                // Try again soon, whatever the state.
                self.next = now + (self.cfg.renew_ms() / 4).max(1);
                Err(e)
            }
        }
    }
}
