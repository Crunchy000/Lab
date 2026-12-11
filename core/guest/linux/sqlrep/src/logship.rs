//! logship: a batched, hash-chained, write-once log in object storage, for
//! any stream of records with one writer. Its first user is replicated
//! SQLite (a record is a commit's WAL frames, a snapshot the whole
//! database); process logs and metrics are meant to be the next, so
//! nothing here knows what a record holds.
//!
//! A record: a position `seq` (1, 2, 3, ... with no holes), a `tag` the
//! writer chooses (SQLite: the term), the time, a payload, and the chain
//! hash after it, SHA-256(previous chain, seq, tag, payload). A stream in a
//! store (`objstore.rs`: put once, get, list):
//!
//! * `snap/<seq>-<time ms>-<chain>`: a snapshot at `seq` (the writer's whole
//!   state, opaque here), with its tag, chain hash and time.
//! * `log/<first>-<last>-<time of first>-<time of last>-<chain>`: records
//!   `first..=last` and the chain hash before the first.
//!
//! Every object ends with the SHA-256 of all before it. `<chain>` is the
//! first 8 bytes (hex) of the chain hash after the object's last record:
//! two histories (a failover, a writer that lost its last records in a
//! crash) never share a name.
//!
//! The writer groups records for up to `flush` (1 s) or 4 MiB and uploads
//! them on its own event loop, one put at a time on a connection it keeps
//! open: nothing waits for object storage (unless the writer chooses to:
//! `eager`, `archived`). Each time
//! it starts (or restarts), and every `snap_every` records, it uploads a
//! snapshot first, so a history always begins with one, whatever was lost
//! before. `replay` rebuilds a stream at any position or time it covers.

use crate::node::{hex, Sock};
use crate::objstore::{parse_response, Store};
use sha2::{Digest, Sha256};
use std::collections::VecDeque;
use std::os::fd::AsRawFd;
use std::time::{Duration, Instant};

const SEG_MAGIC: &[u8; 8] = b"SQLREPL1";
const SNAP_MAGIC: &[u8; 8] = b"SQLREPS1";
const SEG_MAX: usize = 4 << 20;
/// Past this much waiting to upload, the queue is dropped and the archive
/// starts again from a snapshot (a gap in the history it covers).
const QUEUE_MAX: usize = 256 << 20;

/// One record of a stream.
pub struct Record {
    pub seq: u64,
    pub tag: u64,
    pub time: u64,
    pub payload: Vec<u8>,
    /// The chain hash after this record.
    pub chain: [u8; 32],
}

/// The chain hash after a record.
pub fn chain_next(prev: &[u8; 32], seq: u64, tag: u64, payload: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(prev);
    h.update(seq.to_le_bytes());
    h.update(tag.to_le_bytes());
    h.update(payload);
    h.finalize().into()
}

pub fn now_ms() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

struct Item {
    key: String,
    body: Vec<u8>,
    last_lsn: u64,
}

/// An upload in flight to S3, on the event loop.
struct Upload {
    sock: Sock,
    connected: bool,
    /// On a connection kept from the upload before: if the server has
    /// closed it meanwhile, the request is sent again on a new one.
    reused: bool,
}

/// The writing end of a stream.
pub struct Shipper {
    pub store: Store,
    flush: Duration,
    snap_every: u64,
    pending: Vec<Record>,
    pending_bytes: usize,
    pending_since: Option<Instant>,
    /// The chain hash before the first pending batch.
    pending_prev: [u8; 32],
    queue: VecDeque<Item>,
    queue_bytes: usize,
    up: Option<Upload>,
    /// The connection of the last upload, kept open for the next.
    idle: Option<Sock>,
    next_try: Instant,
    pub need_snapshot: bool,
    last_snap: u64,
    /// The last position whose object is stored.
    pub archived: u64,
    /// Upload each group as soon as the one before it is stored (a writer
    /// whose replies wait for `archived`), not after `flush`.
    pub eager: bool,
    /// The writer's epoch, sent with every put (`Store::put_fenced`).
    pub fence: Option<u64>,
    /// The store refused this writer: one in a later epoch has taken the
    /// stream. Nothing more is uploaded until `restart`.
    pub fenced: bool,
    pub uploads: u64,
    pub failures: u64,
    pub gaps: u64,
}

fn u64s(v: &mut Vec<u8>, x: u64) {
    v.extend_from_slice(&x.to_le_bytes());
}

fn seal(mut v: Vec<u8>) -> Vec<u8> {
    let h = Sha256::digest(&v);
    v.extend_from_slice(&h);
    v
}

impl Shipper {
    pub fn new(store: Store, flush: Duration, snap_every: u64) -> Shipper {
        Shipper {
            store,
            flush,
            snap_every,
            pending: Vec::new(),
            pending_bytes: 0,
            pending_since: None,
            pending_prev: [0; 32],
            queue: VecDeque::new(),
            queue_bytes: 0,
            up: None,
            idle: None,
            next_try: Instant::now(),
            need_snapshot: true,
            last_snap: 0,
            archived: 0,
            eager: false,
            fence: None,
            fenced: false,
            uploads: 0,
            failures: 0,
            gaps: 0,
        }
    }

    /// Start (again) from a snapshot: when the writer starts, or takes over.
    pub fn restart(&mut self) {
        self.fenced = false;
        self.archived = 0;
        self.pending.clear();
        self.pending_bytes = 0;
        self.pending_since = None;
        self.need_snapshot = true;
    }

    /// The next record; `prev` is the chain hash before it.
    pub fn add(&mut self, seq: u64, tag: u64, payload: &[u8], chain: [u8; 32], prev: [u8; 32]) {
        if self.need_snapshot || self.fenced {
            return; // the snapshot taken next covers it
        }
        if self.pending.is_empty() {
            self.pending_prev = prev;
            self.pending_since = Some(Instant::now());
        }
        self.pending_bytes += payload.len();
        self.pending.push(Record { seq, tag, time: now_ms(), payload: payload.to_vec(), chain });
    }

    fn enqueue(&mut self, key: String, body: Vec<u8>, last_lsn: u64) {
        self.queue_bytes += body.len();
        self.queue.push_back(Item { key, body, last_lsn });
        if self.queue_bytes > QUEUE_MAX {
            eprintln!("logship: {} MiB waiting to upload: dropped; starting again from a snapshot", self.queue_bytes >> 20);
            self.queue.clear();
            self.queue_bytes = 0;
            self.up = None;
            self.gaps += 1;
            self.restart();
        }
    }

    fn seal_segment(&mut self) {
        if self.pending.is_empty() {
            return;
        }
        let p = std::mem::take(&mut self.pending);
        let (first, last) = (p[0].seq, p[p.len() - 1].seq);
        let (t0, t1) = (p[0].time, p[p.len() - 1].time);
        let last_chain = p[p.len() - 1].chain;
        let mut v = Vec::with_capacity(self.pending_bytes + 128 * p.len());
        v.extend_from_slice(SEG_MAGIC);
        u64s(&mut v, first);
        u64s(&mut v, last);
        v.extend_from_slice(&self.pending_prev);
        u64s(&mut v, p.len() as u64);
        for r in &p {
            u64s(&mut v, r.seq);
            u64s(&mut v, r.tag);
            u64s(&mut v, r.time);
            u64s(&mut v, r.payload.len() as u64);
            v.extend_from_slice(&r.payload);
            v.extend_from_slice(&r.chain);
        }
        let key = format!("log/{first:020}-{last:020}-{t0:013}-{t1:013}-{}", hex(&last_chain[..8]));
        self.pending_bytes = 0;
        self.pending_since = None;
        self.enqueue(key, seal(v), last);
    }

    /// Timers, on the writer's loop: a snapshot when one is due (`pos`: the
    /// writer's seq, tag and chain now; `snapshot` its whole state), a
    /// group when it is old or big enough, and the upload moved on.
    pub fn tick(&mut self, pos: (u64, u64, [u8; 32]), snapshot: &mut dyn FnMut() -> Result<Vec<u8>, String>) {
        if self.need_snapshot || (self.snap_every > 0 && pos.0 >= self.last_snap + self.snap_every) {
            if !self.need_snapshot {
                // Periodic: seal what is pending first, so the log stays whole.
                self.seal_segment();
            }
            match snapshot() {
                Ok(data) => {
                    let t = now_ms();
                    let mut v = Vec::with_capacity(data.len() + 128);
                    v.extend_from_slice(SNAP_MAGIC);
                    u64s(&mut v, pos.0);
                    u64s(&mut v, pos.1);
                    v.extend_from_slice(&pos.2);
                    u64s(&mut v, t);
                    u64s(&mut v, data.len() as u64);
                    v.extend_from_slice(&data);
                    let key = format!("snap/{:020}-{t:013}-{}", pos.0, hex(&pos.2[..8]));
                    self.need_snapshot = false;
                    self.last_snap = pos.0;
                    self.pending.clear();
                    self.pending_bytes = 0;
                    self.pending_since = None;
                    self.enqueue(key, seal(v), pos.0);
                }
                Err(e) => eprintln!("logship: snapshot: {e}"),
            }
        }
        let idle = self.eager && self.up.is_none() && self.queue.is_empty();
        if idle || self.pending_since.map(|s| s.elapsed() >= self.flush).unwrap_or(false) || self.pending_bytes >= SEG_MAX {
            self.seal_segment();
        }
        self.pump();
    }

    /// Move the upload on: start the next one, or finish the current one.
    fn pump(&mut self) {
        if self.up.is_some() || self.queue.is_empty() || self.fenced || Instant::now() < self.next_try {
            return;
        }
        match &self.store {
            Store::Dir(_) => {
                while let Some(it) = self.queue.front() {
                    match self.store.put_fenced(&it.key, &it.body, self.fence) {
                        Ok(()) => self.done(),
                        Err(e) if e.starts_with(crate::objstore::FENCED) => {
                            self.fenced_out(e);
                            return;
                        }
                        Err(e) => {
                            self.fail(format!("{}: {e}", it.key));
                            return;
                        }
                    }
                }
            }
            Store::S3(s) => {
                let it = self.queue.front().unwrap();
                let req = s.request_fenced("PUT", &it.key, &[], &it.body, self.fence);
                if let Some(mut sock) = self.idle.take() {
                    sock.wbuf = req;
                    sock.flush();
                    self.up = Some(Upload { sock, connected: true, reused: true });
                    return;
                }
                match crate::node::connect_nb(&s.addr) {
                    Ok(st) => {
                        let mut sock = Sock::new(st, None);
                        sock.wbuf = req;
                        self.up = Some(Upload { sock, connected: false, reused: false });
                    }
                    Err(e) => self.fail(format!("connect: {e}")),
                }
            }
        }
    }

    fn done(&mut self) {
        if let Some(it) = self.queue.pop_front() {
            self.queue_bytes -= it.body.len();
            self.archived = self.archived.max(it.last_lsn);
            self.uploads += 1;
        }
        self.up = None;
    }

    /// The upload in flight was answered: keep its connection for the next
    /// one if the answer left it clean (`used`: the answer's length).
    fn done_keep(&mut self, used: usize, close: bool) {
        if let Some(mut u) = self.up.take() {
            if !close && !u.sock.dead && u.sock.rbuf.len() == used && u.sock.pending() == 0 {
                u.sock.rbuf.clear();
                u.sock.rat = 0;
                self.idle = Some(u.sock);
            }
        }
        self.done();
    }

    fn fenced_out(&mut self, e: String) {
        eprintln!("logship: the store refused this writer ({e}): another has taken the stream");
        self.fenced = true;
        self.up = None;
        self.idle = None;
        self.queue.clear();
        self.queue_bytes = 0;
        self.pending.clear();
        self.pending_bytes = 0;
        self.pending_since = None;
    }

    fn fail(&mut self, e: String) {
        self.failures += 1;
        if self.failures < 10 || self.failures % 100 == 0 {
            eprintln!("logship: upload failed ({e}); trying again");
        }
        self.up = None;
        self.idle = None;
        self.next_try = Instant::now() + Duration::from_millis(500);
    }

    /// The upload's socket and what to wait for, if one is in flight.
    pub fn poll_fd(&self) -> Option<(i32, i16)> {
        let u = self.up.as_ref()?;
        let ev = if !u.connected || u.sock.pending() > 0 { libc::POLLOUT | libc::POLLIN } else { libc::POLLIN };
        Some((u.sock.s.as_raw_fd(), ev))
    }

    pub fn on_event(&mut self, ev: i16) {
        let Some(u) = self.up.as_mut() else { return };
        if !u.connected {
            if crate::node::so_error(&u.sock.s) != 0 {
                self.fail("connect refused".into());
                return;
            }
            u.connected = true;
        }
        if ev & libc::POLLOUT != 0 {
            u.sock.flush();
        }
        if ev & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0 {
            let open = u.sock.fill();
            if u.reused && u.sock.rbuf.is_empty() && (!open || u.sock.dead) {
                // The server closed the kept connection before this request:
                // send it again on a new one (the queue's head is unchanged).
                self.up = None;
                self.pump();
                return;
            }
            match parse_response(&u.sock.rbuf) {
                Ok(Some((r, used))) => {
                    if r.status / 100 == 2 {
                        self.done_keep(used, r.close);
                    } else if crate::objstore::is_fenced(r.status, &r.body) {
                        self.fenced_out(format!("HTTP {}", r.status));
                    } else {
                        let msg = format!("HTTP {} {}", r.status, String::from_utf8_lossy(&r.body).chars().take(200).collect::<String>());
                        self.fail(msg);
                    }
                    return;
                }
                Ok(None) if !open => {
                    self.fail("connection closed".into());
                    return;
                }
                Ok(None) => {}
                Err(e) => {
                    self.fail(e);
                    return;
                }
            }
        }
        if let Some(u) = self.up.as_ref() {
            if u.sock.dead && u.reused && u.sock.rbuf.is_empty() {
                self.up = None;
                self.pump();
            } else if u.sock.dead {
                self.fail("connection lost".into());
            }
        }
    }

    pub fn status(&self, last_seq: u64) -> String {
        format!(
            "{{\"archived\":{},\"lag\":{},\"queued\":{},\"uploads\":{},\"failures\":{},\"gaps\":{}}}",
            self.archived,
            last_seq.saturating_sub(self.archived),
            self.queue.len(),
            self.uploads,
            self.failures,
            self.gaps
        )
    }
}

// --------------------------------------------------------------- replay --

struct Seg {
    key: String,
    first: u64,
    last: u64,
    t0: u64,
}

fn parse_key(k: &str) -> Option<Vec<u64>> {
    let name = k.rsplit('/').next()?;
    let parts: Vec<&str> = name.split('-').collect();
    let (nums, _chain) = parts.split_at(parts.len() - 1);
    nums.iter().map(|x| x.parse().ok()).collect()
}

fn check_sealed<'a>(b: &'a [u8], magic: &[u8; 8], key: &str) -> Result<&'a [u8], String> {
    if b.len() < 8 + 32 || &b[..8] != magic {
        return Err(format!("{key}: not a whole object (bad header)"));
    }
    let (body, h) = b.split_at(b.len() - 32);
    if Sha256::digest(body).as_slice() != h {
        return Err(format!("{key}: damaged (its SHA-256 does not match)"));
    }
    Ok(&body[8..])
}

struct Rd<'a>(&'a [u8]);
impl<'a> Rd<'a> {
    fn u64(&mut self) -> Result<u64, String> {
        Ok(u64::from_le_bytes(self.take(8)?.try_into().unwrap()))
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8], String> {
        if self.0.len() < n {
            return Err("cut short".into());
        }
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Ok(a)
    }
    fn h(&mut self) -> Result<[u8; 32], String> {
        Ok(self.take(32)?.try_into().unwrap())
    }
}

/// Where a replay stops.
pub enum Target {
    Latest,
    Seq(u64),
    /// Unix time in ms: the last record at or before it.
    Time(u64),
}

/// What a replay rebuilds into: a snapshot first, then each record in order.
pub trait Sink {
    fn snapshot(&mut self, seq: u64, tag: u64, payload: &[u8]) -> Result<(), String>;
    fn record(&mut self, r: &Record) -> Result<(), String>;
}

pub struct Replayed {
    pub seq: u64,
    pub tag: u64,
    pub chain: [u8; 32],
    pub time: u64,
    pub from_snapshot: u64,
    pub records: u64,
}

/// Rebuild a stream as it was at `target` into `sink`: from the newest
/// snapshot at or before it (an older one if that is missing or damaged),
/// then the records after it, following the chain hash from object to
/// object and checking it on every record. Fails, naming the object, on
/// a damaged or missing part, or a gap.
pub fn replay(store: &Store, target: &Target, sink: &mut dyn Sink, log: &mut dyn FnMut(String)) -> Result<Replayed, String> {
    let snaps = store.list("snap/")?;
    let segs: Vec<Seg> = store
        .list("log/")?
        .into_iter()
        .filter_map(|k| {
            let n = parse_key(&k)?;
            (n.len() == 4).then(|| Seg { key: k, first: n[0], last: n[1], t0: n[2] })
        })
        .collect();
    let want = |seq: u64, t: u64| match target {
        Target::Latest => true,
        Target::Seq(x) => seq <= *x,
        Target::Time(x) => t <= *x,
    };
    // Snapshots at or before the target, newest first.
    let mut cands: Vec<(u64, u64, String)> = snaps
        .into_iter()
        .filter_map(|k| {
            let n = parse_key(&k)?;
            (n.len() == 2).then(|| (n[0], n[1], k))
        })
        .filter(|(seq, t, _)| want(*seq, *t))
        .collect();
    cands.sort();
    cands.reverse();
    let mut snap = None;
    for (seq, _, key) in &cands {
        let b = match store.get(key)? {
            Some(b) => b,
            None => {
                log(format!("{key}: listed but missing; trying an older snapshot"));
                continue;
            }
        };
        match check_sealed(&b, SNAP_MAGIC, key) {
            Ok(body) => {
                let mut r = Rd(body);
                let (s, tag, chain, t, n) = (r.u64()?, r.u64()?, r.h()?, r.u64()?, r.u64()?);
                if s != *seq {
                    log(format!("{key}: says it is at {s}; trying an older snapshot"));
                    continue;
                }
                snap = Some((s, tag, chain, t, r.take(n as usize)?.to_vec(), key.clone()));
                break;
            }
            Err(e) => log(format!("{e}; trying an older snapshot")),
        }
    }
    let (mut seq, mut tag, mut chain, mut time, data, skey) = snap.ok_or("no usable snapshot at or before the target")?;
    log(format!("from {skey} (position {seq})"));
    sink.snapshot(seq, tag, &data)?;
    let from_snapshot = seq;
    let mut records = 0u64;
    // The next object starts right after us and follows our chain hash.
    // Where histories fork (a failover), the one with the higher tag
    // (term), then the one that goes further, is taken.
    'outer: loop {
        let next: Vec<&Seg> = segs.iter().filter(|s| s.first == seq + 1 && want(s.first, s.t0)).collect();
        if next.is_empty() {
            break;
        }
        let mut loaded = Vec::new();
        let mut damaged = Vec::new();
        for s in next {
            let b = match store.get(&s.key)? {
                Some(b) => b,
                None => {
                    damaged.push(format!("{}: listed but missing", s.key));
                    continue;
                }
            };
            let body = match check_sealed(&b, SEG_MAGIC, &s.key) {
                Ok(x) => x.to_vec(),
                Err(e) => {
                    damaged.push(e);
                    continue;
                }
            };
            let mut r = Rd(&body);
            let (first, last, prev) = (r.u64()?, r.u64()?, r.h()?);
            if first != s.first || last != s.last || prev != chain {
                continue; // another history's
            }
            let n = r.u64()?;
            let mut recs = Vec::new();
            for _ in 0..n {
                let (sq, tg, tm, pl) = (r.u64()?, r.u64()?, r.u64()?, r.u64()?);
                let payload = r.take(pl as usize)?.to_vec();
                let c = r.h()?;
                recs.push(Record { seq: sq, tag: tg, time: tm, payload, chain: c });
            }
            let top = recs.iter().map(|r| r.tag).max().unwrap_or(0);
            loaded.push((top, s.last, recs, s.key.clone()));
        }
        if loaded.is_empty() {
            if !damaged.is_empty() {
                return Err(format!("the log stops at {seq}: {}", damaged.join("; ")));
            }
            break;
        }
        loaded.sort_by(|a, b| (a.0, a.1).cmp(&(b.0, b.1)));
        let (_, _, recs, key) = loaded.pop().unwrap();
        for r in recs {
            if !want(r.seq, r.time) {
                break 'outer;
            }
            if r.seq != seq + 1 || chain_next(&chain, r.seq, r.tag, &r.payload) != r.chain {
                return Err(format!("{key}: record {} breaks the chain", r.seq));
            }
            sink.record(&r).map_err(|e| format!("{key}: record {}: {e}", r.seq))?;
            seq = r.seq;
            tag = r.tag;
            chain = r.chain;
            time = r.time;
            records += 1;
        }
    }
    // Parts of the log past where we stopped, with none to lead to them: a
    // missing object (or one lost with its upload), not the end.
    // For a position target short of it, any later part means a gap, even
    // one that starts past the target.
    let short = |s: &Seg| match target {
        Target::Latest => true,
        Target::Seq(x) => seq < *x,
        Target::Time(x) => s.t0 <= *x,
    };
    if let Some(s) = segs.iter().filter(|s| s.first > seq + 1 && short(s)).min_by_key(|s| s.first) {
        if !segs.iter().any(|t| t.first <= seq + 1 && t.last > seq) {
            return Err(format!("the log has a gap: it stops at {seq} and resumes at {} ({})", s.first, s.key));
        }
    }
    if let Target::Seq(x) = target {
        if seq != *x {
            return Err(format!("the log reaches {seq}, not {x}"));
        }
    }
    Ok(Replayed { seq, tag, chain, time, from_snapshot, records })
}
