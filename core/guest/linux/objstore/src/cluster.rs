//! Three copies: every node holds every object, and a change is
//! acknowledged once two of the three have synced it.
//!
//! There is no leader. Any node takes any request (the coordinator for
//! it): it writes the change to its own disk as on one node, then sends the
//! records it wrote (its journal: versions with their chunks, forgets,
//! bucket records, fences) to both peers, and answers once one of them has
//! synced them too. Every record is immutable and named (a version by its
//! id, which carries the node that made it; a chunk by its hash), and a
//! node applies a peer's records so that the order they arrive in does not
//! matter (`Store::apply_*`): newest wins. So two nodes that hold the same
//! records are in the same state, however they got them.
//!
//! Reads ask too: before a GET, HEAD or listing the coordinator asks one
//! peer what it has for that key or prefix and copies what it lacks (a
//! read repair), so what it answers from holds every acknowledged change:
//! any two nodes share at least one that synced it. With no peer
//! reachable a read gets 503 rather than an answer that may be stale.
//!
//! In the background each node compares every bucket with each peer (a
//! digest first) and copies what it lacks: a node that was down, or a new
//! empty node in a dead one's place, catches up on its own. Nothing is
//! ever pushed into a node; it pulls.
//!
//! A fence (`x-objstore-fence`) is checked by every node that applies the
//! put, against its own: a put is refused if the node that wrote it or
//! both peers refuse it. Since a raised fence is on two nodes, and any two
//! nodes share one, a put with an older epoch either is refused or was
//! stored on two nodes before the raise, where the new writer's listing
//! (also two nodes) sees it.
//!
//! Peers talk HTTP/1.1 on a port of their own (`cport=`, the S3 port + 1
//! by default), with the cluster secret in `x-objstore-cluster`. A thread
//! per peer connection reads the requests and hands them to the server's
//! thread, which owns the store; the server answers them every turn of its
//! loop and while it waits on a peer itself.

use crate::store::{self, ChunkRef, Dec, Enc, Store, J_BUCKET, J_CHUNK, J_FENCE, J_FORGET, J_VERSION};
use sha2::{Digest, Sha256};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::sync::mpsc::{channel, sync_channel, Receiver, Sender, SyncSender};
use std::time::{Duration, Instant};

/// How long a write or a read waits for a peer before giving up on it.
const WAIT: Duration = Duration::from_secs(10);
/// A peer that failed is not tried again for this long (writes go on with
/// the other; it catches up when it is back).
const BACKOFF: Duration = Duration::from_secs(2);
/// How often each bucket is compared with each peer.
const CATCH_UP: Duration = Duration::from_secs(20);

/// What the server's thread waits on: a peer's answer to one of its
/// requests, or a peer's request to it.
enum Ev {
    Reply { round: u64, peer: usize, r: Result<Vec<u8>, String> },
    Peer { what: String, body: Vec<u8>, tx: Sender<Result<Vec<u8>, String>> },
}

struct Job {
    path: &'static str,
    body: Vec<u8>,
    round: u64,
}

pub struct Peer {
    pub addr: String,
    tx: SyncSender<Job>,
    /// Its last request failed (set by its worker): asked last.
    down: Arc<AtomicBool>,
}

pub struct Cluster {
    pub peers: Vec<Peer>,
    ev: Receiver<Ev>,
    round: u64,
    /// Written by the peer-serving threads to wake the server's poll.
    pub wake: i32,
    last_catch_up: Option<Instant>,
}

/// One change's fate on the peers.
pub enum Outcome {
    Stored,
    /// Refused by the peers' fences: the highest epoch they named.
    Fenced(u64),
    /// Not on a second node in time; it may still get there.
    Unknown,
}

impl Cluster {
    /// Connect to the peers (`host:port` of their cluster ports) and serve
    /// them on `port`.
    pub fn new(peers: &[String], port: u16, secret: String) -> std::io::Result<Cluster> {
        let (ev_tx, ev) = channel::<Ev>();
        let wake = unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) };
        if wake < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let l = TcpListener::bind(("0.0.0.0", port))?;
        let (t, sec) = (ev_tx.clone(), secret.clone());
        std::thread::spawn(move || {
            for s in l.incoming().flatten() {
                let (t, sec) = (t.clone(), sec.clone());
                std::thread::spawn(move || serve_peer(s, t, sec, wake));
            }
        });
        let peers = peers
            .iter()
            .enumerate()
            .map(|(i, a)| {
                let (tx, rx) = sync_channel::<Job>(64);
                let down = Arc::new(AtomicBool::new(false));
                let (addr, sec, t, d) = (a.clone(), secret.clone(), ev_tx.clone(), down.clone());
                std::thread::spawn(move || worker(i, addr, sec, rx, t, d));
                Peer { addr: a.clone(), tx, down }
            })
            .collect();
        Ok(Cluster { peers, ev, round: 0, wake, last_catch_up: None })
    }

    /// Answer the peers' requests that are waiting (the server's loop
    /// calls this each turn, and every wait on a peer does too, so two
    /// nodes waiting on each other never stall).
    pub fn serve_waiting(&mut self, store: &mut Store) {
        let mut n = 0u64;
        unsafe { libc::eventfd_read(self.wake, &mut n) };
        while let Ok(e) = self.ev.try_recv() {
            if let Ev::Peer { what, body, tx } = e {
                let _ = tx.send(serve(store, &what, &body));
            }
        }
    }

    /// Wait for an answer to round `round`, serving peers meanwhile.
    fn wait(&mut self, store: &mut Store, round: u64, deadline: Instant) -> Option<(usize, Result<Vec<u8>, String>)> {
        loop {
            let left = deadline.checked_duration_since(Instant::now())?;
            match self.ev.recv_timeout(left).ok()? {
                Ev::Reply { round: r, peer, r: res } if r == round => return Some((peer, res)),
                Ev::Reply { .. } => {}
                Ev::Peer { what, body, tx } => {
                    let _ = tx.send(serve(store, &what, &body));
                }
            }
        }
    }

    /// Send a request to every peer (a new round); `wait` for the replies.
    fn ask_all(&mut self, path: &'static str, body: &[u8]) -> u64 {
        self.round += 1;
        for p in &self.peers {
            // A peer whose queue is full is behind: it misses this, and
            // catches up later.
            let _ = p.tx.try_send(Job { path, body: body.to_vec(), round: self.round });
        }
        self.round
    }

    /// Ask one peer, the first that answers in turn.
    fn ask_one(&mut self, store: &mut Store, path: &'static str, body: &[u8]) -> Result<(usize, Vec<u8>), String> {
        let mut last = "no peers".to_string();
        let mut order: Vec<usize> = (0..self.peers.len()).collect();
        order.sort_by_key(|&i| self.peers[i].down.load(Ordering::Relaxed));
        for i in order {
            match self.ask(store, i, path, body) {
                Ok(b) => return Ok((i, b)),
                Err(e) => last = e,
            }
        }
        Err(last)
    }

    fn ask(&mut self, store: &mut Store, i: usize, path: &'static str, body: &[u8]) -> Result<Vec<u8>, String> {
        self.round += 1;
        let round = self.round;
        self.peers[i].tx.try_send(Job { path, body: body.to_vec(), round }).map_err(|_| "the peer is too far behind".to_string())?;
        self.wait(store, round, Instant::now() + WAIT).ok_or_else(|| format!("{}: no answer", self.peers[i].addr))?.1
    }

    // ------------------------------------------------------- writes --

    /// Send these changes (one journal each) to the peers and wait until
    /// each is on one of them, or refused, or out of time.
    pub fn replicate(&mut self, store: &mut Store, units: &[Vec<u8>]) -> Vec<Outcome> {
        let mut body = Enc::default();
        body.u32(units.len() as u32);
        for u in units {
            body.bytes(u);
        }
        let round = self.ask_all("/_cluster/apply", &body.0);
        // Per change: stored on a peer; the highest fence that refused it.
        let mut stored = vec![false; units.len()];
        let mut fenced = vec![0u64; units.len()];
        let deadline = Instant::now() + WAIT;
        for _ in 0..self.peers.len() {
            let Some((i, r)) = self.wait(store, round, deadline) else { break };
            match r.and_then(|b| parse_results(&b, units.len())) {
                Ok(rs) => {
                    for (u, r) in rs.into_iter().enumerate() {
                        match r {
                            (0, _) => stored[u] = true,
                            (1, e) => fenced[u] = fenced[u].max(e),
                            _ => {}
                        }
                    }
                }
                Err(e) => eprintln!("objstore: peer {}: {e}", self.peers[i].addr),
            }
            if stored.iter().all(|s| *s) {
                break;
            }
        }
        stored.iter().zip(fenced).map(|(s, f)| if *s { Outcome::Stored } else if f > 0 { Outcome::Fenced(f) } else { Outcome::Unknown }).collect()
    }

    /// Send a chunk of an object being written to the peers ahead of its
    /// version (a peer keeps it a while for the version to name). Not
    /// waited for: a peer that misses it refuses the version, and the
    /// other peer or the catching up covers it.
    pub fn ship_chunk(&self, data: &[u8]) {
        let mut unit = Enc::default();
        unit.u8(J_CHUNK).bytes(data);
        let mut body = Enc::default();
        body.u32(1).bytes(&unit.0);
        for p in &self.peers {
            // Round 0: nobody waits for the answers.
            let _ = p.tx.try_send(Job { path: "/_cluster/apply", body: body.0.clone(), round: 0 });
        }
    }

    // -------------------------------------------------------- reads --

    /// Copy from a peer what it has of `bucket` under `prefix` (the key
    /// itself with `exact`) and this node lacks; with `bucket` empty, the
    /// bucket records alone. An error: no peer answered.
    pub fn pull(&mut self, store: &mut Store, bucket: &str, prefix: &str, exact: bool) -> Result<(), String> {
        let mut q = Enc::default();
        q.str(bucket).str(prefix).u8(exact as u8);
        let (i, m) = self.ask_one(store, "/_cluster/meta", &q.0)?;
        self.pull_from(store, i, bucket, &m)
    }

    fn pull_from(&mut self, store: &mut Store, i: usize, bucket: &str, m: &[u8]) -> Result<(), String> {
        let bad = || "a peer's listing".to_string();
        let mut d = Dec(m);
        let e = |x: store::Err| x.to_string();
        for _ in 0..d.u32().ok_or_else(bad)? {
            store.apply_bucket(d.bytes().ok_or_else(bad)?).map_err(e)?;
        }
        for _ in 0..d.u32().ok_or_else(bad)? {
            store.apply_fence(d.bytes().ok_or_else(bad)?).map_err(e)?;
        }
        let mut want = Vec::new();
        for _ in 0..d.u32().ok_or_else(bad)? {
            let (k, vid) = (d.str().ok_or_else(bad)?, d.u64().ok_or_else(bad)?);
            if !store.knows(bucket, &k, vid) {
                want.push((k, vid));
            }
        }
        for _ in 0..d.u32().ok_or_else(bad)? {
            let (k, vid) = (d.str().ok_or_else(bad)?, d.u64().ok_or_else(bad)?);
            let mut f = Enc::default();
            f.u64(vid).str(bucket).str(&k);
            store.apply_forget(&f.0).map_err(e)?;
        }
        // The versions themselves, a few at a time (each answer is one
        // apply's worth: chunks, then versions).
        for part in want.chunks(64) {
            let mut q = Enc::default();
            q.str(bucket).u32(part.len() as u32);
            for (k, vid) in part {
                q.str(k).u64(*vid);
            }
            let unit = self.ask(store, i, "/_cluster/fetch", &q.0)?;
            // The chunks they name that are not here, 8 at a time; then
            // the versions.
            let mut need = Vec::new();
            let mut d = Dec(&unit);
            while let (Some(_), Some(p)) = (d.u8(), d.bytes()) {
                for c in store::version_chunks(p).unwrap_or_default() {
                    if !store.chunks.contains_key(&c.hash) && !need.contains(&c.hash) {
                        need.push(c.hash);
                    }
                }
            }
            for hs in need.chunks(8) {
                let mut q = Enc::default();
                q.u32(hs.len() as u32);
                hs.iter().for_each(|h| q.0.extend_from_slice(h));
                let b = self.ask(store, i, "/_cluster/chunks", &q.0)?;
                let mut d = Dec(&b);
                let mut unit = Enc::default();
                while let Some(c) = d.bytes() {
                    unit.u8(J_CHUNK).bytes(c);
                }
                apply(store, &[unit.0]);
            }
            for (s, _) in apply(store, &[unit]) {
                if s != 0 {
                    return Err("a peer's versions could not be stored".into());
                }
            }
        }
        store.sync().map_err(e)
    }

    // --------------------------------------------------- catching up --

    /// Every so often: compare each bucket with each peer, and copy what
    /// this node lacks.
    pub fn catch_up(&mut self, store: &mut Store) {
        if self.last_catch_up.is_some_and(|t| t.elapsed() < CATCH_UP) {
            return;
        }
        self.last_catch_up = Some(Instant::now());
        for i in 0..self.peers.len() {
            let mut q = Enc::default();
            q.str("").str("").u8(1);
            let Ok(m) = self.ask(store, i, "/_cluster/meta", &q.0) else { continue };
            if let Err(e) = self.pull_from(store, i, "", &m) {
                eprintln!("objstore: catch up from {}: {e}", self.peers[i].addr);
                continue;
            }
            let names: Vec<String> = store.buckets.keys().cloned().collect();
            for b in names {
                let mut q = Enc::default();
                q.str(&b);
                match self.ask(store, i, "/_cluster/digest", &q.0) {
                    Ok(d) if d == digest(store, &b) => continue,
                    Ok(_) => {}
                    Err(_) => break,
                }
                let mut q = Enc::default();
                q.str(&b).str("").u8(0);
                let r = self.ask(store, i, "/_cluster/meta", &q.0).and_then(|m| self.pull_from(store, i, &b, &m));
                match r {
                    Ok(()) => println!("objstore: caught up on {b} from {}", self.peers[i].addr),
                    Err(e) => eprintln!("objstore: catch up {b} from {}: {e}", self.peers[i].addr),
                }
            }
        }
    }
}

fn parse_results(b: &[u8], n: usize) -> Result<Vec<(u8, u64)>, String> {
    let mut d = Dec(b);
    let rs: Option<Vec<(u8, u64)>> = (0..n).map(|_| Some((d.u8()?, d.u64()?))).collect();
    rs.ok_or_else(|| "a short answer".into())
}

/// A bucket's versions, tombstones and fences, hashed: equal on two nodes
/// that hold the same.
fn digest(store: &Store, bucket: &str) -> Vec<u8> {
    let (vs, ts) = store.meta(bucket, "", false);
    let mut h = Sha256::new();
    for (k, v) in vs.iter().chain([(String::new(), 0)].iter()).chain(ts.iter()) {
        h.update((k.len() as u32).to_le_bytes());
        h.update(k.as_bytes());
        h.update(v.to_le_bytes());
    }
    for f in store.fence_recs(bucket) {
        h.update(&f);
    }
    h.finalize().to_vec()
}

// ------------------------------------------------------------ serving --

/// A peer's request (`/_cluster/<what>`): the answer's bytes.
pub fn serve(store: &mut Store, what: &str, body: &[u8]) -> Result<Vec<u8>, String> {
    let bad = || "a bad request".to_string();
    let mut d = Dec(body);
    match what {
        "apply" => {
            let n = d.u32().ok_or_else(bad)?;
            let units: Vec<Vec<u8>> = (0..n).map(|_| d.bytes().map(<[u8]>::to_vec)).collect::<Option<_>>().ok_or_else(bad)?;
            let rs = apply(store, &units);
            let mut e = Enc::default();
            for (s, ep) in rs {
                e.u8(s).u64(ep);
            }
            Ok(e.0)
        }
        "meta" => {
            let (b, p, exact) = (d.str().ok_or_else(bad)?, d.str().ok_or_else(bad)?, d.u8().ok_or_else(bad)? != 0);
            let mut e = Enc::default();
            let bs = store.bucket_recs();
            e.u32(bs.len() as u32);
            bs.iter().for_each(|r| {
                e.bytes(r);
            });
            let fs = if b.is_empty() { Vec::new() } else { store.fence_recs(&b) };
            e.u32(fs.len() as u32);
            fs.iter().for_each(|r| {
                e.bytes(r);
            });
            let (vs, ts) = if b.is_empty() { Default::default() } else { store.meta(&b, &p, exact) };
            for list in [vs, ts] {
                e.u32(list.len() as u32);
                for (k, v) in list {
                    e.str(&k).u64(v);
                }
            }
            Ok(e.0)
        }
        "digest" => Ok(digest(store, &d.str().ok_or_else(bad)?)),
        "fetch" => {
            let b = d.str().ok_or_else(bad)?;
            let mut unit = Enc::default();
            for _ in 0..d.u32().ok_or_else(bad)? {
                let (k, vid) = (d.str().ok_or_else(bad)?, d.u64().ok_or_else(bad)?);
                if let Some(v) = store.version(&b, &k, vid) {
                    unit.u8(J_VERSION).bytes(&store.read_version_payload(v).map_err(|e| e.to_string())?);
                }
            }
            Ok(unit.0)
        }
        "chunks" => {
            let mut e = Enc::default();
            for _ in 0..d.u32().ok_or_else(bad)? {
                let h: store::Hash = d.take(32).and_then(|h| h.try_into().ok()).ok_or_else(bad)?;
                let len = store.chunks.get(&h).map_or(0, |c| c.len);
                let b = if len > 0 { store.read_chunk(&ChunkRef { hash: h, len }).unwrap_or_default() } else { Vec::new() };
                e.bytes(&b);
            }
            Ok(e.0)
        }
        _ => Err(bad()),
    }
}

/// Apply changes from a peer: every change's chunks, a sync, then the
/// records in order (a fence first, which may refuse the rest), a sync.
/// Per change: (0 stored, 0) or (1 fenced, this node's epoch) or (2, 0) an
/// error.
pub fn apply(store: &mut Store, units: &[Vec<u8>]) -> Vec<(u8, u64)> {
    // A peer's writes need room as the node's own do.
    if let Err(e) = store.maybe_gc() {
        eprintln!("objstore: gc: {e}");
    }
    let mut rs = vec![(0u8, 0u64); units.len()];
    let mut pinned: Vec<ChunkRef> = Vec::new();
    for (u, unit) in units.iter().enumerate() {
        let mut d = Dec(unit);
        while let (Some(tag), Some(p)) = (d.u8(), d.bytes()) {
            if tag == J_CHUNK && !p.is_empty() {
                match store.put_chunk(p) {
                    Ok(c) => {
                        // Kept a while for the version that will name it.
                        store.stage(c.hash);
                        pinned.push(c)
                    }
                    Err(e) => {
                        eprintln!("objstore: apply: {e}");
                        rs[u] = (2, 0);
                    }
                }
            }
        }
    }
    if store.sync().is_err() {
        store.unpin(&pinned);
        return vec![(2, 0); units.len()];
    }
    for (u, unit) in units.iter().enumerate() {
        if rs[u].0 != 0 {
            continue;
        }
        let mut d = Dec(unit);
        while let (Some(tag), Some(p)) = (d.u8(), d.bytes()) {
            let r = match tag {
                J_VERSION => store.apply_version(p),
                J_FORGET => store.apply_forget(p),
                J_BUCKET => store.apply_bucket(p),
                J_FENCE => match store.apply_fence(p) {
                    Ok(Some(e)) => {
                        rs[u] = (1, e);
                        break;
                    }
                    Ok(None) => Ok(()),
                    Err(e) => Err(e),
                },
                _ => Ok(()),
            };
            if let Err(e) = r {
                eprintln!("objstore: apply: {e}");
                rs[u] = (2, 0);
                break;
            }
        }
    }
    if store.sync().is_err() {
        rs = vec![(2, 0); units.len()];
    }
    store.unpin(&pinned);
    rs
}

// ------------------------------------------------------------ client --

/// One peer's connection: requests in order, one at a time.
fn worker(i: usize, addr: String, secret: String, rx: Receiver<Job>, ev: Sender<Ev>, down: Arc<AtomicBool>) {
    let mut conn: Option<BufReader<TcpStream>> = None;
    let mut down_until: Option<Instant> = None;
    for job in rx {
        // Chunks sent ahead are skipped while the peer is down; anything
        // someone waits for is tried (a refused connection fails at once).
        if job.round == 0 && down_until.is_some_and(|t| Instant::now() < t) {
            let _ = ev.send(Ev::Reply { round: job.round, peer: i, r: Err(format!("{addr} is down")) });
            continue;
        }
        let mut r = Err(String::new());
        // A kept-alive connection may have been closed by the peer: one
        // more try on a new one.
        for _ in 0..2 {
            if conn.is_none() {
                conn = connect(&addr).map(BufReader::new).ok();
            }
            let Some(c) = conn.as_mut() else {
                r = Err(format!("{addr}: no connection"));
                break;
            };
            r = call(c, &addr, &secret, job.path, &job.body);
            match &r {
                Ok(_) => break,
                Err(_) => conn = None,
            }
        }
        down_until = r.is_err().then(|| Instant::now() + BACKOFF);
        down.store(r.is_err(), Ordering::Relaxed);
        if job.round != 0 {
            let _ = ev.send(Ev::Reply { round: job.round, peer: i, r });
        }
    }
}

/// One peer's connection to this node: its requests, one at a time,
/// handed to the server's thread (which owns the store).
fn serve_peer(s: TcpStream, ev: Sender<Ev>, secret: String, wake: i32) {
    s.set_nodelay(true).ok();
    let Ok(w) = s.try_clone() else { return };
    let mut w = w;
    let mut r = BufReader::new(s);
    loop {
        let mut line = String::new();
        if r.read_line(&mut line).unwrap_or(0) == 0 {
            return;
        }
        let path = line.split_whitespace().nth(1).unwrap_or("").to_string();
        let (mut len, mut ok) = (0usize, false);
        loop {
            line.clear();
            if r.read_line(&mut line).unwrap_or(0) == 0 {
                return;
            }
            let l = line.trim_end();
            if l.is_empty() {
                break;
            }
            if let Some((k, v)) = l.split_once(':') {
                match k.trim().to_ascii_lowercase().as_str() {
                    "content-length" => len = v.trim().parse().unwrap_or(0),
                    "x-objstore-cluster" => ok = v.trim() == secret,
                    _ => {}
                }
            }
        }
        if len > 256 << 20 {
            return;
        }
        let mut body = vec![0u8; len];
        if r.read_exact(&mut body).is_err() {
            return;
        }
        let answer = if !ok {
            Err("not a peer".to_string())
        } else {
            let (tx, rx) = channel();
            let what = path.trim_start_matches("/_cluster/").to_string();
            if ev.send(Ev::Peer { what, body, tx }).is_err() {
                return;
            }
            let one: u64 = 1;
            unsafe { libc::write(wake, (&one as *const u64).cast(), 8) };
            rx.recv().unwrap_or_else(|_| Err("the server stopped".into()))
        };
        let (status, b) = match answer {
            Ok(b) => (200, b),
            Err(e) => (400, e.into_bytes()),
        };
        let head = format!("HTTP/1.1 {status} X\r\nContent-Length: {}\r\n\r\n", b.len());
        if w.write_all(head.as_bytes()).and_then(|_| w.write_all(&b)).is_err() {
            return;
        }
    }
}

fn connect(addr: &str) -> std::io::Result<TcpStream> {
    let a = addr.to_socket_addrs()?.next().ok_or_else(|| std::io::Error::other("no address"))?;
    let s = TcpStream::connect_timeout(&a, Duration::from_secs(1))?;
    s.set_read_timeout(Some(WAIT))?;
    s.set_write_timeout(Some(WAIT))?;
    s.set_nodelay(true)?;
    Ok(s)
}

fn call(c: &mut BufReader<TcpStream>, addr: &str, secret: &str, path: &str, body: &[u8]) -> Result<Vec<u8>, String> {
    let e = |x: std::io::Error| format!("{addr}: {x}");
    let head = format!("POST {path} HTTP/1.1\r\nHost: {addr}\r\nx-objstore-cluster: {secret}\r\nContent-Length: {}\r\n\r\n", body.len());
    let s = c.get_mut();
    s.write_all(head.as_bytes()).map_err(e)?;
    s.write_all(body).map_err(e)?;
    let mut line = String::new();
    c.read_line(&mut line).map_err(e)?;
    let status: u16 = line.split_whitespace().nth(1).and_then(|s| s.parse().ok()).ok_or_else(|| format!("{addr}: no answer"))?;
    let mut len = 0usize;
    let mut close = false;
    loop {
        line.clear();
        c.read_line(&mut line).map_err(e)?;
        let l = line.trim_end();
        if l.is_empty() {
            break;
        }
        if let Some((k, v)) = l.split_once(':') {
            match k.trim().to_ascii_lowercase().as_str() {
                "content-length" => len = v.trim().parse().unwrap_or(0),
                "connection" => close = v.trim().eq_ignore_ascii_case("close"),
                _ => {}
            }
        }
    }
    let mut b = vec![0u8; len];
    c.read_exact(&mut b).map_err(e)?;
    if close {
        return Err(format!("{addr}: closed ({status} {})", String::from_utf8_lossy(&b)));
    }
    if status != 200 {
        return Err(format!("{addr}: {status} {}", String::from_utf8_lossy(&b)));
    }
    Ok(b)
}
