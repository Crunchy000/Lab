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
//! **Write-all, read-one** (`writeall`, `Wa` below, the rules in
//! `../writeall`): a change is acknowledged only once *every* node of the
//! set has synced it, and a node answers from its own disk with no peer
//! asked, while it holds a lease: a recent word from a peer that is in its
//! set that it is still in theirs. A node that is down stops writes until
//! it is back or a person removes it (`/_objstore/remove?node=N`, sent on
//! to the others); a removed node that is back rejoins by itself, after
//! catching up from each peer.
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
use std::collections::VecDeque;
use std::time::{Duration, Instant};

/// How long a write or a read waits for a peer before giving up on it.
const WAIT: Duration = Duration::from_secs(10);
/// A peer that failed is not tried again for this long (writes go on with
/// the other; it catches up when it is back).
const BACKOFF: Duration = Duration::from_secs(2);
/// How often each bucket is compared with each peer.
const CATCH_UP: Duration = Duration::from_secs(20);
/// Catching up: versions fetched a request; chunk bytes a request; how
/// long each turn of the server's loop spends copying.
const FETCH: usize = 64;
const FETCH_MAX: usize = 1024;
const FETCH_BYTES: usize = 2 << 20;
const CHUNKS_ASK: usize = 1 << 20;
const STEP: Duration = Duration::from_millis(50);
/// A peer's connection to this node, quiet this long, is closed.
const PEER_IDLE: Duration = Duration::from_secs(30);
/// Write-all: how often each peer is asked for a lease.
const HB: Duration = Duration::from_millis(250);
/// Write-all: a peer that has not answered a lease request in this long is
/// taken as down for new writes: they are refused at once (503) until it
/// answers again or is removed, rather than each waiting `WAIT` for it. A
/// peer answers a lease request at once, also while it waits on others.
const HB_WAIT: Duration = Duration::from_secs(2);

/// What the server's thread waits on: a peer's answer to one of its
/// requests, or a peer's request to it.
enum Ev {
    Reply { round: u64, peer: usize, r: Result<Vec<u8>, String> },
    /// `from`: the node id the peer named (`x-objstore-node`).
    Peer { what: String, body: Vec<u8>, from: Option<u8>, tx: Sender<Result<Vec<u8>, String>> },
}

struct Job {
    path: &'static str,
    body: Vec<u8>,
    round: u64,
}

pub struct Peer {
    pub addr: String,
    tx: SyncSender<Job>,
    /// Write-all: lease requests, on a connection of their own, so that
    /// one never waits behind chunks being copied to the peer (a lease
    /// lapsing that way turned every request away at once under load).
    hb: SyncSender<Job>,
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
    /// The copy from a peer under way, a step each turn; the peers the
    /// periodic catch-up has still to copy from.
    pull: Option<Pull>,
    periodic: Vec<usize>,
    /// Write-all, read-one; None: 2 of 3.
    pub wa: Option<Wa>,
}

/// Write-all, read-one: this node's view of the set, and its leases.
pub struct Wa {
    pub set: writeall::Set,
    me: u8,
    /// Each peer's node id, from its answers.
    ids: Vec<Option<u8>>,
    /// Each peer's view of the set as of its last answer: (node id, state).
    views: Vec<Vec<(u8, u8)>>,
    /// This node's lease from each peer.
    hold: Vec<writeall::Holder>,
    /// The round of the lease request out to each peer.
    hb_out: Vec<Option<(u64, Instant)>>,
    next_hb: Instant,
    /// Marks handed out to joining nodes.
    gen: u64,
    /// Per peer: the mark it gave this node while it joins there, and the
    /// last mark this node caught up to (everything the peer held).
    want: Vec<u64>,
    caught: Vec<u64>,
    /// Each peer's address, hashed: how the superblock's note names it.
    hashes: Vec<[u8; 4]>,
    /// The note last kept in the superblock: the peers out of the set,
    /// so that a restart does not bring them back in (and stop writes).
    saved: [u8; store::NOTE],
}

/// A state on the wire.
fn code(s: writeall::State) -> u8 {
    match s {
        writeall::State::In => 0,
        writeall::State::Joining(_) => 1,
        writeall::State::Removing(_) => 2,
        writeall::State::Expired => 3,
        writeall::State::Out => 4,
    }
}

impl Wa {
    fn peer(&self, id: u8) -> Option<usize> {
        self.ids.iter().position(|x| *x == Some(id))
    }

    /// Peer `j`'s state for node `id`, as it last said.
    fn view(&self, j: usize, id: u8) -> Option<u8> {
        self.views[j].iter().find(|(n, _)| *n == id).map(|(_, c)| *c)
    }

    /// The note for the superblock: each peer out of the set, as its
    /// address hashed (4 bytes) and node id; at most 5.
    fn note(&self) -> [u8; store::NOTE] {
        let mut n = [0u8; store::NOTE];
        let out = (0..self.set.state.len()).filter_map(|i| Some((i, self.ids[i]?))).filter(|&(i, _)| self.set.state[i] == writeall::State::Out);
        for (k, (i, id)) in out.take(5).enumerate() {
            n[1 + k * 5..5 + k * 5].copy_from_slice(&self.hashes[i]);
            n[5 + k * 5] = id;
            n[0] = k as u8 + 1;
        }
        n
    }

    /// Peer `i` is fully in the set here (a lease from it counts).
    fn member(&self, i: usize) -> bool {
        matches!(self.set.state[i], writeall::State::In | writeall::State::Joining(_))
    }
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
    pub fn new(peers: &[String], port: u16, secret: String, me: u8, writeall: Option<Duration>) -> std::io::Result<Cluster> {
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
        let peers: Vec<Peer> = peers
            .iter()
            .enumerate()
            .map(|(i, a)| {
                let (tx, rx) = sync_channel::<Job>(64);
                let down = Arc::new(AtomicBool::new(false));
                let (addr, sec, t, d) = (a.clone(), secret.clone(), ev_tx.clone(), down.clone());
                std::thread::spawn(move || worker(i, me, addr, sec, rx, t, d));
                let (hb, rx) = sync_channel::<Job>(4);
                let (addr, sec, t, d) = (a.clone(), secret.clone(), ev_tx.clone(), down.clone());
                std::thread::spawn(move || worker(i, me, addr, sec, rx, t, d));
                Peer { addr: a.clone(), tx, hb, down }
            })
            .collect();
        let n = peers.len();
        let wa = writeall.map(|lease| Wa {
            set: writeall::Set::new(n, lease),
            me,
            ids: vec![None; n],
            views: vec![Vec::new(); n],
            hold: (0..n).map(|_| writeall::Holder::default()).collect(),
            hb_out: vec![None; n],
            next_hb: Instant::now(),
            gen: 0,
            want: vec![0; n],
            caught: vec![0; n],
            hashes: peers.iter().map(|p| store::sha(p.addr.as_bytes())[..4].try_into().unwrap()).collect(),
            saved: [0; store::NOTE],
        });
        Ok(Cluster { peers, ev, round: 0, wake, last_catch_up: None, pull: None, periodic: Vec::new(), wa })
    }

    /// A peer's request, answered by the server's thread.
    fn answer(&mut self, store: &mut Store, what: &str, body: &[u8], from: Option<u8>) -> Result<Vec<u8>, String> {
        if let Some(wa) = self.wa.as_mut() {
            match what {
                "hb" => return Ok(serve_hb(wa, body)),
                "remove" => {
                    let id = *body.first().ok_or("a bad request")?;
                    return remove_here(wa, id).map(|m| m.into_bytes());
                }
                // A node removed here does not store its changes here: it
                // must not complete a write without the nodes still in.
                "apply" if from.and_then(|f| wa.peer(f)).is_some_and(|i| !wa.set.required(i)) => {
                    let n = Dec(body).u32().unwrap_or(0) as usize;
                    let mut e = Enc::default();
                    for _ in 0..n {
                        e.u8(3).u64(0);
                    }
                    return Ok(e.0);
                }
                _ => {}
            }
        }
        serve(store, what, body)
    }

    /// An answer to a request nobody waits on: a lease request's.
    fn on_reply(&mut self, round: u64, peer: usize, r: Result<Vec<u8>, String>) {
        let Some(wa) = self.wa.as_mut() else { return };
        if wa.hb_out[peer].map(|(r, _)| r) != Some(round) {
            return;
        }
        wa.hb_out[peer] = None;
        let Ok(b) = r else { return };
        let mut d = Dec(&b);
        let (Some(id), Some(granted), Some(st), Some(gen), Some(n)) = (d.u8(), d.u8(), d.u8(), d.u64(), d.u8()) else { return };
        wa.ids[peer] = Some(id);
        wa.views[peer] = (0..n).filter_map(|_| Some((d.u8()?, d.u8()?))).collect();
        if granted == 1 {
            let l = wa.set.lease;
            wa.hold[peer].granted(round, l);
        }
        if st == 1 && gen > wa.caught[peer] {
            wa.want[peer] = gen;
        }
    }

    // ---------------------------------------------------- write-all --

    /// Write-all, each turn of the server's loop: ask each peer for a
    /// lease, move removals on, and catch up from a peer this node is
    /// joining.
    pub fn writeall_tick(&mut self, store: &mut Store) {
        let Some(wa) = self.wa.as_mut() else { return };
        let now = Instant::now();
        // Removals: out once every other node still in has it expired too.
        let ids = wa.ids.clone();
        let views = wa.views.clone();
        let req: Vec<bool> = (0..wa.set.state.len()).map(|j| wa.set.required(j)).collect();
        let agree = |i: usize| {
            let Some(id) = ids[i] else { return false };
            (0..req.len()).filter(|&j| j != i && req[j]).all(|j| views[j].iter().any(|&(n, c)| n == id && c >= 3))
        };
        for i in wa.set.tick(now, agree) {
            println!("objstore: node {} is out of the set: writes no longer wait for it", ids[i].map_or(-1, |x| x as i32));
            // A peer may have refused this node a lease while it waited
            // for the one leaving: ask again now, not at the next turn.
            wa.next_hb = now;
        }
        // Who is out, kept on the disk: a lease is granted only once the
        // disk says the asker is back in (`serve_hb`).
        let note = wa.note();
        if note != wa.saved {
            match store.set_super_note(note) {
                Ok(()) => wa.saved = note,
                Err(e) => println!("objstore: keeping the set on the disk: {e}"),
            }
        }
        self.send_hbs();
        // Joining a peer's set again: everything it holds, then say so
        // (a step at a time, `catch_up`).
        if self.pull.as_ref().is_some_and(|p| p.rejoin.is_none() && p.listed == 0) {
            // A periodic copy not yet under way gives way to a rejoin.
            if let Some(p) = self.pull.take() {
                self.periodic.push(p.peer);
            }
        }
        if self.pull.is_none() {
            let Some(wa) = self.wa.as_ref() else { return };
            if let Some(i) = (0..self.peers.len()).find(|&i| wa.want[i] > wa.caught[i]) {
                self.pull = Some(Pull::new(i, Some(wa.want[i])));
            }
        }
    }

    /// Write-all: ask each peer for a lease, every `HB`. Called each turn
    /// of the server's loop and while it waits on a peer: a wait as long as
    /// a lease (a busy peer, a large put) must not let this node's leases
    /// run out, which turns every request here away with 503 at once.
    fn send_hbs(&mut self) {
        let Some(wa) = self.wa.as_mut() else { return };
        let now = Instant::now();
        if now < wa.next_hb {
            return;
        }
        wa.next_hb = now + HB;
        for i in 0..self.peers.len() {
            if wa.hb_out[i].is_some_and(|(_, t)| now.duration_since(t) < WAIT) {
                continue;
            }
            self.round += 1;
            let mut b = Enc::default();
            b.u8(wa.me).u64(wa.caught[i]);
            if self.peers[i].hb.try_send(Job { path: "/_cluster/hb", body: b.0, round: self.round }).is_ok() {
                let l = wa.set.lease;
                wa.hold[i].sent(self.round, now, l);
                wa.hb_out[i] = Some((self.round, now));
            }
        }
    }

    /// Write-all: this node may answer from its own disk (it holds a lease
    /// from a peer fully in its set, or no peer is in it).
    pub fn read_lease(&self) -> bool {
        let Some(wa) = &self.wa else { return true };
        let now = Instant::now();
        let mut any = false;
        for i in 0..self.peers.len() {
            if wa.member(i) {
                if wa.hold[i].valid(now) {
                    return true;
                }
                any = true;
            }
        }
        !any && (0..self.peers.len()).all(|i| !wa.set.required(i))
    }

    /// Write-all: the peers this node had removed before it last stopped
    /// (the superblock's note) start out of the set; they rejoin by
    /// themselves once caught up, as after a removal.
    pub fn load_removed(&mut self, store: &Store) {
        let Some(wa) = self.wa.as_mut() else { return };
        let n = store.super_note();
        for k in 0..(n[0] as usize).min(5) {
            let (h, id) = (&n[1 + k * 5..5 + k * 5], n[5 + k * 5]);
            if let Some(i) = wa.hashes.iter().position(|x| x == h) {
                wa.ids[i] = Some(id);
                wa.set.state[i] = writeall::State::Out;
                println!("objstore: node {id} ({}) was removed before this node stopped: out of the set until it has caught up", self.peers[i].addr);
            }
        }
        wa.saved = wa.note();
    }

    /// Write-all: why a write would not be acknowledged now.
    pub fn write_blocked(&self) -> Option<String> {
        let wa = self.wa.as_ref()?;
        let now = Instant::now();
        for (i, p) in self.peers.iter().enumerate() {
            let silent = wa.hb_out[i].is_some_and(|(_, t)| now.duration_since(t) >= HB_WAIT);
            if wa.member(i) && (p.down.load(Ordering::Relaxed) || silent) {
                let id = wa.ids[i].map_or_else(|| "?".to_string(), |x| x.to_string());
                return Some(format!(
                    "node {id} ({}) is not reachable: writes wait for every node, so they stop until it is back or removed (/_objstore/remove?node={id})",
                    p.addr
                ));
            }
        }
        None
    }

    /// Write-all: a person removes node `id`, here and on every other node
    /// still in the set.
    pub fn remove(&mut self, store: &mut Store, id: u8) -> Result<String, String> {
        let wa = self.wa.as_mut().ok_or("remove is for writeall")?;
        let mut said = vec![remove_here(wa, id)?];
        let others: Vec<usize> = (0..self.peers.len()).filter(|&j| wa.ids[j] != Some(id) && wa.set.required(j)).collect();
        for j in others {
            match self.ask(store, j, "/_cluster/remove", &[id]) {
                Ok(m) => said.push(format!("{}: {}", self.peers[j].addr, String::from_utf8_lossy(&m))),
                Err(e) => said.push(format!("{}: not told ({e}); writes go on waiting for node {id} until it is", self.peers[j].addr)),
            }
        }
        Ok(said.join("
") + "
")
    }

    /// Write-all in `/_objstore/stats`.
    pub fn status_json(&self) -> String {
        let Some(wa) = &self.wa else { return "null".into() };
        format!(
            "{{\"node\":{},\"lease\":{},\"set\":{}}}",
            wa.me,
            self.read_lease(),
            wa.set.json(|i| wa.ids[i].map_or_else(|| format!("\"{}\"", self.peers[i].addr), |x| x.to_string()))
        )
    }

    /// Answer the peers' requests that are waiting (the server's loop
    /// calls this each turn, and every wait on a peer does too, so two
    /// nodes waiting on each other never stall).
    pub fn serve_waiting(&mut self, store: &mut Store) {
        let mut n = 0u64;
        unsafe { libc::eventfd_read(self.wake, &mut n) };
        while let Ok(e) = self.ev.try_recv() {
            match e {
                Ev::Peer { what, body, from, tx } => {
                    let _ = tx.send(self.answer(store, &what, &body, from));
                }
                Ev::Reply { round, peer, r } => self.on_reply(round, peer, r),
            }
        }
    }

    /// Wait for an answer to round `round`, serving peers meanwhile.
    fn wait(&mut self, store: &mut Store, round: u64, deadline: Instant) -> Option<(usize, Result<Vec<u8>, String>)> {
        loop {
            let left = deadline.checked_duration_since(Instant::now())?;
            // Leases go on being asked for meanwhile (`send_hbs`).
            self.send_hbs();
            let e = match self.ev.recv_timeout(left.min(HB / 5)) {
                Ok(e) => e,
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => continue,
                Err(_) => return None,
            };
            match e {
                Ev::Reply { round: r, peer, r: res } if r == round => return Some((peer, res)),
                Ev::Reply { round: r, peer, r: res } => self.on_reply(r, peer, res),
                Ev::Peer { what, body, from, tx } => {
                    let _ = tx.send(self.answer(store, &what, &body, from));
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
        // The peers a change must be on: one of them (2 of 3), or every
        // one still in the set (write-all).
        let need: Vec<bool> = (0..self.peers.len()).map(|i| self.wa.as_ref().is_some_and(|w| w.set.required(i))).collect();
        let all = self.wa.is_some();
        // Per change: the peers that stored it; the highest fence that refused it.
        let mut stored = vec![vec![false; self.peers.len()]; units.len()];
        let mut fenced = vec![0u64; units.len()];
        let done = |stored: &Vec<Vec<bool>>, u: usize| if all { (0..need.len()).all(|i| !need[i] || stored[u][i]) } else { stored[u].iter().any(|s| *s) };
        let deadline = Instant::now() + WAIT;
        for _ in 0..self.peers.len() {
            let Some((i, r)) = self.wait(store, round, deadline) else { break };
            match r.and_then(|b| parse_results(&b, units.len())) {
                Ok(rs) => {
                    for (u, r) in rs.into_iter().enumerate() {
                        match r {
                            (0, _) => stored[u][i] = true,
                            (1, e) => fenced[u] = fenced[u].max(e),
                            _ => {}
                        }
                    }
                }
                Err(e) => eprintln!("objstore: peer {}: {e}", self.peers[i].addr),
            }
            if (0..units.len()).all(|u| done(&stored, u)) {
                break;
            }
        }
        (0..units.len()).map(|u| if done(&stored, u) { Outcome::Stored } else if fenced[u] > 0 { Outcome::Fenced(fenced[u]) } else { Outcome::Unknown }).collect()
    }

    /// Send a chunk of an object being written to the peers ahead of its
    /// version (a peer keeps it a while for the version to name). Not
    /// waited for: a peer that misses it refuses the version, and the
    /// other peer or the catching up covers it.
    pub fn ship_chunk(&mut self, store: &mut Store, data: &[u8]) {
        let mut unit = Enc::default();
        unit.u8(J_CHUNK).bytes(data);
        let mut body = Enc::default();
        body.u32(1).bytes(&unit.0);
        for i in 0..self.peers.len() {
            // Round 0: nobody waits for the answers.
            let mut job = Job { path: "/_cluster/apply", body: body.0.clone(), round: 0 };
            // Write-all: a peer that misses a chunk could not store the
            // version, so a peer still in the set is waited for (serving
            // the peers meanwhile), not skipped.
            let wait = self.wa.as_ref().is_some_and(|w| w.member(i));
            loop {
                match self.peers[i].tx.try_send(job) {
                    Err(std::sync::mpsc::TrySendError::Full(j)) if wait => {
                        job = j;
                        self.serve_waiting(store);
                        std::thread::sleep(Duration::from_millis(1));
                    }
                    _ => break,
                }
            }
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
        let want = list_from(store, bucket, m)?;
        for part in want.chunks(FETCH) {
            self.fetch_part(store, i, bucket, part)?;
        }
        store.sync().map_err(|x| x.to_string())
    }

    /// The versions themselves, a part at a time (each answer is one
    /// apply's worth: chunks, then versions).
    /// The answer's size: the versions' own bytes.
    fn fetch_part(&mut self, store: &mut Store, i: usize, bucket: &str, part: &[(String, u64)]) -> Result<usize, String> {
        let mut q = Enc::default();
        q.str(bucket).u32(part.len() as u32);
        for (k, vid) in part {
            q.str(k).u64(*vid);
        }
        let unit = self.ask(store, i, "/_cluster/fetch", &q.0)?;
        // The chunks they name that are not here, up to `CHUNKS_ASK` bytes
        // a request; then the versions.
        let mut need: Vec<ChunkRef> = Vec::new();
        let mut d = Dec(&unit);
        while let (Some(_), Some(p)) = (d.u8(), d.bytes()) {
            for c in store::version_chunks(p).unwrap_or_default() {
                if !need.iter().any(|n| n.hash == c.hash) && !store.chunk_ok(&c.hash) {
                    need.push(c);
                }
            }
        }
        let mut at = 0;
        while at < need.len() {
            let (mut n, mut bytes) = (0, 0usize);
            while at + n < need.len() && n < 64 && (n == 0 || bytes + need[at + n].len as usize <= CHUNKS_ASK) {
                bytes += need[at + n].len as usize;
                n += 1;
            }
            let mut q = Enc::default();
            q.u32(n as u32);
            need[at..at + n].iter().for_each(|c| q.0.extend_from_slice(&c.hash));
            at += n;
            let b = self.ask(store, i, "/_cluster/chunks", &q.0)?;
            let mut d = Dec(&b);
            let mut unit = Enc::default();
            while let Some(c) = d.bytes() {
                unit.u8(J_CHUNK).bytes(c);
            }
            apply(store, &[unit.0]);
        }
        let size = unit.len();
        for (s, _) in apply(store, &[unit]) {
            if s != 0 {
                return Err("a peer's versions could not be stored".into());
            }
        }
        Ok(size)
    }

    // --------------------------------------------------- catching up --

    /// Every so often: compare each bucket with each peer, and copy what
    /// this node lacks. Each turn of the server's loop: a step of the copy
    /// under way, if any (a copy of thousands of versions would otherwise
    /// keep the loop from answering anyone for minutes).
    pub fn catch_up(&mut self, store: &mut Store) {
        if self.periodic.is_empty() && !self.last_catch_up.is_some_and(|t| t.elapsed() < CATCH_UP) {
            self.last_catch_up = Some(Instant::now());
            self.periodic = (0..self.peers.len()).rev().collect();
        }
        if self.pull.is_none() {
            if let Some(i) = self.periodic.pop() {
                self.pull = Some(Pull::new(i, None));
            }
        }
        self.step_pull(store);
    }

    /// A copy is under way: the server's loop should not sleep.
    pub fn busy(&self) -> bool {
        self.pull.is_some()
    }

    fn step_pull(&mut self, store: &mut Store) {
        let Some(mut p) = self.pull.take() else { return };
        let t0 = Instant::now();
        let r = loop {
            match self.pull_step(store, &mut p) {
                Ok(false) if t0.elapsed() < STEP => {}
                r => break r,
            }
        };
        let addr = self.peers[p.peer].addr.clone();
        let ms = p.started.elapsed().as_millis();
        match (r, p.rejoin) {
            (Ok(false), _) => {
                if p.said.elapsed() >= Duration::from_secs(5) {
                    p.said = Instant::now();
                    println!("objstore: catching up from {addr}: {} of {} versions copied so far ({ms} ms)", p.copied, p.listed);
                }
                self.pull = Some(p);
            }
            (Ok(true), Some(mark)) => {
                println!("objstore: caught up from {addr} to rejoin its set: {} versions copied in {ms} ms", p.copied);
                if let Some(wa) = self.wa.as_mut() {
                    wa.caught[p.peer] = wa.caught[p.peer].max(mark);
                }
            }
            (Ok(true), None) => {
                if p.copied > 0 {
                    println!("objstore: caught up from {addr}: {} versions copied in {ms} ms", p.copied);
                }
            }
            (Err(e), Some(_)) => eprintln!("objstore: rejoining {addr}: {e}"),
            (Err(e), None) => eprintln!("objstore: catch up from {addr}: {e}"),
        }
    }

    /// One step of copying from a peer everything it has that this node
    /// lacks: its bucket records, then each bucket whose digest differs, a
    /// part of the versions at a time. True once done; an error: some of
    /// it may not have been copied.
    fn pull_step(&mut self, store: &mut Store, p: &mut Pull) -> Result<bool, String> {
        let i = p.peer;
        let e = |x: store::Err| x.to_string();
        if let Some((b, mut left)) = p.todo.pop_front() {
            let part: Vec<(String, u64)> = left.drain(..p.part.min(left.len())).collect();
            if !left.is_empty() {
                p.todo.push_front((b.clone(), left));
            }
            let size = self.fetch_part(store, i, &b, &part).map_err(|x| format!("{b}: {x}"))?;
            p.copied += part.len();
            // As many versions a request as keep its answer near a few MiB.
            if size < FETCH_BYTES / 2 && part.len() == p.part {
                p.part = (p.part * 2).min(FETCH_MAX);
            } else if size > FETCH_BYTES * 2 {
                p.part = (p.part / 2).max(1);
            }
            if p.synced.elapsed() >= Duration::from_secs(1) {
                store.sync().map_err(e)?;
                p.synced = Instant::now();
            }
            return Ok(false);
        }
        if !p.root {
            let mut q = Enc::default();
            q.str("").str("").u8(1);
            let m = self.ask(store, i, "/_cluster/meta", &q.0)?;
            let want = list_from(store, "", &m)?;
            p.queue("", want);
            p.root = true;
            p.buckets = store.buckets.keys().cloned().collect();
            return Ok(false);
        }
        if let Some(b) = p.buckets.pop() {
            let mut q = Enc::default();
            q.str(&b);
            if self.ask(store, i, "/_cluster/digest", &q.0)? == digest(store, &b) {
                return Ok(false);
            }
            let mut q = Enc::default();
            q.str(&b).str("").u8(0);
            let m = self.ask(store, i, "/_cluster/meta", &q.0)?;
            let want = list_from(store, &b, &m).map_err(|x| format!("{b}: {x}"))?;
            p.queue(&b, want);
            return Ok(false);
        }
        store.sync().map_err(e)?;
        Ok(true)
    }
}

/// A copy from one peer of what this node lacks, a step each turn of the
/// server's loop.
pub struct Pull {
    peer: usize,
    /// Rejoining the peer's set: the mark to tell it once done. None: the
    /// periodic catch-up.
    rejoin: Option<u64>,
    /// The bucket records copied, and the buckets listed.
    root: bool,
    buckets: Vec<String>,
    /// Versions to fetch, by bucket; `part` of them a request.
    todo: VecDeque<(String, Vec<(String, u64)>)>,
    part: usize,
    synced: Instant,
    listed: usize,
    copied: usize,
    started: Instant,
    said: Instant,
}

impl Pull {
    fn new(peer: usize, rejoin: Option<u64>) -> Pull {
        let now = Instant::now();
        Pull { peer, rejoin, root: false, buckets: Vec::new(), todo: VecDeque::new(), part: FETCH, synced: now, listed: 0, copied: 0, started: now, said: now }
    }
    fn queue(&mut self, bucket: &str, want: Vec<(String, u64)>) {
        self.listed += want.len();
        if !want.is_empty() {
            self.todo.push_back((bucket.to_string(), want));
        }
    }
}

/// A peer's listing of `bucket` (its bucket records, fences, versions and
/// tombstones): the records, fences and removals applied here; the
/// versions this node lacks returned.
fn list_from(store: &mut Store, bucket: &str, m: &[u8]) -> Result<Vec<(String, u64)>, String> {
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
    Ok(want)
}

/// A peer asks for a lease (`[its id][the mark it has caught up to here]`).
/// The answer: `[this node's id][granted][its state here][mark][n]` and n
/// of `[node id][state]`, this node's view of the set.
fn serve_hb(wa: &mut Wa, body: &[u8]) -> Vec<u8> {
    let mut d = Dec(body);
    let (from, caught) = (d.u8(), d.u64().unwrap_or(0));
    let now = Instant::now();
    let i = from.and_then(|f| wa.peer(f));
    let (mut granted, mut st, mut gen) = (0u8, 0u8, 0u64);
    if let (Some(i), Some(f)) = (i, from) {
        // Back (out, or expired here while another node has already taken
        // it back): writes wait for it from now on; it is granted nothing
        // until it has caught up from here.
        if wa.set.join(i, wa.gen + 1) {
            wa.gen += 1;
            println!("objstore: node {f} is back: writes wait for it again");
        }
        if wa.set.joined(i, caught) {
            println!("objstore: node {f} has caught up: in the set again");
        }
        // A lease only if every other node still in this node's set has it
        // fully in theirs too: then no write leaves it out.
        let others_agree = (0..wa.set.state.len()).filter(|&j| j != i && wa.set.required(j)).all(|j| wa.view(j, f) == Some(0));
        // And only once the disk no longer says it is out here: a restart
        // must not take this node back to a set without it while it holds
        // a lease from here.
        if wa.set.grantable(i) && others_agree && wa.note() == wa.saved {
            wa.set.granted(i, now);
            granted = 1;
        }
        st = code(wa.set.state[i]);
        if let writeall::State::Joining(g) = wa.set.state[i] {
            gen = g;
        }
    }
    let mut e = Enc::default();
    e.u8(wa.me).u8(granted).u8(st).u64(gen);
    let known: Vec<(u8, u8)> = (0..wa.set.state.len()).filter_map(|j| Some((wa.ids[j]?, code(wa.set.state[j])))).collect();
    e.u8(known.len() as u8);
    for (n, c) in known {
        e.u8(n).u8(c);
    }
    e.0
}

/// Start removing node `id` here.
fn remove_here(wa: &mut Wa, id: u8) -> Result<String, String> {
    if id == wa.me {
        return Err("a node does not remove itself".into());
    }
    // Its id is learned from its answers; a node never heard from since
    // this one started is the one peer whose id is not known.
    let i = match wa.peer(id) {
        Some(i) => i,
        None => {
            let unknown: Vec<usize> = (0..wa.ids.len()).filter(|&j| wa.ids[j].is_none()).collect();
            if unknown.len() != 1 {
                return Err(format!("no node {id} known here"));
            }
            wa.ids[unknown[0]] = Some(id);
            unknown[0]
        }
    };
    let now = Instant::now();
    if !wa.set.remove(i, now) {
        return Ok(format!("node {id} is already {}", wa.set.state[i].name()));
    }
    let ms = match wa.set.state[i] {
        writeall::State::Removing(u) => u.saturating_duration_since(now).as_millis(),
        _ => 0,
    };
    println!("objstore: node {id} removed by hand: its lease runs out in {ms} ms");
    Ok(format!("node {id} removed: out of the set once its lease has run out ({ms} ms) and every node still in agrees"))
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
fn worker(i: usize, me: u8, addr: String, secret: String, rx: Receiver<Job>, ev: Sender<Ev>, down: Arc<AtomicBool>) {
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
            r = call(c, me, &addr, &secret, job.path, &job.body);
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
    // A peer gone without a word (a power cut) leaves this connection open
    // and this thread waiting on it: one quiet this long is let go. A peer
    // asks for a lease every 250 ms; an idle one connects again.
    s.set_read_timeout(Some(PEER_IDLE)).ok();
    let Ok(w) = s.try_clone() else { return };
    let mut w = w;
    let mut r = BufReader::new(s);
    loop {
        let mut line = String::new();
        if r.read_line(&mut line).unwrap_or(0) == 0 {
            return;
        }
        let path = line.split_whitespace().nth(1).unwrap_or("").to_string();
        let (mut len, mut ok, mut from) = (0usize, false, None);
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
                    "x-objstore-node" => from = v.trim().parse::<u8>().ok(),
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
            if ev.send(Ev::Peer { what, body, from, tx }).is_err() {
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

fn call(c: &mut BufReader<TcpStream>, me: u8, addr: &str, secret: &str, path: &str, body: &[u8]) -> Result<Vec<u8>, String> {
    let e = |x: std::io::Error| format!("{addr}: {x}");
    let head = format!("POST {path} HTTP/1.1\r\nHost: {addr}\r\nx-objstore-cluster: {secret}\r\nx-objstore-node: {me}\r\nContent-Length: {}\r\n\r\n", body.len());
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
