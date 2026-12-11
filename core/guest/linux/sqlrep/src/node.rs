//! One node of a replicated SQLite (libSQL): the primary runs the app's
//! writes, each committed locally (fsynced) and answered at once, and
//! streams each commit's WAL frames to the replicas as they happen. A
//! replica applies the frames to its own WAL, so its database is the
//! primary's page for page, and serves reads. Nothing waits for a replica:
//! a crash of the primary's machine loses what had not yet reached a
//! replica (usually well under a second; see `core/SQLITE.md`).
//!
//! Each batch carries a running SHA-256 chain hash; every acknowledgement
//! carries the replica's, so a replica that diverged is caught on the spot
//! and rebuilt from a snapshot. A replica that fell behind is replayed from
//! the primary's recent batches, or rebuilt from a snapshot when those are
//! gone. `promote` makes a replica the primary in a new term; an old
//! primary that hears of a newer term becomes a replica (its commits that
//! never reached the new primary are dropped, by a snapshot).
//!
//! With `durable`, a write's answer waits until the archive (object
//! storage, `logship.rs`) holds its commit, and a promoted replica first
//! shuts the old primary out of the archive and takes from it what it
//! lacks (`take_over_archive`): nothing answered is lost.
//!
//! Everything runs on one thread, the owner's event loop (`server.rs`
//! drives it): no locks.

use crate::proto::{self, Batch, Msg};
use crate::sql::{Conn, Rows, Value};
use std::collections::VecDeque;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::fd::{AsRawFd, FromRawFd};
use std::time::{Duration, Instant};

pub const ZERO: [u8; 32] = [0; 32];

pub struct Config {
    pub id: u8,
    /// The node that starts as the primary (until a `promote` elsewhere).
    pub primary: u8,
    /// Every other node: the primary streams to each.
    pub peers: Vec<(u8, SocketAddr)>,
    pub dir: String,
    pub rep_port: u16,
    /// Heartbeat interval (an empty `Append`: liveness, and where each
    /// replica's log ends).
    pub hb: Duration,
    /// A replica this many commits behind is reported (status, log).
    pub max_lag: u64,
    /// Recent batches kept for replicas that fall behind (bytes); past
    /// them a replica gets a snapshot.
    pub ring_bytes: usize,
    /// Checkpoint when the WAL holds this many frames.
    pub ckpt_frames: u32,
    /// fsync the chain file (not needed where every fsync saves all of
    /// `/data` at once, as on the core, or with `region`).
    pub fsync_side: bool,
    /// The database, its WAL and the side files are on a raw disk region
    /// (`region.rs`, opened by `region::init`), not in `dir`.
    pub region: bool,
    /// fsync every commit (synchronous=FULL); false: only at checkpoints.
    pub full_sync: bool,
    pub verbose: bool,
    /// `transport=grpc`: the directory of the nodes' certificates and this
    /// node's key (`grpc.rs`). None: framed TCP (`proto.rs`).
    pub tls: Option<String>,
    /// The durable mode: a write is answered only once the archive holds
    /// its commit, reads show only what the archive holds, the store
    /// refuses a primary that has been replaced, and a promoted replica
    /// first takes from the archive what it lacks. Needs `archive`.
    pub durable: bool,
}

#[derive(PartialEq, Clone, Copy, Debug)]
pub enum Role {
    Primary,
    Replica,
}

pub struct Peer {
    pub id: u8,
    addr: SocketAddr,
    sock: Option<usize>,
    /// The same, with `transport=grpc`.
    link: Option<crate::grpc::Link>,
    pub connected: bool,
    next_try: Instant,
    /// The next position to send it (0: not streaming to it yet).
    next_lsn: u64,
    /// The last position it acknowledged.
    pub match_lsn: u64,
    /// Answers to messages sent before this one are stale.
    resync_seq: u64,
    pub snapshots: u64,
    pub chain_mismatch: u64,
    lag_reported: bool,
}

pub struct Sock {
    pub s: TcpStream,
    pub rbuf: Vec<u8>,
    pub rat: usize,
    pub wbuf: Vec<u8>,
    pub wat: usize,
    pub dead: bool,
    /// Index into `peers` for an outgoing connection; None for incoming.
    pub peer: Option<usize>,
}

impl Sock {
    pub fn new(s: TcpStream, peer: Option<usize>) -> Sock {
        let _ = s.set_nonblocking(true);
        let _ = s.set_nodelay(true);
        Sock { s, rbuf: Vec::new(), rat: 0, wbuf: Vec::new(), wat: 0, dead: false, peer }
    }
    /// Read what is there; false once the other end has closed.
    pub fn fill(&mut self) -> bool {
        let mut b = [0u8; 65536];
        loop {
            match self.s.read(&mut b) {
                Ok(0) => {
                    self.dead = true;
                    return false;
                }
                Ok(n) => self.rbuf.extend_from_slice(&b[..n]),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => return true,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => {
                    self.dead = true;
                    return false;
                }
            }
        }
    }
    pub fn flush(&mut self) {
        while self.wat < self.wbuf.len() {
            match self.s.write(&self.wbuf[self.wat..]) {
                Ok(0) => {
                    self.dead = true;
                    return;
                }
                Ok(n) => self.wat += n,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => {
                    self.dead = true;
                    return;
                }
            }
        }
        if self.wat == self.wbuf.len() {
            self.wbuf.clear();
            self.wat = 0;
        } else if self.wat > 1 << 20 {
            self.wbuf.drain(..self.wat);
            self.wat = 0;
        }
    }
    pub fn pending(&self) -> usize {
        self.wbuf.len() - self.wat
    }
}

/// A message ready to send, in the form of the node's transport.
enum Out {
    Tcp(Vec<u8>),
    Grpc(crate::grpc::pb::ToReplica),
}

struct Entry {
    b: Batch,
    /// The chain hash after this batch.
    chain: [u8; 32],
}

pub struct Node {
    pub cfg: Config,
    pub db: Conn,
    pub role: Role,
    /// Bumped by each promotion; a batch carries the term it was made in.
    pub term: u64,
    pub primary: Option<u8>,
    /// Where this node's log ends (what its database holds).
    pub last_lsn: u64,
    pub last_term: u64,
    /// Running hash of every batch up to `last_lsn` (ZERO with
    /// `chain_known` false: lost in a crash, taken from the primary next).
    pub chain: [u8; 32],
    pub chain_known: bool,
    /// Primary: WAL frames already read into batches.
    shipped: u32,
    ring: VecDeque<Entry>,
    ring_size: usize,
    /// The position and chain just before the oldest kept batch.
    ring_base: (u64, u64, [u8; 32]),
    pub last_heard: Option<Instant>,
    next_hb: Instant,
    seq: u64,
    pub peers: Vec<Peer>,
    pub socks: Vec<Option<Sock>>,
    /// Where primaries connect (TCP; None with `transport=grpc`).
    pub listener: Option<TcpListener>,
    /// `transport=grpc`: the links and the server are here instead.
    pub grpc: Option<crate::grpc::Transport>,
    pub snapshots_installed: u64,
    /// Bumped whenever positions already handed out may stop meaning the
    /// same commits (this node's log is replaced by a snapshot).
    pub epoch: u64,
    /// The archive (object storage, `logship`), written by the primary.
    pub archive: Option<crate::logship::Shipper>,
    /// A replica, durable mode: the last position the primary said the
    /// archive holds (0 after a change of term, until the new primary says).
    pub commit: u64,
}

/// The chain hash after a batch: the same as the archive's (`logship`), so
/// one hash runs from the primary through the replicas to object storage.
fn hash_batch(prev: &[u8; 32], b: &Batch) -> [u8; 32] {
    crate::logship::chain_next(prev, b.lsn, b.term, &b.frames)
}

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 {
        return None;
    }
    let mut o = [0u8; 32];
    for (i, c) in o.iter_mut().enumerate() {
        *c = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(o)
}

/// Open the node's database: `dir/db`, or the one on the region.
fn open_db(cfg: &Config) -> Result<Conn, String> {
    if cfg.region {
        Conn::open_vfs("db", cfg.full_sync, crate::region::VFS_NAME)
    } else {
        Conn::open(&format!("{}/db", cfg.dir), cfg.full_sync)
    }
}

/// A side file (`meta`, `chain`): in `dir`, or in the region's superblock.
fn side_read(cfg: &Config, name: &str) -> Option<String> {
    if cfg.region {
        crate::region::side_read(name).and_then(|b| String::from_utf8(b).ok())
    } else {
        std::fs::read_to_string(format!("{}/{name}", cfg.dir)).ok()
    }
}

/// Replace a side file. On the region it reaches the disk with the next
/// sync even when `sync` is false (the next commit's).
fn side_write(cfg: &Config, name: &str, data: &[u8], sync: bool) -> Result<(), String> {
    if cfg.region {
        crate::region::side_write(name, data, sync)
    } else {
        write_file(&format!("{}/{name}", cfg.dir), data, sync).map_err(|e| e.to_string())
    }
}

fn write_file(path: &str, data: &[u8], sync: bool) -> io::Result<()> {
    let tmp = format!("{path}.tmp");
    let mut f = std::fs::File::create(&tmp)?;
    f.write_all(data)?;
    if sync {
        f.sync_all()?;
    }
    drop(f);
    std::fs::rename(&tmp, path)
}

fn fatal(what: String) -> ! {
    eprintln!("sqlrep: fatal: {what}");
    std::process::exit(70)
}

/// A non-blocking connect: the socket is writable once it is done.
pub fn connect_nb(addr: &SocketAddr) -> io::Result<TcpStream> {
    let SocketAddr::V4(a) = addr else { return Err(io::Error::other("IPv4 only")) };
    unsafe {
        let fd = libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0);
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let s = TcpStream::from_raw_fd(fd);
        s.set_nonblocking(true)?;
        let sin = libc::sockaddr_in {
            sin_family: libc::AF_INET as libc::sa_family_t,
            sin_port: a.port().to_be(),
            sin_addr: libc::in_addr { s_addr: u32::from_ne_bytes(a.ip().octets()) },
            sin_zero: [0; 8],
        };
        let r = libc::connect(fd, &sin as *const _ as *const libc::sockaddr, std::mem::size_of::<libc::sockaddr_in>() as u32);
        if r < 0 {
            let e = io::Error::last_os_error();
            if e.raw_os_error() != Some(libc::EINPROGRESS) {
                return Err(e);
            }
        }
        Ok(s)
    }
}

pub fn so_error(s: &TcpStream) -> i32 {
    let mut e: libc::c_int = 0;
    let mut l = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    let r = unsafe { libc::getsockopt(s.as_raw_fd(), libc::SOL_SOCKET, libc::SO_ERROR, &mut e as *mut _ as *mut libc::c_void, &mut l) };
    if r < 0 {
        return libc::EIO;
    }
    e
}

impl Node {
    pub fn open(cfg: Config) -> Result<Node, String> {
        std::fs::create_dir_all(&cfg.dir).map_err(|e| format!("{}: {e}", cfg.dir))?;
        let mut db = open_db(&cfg)?;
        let (last_lsn, last_term) = read_rep(&mut db);
        let term = side_read(&cfg, "meta")
            .and_then(|s| s.split_whitespace().next().and_then(|x| x.parse().ok()))
            .unwrap_or(0u64)
            .max(last_term);
        let (chain, chain_known) = if last_lsn == 0 {
            (ZERO, true)
        } else {
            match read_side(&cfg, last_lsn).or_else(|| recover_chain(&cfg, &mut db, last_lsn, last_term)) {
                Some(c) => (c, true),
                None => {
                    eprintln!("sqlrep {}: chain hash at {last_lsn} lost in a crash; taking the primary's", cfg.id);
                    (ZERO, false)
                }
            }
        };
        let (listener, grpc) = match &cfg.tls {
            None => {
                let l = TcpListener::bind(("0.0.0.0", cfg.rep_port)).map_err(|e| format!("listen on {}: {e}", cfg.rep_port))?;
                l.set_nonblocking(true).map_err(|e| e.to_string())?;
                (Some(l), None)
            }
            Some(tls) => {
                let ids: Vec<u8> = cfg.peers.iter().map(|p| p.0).collect();
                (None, Some(crate::grpc::Transport::start(cfg.id, &ids, tls, cfg.rep_port, cfg.hb)?))
            }
        };
        let t = Instant::now();
        let peers = cfg
            .peers
            .iter()
            .map(|&(id, addr)| Peer {
                id,
                addr,
                sock: None,
                link: None,
                connected: false,
                next_try: t,
                next_lsn: 0,
                match_lsn: 0,
                resync_seq: 0,
                snapshots: 0,
                chain_mismatch: 0,
                lag_reported: false,
            })
            .collect();
        let n = Node {
            db,
            role: Role::Replica,
            term,
            primary: None,
            last_lsn,
            last_term,
            chain,
            chain_known,
            shipped: 0,
            ring: VecDeque::new(),
            ring_size: 0,
            ring_base: (last_lsn, last_term, chain),
            last_heard: None,
            next_hb: t,
            seq: 0,
            peers,
            socks: Vec::new(),
            listener,
            grpc,
            snapshots_installed: 0,
            epoch: 0,
            archive: None,
            commit: 0,
            cfg,
        };
        n.log(format!("start: log ends at {last_lsn} (term {last_term})"));
        Ok(n)
    }

    /// Take up the configured role (after `archive` is set).
    pub fn start(&mut self) {
        if self.cfg.primary == self.cfg.id {
            self.become_primary(self.term.max(1));
        }
    }

    fn log(&self, m: String) {
        if self.cfg.verbose {
            eprintln!("sqlrep {} [{:?} t{}]: {m}", self.cfg.id, self.role, self.term);
        }
    }

    fn persist_term(&self) {
        if let Err(e) = side_write(&self.cfg, "meta", format!("{}\n", self.term).as_bytes(), true) {
            fatal(format!("saving the term: {e}"));
        }
    }

    fn save_side(&self, lsn: u64, chain: &[u8; 32]) {
        // Two lines: this position and the one before, so that a crash
        // between this write and the database's own leaves one that matches.
        let prev = if self.chain_known { format!("{} {}\n", self.last_lsn, hex(&self.chain)) } else { String::new() };
        let s = format!("{lsn} {}\n{prev}", hex(chain));
        if let Err(e) = side_write(&self.cfg, "chain", s.as_bytes(), self.cfg.fsync_side) {
            fatal(format!("saving the chain hash: {e}"));
        }
    }

    /// Commits each replica is behind (connected ones; None while unknown).
    pub fn lag(&self, p: &Peer) -> Option<u64> {
        (self.role == Role::Primary && p.connected && p.next_lsn != 0).then(|| self.last_lsn.saturating_sub(p.match_lsn))
    }

    // ------------------------------------------------------------ writes --

    /// Run `sql` as one transaction on the primary: committed (and fsynced)
    /// here on return, and on its way to the replicas. Its position is the
    /// bookmark a read on a replica can wait for.
    pub fn write(&mut self, sql: &str, params: &[Value]) -> Result<(u64, Rows), String> {
        if self.role != Role::Primary {
            return Err("not the primary".into());
        }
        self.commit(sql, params)
    }

    fn commit(&mut self, sql: &str, params: &[Value]) -> Result<(u64, Rows), String> {
        let lsn = self.last_lsn + 1;
        self.db.exec("BEGIN IMMEDIATE")?;
        let r = self.db.query_with(sql, params).and_then(|rows| {
            if !self.db.in_txn() {
                return Err("transaction control (BEGIN/COMMIT) is not allowed here".into());
            }
            // The position goes in the same commit as the data, so the two
            // can never disagree, on any node.
            self.db.query_with(
                "INSERT OR REPLACE INTO _rep(id, lsn, term) VALUES(0, ?, ?)",
                &[Value::Int(lsn as i64), Value::Int(self.term as i64)],
            )?;
            Ok(rows)
        });
        let rows = match r {
            Ok(rows) => rows,
            Err(e) => {
                if self.db.in_txn() {
                    let _ = self.db.exec("ROLLBACK");
                }
                return Err(e);
            }
        };
        if let Err(e) = self.db.exec("COMMIT") {
            if self.db.in_txn() {
                let _ = self.db.exec("ROLLBACK");
            }
            return Err(e);
        }
        // Committed here: from now on its frames must reach the replicas.
        let fc = self.db.frame_count().unwrap_or_else(|e| fatal(e));
        let mut frames = Vec::new();
        self.db.read_frames(self.shipped + 1, fc, &mut frames).unwrap_or_else(|e| fatal(e));
        self.shipped = fc;
        let b = Batch { lsn, term: self.term, frames };
        let chain = hash_batch(&self.chain, &b);
        self.save_side(lsn, &chain);
        let prev = (self.last_lsn, self.last_term, if self.chain_known { self.chain } else { ZERO });
        self.last_lsn = lsn;
        self.last_term = self.term;
        self.chain = chain;
        self.chain_known = true;
        if let Some(a) = self.archive.as_mut() {
            a.add(b.lsn, b.term, &b.frames, chain, prev.2);
        }
        self.push_ring(b, chain);
        for i in 0..self.peers.len() {
            if self.peers[i].connected && self.peers[i].next_lsn == lsn {
                let seq = self.next_seq();
                let out = self.append_out(seq, &prev, &[&self.ring.back().unwrap().b]);
                self.send_raw(i, out);
                self.peers[i].next_lsn = lsn + 1;
            }
        }
        // The frames are in hand: the WAL can be emptied.
        if self.shipped >= self.cfg.ckpt_frames {
            self.db.checkpoint().unwrap_or_else(|e| fatal(e));
            self.shipped = 0;
        }
        Ok((lsn, rows))
    }

    fn push_ring(&mut self, b: Batch, chain: [u8; 32]) {
        self.ring_size += b.frames.len() + 64;
        self.ring.push_back(Entry { b, chain });
        while self.ring_size > self.cfg.ring_bytes && self.ring.len() > 1 {
            let e = self.ring.pop_front().unwrap();
            self.ring_size -= e.b.frames.len() + 64;
            self.ring_base = (e.b.lsn, e.b.term, e.chain);
        }
    }

    fn reset_ring(&mut self) {
        self.ring.clear();
        self.ring_size = 0;
        self.ring_base = (self.last_lsn, self.last_term, self.chain);
    }

    // --------------------------------------------------------- messages --

    fn send_raw(&mut self, peer: usize, out: Out) {
        match out {
            Out::Tcp(bytes) => {
                let Some(si) = self.peers[peer].sock else { return };
                if let Some(s) = self.socks[si].as_mut() {
                    s.wbuf.extend_from_slice(&bytes);
                    s.flush();
                }
            }
            Out::Grpc(m) => {
                if let Some(l) = &self.peers[peer].link {
                    l.send(m);
                }
            }
        }
    }

    fn send(&mut self, peer: usize, m: &Msg) {
        if let Some(l) = &self.peers[peer].link {
            l.send_msg(m);
            return;
        }
        let mut out = Vec::new();
        proto::encode(m, &mut out);
        self.send_raw(peer, Out::Tcp(out));
    }

    /// An `Append` of borrowed batches (the ring's), as this node's
    /// transport sends it.
    fn append_out(&self, seq: u64, prev: &(u64, u64, [u8; 32]), batches: &[&Batch]) -> Out {
        if self.grpc.is_some() {
            Out::Grpc(crate::grpc::append(self.term, self.cfg.id, seq, (prev.0, prev.1), &prev.2, self.durable(), batches))
        } else {
            let mut out = Vec::new();
            proto::encode_append(self.term, self.cfg.id, seq, (prev.0, prev.1), &prev.2, self.durable(), batches, &mut out);
            Out::Tcp(out)
        }
    }

    fn next_seq(&mut self) -> u64 {
        self.seq += 1;
        self.seq
    }

    /// An empty `Append` that asks where replica `i`'s log ends; answers to
    /// anything sent before it are stale from now on.
    fn probe(&mut self, i: usize) {
        let seq = self.heartbeat(i);
        self.peers[i].resync_seq = seq;
        self.peers[i].next_lsn = self.last_lsn + 1;
    }

    fn heartbeat(&mut self, peer: usize) -> u64 {
        let seq = self.next_seq();
        let m = Msg::Append {
            term: self.term,
            leader: self.cfg.id,
            seq,
            prev_lsn: self.last_lsn,
            prev_term: self.last_term,
            prev_chain: if self.chain_known { self.chain } else { ZERO },
            commit: self.durable(),
            batches: Vec::new(),
        };
        self.send(peer, &m);
        seq
    }

    /// A message from a peer; the answer, if any, goes back on the same
    /// connection.
    pub fn on_msg(&mut self, m: Msg) -> Option<Msg> {
        match m {
            Msg::Append { term, leader, seq, prev_lsn, prev_term, prev_chain, commit, batches } => {
                let r = self.on_append(term, leader, seq, (prev_lsn, prev_term, prev_chain), batches);
                // What the archive holds, from the primary of this term, once
                // this log is known to be a part of the primary's.
                if matches!(r, Msg::Ack { .. }) {
                    self.commit = self.commit.max(commit);
                }
                Some(r)
            }
            Msg::Snapshot { term, leader, seq, lsn, lsn_term, chain, data } => Some(self.on_snapshot(term, leader, seq, lsn, lsn_term, chain, data)),
            Msg::Ack { term, from, seq, lsn, chain } => {
                self.on_ack(term, from, seq, lsn, chain);
                None
            }
            Msg::Nack { term, from, seq, last_lsn, last_term, diverged } => {
                self.on_nack(term, from, seq, last_lsn, last_term, diverged);
                None
            }
        }
    }

    /// Take up a newer term heard from another node.
    fn adopt(&mut self, term: u64) {
        if term > self.term {
            self.term = term;
            self.persist_term();
            self.commit = 0;
        }
        if self.role == Role::Primary {
            eprintln!("sqlrep {}: another node is the primary in term {term}: now a replica", self.cfg.id);
            self.role = Role::Replica;
            self.primary = None;
            if let Some(a) = self.archive.as_mut() {
                a.restart();
            }
            for p in &mut self.peers {
                p.next_lsn = 0;
            }
        }
    }

    fn nack(&self, seq: u64, diverged: bool) -> Msg {
        Msg::Nack { term: self.term, from: self.cfg.id, seq, last_lsn: self.last_lsn, last_term: self.last_term, diverged }
    }

    fn on_append(&mut self, term: u64, leader: u8, seq: u64, prev: (u64, u64, [u8; 32]), batches: Vec<Batch>) -> Msg {
        if term < self.term || (term == self.term && self.role == Role::Primary) {
            // From an old primary: tell it the term it is behind.
            return self.nack(seq, false);
        }
        self.adopt(term);
        if self.primary != Some(leader) {
            self.log(format!("following {leader}"));
        }
        self.primary = Some(leader);
        self.last_heard = Some(Instant::now());
        if (self.last_lsn, self.last_term) != (prev.0, prev.1) {
            return self.nack(seq, false);
        }
        if prev.2 != ZERO {
            if !self.chain_known {
                self.log(format!("chain hash at {} taken from the primary", self.last_lsn));
                self.chain = prev.2;
                self.chain_known = true;
                self.ring_base.2 = prev.2;
            } else if self.chain != prev.2 {
                eprintln!(
                    "sqlrep {}: chain hash at {} differs from the primary's ({} here, {} there): asking for a snapshot",
                    self.cfg.id,
                    self.last_lsn,
                    hex(&self.chain),
                    hex(&prev.2)
                );
                return self.nack(seq, true);
            }
        }
        for b in batches {
            let chain = hash_batch(&self.chain, &b);
            self.save_side(b.lsn, &chain);
            if let Err(e) = self.db.apply_frames(&b.frames) {
                fatal(format!("applying batch {}: {e}", b.lsn));
            }
            self.last_lsn = b.lsn;
            self.last_term = b.term;
            self.chain = chain;
            self.push_ring(b, chain);
            if self.db.frame_count().unwrap_or(0) >= self.cfg.ckpt_frames {
                self.db.checkpoint().unwrap_or_else(|e| fatal(e));
            }
        }
        Msg::Ack { term: self.term, from: self.cfg.id, seq, lsn: self.last_lsn, chain: if self.chain_known { self.chain } else { ZERO } }
    }

    #[allow(clippy::too_many_arguments)]
    fn on_snapshot(&mut self, term: u64, leader: u8, seq: u64, lsn: u64, lsn_term: u64, chain: [u8; 32], data: Vec<u8>) -> Msg {
        if term < self.term || (term == self.term && self.role == Role::Primary) {
            return self.nack(seq, false);
        }
        self.adopt(term);
        self.primary = Some(leader);
        self.last_heard = Some(Instant::now());
        self.log(format!("installing a snapshot at {lsn} ({} KiB), replacing {} (term {})", data.len() / 1024, self.last_lsn, self.last_term));
        self.install(lsn, lsn_term, chain, &data);
        Msg::Ack { term: self.term, from: self.cfg.id, seq, lsn, chain }
    }

    /// Put a whole database (at `lsn`, `lsn_term`, with chain hash `chain`)
    /// in place of this node's.
    fn install(&mut self, lsn: u64, lsn_term: u64, chain: [u8; 32], data: &[u8]) {
        if self.cfg.region {
            // Close, replace (an empty database first, durably, so a crash
            // part way leaves that, never a mix), reopen.
            drop(std::mem::replace(&mut self.db, Conn::placeholder().unwrap_or_else(|e| fatal(e))));
            if let Err(e) = crate::region::install(data) {
                fatal(format!("writing the snapshot: {e}"));
            }
            self.db = open_db(&self.cfg).unwrap_or_else(|e| fatal(e));
        } else {
            let dir = self.cfg.dir.clone();
            let path = format!("{dir}/db");
            // Close, put the copy in place (the old WAL goes first: its frames
            // must never be replayed onto the new file), reopen.
            let placeholder = Conn::open(&format!("{dir}/swap"), false).unwrap_or_else(|e| fatal(e));
            drop(std::mem::replace(&mut self.db, placeholder));
            let _ = std::fs::remove_file(format!("{path}-wal"));
            if let Err(e) = write_file(&path, data, true) {
                fatal(format!("writing the snapshot: {e}"));
            }
            let fresh = Conn::open(&path, self.cfg.full_sync).unwrap_or_else(|e| fatal(e));
            drop(std::mem::replace(&mut self.db, fresh));
            let _ = std::fs::remove_file(format!("{dir}/swap"));
            let _ = std::fs::remove_file(format!("{dir}/swap-wal"));
        }
        let (l, t) = read_rep(&mut self.db);
        if (l, t) != (lsn, lsn_term) {
            fatal(format!("the snapshot says it is at {l} (term {t}), the primary said {lsn} (term {lsn_term})"));
        }
        let s = format!("{lsn} {}\n", hex(&chain));
        if let Err(e) = side_write(&self.cfg, "chain", s.as_bytes(), self.cfg.fsync_side) {
            fatal(format!("saving the chain hash: {e}"));
        }
        self.chain_known = chain != ZERO;
        self.last_lsn = lsn;
        self.last_term = lsn_term;
        self.chain = chain;
        self.reset_ring();
        self.snapshots_installed += 1;
        self.epoch += 1;
    }

    fn peer_of(&self, id: u8) -> Option<usize> {
        self.peers.iter().position(|p| p.id == id)
    }

    fn on_ack(&mut self, term: u64, from: u8, seq: u64, lsn: u64, chain: [u8; 32]) {
        if term > self.term {
            self.adopt(term);
            return;
        }
        if self.role != Role::Primary {
            return;
        }
        let Some(i) = self.peer_of(from) else { return };
        if seq < self.peers[i].resync_seq {
            return;
        }
        if lsn > self.peers[i].match_lsn || seq == self.peers[i].resync_seq {
            self.peers[i].match_lsn = lsn;
        }
        // Check its chain hash against ours at the same position.
        if chain != ZERO {
            let ours = if lsn == self.last_lsn && self.chain_known {
                Some(self.chain)
            } else {
                self.ring.iter().find(|e| e.b.lsn == lsn).map(|e| e.chain)
            };
            if let Some(o) = ours {
                if o != chain {
                    self.peers[i].chain_mismatch += 1;
                    eprintln!("sqlrep {}: replica {from}'s chain hash at {lsn} differs from ours: sending it a snapshot", self.cfg.id);
                    self.send_snapshot(i);
                    return;
                }
            }
        }
        let lag = self.last_lsn.saturating_sub(self.peers[i].match_lsn);
        let p = &mut self.peers[i];
        if lag > self.cfg.max_lag && !p.lag_reported {
            p.lag_reported = true;
            eprintln!("sqlrep {}: replica {from} is {lag} commits behind (limit {})", self.cfg.id, self.cfg.max_lag);
        } else if lag <= self.cfg.max_lag / 2 && p.lag_reported {
            p.lag_reported = false;
            eprintln!("sqlrep {}: replica {from} has caught up ({lag} behind)", self.cfg.id);
        }
    }

    fn on_nack(&mut self, term: u64, from: u8, seq: u64, last_lsn: u64, last_term: u64, diverged: bool) {
        if term > self.term {
            self.adopt(term);
            return;
        }
        if self.role != Role::Primary {
            return;
        }
        let Some(i) = self.peer_of(from) else { return };
        if seq < self.peers[i].resync_seq {
            return; // answered before our last resend reached it
        }
        if diverged {
            self.send_snapshot(i);
            return;
        }
        self.resync(i, last_lsn, last_term);
    }

    /// Bring replica `i`, whose log ends at (`l`, `t`), up to ours: the
    /// batches after it if we still hold them and it matches, else a snapshot.
    fn resync(&mut self, i: usize, l: u64, t: u64) {
        if (l, t) == (self.last_lsn, self.last_term) {
            self.probe(i);
            return;
        }
        let from = if (l, t) == (self.ring_base.0, self.ring_base.1) {
            Some((0, self.ring_base.2))
        } else {
            self.ring.iter().position(|e| e.b.lsn == l && e.b.term == t).map(|k| (k + 1, self.ring[k].chain))
        };
        let Some((k, prev_chain)) = from else {
            self.send_snapshot(i);
            return;
        };
        self.log(format!("replica {} is at {l}: resending {} batches", self.peers[i].id, self.ring.len() - k));
        // In messages of up to about 4 MiB.
        let mut prev = (l, t, prev_chain);
        let mut first = 0;
        let mut j = k;
        while j < self.ring.len() {
            let mut size = 0;
            let mut end = j;
            while end < self.ring.len() && (end == j || size + self.ring[end].b.frames.len() < 4 << 20) {
                size += self.ring[end].b.frames.len();
                end += 1;
            }
            let seq = self.next_seq();
            if first == 0 {
                first = seq;
            }
            let bs: Vec<&Batch> = self.ring.range(j..end).map(|e| &e.b).collect();
            let out = self.append_out(seq, &prev, &bs);
            let last = &self.ring[end - 1];
            prev = (last.b.lsn, last.b.term, last.chain);
            self.send_raw(i, out);
            j = end;
        }
        self.peers[i].resync_seq = first;
        self.peers[i].next_lsn = self.last_lsn + 1;
    }

    fn send_snapshot(&mut self, i: usize) {
        let data = self.db.snapshot().unwrap_or_else(|e| fatal(e));
        let seq = self.next_seq();
        eprintln!("sqlrep {}: replica {}: sending a snapshot at {} ({} KiB)", self.cfg.id, self.peers[i].id, self.last_lsn, data.len() / 1024);
        let m = Msg::Snapshot {
            term: self.term,
            leader: self.cfg.id,
            seq,
            lsn: self.last_lsn,
            lsn_term: self.last_term,
            chain: if self.chain_known { self.chain } else { ZERO },
            data,
        };
        self.send(i, &m);
        let p = &mut self.peers[i];
        p.resync_seq = seq;
        p.next_lsn = self.last_lsn + 1;
        p.snapshots += 1;
    }

    /// Become the primary in `term`: at start for the configured primary,
    /// or by `promote` (the operator's failover: the old primary must be
    /// down or cut off; commits it made that never reached this node are
    /// lost, and it is rebuilt by a snapshot when it comes back).
    pub fn become_primary(&mut self, term: u64) {
        self.term = term;
        self.persist_term();
        self.role = Role::Primary;
        self.primary = Some(self.cfg.id);
        self.commit = 0;
        let durable = self.cfg.durable;
        if let Some(a) = self.archive.as_mut() {
            a.restart();
            if durable {
                a.eager = true;
                a.fence = Some(crate::objstore::epoch(term, self.cfg.id));
            }
        }
        // Frames already in the WAL were shipped by whoever wrote them.
        self.shipped = self.db.frame_count().unwrap_or_else(|e| fatal(e));
        for i in 0..self.peers.len() {
            self.peers[i].match_lsn = 0;
            self.peers[i].next_lsn = 0;
            if self.peers[i].connected {
                self.probe(i);
            }
        }
        self.next_hb = Instant::now() + self.cfg.hb;
        if self.last_lsn == 0 {
            // A new database: its first commit makes the table that records
            // the position.
            self.commit("CREATE TABLE IF NOT EXISTS _rep(id INTEGER PRIMARY KEY, lsn INTEGER NOT NULL, term INTEGER NOT NULL)", &[])
                .unwrap_or_else(|e| fatal(format!("first commit: {e}")));
        }
        self.log(format!("primary (log ends at {} t{})", self.last_lsn, self.last_term));
    }

    pub fn promote(&mut self) -> Result<u64, String> {
        if self.role == Role::Primary {
            return Err("already the primary".into());
        }
        let term = if self.cfg.durable { self.take_over_archive()? } else { self.term + 1 };
        self.become_primary(term);
        Ok(self.term)
    }

    /// The position the archive holds, as far as this node knows: what a
    /// durable-mode answer may show. The primary's own archive; on a
    /// replica, what the primary last said.
    pub fn durable(&self) -> u64 {
        if !self.cfg.durable {
            return 0;
        }
        match self.role {
            Role::Primary => self.archive.as_ref().map(|a| a.archived).unwrap_or(0),
            Role::Replica => self.commit,
        }
    }

    /// Durable mode, before this replica becomes the primary: shut the old
    /// primary out of the archive, then take from the archive every commit
    /// this node lacks. Every write the old primary answered is in the
    /// archive, so none is lost, whichever replica is promoted. Returns
    /// the term to lead in: above this node's and above the store's.
    ///
    /// The fence comes first: once the store holds the new epoch, nothing
    /// the old primary sends is stored, so what the list then shows is the
    /// end.
    fn take_over_archive(&mut self) -> Result<u64, String> {
        use crate::objstore::epoch;
        let store = self.archive.as_ref().map(|a| a.store.clone()).ok_or("the durable mode needs archive=")?;
        // A term above this node's and above every term the store has seen
        // (this node may not have heard of the last one).
        let seen = store.fence_now().map_err(|e| format!("asking the archive for its epoch: {e}"))?;
        let term = self.term.max(seen >> 8) + 1;
        store.raise_fence(epoch(term, self.cfg.id)).map_err(|e| format!("taking over the archive: {e}"))?;
        // The furthest position any object reaches.
        let mut end = 0u64;
        for p in ["log/", "snap/"] {
            for k in store.list(p).map_err(|e| format!("listing the archive: {e}"))? {
                let name = k.rsplit('/').next().unwrap_or("");
                let mut n = name.split('-').filter_map(|x| x.parse::<u64>().ok());
                let at = if p == "log/" { n.nth(1) } else { n.next() };
                end = end.max(at.unwrap_or(0));
            }
        }
        if end <= self.last_lsn {
            self.log(format!("the archive ends at {end}, this node at {}: nothing to take", self.last_lsn));
            return Ok(term);
        }
        // Rebuild the archive's newest state beside the database (every
        // object, the chain hash and SQLite's own check verified, as for a
        // restore) and put it in place of ours.
        let tmp = format!("{}/takeover", self.cfg.dir);
        let _ = std::fs::remove_dir_all(&tmp);
        let id = self.cfg.id;
        let r = crate::archive::restore(&store, &crate::logship::Target::Latest, &tmp, &mut |m| eprintln!("sqlrep {id}: archive: {m}"))
            .map_err(|e| format!("the archive holds commits up to {end} that this node lacks, and they could not be restored: {e}"))?;
        if (r.term, r.lsn) > (self.last_term, self.last_lsn) {
            let data = std::fs::read(format!("{tmp}/db")).map_err(|e| e.to_string())?;
            eprintln!("sqlrep {id}: taking {} commits from the archive (this node ends at {}, the archive at {})", r.lsn.saturating_sub(self.last_lsn), self.last_lsn, r.lsn);
            self.install(r.lsn, r.term, r.chain, &data);
        }
        let _ = std::fs::remove_dir_all(&tmp);
        Ok(term)
    }

    /// The archive's store refused this primary: another node has taken
    /// over (`take_over_archive`). Stop being the primary.
    pub fn check_fenced(&mut self) {
        if self.role == Role::Primary && self.archive.as_ref().map(|a| a.fenced).unwrap_or(false) {
            eprintln!("sqlrep {}: the archive refused this primary (term {}): another node has taken over; now a replica", self.cfg.id, self.term);
            self.role = Role::Replica;
            self.primary = None;
            for p in &mut self.peers {
                p.next_lsn = 0;
            }
        }
    }

    // ------------------------------------------------------------- time --

    /// Timers: heartbeats, reconnecting.
    pub fn tick(&mut self) {
        if self.role != Role::Primary {
            return;
        }
        let t = Instant::now();
        if t >= self.next_hb {
            for i in 0..self.peers.len() {
                if self.peers[i].connected && self.peers[i].next_lsn != 0 {
                    self.heartbeat(i);
                }
            }
            self.next_hb = t + self.cfg.hb;
        }
        for i in 0..self.peers.len() {
            if self.peers[i].sock.is_none() && self.peers[i].link.is_none() && t >= self.peers[i].next_try {
                self.peers[i].next_try = t + Duration::from_millis(200);
                if let Some(g) = self.grpc.as_mut() {
                    self.peers[i].link = Some(g.connect(i, self.peers[i].id, self.peers[i].addr));
                    self.peers[i].connected = false;
                } else if let Ok(s) = connect_nb(&self.peers[i].addr) {
                    let si = self.add_sock(Sock::new(s, Some(i)));
                    self.peers[i].sock = Some(si);
                    self.peers[i].connected = false;
                }
            }
        }
    }

    pub fn add_sock(&mut self, s: Sock) -> usize {
        if let Some(k) = self.socks.iter().position(|x| x.is_none()) {
            self.socks[k] = Some(s);
            k
        } else {
            self.socks.push(Some(s));
            self.socks.len() - 1
        }
    }

    /// The soonest a timer needs `tick`.
    pub fn next_wake(&self) -> Instant {
        let mut w = Instant::now() + Duration::from_millis(200);
        if self.role == Role::Primary {
            w = w.min(self.next_hb);
            for p in &self.peers {
                if p.sock.is_none() && p.link.is_none() {
                    w = w.min(p.next_try);
                }
            }
        }
        w
    }

    /// An outgoing connection finished connecting (or failed).
    pub fn on_connected(&mut self, si: usize) {
        let Some(s) = self.socks[si].as_mut() else { return };
        let Some(i) = s.peer else { return };
        if self.peers[i].connected {
            return;
        }
        if so_error(&s.s) != 0 {
            s.dead = true;
            return;
        }
        self.peers[i].connected = true;
        self.log(format!("connected to {}", self.peers[i].id));
        if self.role == Role::Primary {
            self.probe(i);
        }
    }

    pub fn drop_sock(&mut self, si: usize) {
        if let Some(s) = self.socks[si].take() {
            if let Some(i) = s.peer {
                if self.peers[i].connected {
                    self.log(format!("lost the connection to {}", self.peers[i].id));
                }
                let p = &mut self.peers[i];
                p.sock = None;
                p.connected = false;
                p.next_lsn = 0;
            }
        }
    }

    /// `transport=grpc`: take what the QUIC thread has left in the inbox
    /// (the loop polls its fd).
    pub fn on_grpc(&mut self) {
        use crate::grpc::Ev;
        let Some(g) = self.grpc.as_ref() else { return };
        for ev in g.inbox.drain() {
            match ev {
                Ev::Up { peer, gen } => {
                    if self.peers[peer].link.as_ref().map(|l| l.gen) != Some(gen) || self.peers[peer].connected {
                        continue;
                    }
                    self.peers[peer].connected = true;
                    self.log(format!("connected to {}", self.peers[peer].id));
                    if self.role == Role::Primary {
                        self.probe(peer);
                    }
                }
                Ev::Down { peer, gen, why } => {
                    if self.peers[peer].link.as_ref().map(|l| l.gen) != Some(gen) {
                        continue;
                    }
                    if self.peers[peer].connected {
                        self.log(format!("lost the connection to {}: {why}", self.peers[peer].id));
                    }
                    let p = &mut self.peers[peer];
                    p.link = None;
                    p.connected = false;
                    p.next_lsn = 0;
                    p.next_try = Instant::now() + Duration::from_millis(200);
                }
                Ev::Reply { peer, gen, msg } => {
                    if self.peers[peer].link.as_ref().map(|l| l.gen) == Some(gen) {
                        self.on_msg(msg);
                    }
                }
                Ev::In { msg, reply } => {
                    if let Some(r) = self.on_msg(msg) {
                        reply.send(&r);
                    }
                }
            }
        }
    }

    /// Read and handle the messages waiting on socket `si`.
    pub fn on_readable(&mut self, si: usize) {
        let Some(s) = self.socks[si].as_mut() else { return };
        s.fill();
        loop {
            let Some(s) = self.socks[si].as_mut() else { return };
            let m = match proto::decode(&mut s.rbuf, &mut s.rat) {
                Ok(Some(m)) => m,
                Ok(None) => break,
                Err(e) => {
                    eprintln!("sqlrep {}: bad message: {e}", self.cfg.id);
                    s.dead = true;
                    break;
                }
            };
            if let Some(reply) = self.on_msg(m) {
                if let Some(s) = self.socks[si].as_mut() {
                    proto::encode(&reply, &mut s.wbuf);
                }
            }
        }
        if let Some(s) = self.socks[si].as_mut() {
            s.flush();
        }
    }

    pub fn status(&self) -> String {
        let peers: Vec<String> = self
            .peers
            .iter()
            .map(|p| {
                format!(
                    "{{\"id\":{},\"connected\":{},\"acked\":{},\"lag\":{},\"snapshots\":{},\"chain_mismatch\":{}}}",
                    p.id,
                    p.connected,
                    p.match_lsn,
                    self.lag(p).map(|l| l as i64).unwrap_or(-1),
                    p.snapshots,
                    p.chain_mismatch
                )
            })
            .collect();
        format!(
            "{{\"id\":{},\"role\":\"{}\",\"term\":{},\"primary\":{},\"lsn\":{},\"lsn_term\":{},\"chain\":\"{}\",\"heard_ms\":{},\"snapshots_installed\":{},\"durable\":{},\"archive\":{},\"region\":{},\"peers\":[{}]}}\n",
            self.cfg.id,
            match self.role {
                Role::Primary => "primary",
                Role::Replica => "replica",
            },
            self.term,
            self.primary.map(|l| l as i64).unwrap_or(-1),
            self.last_lsn,
            self.last_term,
            if self.chain_known { hex(&self.chain) } else { String::new() },
            self.last_heard.map(|t| t.elapsed().as_millis() as i64).unwrap_or(-1),
            self.snapshots_installed,
            if self.cfg.durable { self.durable() as i64 } else { -1 },
            match (&self.archive, self.role) {
                (Some(a), Role::Primary) => a.status(self.last_lsn),
                _ => "null".into(),
            },
            match crate::region::stats() {
                Some((st, what)) => format!(
                    "{{\"layout\":\"{what}\",\"syncs\":{},\"writes\":{},\"bytes\":{},\"superblocks\":{}}}",
                    st.syncs, st.requests, st.bytes, st.sb_writes
                ),
                None => "null".into(),
            },
            if self.role == Role::Primary { peers.join(",") } else { String::new() }
        )
    }
}

/// The position recorded in the database itself (in the same commits as
/// the data, so they can never disagree).
fn read_rep(db: &mut Conn) -> (u64, u64) {
    match db.query("SELECT lsn, term FROM _rep WHERE id = 0") {
        Ok(rows) => match rows.first().map(|r| (&r[0], &r[1])) {
            Some((Value::Int(l), Value::Int(t))) => (*l as u64, *t as u64),
            _ => (0, 0),
        },
        Err(_) => (0, 0),
    }
}

/// A crash between a commit and the chain file's update leaves the file one
/// commit behind. That commit's frames are still the last ones in the WAL
/// (the WAL is checkpointed only after the file is written): hash them on.
fn recover_chain(cfg: &Config, db: &mut Conn, lsn: u64, term: u64) -> Option<[u8; 32]> {
    let prev = read_side(cfg, lsn.checked_sub(1)?)?;
    let fc = db.frame_count().ok()?;
    if fc == 0 {
        return None;
    }
    let mut all = Vec::new();
    db.read_frames(1, fc, &mut all).ok()?;
    let fl = db.frame_len();
    // Commit frames carry the database size (bytes 4..8, big-endian), others 0.
    let commits: Vec<usize> = (0..fc as usize).filter(|&i| all[i * fl + 4..i * fl + 8] != [0, 0, 0, 0]).collect();
    if commits.last() != Some(&(fc as usize - 1)) {
        return None;
    }
    let start = if commits.len() >= 2 { commits[commits.len() - 2] + 1 } else { 0 };
    let b = Batch { lsn, term, frames: all[start * fl..].to_vec() };
    eprintln!("sqlrep: chain hash at {lsn} rebuilt from the WAL (the chain file had {})", lsn - 1);
    Some(hash_batch(&prev, &b))
}

fn read_side(cfg: &Config, lsn: u64) -> Option<[u8; 32]> {
    let s = side_read(cfg, "chain")?;
    for line in s.lines() {
        let mut it = line.split_whitespace();
        if it.next()?.parse::<u64>().ok()? == lsn {
            return unhex(it.next()?);
        }
    }
    None
}
