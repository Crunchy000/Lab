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
//! With `writeall`, a write's answer waits until every replica of the set
//! holds its commit durably, and any one node answers a read, while it
//! holds a lease (`../writeall`): replicas from the primary, the primary
//! from its replicas. A replica that is down stops writes until it is back
//! or removed by hand (`remove`); a removed one rejoins by itself once it
//! has caught up. See `core/SQLITE.md`, "Write-all, read-one".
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
    /// Write-all, read-one: a write is answered only once every replica
    /// of the set holds it, and a node answers reads only while it holds a
    /// lease (`../writeall`).
    pub writeall: bool,
    /// How long a read lease lasts (write-all).
    pub lease: Duration,
}

/// A replica's log ends past where this node's did when it was promoted:
/// commits are at that position or later that this node lacks.
const AHEAD_SLACK: u64 = 64;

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
    /// Write-all: this node's read lease from the replica (its answers to
    /// our appends, timed from when we sent them).
    hold: writeall::Holder,
    /// Write-all: the `seq` of its latest answer, echoed as its lease.
    last_ack_seq: u64,
    /// Write-all: the last position it holds that counts towards a write
    /// (answered once it had settled in this term).
    safe_lsn: u64,
}

/// A replica's connection holding more than this unsent, with nothing
/// taken by the replica for `STALLED`, is dropped; one holding more than
/// `MAX_HELD` is dropped whatever it takes.
const MAX_UNSENT: usize = 8 << 20;
const STALLED: Duration = Duration::from_secs(5);
const MAX_HELD: usize = 64 << 20;

pub struct Sock {
    pub s: TcpStream,
    pub rbuf: Vec<u8>,
    pub rat: usize,
    pub wbuf: Vec<u8>,
    pub wat: usize,
    pub dead: bool,
    /// Index into `peers` for an outgoing connection; None for incoming.
    pub peer: Option<usize>,
    /// When the other end last took something (or there was nothing to
    /// take).
    pub took: Instant,
}

impl Sock {
    pub fn new(s: TcpStream, peer: Option<usize>) -> Sock {
        let _ = s.set_nonblocking(true);
        let _ = s.set_nodelay(true);
        Sock { s, rbuf: Vec::new(), rat: 0, wbuf: Vec::new(), wat: 0, dead: false, peer, took: Instant::now() }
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
                Ok(n) => {
                    self.wat += n;
                    self.took = Instant::now();
                }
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
            // A large message sent (a snapshot): give its memory back.
            if self.wbuf.capacity() > 1 << 20 {
                self.wbuf = Vec::new();
            }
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
    /// A replica, durable mode or write-all: the last position the primary
    /// said a read may show (0 after a change of term, until the new
    /// primary says).
    pub commit: u64,
    /// Write-all, on the primary: the replicas a write waits for.
    pub set: writeall::Set,
    /// Write-all, on a replica: its read lease from the primary.
    rep_hold: writeall::Holder,
    /// Write-all: the nodes out of the set as this node's disk has them
    /// (side file `set`), one bit per node id: kept by the primary as it
    /// removes and takes back nodes, and by each replica from the
    /// primary's appends, so a restarted or newly promoted primary starts
    /// with them out instead of waiting for them again.
    out_saved: u64,
    /// Write-all: when this node took up its term (None: at start), so it
    /// does not count towards writes until older leases have run out.
    term_since: Option<Instant>,
    /// Write-all, on the primary: the last position every replica of the
    /// set holds.
    pub all_acked: u64,
    /// Write-all: `all_acked` moved; the replicas are told at once.
    commit_dirty: bool,
    /// Write-all: where this node's log ended (position, term) when it was
    /// promoted; a replica holding more of the old history stops it.
    promo_end: Option<(u64, u64)>,
    /// Write-all: a promoted primary commits nothing until every replica
    /// of its set has answered it (so none holds more than it does).
    established: bool,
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

/// Side file `set`: "out ID ID ...", the nodes out of a write-all set.
fn parse_out(s: &str) -> u64 {
    s.split_whitespace().skip(1).filter_map(|x| x.parse::<u8>().ok()).filter(|&x| x < 64).fold(0, |m, x| m | 1 << x)
}

/// A side file (`meta`, `chain`, `set`): in `dir`, or in the region's superblock.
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
                hold: writeall::Holder::default(),
                last_ack_seq: 0,
                safe_lsn: 0,
            })
            .collect();
        let set = writeall::Set::new(cfg.peers.len(), cfg.lease);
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
            set,
            rep_hold: writeall::Holder::default(),
            out_saved: side_read(&cfg, "set").map_or(0, |s| parse_out(&s)),
            term_since: None,
            all_acked: 0,
            commit_dirty: false,
            promo_end: None,
            established: true,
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

    /// Write-all: why a write would not be answered now (a replica of the
    /// set is not connected), so it is refused before it is committed here.
    pub fn write_blocked(&self) -> Option<String> {
        if !self.cfg.writeall || self.role != Role::Primary {
            return None;
        }
        if !self.established {
            return Some("just promoted: waiting to hear from every node of the set (remove one that is down: POST /remove?node=ID)".into());
        }
        for (i, p) in self.peers.iter().enumerate() {
            if matches!(self.set.state[i], writeall::State::In | writeall::State::Joining(_)) && !p.connected {
                return Some(format!(
                    "node {} is not reachable: writes wait for every node, so they stop until it is back or removed (POST /remove?node={})",
                    p.id, p.id
                ));
            }
        }
        None
    }

    /// Write-all, on the primary: a person removes node `id` (it is down
    /// for good, or to be replaced). Writes stop waiting for it once every
    /// lease it was granted has run out; it rejoins by itself when it is
    /// back and has caught up.
    pub fn remove(&mut self, id: u8) -> Result<String, String> {
        if !self.cfg.writeall {
            return Err("remove is for writeall".into());
        }
        if self.role != Role::Primary {
            return Err("not the primary".into());
        }
        let i = self.peer_of(id).ok_or_else(|| format!("no node {id}"))?;
        let now = Instant::now();
        if !self.set.remove(i, now) {
            return Err(format!("node {id} is already {}", self.set.state[i].name()));
        }
        let wait = match self.set.state[i] {
            writeall::State::Removing(u) => u.saturating_duration_since(now),
            _ => Duration::ZERO,
        };
        eprintln!("sqlrep {}: node {id} removed by hand: writes stop waiting for it in {} ms", self.cfg.id, wait.as_millis());
        self.tick();
        Ok(format!("node {id} removed: writes stop waiting for it in {} ms\n", wait.as_millis()))
    }

    /// Write-all: this node has followed its term long enough that every
    /// lease granted under an older one has run out.
    fn settled(&self) -> bool {
        !self.cfg.writeall || self.term_since.is_none_or(|t| t.elapsed() >= self.set.settle())
    }

    /// Write-all, on the primary: it holds a read lease from at least one
    /// replica of the set (or the set is only itself). A new primary needs
    /// every replica of its set settled before a write counts, so this
    /// runs out before anything is written without this node.
    fn primary_lease(&self, now: Instant) -> bool {
        let mut any = false;
        for (i, p) in self.peers.iter().enumerate() {
            if self.set.required(i) {
                if p.hold.valid(now) {
                    return true;
                }
                any = true;
            }
        }
        !any
    }

    /// Write-all, on the primary: the lease to send replica `i` with the
    /// next append (0: none).
    fn lease_for(&mut self, i: usize) -> u64 {
        if !self.cfg.writeall || self.role != Role::Primary {
            return 0;
        }
        let now = Instant::now();
        let k = self.peers[i].last_ack_seq;
        // Not before the disk has it back in: a restart must not take
        // this node back to a set without it while it holds a lease.
        if k == 0 || !self.set.grantable(i) || !self.primary_lease(now) || self.out_mask() != self.out_saved {
            return 0;
        }
        self.set.granted(i, now);
        k
    }

    /// Write-all: the nodes out of the set, one bit per node id: on the
    /// primary its set's, on a replica as its disk has them.
    fn out_mask(&self) -> u64 {
        if !self.cfg.writeall {
            return 0;
        }
        if self.role != Role::Primary {
            return self.out_saved;
        }
        (0..self.peers.len()).filter(|&i| self.set.state[i] == writeall::State::Out).fold(0, |m, i| m | 1 << self.peers[i].id)
    }

    /// Keep `out` (`out_mask`) in side file `set`, synced, if it changed.
    fn save_out(&mut self, out: u64) {
        if out == self.out_saved {
            return;
        }
        let ids: Vec<String> = (0..64).filter(|b| out >> b & 1 == 1).map(|b| b.to_string()).collect();
        match side_write(&self.cfg, "set", format!("out {}\n", ids.join(" ")).as_bytes(), true) {
            Ok(()) => self.out_saved = out,
            Err(e) => eprintln!("sqlrep {}: keeping the set on the disk: {e}", self.cfg.id),
        }
    }

    /// An append with `seq` is going to replica `i` now.
    fn note_sent(&mut self, i: usize, seq: u64) {
        if self.cfg.writeall {
            let l = self.cfg.lease;
            self.peers[i].hold.sent(seq, Instant::now(), l);
        }
    }

    /// Write-all, on the primary: move `all_acked` to the last position
    /// every replica of the set holds.
    fn update_commit(&mut self) {
        if !self.cfg.writeall || self.role != Role::Primary || !self.settled() {
            return;
        }
        let mut m = self.last_lsn;
        for (i, p) in self.peers.iter().enumerate() {
            if self.set.required(i) {
                m = m.min(p.safe_lsn);
            }
        }
        if m > self.all_acked {
            self.all_acked = m;
            self.commit_dirty = true;
        }
    }

    /// Run `sql` as one transaction on the primary: committed (and fsynced)
    /// here on return, and on its way to the replicas. Its position is the
    /// bookmark a read on a replica can wait for.
    pub fn write(&mut self, sql: &str, params: &[Value]) -> Result<(u64, Rows), String> {
        if self.role != Role::Primary {
            return Err("not the primary".into());
        }
        if !self.established {
            return Err("just promoted: waiting to hear from every node of the set".into());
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
                let lease = self.lease_for(i);
                let out = self.append_out(seq, &prev, lease, &[&self.ring.back().unwrap().b]);
                self.note_sent(i, seq);
                self.send_raw(i, out);
                self.peers[i].next_lsn = lsn + 1;
            }
        }
        // A set of only this node: the commit is already everywhere.
        self.update_commit();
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
                    // A replica that takes nothing (a machine gone without
                    // a word: its connection never fails) must not have
                    // every batch kept for it here until memory runs out:
                    // once much is unsent and it has taken nothing for a
                    // while, the connection is dropped, and the replica
                    // catches up from the ring or a snapshot once back. (A
                    // snapshot larger than the limit is unsent at first
                    // while the replica is taking it.)
                    if s.pending() == 0 {
                        s.took = Instant::now();
                    }
                    if s.wbuf.is_empty() {
                        s.wbuf = bytes; // no copy (a snapshot is large)
                    } else {
                        s.wbuf.extend_from_slice(&bytes);
                    }
                    s.flush();
                    let (behind, idle) = (s.pending(), s.took.elapsed());
                    if !s.dead && (behind > MAX_HELD || (behind > MAX_UNSENT && idle >= STALLED)) {
                        s.dead = true;
                        eprintln!(
                            "sqlrep {}: {} has {} MiB unsent and took nothing for {} ms: dropping the connection",
                            self.cfg.id,
                            self.peers[peer].id,
                            behind >> 20,
                            idle.as_millis()
                        );
                    }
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
    fn append_out(&self, seq: u64, prev: &(u64, u64, [u8; 32]), lease: u64, batches: &[&Batch]) -> Out {
        if self.grpc.is_some() {
            Out::Grpc(crate::grpc::append(self.term, self.cfg.id, seq, (prev.0, prev.1), &prev.2, self.commit_pos(), lease, self.out_mask(), batches))
        } else {
            let mut out = Vec::new();
            proto::encode_append(self.term, self.cfg.id, seq, (prev.0, prev.1), &prev.2, self.commit_pos(), lease, self.out_mask(), batches, &mut out);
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
        let lease = self.lease_for(peer);
        let m = Msg::Append {
            term: self.term,
            leader: self.cfg.id,
            seq,
            prev_lsn: self.last_lsn,
            prev_term: self.last_term,
            prev_chain: if self.chain_known { self.chain } else { ZERO },
            commit: self.commit_pos(),
            lease,
            out: self.out_mask(),
            batches: Vec::new(),
        };
        self.note_sent(peer, seq);
        self.send(peer, &m);
        seq
    }

    /// A message from a peer; the answer, if any, goes back on the same
    /// connection.
    pub fn on_msg(&mut self, m: Msg) -> Option<Msg> {
        match m {
            Msg::Append { term, leader, seq, prev_lsn, prev_term, prev_chain, commit, lease, out, batches } => {
                let r = self.on_append(term, leader, seq, (prev_lsn, prev_term, prev_chain), batches);
                // Who is out of the set, from the primary of this term, kept
                // whether or not this log matches the primary's yet: a node
                // still catching up (restarted, or rejoining) must not keep an
                // older view, or once promoted it would take a node holding
                // answered writes it lacks for one that is out, and overwrite it.
                if self.cfg.writeall && term == self.term && self.role == Role::Replica {
                    self.save_out(out);
                }
                // What a read may show, from the primary of this term, once
                // this log is known to be a part of the primary's.
                if matches!(r, Msg::Ack { .. }) {
                    self.commit = self.commit.max(commit);
                    if self.cfg.writeall {
                        let l = self.cfg.lease;
                        if lease != 0 {
                            self.rep_hold.granted(lease, l);
                        }
                        self.rep_hold.sent(seq, Instant::now(), l);
                    }
                }
                Some(r)
            }
            Msg::Snapshot { term, leader, seq, lsn, lsn_term, chain, data } => {
                let r = self.on_snapshot(term, leader, seq, lsn, lsn_term, chain, data);
                if self.cfg.writeall && matches!(r, Msg::Ack { .. }) {
                    let l = self.cfg.lease;
                    self.rep_hold.sent(seq, Instant::now(), l);
                }
                Some(r)
            }
            Msg::Ack { term, from, seq, lsn, chain, settled } => {
                self.on_ack(term, from, seq, lsn, chain, settled);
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
            // Leases from the old primary end here, and this node does not
            // count towards the new one's writes until any lease the old one
            // granted has run out.
            self.rep_hold.clear();
            self.term_since = Some(Instant::now());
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
        Msg::Ack { term: self.term, from: self.cfg.id, seq, lsn: self.last_lsn, chain: if self.chain_known { self.chain } else { ZERO }, settled: self.settled() }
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
        Msg::Ack { term: self.term, from: self.cfg.id, seq, lsn, chain, settled: self.settled() }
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

    fn on_ack(&mut self, term: u64, from: u8, seq: u64, lsn: u64, chain: [u8; 32], settled: bool) {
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
        if self.cfg.writeall {
            self.on_ack_writeall(i, seq, lsn, settled);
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

    /// Write-all: an answer from replica `i` that holds our log up to `lsn`.
    fn on_ack_writeall(&mut self, i: usize, seq: u64, lsn: u64, settled: bool) {
        let l = self.cfg.lease;
        let p = &mut self.peers[i];
        p.hold.granted(seq, l);
        p.last_ack_seq = p.last_ack_seq.max(seq);
        if settled {
            p.safe_lsn = p.safe_lsn.max(lsn);
        }
        let (id, m, streaming) = (p.id, p.match_lsn, p.next_lsn == self.last_lsn + 1);
        // A removed replica that is back: once it is sent each commit as it
        // happens and is nearly level, writes wait for it again; once it
        // holds everything up to then, it is in the set again.
        if self.set.state[i] == writeall::State::Out && streaming && self.last_lsn.saturating_sub(m) <= AHEAD_SLACK && self.set.join(i, self.last_lsn) {
            eprintln!("sqlrep {}: node {id} is back ({m} of {}): writes wait for it again", self.cfg.id, self.last_lsn);
        }
        if self.set.joined(i, m) {
            eprintln!("sqlrep {}: node {id} has caught up: in the set again", self.cfg.id);
        }
        self.establish();
        self.update_commit();
    }

    /// Write-all, a promoted primary: once every replica of its set has
    /// answered in this term (its log a part of ours), it may commit.
    fn establish(&mut self) {
        if self.established || self.role != Role::Primary {
            return;
        }
        if (0..self.peers.len()).all(|i| !self.set.required(i) || self.peers[i].last_ack_seq != 0) {
            self.established = true;
            self.log("every node of the set has answered: taking writes".into());
            if self.last_lsn == 0 {
                self.first_commit();
            }
        }
    }

    /// A new database's first commit: the table that records the position.
    fn first_commit(&mut self) {
        self.commit("CREATE TABLE IF NOT EXISTS _rep(id INTEGER PRIMARY KEY, lsn INTEGER NOT NULL, term INTEGER NOT NULL)", &[])
            .unwrap_or_else(|e| fatal(format!("first commit: {e}")));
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
        if let (true, Some((pl, pt))) = (self.cfg.writeall, self.promo_end) {
            // Write-all: every answered write is on every node of the set,
            // so a replica holding more of the old history than this node
            // did when promoted may hold answered writes this node lacks
            // (this node had been removed, or the old primary died part way
            // through a write). Never overwrite it: stop leading. Unless a
            // person removed it here: then what only it holds is given up.
            if t < self.term && (t, l) > (pt, pl) && self.set.required(i) {
                let id = self.peers[i].id;
                eprintln!(
                    "sqlrep {}: node {id}'s log ends at {l} (term {t}), past this node's at promotion ({pl}, term {pt}): it may hold answered writes this node lacks. No longer the primary: promote node {id} instead",
                    self.cfg.id
                );
                self.step_down();
                return;
            }
        }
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
            let out = self.append_out(seq, &prev, 0, &bs);
            let last = &self.ring[end - 1];
            prev = (last.b.lsn, last.b.term, last.chain);
            self.note_sent(i, seq);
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
        if term != self.term {
            // Write-all: nothing counts until the old primary's leases, and
            // any it granted, have run out.
            self.term_since = Some(Instant::now());
        }
        self.term = term;
        self.persist_term();
        self.role = Role::Primary;
        self.primary = Some(self.cfg.id);
        self.commit = 0;
        self.all_acked = 0;
        self.rep_hold.clear();
        // Every replica is in the set again, but for those this node's disk
        // has out (removed before, by this node or the primary before it):
        // they rejoin by themselves once caught up.
        self.set = writeall::Set::new(self.peers.len(), self.cfg.lease);
        if self.cfg.writeall {
            for i in 0..self.peers.len() {
                if self.out_saved >> self.peers[i].id & 1 == 1 {
                    self.set.state[i] = writeall::State::Out;
                    eprintln!("sqlrep {}: node {} was removed before: out of the set until it has caught up", self.cfg.id, self.peers[i].id);
                }
            }
        }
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
            self.peers[i].safe_lsn = 0;
            self.peers[i].last_ack_seq = 0;
            self.peers[i].hold.clear();
            if self.peers[i].connected {
                self.probe(i);
            }
        }
        self.next_hb = Instant::now() + self.cfg.hb;
        if self.last_lsn == 0 && self.established {
            // A new database: its first commit makes the table that records
            // the position.
            self.first_commit();
        }
        self.log(format!("primary (log ends at {} t{})", self.last_lsn, self.last_term));
    }

    pub fn promote(&mut self) -> Result<u64, String> {
        if self.role == Role::Primary {
            return Err("already the primary".into());
        }
        let term = if self.cfg.durable { self.take_over_archive()? } else { self.term + 1 };
        let end = (self.last_lsn, self.last_term);
        // Write-all: nothing is committed in the new term until every
        // replica has answered, so a primary that stops (a replica holds
        // more) leaves no commit of its own behind.
        self.established = !self.cfg.writeall;
        self.become_primary(term);
        self.promo_end = Some(end);
        Ok(self.term)
    }

    /// Stop being the primary (write-all: a replica holds commits this
    /// node lacks).
    fn step_down(&mut self) {
        self.established = true;
        self.role = Role::Replica;
        self.primary = None;
        self.promo_end = None;
        if let Some(a) = self.archive.as_mut() {
            a.restart();
        }
        for p in &mut self.peers {
            p.next_lsn = 0;
        }
    }

    /// Reads hold back until a position is safe (durable mode, write-all).
    pub fn gated(&self) -> bool {
        self.cfg.durable || self.cfg.writeall
    }

    /// On the primary: the last position a read may show, as told to the
    /// replicas: what the archive holds (durable), what every replica of
    /// the set holds (write-all), the lesser of the two with both.
    pub fn commit_pos(&self) -> u64 {
        if self.role != Role::Primary || !self.gated() {
            return 0;
        }
        let mut c = u64::MAX;
        if self.cfg.durable {
            c = c.min(self.archive.as_ref().map(|a| a.archived).unwrap_or(0));
        }
        if self.cfg.writeall {
            c = c.min(self.all_acked);
        }
        c
    }

    /// The last position a read on this node may show now: on the
    /// primary `commit_pos`, on a replica what the primary last said; with
    /// write-all, 0 while this node holds no lease.
    pub fn safe(&self) -> u64 {
        if !self.gated() {
            return u64::MAX;
        }
        let now = Instant::now();
        match self.role {
            Role::Primary if self.cfg.writeall && !self.primary_lease(now) => 0,
            Role::Primary => self.commit_pos(),
            Role::Replica if self.cfg.writeall && !self.rep_hold.valid(now) => 0,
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
        if self.cfg.writeall {
            for i in self.set.tick(t, |_| true) {
                eprintln!("sqlrep {}: node {} is out of the set: writes no longer wait for it", self.cfg.id, self.peers[i].id);
            }
            self.save_out(self.out_mask());
            self.establish();
            self.update_commit();
        }
        // A position every replica holds goes out at once, so reads waiting
        // for it on the replicas are answered.
        if t >= self.next_hb || std::mem::take(&mut self.commit_dirty) {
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

    /// Write-all in `/status`: what reads may show here, whether this node
    /// holds its lease, and on the primary every replica's place in the set.
    fn writeall_status(&self) -> String {
        if !self.cfg.writeall {
            return "null".into();
        }
        let now = Instant::now();
        let lease = match self.role {
            Role::Primary => self.primary_lease(now),
            Role::Replica => self.rep_hold.valid(now),
        };
        let set = if self.role == Role::Primary { self.set.json(|i| self.peers[i].id.to_string()) } else { "null".into() };
        format!(
            "{{\"commit\":{},\"safe\":{},\"lease\":{lease},\"settled\":{},\"set\":{set}}}",
            match self.role {
                Role::Primary => self.all_acked,
                Role::Replica => self.commit,
            },
            self.safe(),
            self.settled()
        )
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
            "{{\"id\":{},\"role\":\"{}\",\"term\":{},\"primary\":{},\"lsn\":{},\"lsn_term\":{},\"chain\":\"{}\",\"heard_ms\":{},\"snapshots_installed\":{},\"durable\":{},\"writeall\":{},\"archive\":{},\"region\":{},\"peers\":[{}]}}\n",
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
            if self.cfg.durable {
                match self.role {
                    Role::Primary => self.archive.as_ref().map(|a| a.archived).unwrap_or(0) as i64,
                    Role::Replica => self.commit as i64,
                }
            } else {
                -1
            },
            self.writeall_status(),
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
