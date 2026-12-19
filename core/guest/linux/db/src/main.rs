//! `db s3://BUCKET[/PREFIX]?endpoint=A.B.C.D:PORT[&region=R] node=NAME
//! [health=8091] [lease_ms=5000] [idle_s=300] [snap_every=1000]
//! [max_mib=64] [max_gib=10] [steps_k=100000] [peers=on|off] [addr=A.B.C.D:PORT]
//! [zone=ZONE] [standby=on|off]`
//! (Cargo.toml): the machine's db task (`role=db`, `SQLSHARD.md`), a
//! capability task.
//!
//! * **A lease per database** (`db/NAME/lease`, `dbshard::lease`). The
//!   first request for a database that no node holds makes this node take
//!   its lease, once it has run out, and restore the database; this node
//!   renews it every third of a lease while it holds it, and gives it up
//!   (and the database's memory) once no request has come for `idle_s`. It
//!   reads a lease it does not hold only when a request needs it: to find
//!   the owner, again when that owner turns a batch away or cannot be
//!   reached, and every third of a lease while a request waits to take it.
//!   `node=` names this node in the lease objects; the task adds a random
//!   suffix, so no restart reuses a name.
//! * **Requests.** Each run of a function with a database (`db` on its
//!   registry line) opens a link here with `db_open`; the core writes its
//!   tag first, `LAB-DB/1 TENANT NAME`, and
//!   the run writes one JSON batch as `POST /` with its length
//!   (`db::wire`); the answer ends the link. The database is `db/NAME/` in
//!   the store.
//! * **Batches from any node** (`peers=on`, the default; `db::peer`). A
//!   request for a database another node holds goes to that node's db
//!   task, at the address in its lease (`addr=`, or this node's own
//!   address and health port), over a link encrypted and authenticated
//!   with the cluster's key (`DB_PEER_KEY`, else `peer/key` in the store,
//!   made by the first node that needs it); the owner runs it as one of its
//!   own and the answer comes back to the run. So a function's runs can be
//!   on any node. A request for a database no one holds waits up to 2 s
//!   for this node to take it; one the owner answers `retry` (it lost the
//!   database meanwhile) is sent again to wherever it is then, for those
//!   same 2 s; then it is answered `retry`.
//! * **Group commit.** One group in flight per database (`db::shelf`);
//!   batches that arrive meanwhile wait and form the next group. Each
//!   database's groups are counted (`/status`) and told on the console at
//!   most every 10 s.
//! * **Pages, not images** (`dbshard::table`, `SQLSHARD.md`, "Databases
//!   bigger than RAM"). A database is a page table in the store, restored
//!   from its root and its leaves; SQLite's reads fault in chunks of 64
//!   pages as it needs them (the batch runs again once they are here), up
//!   to `max_mib=` of them kept in RAM, a database up to `max_gib=`. With
//!   `region=` on its line the task also keeps chunks on the node's disk
//!   (`db::disk`), each checked by its SHA-256 when read back.
//! * **Failover** (`SQLSHARD.md`, "Failover, end to end"). A request
//!   waits a lease and 2 s for its database to be taken. The lease of a run
//!   that is provably gone is taken at once: another run answers at its
//!   address (`peer::Reply::NotHere`), or it names this node's own address.
//!   Of the nodes waiting out a lease, the one whose warm-up claim stored
//!   restores the database meanwhile (`Shelf::warm`). `POST /drain` gives
//!   every database up, for the next node to take at once.
//! * **A standby in another zone** (`zone=`, `standby=on`, S3 Standard;
//!   `standby_step`). Each database this node holds gets a node of the
//!   directory (`nodes/RUN`) in another zone that follows its log and takes
//!   it over by itself when this node stops; and this node stands by for
//!   others'.
//! * **Health.** Its own TCP port (`health=`) answers `GET /health` 200,
//!   `GET /db/NAME/health` 200 only while it serves database NAME, and
//!   `GET /status` with every lease it knows of and the databases in
//!   memory, with their groups so far. Other nodes' links (`LAB-PEER/1
//!   ...`) come to this port too.
//! * **Where a database is.** On its second listener, if it has one (a
//!   second `listen=`, which the egress task reaches by `link=`), a link
//!   carries one question, `DB NAME`, and its answer: `here EPOCH`, `other
//!   NODE ADDR` (another node holds its lease as this node last read it,
//!   `Lease::elsewhere`; `ADDR` the one in its lease, or `-`) or `nobody`
//!   (no lease, one that ran out, or one this node has not read: it reads
//!   a lease only for a database request, not for this question). The
//!   egress task sends a call to a function whose database another node
//!   holds to that node (`SQLSHARD.md`, "Calls between functions").
//!
//! The store's keys come from `AWS_ACCESS_KEY_ID` and
//! `AWS_SECRET_ACCESS_KEY` (an `env=` file under its own `/secrets/T/`),
//! or, with `keys=imds` on the store's URL, from the EC2 instance's role.

#![no_std]
#![no_main]

extern crate alloc;

extern crate caprt;

caprt::entry!("db", main);

use alloc::collections::BTreeMap;
use core::cell::Cell;
use alloc::format;
use alloc::rc::Rc;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::cell::RefCell;
use core::future::Future;
use core::pin::Pin;
use core::task::{Context, Poll, Waker};

use caprt::exec::{self, Exec};
use caprt::link::Link;
use caprt::net::{self, Tcp};
use caprt::rt::{self, now_us, wall_us, Global};
use alloc::sync::Arc;
use db::disk::{Disk, Region};
use db::peer::{self, Channel, Key, Reply, Request, Side};
use db::shelf::{self, Shelf};
use db::sql::{Limits, Stmt};
use db::wire::{self, Answer};
use dbshard::lease::{self, Lease};
use dbshard::{Cond, Env, PutErr};
use s3cap::s3::{self, S3};

/// The listener for the runs' links, the first descriptor after stdio.
const LISTENER: u32 = 3;
/// Its second listener, if the core gave it one (a second `listen=`):
/// where a database is, asked by the egress task (`link=` to it).
const WHERE: u32 = 4;
/// The largest batch a run may send.
const MAX_REQUEST: usize = 4 << 20;
/// How long a run has to send its batch.
const REQUEST_S: u64 = 30;
/// How long a request waits for this node to take its database, or for
/// an owner that will run it.
const TAKE_WAIT_MS: u64 = 2_000;
/// Where the cluster's key for links between nodes is kept, if not in
/// `DB_PEER_KEY`.
const PEER_KEY: &str = "peer/key";
/// How long a link to another node may take to be set up.
const PEER_CONNECT_US: u64 = 1_000_000;
/// How long a node keeps an idle link to another for its next batch, and
/// how long the other end keeps it (longer, so the node is never the one
/// to find it closed under a batch it sent).
const PEER_KEEP_US: u64 = 20_000_000;
const PEER_IDLE_US: u64 = 60_000_000;
/// The most idle links kept to one node, and links from other nodes served
/// at once.
const PEER_POOL: usize = 16;
const PEER_SESSIONS: u32 = 64;
/// How long a lease this node neither holds nor wants is remembered after
/// its last request (its owner, cached).
const FORGET_US: u64 = 600_000_000;

struct Store {
    s3: S3,
    max_get: usize,
}

impl Env for Store {
    fn now_ms(&self) -> u64 {
        now_us() / 1000
    }
    async fn sleep_ms(&self, ms: u64) {
        exec::sleep_until(now_us() + ms * 1000).await
    }
    async fn get(&self, key: &str) -> Result<Option<(Vec<u8>, String)>, String> {
        Ok(self.s3.get(key, self.max_get).await?.map(|(b, e)| (b, e.unwrap_or_default())))
    }
    async fn put(&self, key: &str, body: &[u8], cond: Cond<'_>) -> Result<String, PutErr> {
        let c = match cond {
            Cond::Match(e) => s3::Cond::Match(e),
            Cond::Absent => s3::Cond::Absent,
        };
        self.s3.put_if(key, body, c).await.map_err(|e| match e {
            s3::PutErr::Conflict => PutErr::Conflict,
            s3::PutErr::Other(e) => PutErr::Other(e),
        })
    }
    async fn list(&self, prefix: &str, after: Option<&str>) -> Result<Vec<String>, String> {
        self.s3.list_after(prefix, after).await
    }
}

/// One database's lease as the lease loop last left it, for the other
/// tasks (`State::held`, made on the first request for it).
#[derive(Default)]
struct Held {
    /// The epoch this node serves it under, and until when (µs).
    serving: Option<(u64, u64)>,
    /// Requests for it came in while this node did not serve it, the last
    /// of them waiting until then (µs): the lease loop tries to take it
    /// until then, and no longer. (A flag that stayed set until the node
    /// served made a standby node, asked once for a database another node
    /// held, read that lease every 100 ms for as long as it was held.)
    wanted_until: u64,
    /// A request came in since the lease loop last looked: read the lease
    /// at once rather than at its turn (once per request, not every pass).
    wake: bool,
    status: String,
    /// Another node that holds it, as the lease loop last saw.
    elsewhere: Option<lease::Owner>,
    /// Batches this node sent to the database's owner, and where it sent
    /// the last (told on the console when it changes).
    sent: u64,
    sent_to: Option<String>,
    /// When a failure to reach the owner was last told (`now_us`): at most
    /// one line every 10 s a database.
    told_fail: u64,
    /// When a request for it last came, here or from another node
    /// (`now_us`): it is given up `idle_s` after.
    used: u64,
    /// Reads of its lease while this node did not hold it, and batches the
    /// owner turned away (`retry`) or that found no link to it.
    reads: u64,
    turned: u64,
    unsent: u64,
    /// The run the lease names, which another run answered for at its
    /// address: gone (`Lease::owner_gone`), for the lease loop to tell.
    gone: Option<String>,
    /// This node holds the warm-up claim, and asked for the restore.
    warming: bool,
    /// The owner asked this node to stand by for it (`standby_asked`).
    stand: bool,
    /// This node stands by for it, and since which of the owner's epochs
    /// it holds the warm-up claim; when it last read the owner's records.
    standing: bool,
    claimed: u64,
    followed: u64,
    /// The owner: its standby as last read, when (`now_ms`), and when it
    /// last asked a node to stand by.
    standby_of: Option<lease::Owner>,
    standby_checked: u64,
    standby_asked: u64,
}

/// A batch waiting for its group, and where its answer goes.
struct Waiting {
    batch: Vec<Stmt>,
    reply: Rc<Slot>,
}

#[derive(Default)]
struct Slot {
    answer: RefCell<Option<Answer>>,
    waker: RefCell<Option<Waker>>,
}

impl Slot {
    fn give(&self, a: Answer) {
        *self.answer.borrow_mut() = Some(a);
        if let Some(w) = self.waker.borrow_mut().take() {
            w.wake();
        }
    }
}

struct Wait(Rc<Slot>);

impl Future for Wait {
    type Output = Answer;
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Answer> {
        if let Some(a) = self.0.answer.borrow_mut().take() {
            return Poll::Ready(a);
        }
        *self.0.waker.borrow_mut() = Some(cx.waker().clone());
        Poll::Pending
    }
}

/// One database: its shelf (out while a group runs) and what waits for it.
struct Entry {
    shelf: Option<Shelf>,
    queue: Vec<Waiting>,
    running: bool,
    /// Restore it ahead of its lease (this node warms up to take it).
    warm: bool,
    /// Its groups so far, and what their batches were answered.
    tally: Tally,
    /// The tally when the console last had it, and when (`now_us`).
    told: (Tally, u64),
}

/// Groups, and their batches by answer.
#[derive(Clone, Copy, Default)]
struct Tally {
    groups: u64,
    ok: u64,
    sql: u64,
    retry: u64,
    unknown: u64,
}

impl Tally {
    fn since(&self, t: &Tally) -> Tally {
        Tally { groups: self.groups - t.groups, ok: self.ok - t.ok, sql: self.sql - t.sql, retry: self.retry - t.retry, unknown: self.unknown - t.unknown }
    }
}

impl core::fmt::Display for Tally {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{} groups of {} batches: {} ok, {} sql, {} retry, {} unknown", self.groups, self.ok + self.sql + self.retry + self.unknown, self.ok, self.sql, self.retry, self.unknown)
    }
}

/// How often a database's groups are told on the console: a line a group
/// would be the limit (EC2's serial console takes about 2.4 KB a second,
/// some 30 such lines, and the task waits for it once the core's ring is
/// full). A group with an unknown outcome is told at once.
const TELL_US: u64 = 10_000_000;

/// This task's raw region of the node's disk (`region=`).
struct CapRegion(u64);

impl Region for CapRegion {
    fn size(&self) -> u64 {
        self.0
    }
    fn read(&self, off: u64, buf: &mut [u8]) -> bool {
        let mut at = 0;
        while at < buf.len() {
            let end = buf.len().min(at + capabi::nr::REGION_IO_MAX as usize);
            match capabi::region_read(off + at as u64, &mut buf[at..end]) {
                Ok(n) if n > 0 => at += n,
                _ => return false,
            }
        }
        true
    }
    fn write(&self, off: u64, buf: &[u8]) -> bool {
        let mut at = 0;
        while at < buf.len() {
            let end = buf.len().min(at + capabi::nr::REGION_IO_MAX as usize);
            match capabi::region_write(off + at as u64, &buf[at..end]) {
                Ok(n) if n > 0 => at += n,
                _ => return false,
            }
        }
        true
    }
}

struct State {
    store: Store,
    /// The disk cache of chunks, if this task has a region.
    disk: Option<Arc<Disk<CapRegion>>>,
    held: RefCell<BTreeMap<String, Held>>,
    dbs: RefCell<BTreeMap<String, Entry>>,
    cfg: shelf::Config,
    /// Workers to start (the main loop spawns them).
    start: RefCell<Vec<String>>,
    /// This node's name in the leases.
    me: String,
    /// Batches to and from other nodes (`peers=on`), and the cluster's key
    /// for them, once it is known.
    peers: bool,
    key: RefCell<Option<Key>>,
    /// Idle links to other nodes, by address.
    pool: RefCell<BTreeMap<String, Vec<PeerConn>>>,
    /// Links from other nodes being served.
    sessions: Cell<u32>,
    /// How long a lease lasts (`lease_ms=`), in ms.
    lease_ms: u64,
    /// Asked to give every database up (`POST /drain`): it takes none, and
    /// releases each it holds once its group is done.
    draining: Cell<bool>,
    /// This node's availability zone (`zone=`), and whether databases get a
    /// standby in another zone (`standby=on`).
    zone: Option<String>,
    standby: bool,
    /// Where other nodes send this node batches.
    addr: Option<String>,
    /// The node directory (`nodes/RUN`), as last listed (`now_ms`, entries).
    dir: RefCell<(u64, Vec<Peer>)>,
    /// Databases to find a standby for (the main loop spawns `ask_standby`).
    asks: RefCell<Vec<String>>,
}

/// A node in the directory: its run, zone and address.
#[derive(Clone)]
struct Peer {
    run: String,
    zone: String,
    addr: String,
}

/// A link to another node's db task, set up.
struct PeerConn {
    tcp: Tcp,
    ch: Channel,
    inb: Vec<u8>,
    /// When it last carried a batch (`now_us`).
    used: u64,
}

static NEW_LINKS: Global<Vec<Link>> = Global::new(Vec::new());
static WHERE_LINKS: Global<Vec<Link>> = Global::new(Vec::new());

fn say(s: &str) {
    rt::print(format!("db: {s}\n").as_bytes());
}

fn quit(s: &str) -> ! {
    say(s);
    capabi::proc_exit(2)
}

fn main() {
    let mut url = None;
    let (mut node, mut health, mut lease_ms, mut idle_s, mut snap_every, mut max_mib, mut max_gib, mut steps_k) = (None, 8091u16, 5_000u64, 300u64, 1000u64, 64u64, 10u64, 100_000u64);
    let (mut peers, mut addr, mut zone, mut standby) = (true, None, None, false);
    for a in rt::args().iter().skip(1) {
        let num = |v: &str, lo: u64, hi: u64| v.parse::<u64>().ok().filter(|n| (lo..=hi).contains(n)).unwrap_or_else(|| quit(&format!("{a}: out of range ({lo} to {hi})")));
        match a.split_once('=') {
            _ if a.starts_with("s3://") => url = Some(a.clone()),
            Some(("node", v)) if !v.is_empty() && v.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'.') => node = Some(v.to_string()),
            Some(("health", v)) => health = num(v, 1, 65535) as u16,
            Some(("lease_ms", v)) => lease_ms = num(v, 1000, 600_000),
            Some(("idle_s", v)) => idle_s = num(v, 1, 86_400),
            Some(("snap_every", v)) => snap_every = num(v, 1, 1_000_000),
            Some(("max_mib", v)) => max_mib = num(v, 1, 4096),
            Some(("max_gib", v)) => max_gib = num(v, 1, 64),
            Some(("steps_k", v)) => steps_k = num(v, 1, 1 << 40),
            Some(("peers", "on")) => peers = true,
            Some(("peers", "off")) => peers = false,
            Some(("zone", v)) if lease::is_zone(v) => zone = Some(v.to_string()),
            Some(("standby", "on")) => standby = true,
            Some(("standby", "off")) => standby = false,
            Some(("addr", v)) if lease::is_addr(v) => addr = Some(v.to_string()),
            Some(("role", "db")) => {}
            _ => quit(&format!("{a}: not a word it takes (s3://... node=NAME [health=] [lease_ms=] [idle_s=] [snap_every=] [max_mib=] [max_gib=] [steps_k=] [peers=on|off] [addr=A.B.C.D:PORT] [zone=ZONE] [standby=on|off])")),
        }
    }
    let url = url.unwrap_or_else(|| quit("give the store, s3://BUCKET[/PREFIX]?endpoint=A.B.C.D:PORT"));
    let node = node.unwrap_or_else(|| quit("give this node's name, node=NAME"));
    let s3 = S3::parse(&url, rt::env).unwrap_or_else(|e| quit(&e));
    if standby && s3.one_zone() {
        quit("standby=on: this bucket is S3 Express One Zone, which keeps a database in one zone, so a standby in another zone would not outlast it: use S3 Standard");
    }
    if standby && (zone.is_none() || !peers) {
        quit("standby=on needs zone=ZONE (this node's availability zone) and peers=on");
    }
    let mut seed = [0u8; 16];
    let _ = capabi::random_get(&mut seed);
    db::vfs::seed(u64::from_le_bytes(seed[..8].try_into().unwrap()));
    let me = format!("{node}-{:08x}", u32::from_le_bytes(seed[8..12].try_into().unwrap()));

    let fd = capabi::net_open().unwrap_or_else(|e| quit(&format!("no network descriptor (tcp=own): {}", rt::errno_name(e))));
    if let Err(e) = capabi::net_claim(fd, health).and_then(|()| net::Stack::start(fd, health)) {
        quit(&format!("port {health}: {}", rt::errno_name(e)));
    }
    // Where other nodes send this node batches: as given, else its own
    // address and health port.
    let addr = match (peers, addr) {
        (false, _) => None,
        (true, Some(a)) => Some(a),
        (true, None) => capabi::net_info(fd).ok().map(|(ip, ..)| format!("{}.{}.{}.{}:{health}", ip[0], ip[1], ip[2], ip[3])),
    };
    let env_key = match rt::env("DB_PEER_KEY") {
        Some(k) => Some(Key::parse(k.as_bytes()).unwrap_or_else(|| quit("DB_PEER_KEY: give 64 hex digits (32 bytes)"))),
        None => None,
    };
    say(&format!("node {me}: a lease of {lease_ms} ms per database, given up after {idle_s} s idle, in {} at {}; health on port {health}", s3.prefix(), s3.host()));
    match &addr {
        Some(a) => say(&format!("batches from other nodes at {a}, and to the node that holds a database")),
        None => say("no batches to or from other nodes (peers=off)"),
    }
    let disk = match capabi::region_size() {
        Ok(n) if n >= dbshard::table::CHUNK as u64 => {
            let d = Arc::new(Disk::new(CapRegion(n)));
            say(&format!("a disk cache of {} chunks of 256 KiB ({} MiB, region=), under {max_mib} MiB of each database's in memory", d.counts().0, n >> 20));
            Some(d)
        }
        _ => {
            say(&format!("no disk cache (no region=): {max_mib} MiB of each database's chunks in memory"));
            None
        }
    };
    let lower = disk.clone().map(|d| d as Arc<dyn dbshard::table::Lower>);
    let cfg = shelf::Config { log: dbshard::log::Config::default(), limits: Limits { max_bytes: max_gib << 30, steps_k, cache_bytes: (max_mib as usize) << 20 }, snap_every, lower };
    match (&zone, standby) {
        (Some(z), true) => say(&format!("zone {z}: a node in another zone stands by for each database this node holds, and this node for others'")),
        (Some(z), false) => say(&format!("zone {z}: no standbys (standby=off)")),
        (None, _) => {}
    }
    let st = Rc::new(State {
        // A record, or a snapshot from before page tables (at most 64 MiB).
        store: Store { s3, max_get: ((max_mib.max(64) as usize) << 20) + (1 << 20) },
        disk,
        held: RefCell::new(BTreeMap::new()),
        dbs: RefCell::new(BTreeMap::new()),
        cfg,
        start: RefCell::new(Vec::new()),
        me: me.clone(),
        peers,
        key: RefCell::new(None),
        pool: RefCell::new(BTreeMap::new()),
        sessions: Cell::new(0),
        lease_ms,
        draining: Cell::new(false),
        zone,
        standby,
        addr: addr.clone(),
        dir: RefCell::new((0, Vec::new())),
        asks: RefCell::new(Vec::new()),
    });

    let mut ex = Exec::new();
    ex.spawn(leases(st.clone(), me, addr, lease::Config { lease_ms }, idle_s * 1_000_000));
    if peers {
        ex.spawn(peer_key(st.clone(), env_key));
    }
    if st.standby {
        ex.spawn(register(st.clone()));
    }
    ex.spawn(async {
        loop {
            match Link::accept(LISTENER).await {
                Ok(l) => NEW_LINKS.with(|q| q.push(l)),
                Err(e) => {
                    say(&format!("accept: {}", rt::errno_name(e)));
                    exec::sleep_until(now_us() + 100_000).await;
                }
            }
        }
    });
    ex.spawn(async {
        loop {
            match Link::accept(WHERE).await {
                Ok(l) => WHERE_LINKS.with(|q| q.push(l)),
                // No second listener: no one asks.
                Err(capabi::nr::EBADF | capabi::nr::ENOTSOCK | capabi::nr::ENOTCAPABLE) => return,
                Err(e) => {
                    say(&format!("accept (where): {}", rt::errno_name(e)));
                    exec::sleep_until(now_us() + 100_000).await;
                }
            }
        }
    });
    let mut take = true;
    loop {
        for h in net::with(|n| n.drive(take)) {
            ex.spawn(health_check(st.clone(), Tcp::new(h)));
        }
        let ran = ex.run();
        let links: Vec<Link> = NEW_LINKS.with(core::mem::take);
        let names: Vec<String> = core::mem::take(&mut *st.start.borrow_mut());
        let asks: Vec<Link> = WHERE_LINKS.with(core::mem::take);
        let standbys: Vec<String> = core::mem::take(&mut *st.asks.borrow_mut());
        let started = !links.is_empty() || !names.is_empty() || !asks.is_empty() || !standbys.is_empty();
        for n in standbys {
            ex.spawn(ask_standby(st.clone(), n));
        }
        for l in asks {
            ex.spawn(answer_where(st.clone(), l));
        }
        for l in links {
            ex.spawn(serve(st.clone(), l));
        }
        for n in names {
            ex.spawn(worker(st.clone(), n));
        }
        if ran || started {
            take = false;
            continue;
        }
        let until = net::with(|n| n.next_us());
        take = exec::wait(fd, until);
        take |= until <= now_us();
    }
}

/// Every lease this node knows of: renewed, read, taken when wanted,
/// given up when idle, forgotten when long unused.
async fn leases(st: Rc<State>, me: String, addr: Option<String>, cfg: lease::Config, idle_us: u64) {
    let mut ls: BTreeMap<String, Lease> = BTreeMap::new();
    // The standbys' leases (`standby=on`): this node's, or the one it
    // watches as the owner.
    let mut sls: BTreeMap<String, Lease> = BTreeMap::new();
    loop {
        let names: Vec<String> = st.held.borrow().keys().cloned().collect();
        for name in &names {
            let l = ls.entry(name.clone()).or_insert_with(|| Lease::new(name, &me, cfg).with_addr(addr.clone()).with_zone(st.zone.clone()));
            let draining = st.draining.get();
            let (asked, wake, gone) = held(&st, name, |h| (now_us() < h.wanted_until && !draining, core::mem::take(&mut h.wake), h.gone.take()));
            // Standing by, this node wants the database whenever its owner
            // stops renewing it, but not one given up idle.
            let standing = sls.get(name).is_some_and(|s| s.serving(st.store.now_ms()).is_some()) && !draining;
            l.live_only(standing && !asked);
            let want = asked || standing;
            if let Some(g) = gone {
                l.owner_gone(&g);
            }
            if wake && l.serving(st.store.now_ms()).is_none() {
                l.wake();
            }
            // A lease this node does not hold is read only for a request
            // that needs it (SQLSHARD.md, "Reads only when asked").
            if (l.busy() || want || wake) && l.due(st.store.now_ms()) {
                if !l.busy() {
                    held(&st, name, |h| h.reads += 1);
                }
                let before = l.serving(st.store.now_ms());
                if let Err(e) = l.step(&st.store, want).await {
                    say(&format!("{name}: {e}"));
                }
                let now = st.store.now_ms();
                let after = l.serving(now);
                if before != after {
                    say(&l.status(now));
                }
            }
            // This node warms up to take it, while a request waits for it:
            // restore it ahead of the lease. Let go if the owner answers
            // after all (no request waits), not once it is taken here.
            let warming = l.warming() && want;
            let was = held(&st, name, |h| core::mem::replace(&mut h.warming, warming));
            if warming && !was {
                warm_up(&st, name);
            } else if was && !warming && l.serving(st.store.now_ms()).is_none() {
                cool_down(&st, name);
            }
            if st.standby {
                let sl = sls.entry(name.clone()).or_insert_with(|| Lease::standby(name, &me, cfg).with_addr(addr.clone()).with_zone(st.zone.clone()));
                standby_step(&st, name, l, sl, draining).await;
            }
            // Idle, or drained: give it up, and the database's memory, so
            // the leases renewed are those of the databases in use. Drained,
            // it takes no new batch meanwhile (below), and goes once the
            // group in flight is done.
            let why = if draining { Some(String::from("drained")) } else { idle(&st, name, idle_us).then(|| format!("no request for {} s", idle_us / 1_000_000)) };
            let quiet = st.dbs.borrow().get(name).is_none_or(|e| !e.running && e.queue.is_empty());
            if let (true, Some(why), true) = (l.serving(st.store.now_ms()).is_some(), why, quiet) {
                st.dbs.borrow_mut().remove(name);
                held(&st, name, |h| h.serving = None);
                match l.release(&st.store).await {
                    Ok(()) => say(&format!("{name}: {why}: its lease given up")),
                    Err(e) => say(&format!("{name}: {why}: its lease given up, but writing it failed ({e}); it runs out")),
                }
            }
            let now = st.store.now_ms();
            held(&st, name, |h| {
                h.serving = l.serving(now).zip(l.valid_until()).map(|(e, u)| (e, u * 1000)).filter(|_| !draining);
                if h.serving.is_some() {
                    h.wanted_until = 0;
                }
                h.status = l.status(now);
                h.elsewhere = l.elsewhere();
            });
        }
        // Forget leases neither held nor wanted that no request has needed
        // for a while (their cached owners).
        let now = now_us();
        let gone: Vec<String> = names
            .iter()
            .filter(|n| !ls.get(*n).is_some_and(|l| l.busy()) && !sls.get(*n).is_some_and(|l| l.busy()) && held(&st, n, |h| h.serving.is_none() && !h.wake && !h.stand && now >= h.wanted_until && now >= h.used + FORGET_US))
            .cloned()
            .collect();
        for n in gone {
            ls.remove(&n);
            sls.remove(&n);
            st.held.borrow_mut().remove(&n);
            // A restore ahead of a lease no one took here.
            let mut dbs = st.dbs.borrow_mut();
            if dbs.get(&n).is_some_and(|e| !e.running && e.queue.is_empty()) {
                dbs.remove(&n);
            }
        }
        prune_pool(&st);
        let next = ls
            .iter()
            .filter(|(n, l)| l.busy() || now < held(&st, n, |h| h.wanted_until))
            .map(|(_, l)| l.next_ms())
            .min()
            .unwrap_or(u64::MAX)
            .max(st.store.now_ms() + 20);
        // Wake early for a request that wants a database.
        let until = next.min(st.store.now_ms() + 100);
        exec::sleep_until(until * 1000).await;
    }
}

/// How often a standby reads the records its owner stored since.
const FOLLOW_MS: u64 = 1_000;

/// One pass of the standby's part for database `name` (`standby=on`;
/// SQLSHARD.md, "A warm standby in another zone"), beside its lease `l`.
///
/// * **The owner** reads the standby's lease (`sl`) every two leases; with
///   no live standby, it asks a node in another zone at most every six
///   (`ask_standby`). It holds no standby lease itself.
/// * **Asked to stand by**, a node takes the standby lease while the
///   database's owner is live (renewing, not given up) and in another
///   zone, then holds the warm-up claim for each of the owner's epochs,
///   reads the owner's records every `FOLLOW_MS`, and, through its lease
///   loop, takes the database when the owner stops renewing it. Once the
///   database is its own, or given up, or the owner is in its zone, it gives
///   the standby lease up.
async fn standby_step(st: &Rc<State>, name: &str, l: &mut Lease, sl: &mut Lease, draining: bool) {
    let now = st.store.now_ms();
    let lease_ms = st.lease_ms;
    if l.serving(now).is_some() {
        if sl.serving(now).is_some() {
            let _ = sl.release(&st.store).await;
            held(st, name, |h| {
                h.stand = false;
                h.standing = false;
                // Taken over: its idle time counts from now.
                h.used = now_us();
            });
            say(&format!("{name}: this node, which stood by, holds it now: no longer standing by"));
        }
        let (checked, asked) = held(st, name, |h| (h.standby_checked, h.standby_asked));
        // (0: never, and the clock counts from this node's start.)
        if checked == 0 || now >= checked + 2 * lease_ms {
            sl.wake();
            let _ = sl.step(&st.store, false).await;
            let of = sl.elsewhere();
            let new = held(st, name, |h| {
                h.standby_checked = now;
                let new = of.as_ref().map(|o| &o.node) != h.standby_of.as_ref().map(|o| &o.node);
                h.standby_of = of.clone();
                new
            });
            if let (true, Some(o)) = (new, &of) {
                say(&format!("{name}: {} stands by for it, in zone {}", o.node, o.zone.as_deref().unwrap_or("-")));
            }
            if of.is_none() && !draining && (asked == 0 || now >= asked + 6 * lease_ms) {
                held(st, name, |h| h.standby_asked = now);
                st.asks.borrow_mut().push(name.to_string());
            }
        }
        return;
    }
    let owner_ok = l.seen().is_some_and(|b| b.lease_ms > 0 && b.owner != st.me && b.zone.is_some() && b.zone != st.zone);
    let stand = held(st, name, |h| h.stand) && owner_ok && !draining;
    if (stand || sl.busy()) && sl.due(now) {
        if let Err(e) = sl.step(&st.store, stand).await {
            say(&format!("{name}: its standby's lease: {e}"));
        }
    }
    let holds = sl.serving(st.store.now_ms()).is_some();
    if holds && !stand {
        let _ = sl.release(&st.store).await;
        cool_down(st, name);
        let why = if draining { "drained" } else if l.seen().is_some_and(|b| b.lease_ms == 0) { "given up idle" } else { "its owner is in this zone, or gone" };
        held(st, name, |h| {
            h.stand = false;
            h.standing = false;
            h.warming = false;
        });
        return say(&format!("{name}: no longer standing by ({why})"));
    }
    if !holds {
        held(st, name, |h| h.standing = false);
        return;
    }
    let epoch = l.seen().map_or(0, |b| b.epoch);
    let (claimed, followed, was) = held(st, name, |h| (h.claimed, h.followed, core::mem::replace(&mut h.standing, true)));
    if !was {
        say(&format!("{name}: standing by for {} in zone {}", l.seen().map_or("-", |b| b.owner.as_str()), l.seen().and_then(|b| b.zone.as_deref()).unwrap_or("-")));
    }
    if claimed != epoch {
        l.claim_now(&st.store).await;
        held(st, name, |h| h.claimed = epoch);
    }
    if followed == 0 || now >= followed + FOLLOW_MS {
        held(st, name, |h| {
            h.followed = now;
            h.warming = true;
        });
        warm_up(st, name);
    }
}

/// The node directory (`nodes/RUN`: `zone=ZONE addr=A.B.C.D:PORT`), listed
/// again once a minute at most.
async fn directory(st: &Rc<State>) -> Vec<Peer> {
    let now = st.store.now_ms();
    {
        let d = st.dir.borrow();
        if d.0 != 0 && now < d.0 + 60_000 {
            return d.1.clone();
        }
    }
    let Ok(keys) = st.store.list("nodes/", None).await else { return st.dir.borrow().1.clone() };
    let got = dbshard::log::join_all(keys.iter().map(|k| st.store.get(k)).collect()).await;
    let mut out = Vec::new();
    for (k, g) in keys.iter().zip(got) {
        let (Some(run), Ok(Some((b, _)))) = (k.strip_prefix("nodes/"), g) else { continue };
        let line = String::from_utf8_lossy(&b);
        let mut w = line.trim_end().split(' ');
        let (Some(z), Some(a)) = (w.next().and_then(|x| x.strip_prefix("zone=")), w.next().and_then(|x| x.strip_prefix("addr="))) else { continue };
        if lease::is_zone(z) && lease::is_addr(a) {
            out.push(Peer { run: run.to_string(), zone: z.to_string(), addr: a.to_string() });
        }
    }
    *st.dir.borrow_mut() = (now, out.clone());
    out
}

/// The owner of database `name`, with no standby: ask the nodes of the
/// directory in other zones, in an order that spreads databases over them
/// (by the SHA-256 of the name and the run), until one says it will stand
/// by. An entry whose address another run answers is of a run that is
/// gone: deleted.
async fn ask_standby(st: Rc<State>, name: String) {
    let mut c: Vec<Peer> = directory(&st).await.into_iter().filter(|p| p.run != st.me && Some(&p.zone) != st.zone.as_ref()).collect();
    c.sort_by_key(|p| dbshard::sha256(&[name.as_bytes(), b" ", p.run.as_bytes()]));
    let zone = st.zone.clone().unwrap_or_default();
    for p in &c {
        let req = Request { tenant: String::from(STANDBY), name: name.clone(), body: format!("{zone} {}\n", p.run).into_bytes() }.encode();
        match send_to(&st, &p.addr, &req).await {
            Sent::Reply(Reply::Answer(b)) if b.starts_with(b"HTTP/1.1 200") => {
                return say(&format!("{name}: asked {} in zone {} to stand by", p.run, p.zone));
            }
            Sent::Reply(Reply::NotHere(by, _)) if by != p.run => {
                let key = format!("nodes/{}", p.run);
                let _ = st.store.s3.object("DELETE", &key, &[], b"", 0).await;
                st.dir.borrow_mut().1.retain(|q| q.run != p.run);
                say(&format!("{key}: {by} answers at {}: that run is gone, its entry deleted", p.addr));
            }
            _ => {}
        }
    }
    // List the directory again next time: a node may have come since.
    st.dir.borrow_mut().0 = 0;
    say(&format!("{name}: no node in another zone to stand by for it ({} asked)", c.len()));
}

/// This node in the directory (`nodes/RUN`), for owners in other zones to
/// ask it to stand by; deleted when it is drained.
async fn register(st: Rc<State>) {
    let (Some(z), Some(a)) = (st.zone.clone(), st.addr.clone()) else { return };
    let key = format!("nodes/{}", st.me);
    loop {
        match st.store.put(&key, format!("zone={z} addr={a}\n").as_bytes(), Cond::Absent).await {
            Ok(_) | Err(PutErr::Conflict) => return say(&format!("in the node directory as {key}: zone {z}, at {a}")),
            Err(PutErr::Other(e)) => say(&format!("{key}: {e}")),
        }
        exec::sleep_until(now_us() + 1_000_000).await;
    }
}

/// The tenant word of a request that asks a node to stand by (no tenant's
/// is: a core's tag names tenants by number).
const STANDBY: &str = "@standby";

/// A request to stand by for database `name` (`ZONE RUN\n`: the owner's
/// zone, the run it meant to ask): taken if this node is that run, has
/// `standby=on`, is in another zone and is not drained.
fn standby_asked(st: &Rc<State>, name: &str, body: &[u8]) -> Reply {
    let http = |why: &str| format!("HTTP/1.1 409 Conflict\r\nContent-Length: {}\r\n\r\n{why}", why.len()).into_bytes();
    let no = |why: &str| Reply::Answer(http(why));
    let line = String::from_utf8_lossy(body);
    let mut w = line.trim_end().split(' ');
    let (Some(zone), Some(run)) = (w.next(), w.next()) else { return no("not a request to stand by") };
    if run != st.me {
        return Reply::NotHere(st.me.clone(), http("another run"));
    }
    if !st.standby || st.draining.get() {
        return no("this node does not stand by");
    }
    if st.zone.as_deref() == Some(zone) {
        return no("this node is in the owner's zone");
    }
    held(st, name, |h| {
        h.stand = true;
        h.wake = true;
        h.used = now_us();
    });
    Reply::Answer(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".to_vec())
}

/// What the lease loop and the requests share about database `name`'s
/// lease, made on first use.
fn held<R>(st: &State, name: &str, f: impl FnOnce(&mut Held) -> R) -> R {
    let mut m = st.held.borrow_mut();
    if !m.contains_key(name) {
        m.insert(name.to_string(), Held { used: now_us(), ..Held::default() });
    }
    f(m.get_mut(name).unwrap())
}

/// The epoch this node serves database `name` under, if it does.
fn serving(st: &State, name: &str) -> Option<u64> {
    st.held.borrow().get(name).and_then(|h| h.serving).filter(|&(_, until)| now_us() < until).map(|(e, _)| e)
}

/// No request for database `name` for `idle_us`, and none waiting or
/// running.
fn idle(st: &State, name: &str, idle_us: u64) -> bool {
    let quiet = st.held.borrow().get(name).is_some_and(|h| now_us() >= h.used + idle_us);
    quiet && st.dbs.borrow().get(name).is_none_or(|e| !e.running && e.queue.is_empty())
}

/// The core's tag: `LAB-DB/1 TENANT NAME\n`; (tenant, name, bytes).
fn tag(b: &[u8]) -> Option<Result<(String, String, usize), ()>> {
    let end = match b.iter().position(|&c| c == b'\n') {
        Some(i) => i,
        None if b.len() > 256 => return Some(Err(())),
        None => return None,
    };
    let line = core::str::from_utf8(&b[..end]).ok();
    let mut w = line.map(|l| l.split(' '));
    let r = (|| {
        let w = w.as_mut()?;
        if w.next()? != "LAB-DB/1" {
            return None;
        }
        let tenant = w.next()?.to_string();
        let name = w.next()?.to_string();
        w.next().is_none().then_some((tenant, name, end + 1))
    })();
    Some(r.ok_or(()))
}

async fn serve(st: Rc<State>, link: Link) {
    let until = now_us() + REQUEST_S * 1_000_000;
    let mut inb: Vec<u8> = Vec::new();
    let mut buf = alloc::vec![0u8; 64 << 10];
    let (tenant, name, at) = loop {
        match tag(&inb) {
            Some(Ok(t)) => break t,
            Some(Err(())) => return say("a link without the core's tag: dropped"),
            None => {}
        }
        match exec::deadline(until, link.read(&mut buf)).await {
            Some(Ok(n)) if n > 0 => inb.extend_from_slice(&buf[..n]),
            _ => return,
        }
    };
    // The request: its head, then content-length bytes of body.
    let (start, len) = loop {
        match wire::request_head(&inb[at..]) {
            Some(Ok((_, n))) if n > MAX_REQUEST => return answer(&link, &Answer::Sql("the batch is over 4 MiB".into())).await,
            Some(Ok((b, n))) => break (at + b, n),
            Some(Err(e)) => return answer(&link, &Answer::Sql(e)).await,
            None => {}
        }
        match exec::deadline(until, link.read(&mut buf)).await {
            Some(Ok(n)) if n > 0 => inb.extend_from_slice(&buf[..n]),
            _ => return,
        }
    };
    while inb.len() < start + len {
        match exec::deadline(until, link.read(&mut buf)).await {
            Some(Ok(n)) if n > 0 => inb.extend_from_slice(&buf[..n]),
            _ => return,
        }
    }
    let batch = match wire::parse_request(&inb[start..start + len]) {
        Ok(b) => b,
        Err(e) => return answer(&link, &Answer::Sql(e)).await,
    };
    held(&st, &name, |h| h.used = now_us());
    // A database this node does not serve: to the node that does, or wait
    // a little for this node to take it.
    if serving(&st, &name).is_none() {
        let req = Request { tenant, name: name.clone(), body: inb[start..start + len].to_vec() }.encode();
        drop(inb);
        match route(&st, &name, &req).await {
            Routed::Here => {}
            Routed::There(b) => {
                let _ = link.write_all(&b).await;
                return link.shutdown();
            }
            Routed::Retry => return answer(&link, &Answer::Retry(format!("this node does not serve {name} now, and no node that does answered"))).await,
        }
    }
    let a = run_batch(&st, &name, batch).await;
    answer(&link, &a).await;
}

/// Where a request for a database this node does not serve went.
enum Routed {
    /// This node serves the database now: run it here.
    Here,
    /// The owner's answer, for the run as it is.
    There(Vec<u8>),
    /// No one ran it, certainly.
    Retry,
}

/// A request (`Request::encode`) for a database this node does not serve: to
/// the node whose lease holds it, if it says where it takes batches; or,
/// if no one holds it, wait for this node to take it. For up to 2 s, while
/// the answer is that it was certainly not run (`retry`: the owner had
/// just lost the database, or could not be reached).
async fn route(st: &Rc<State>, name: &str, req: &[u8]) -> Routed {
    // Long enough for a lease to run out and be taken here, unless this
    // node is drained (it takes none).
    let hold_ms = if st.draining.get() { TAKE_WAIT_MS } else { TAKE_WAIT_MS + st.lease_ms };
    let give_up = now_us() + hold_ms * 1000;
    // The lease is read at once at most once a request: when no owner is
    // known, or the one known did not run it.
    let mut woke = false;
    let t0 = now_us();
    loop {
        if serving(st, name).is_some() {
            say(&format!("{name}: its lease taken by this node, {} ms after the request came", (now_us() - t0) / 1000));
            return Routed::Here;
        }
        let owner = held(st, name, |h| h.elsewhere.clone());
        let to = owner.filter(|_| st.peers).and_then(|o| o.addr.map(|a| (o.node, a)));
        let key_known = st.key.borrow().is_some();
        if let (Some((node, addr)), true) = (&to, key_known) {
            // The owner this node last read: no read of the store while it
            // answers. One that turns the batch away or cannot be reached
            // is looked up again (below).
            match send_to(st, addr, req).await {
                Sent::Reply(Reply::Answer(b)) => {
                    let new = held(st, name, |sh| {
                        sh.sent += 1;
                        // The owner answers: no need to watch its lease
                        // for a takeover (another request that cannot
                        // reach it wants it again).
                        sh.wanted_until = 0;
                        let new = sh.sent_to.as_deref() != Some(node.as_str());
                        sh.sent_to = Some(node.clone());
                        new
                    });
                    if new {
                        say(&format!("{name}: batches go to {node} at {addr}, which holds it"));
                    }
                    return Routed::There(b);
                }
                Sent::Reply(Reply::Retry(_)) => held(st, name, |h| h.turned += 1),
                Sent::Reply(Reply::NotHere(by, _)) => {
                    // Another run at the owner's address: the owner's run is
                    // gone, and its lease need not be waited out.
                    let gone = by != *node;
                    if gone {
                        say(&format!("{name}: {by} answers at {addr}, not {node}, which holds its lease: {node} is gone"));
                    }
                    held(st, name, |h| {
                        h.turned += 1;
                        if gone {
                            h.gone = Some(node.clone());
                            h.wake = true;
                        }
                    });
                }
                Sent::NotSent(e) => {
                    let tell = held(st, name, |sh| {
                        sh.unsent += 1;
                        let due = sh.told_fail == 0 || now_us() >= sh.told_fail + TELL_US;
                        if due {
                            sh.told_fail = now_us();
                        }
                        due
                    });
                    if tell {
                        say(&format!("{name}: {node} at {addr}, which holds it: {e}"));
                    }
                }
                Sent::Lost(e) => {
                    say(&format!("{name}: {node} at {addr}: {e}; the batch's outcome is unknown"));
                    return Routed::There(wire::http_answer(&Answer::Unknown(format!("the node that holds {name} did not answer: {e}"))));
                }
            }
        }
        held(st, name, |sh| {
            sh.wanted_until = sh.wanted_until.max(give_up);
            if !woke {
                sh.wake = true;
                woke = true;
            }
        });
        if now_us() >= give_up {
            return Routed::Retry;
        }
        exec::sleep_until(now_us() + if to.is_some() { 50_000 } else { 20_000 }).await;
    }
}

/// A batch on this node's own database `name`: queued for the database's
/// next group, and its answer.
async fn run_batch(st: &Rc<State>, name: &str, batch: Vec<Stmt>) -> Answer {
    let reply = Rc::new(Slot::default());
    {
        let mut dbs = st.dbs.borrow_mut();
        let e = dbs.entry(name.to_string()).or_insert_with(|| new_entry(st, name));
        e.queue.push(Waiting { batch, reply: reply.clone() });
        if !e.running {
            e.running = true;
            st.start.borrow_mut().push(name.to_string());
        }
    }
    Wait(reply).await
}

fn new_entry(st: &State, name: &str) -> Entry {
    Entry { shelf: Some(Shelf::new(name, st.cfg.clone())), queue: Vec::new(), running: false, warm: false, tally: Tally::default(), told: (Tally::default(), now_us()) }
}

/// Restore database `name` ahead of its lease, in its worker.
fn warm_up(st: &State, name: &str) {
    let mut dbs = st.dbs.borrow_mut();
    let e = dbs.entry(name.to_string()).or_insert_with(|| new_entry(st, name));
    e.warm = true;
    if !e.running {
        e.running = true;
        st.start.borrow_mut().push(name.to_string());
    }
}

/// Let go of database `name`'s restore ahead of its lease: its owner
/// answers after all.
fn cool_down(st: &State, name: &str) {
    if let Some(e) = st.dbs.borrow_mut().get_mut(name) {
        e.warm = false;
        if let Some(s) = e.shelf.as_mut() {
            s.drop_warm();
        }
    }
}

async fn answer(link: &Link, a: &Answer) {
    let _ = link.write_all(&wire::http_answer(a)).await;
    link.shutdown();
}

/// One database's groups, one at a time, while batches wait for it.
async fn worker(st: Rc<State>, name: String) {
    loop {
        let (mut shelf, waiting) = {
            let mut dbs = st.dbs.borrow_mut();
            let e = dbs.get_mut(&name).unwrap();
            if e.queue.is_empty() {
                let warm = core::mem::take(&mut e.warm) && serving(&st, &name).is_none();
                if !warm {
                    e.running = false;
                    return;
                }
                (e.shelf.take().unwrap(), Vec::new())
            } else {
                (e.shelf.take().unwrap(), core::mem::take(&mut e.queue))
            }
        };
        if waiting.is_empty() {
            // Warming up: restored ahead of the lease, nothing sealed.
            match shelf.follow(&st.store).await {
                Ok(Some(line)) => say(&format!("{name}: {line}")),
                Ok(None) => {}
                Err(e) => say(&format!("{name}: warming up: {e}")),
            }
            st.dbs.borrow_mut().get_mut(&name).unwrap().shelf = Some(shelf);
            continue;
        }
        let answers = match serving(&st, &name) {
            None => {
                shelf.drop_db();
                waiting.iter().map(|_| Answer::Retry(format!("this node does not serve {name} now"))).collect()
            }
            Some(epoch) => {
                db::vfs::set_wall_ms(wall_us() / 1000);
                let batches: Vec<Vec<Stmt>> = waiting.iter().map(|w| w.batch.clone()).collect();
                let st2 = st.clone();
                let n2 = name.clone();
                shelf.group(&st.store, epoch, &batches, move || serving(&st2, &n2) == Some(epoch)).await
            }
        };
        if let Some(n) = shelf.note() {
            say(&format!("{name}: {n}"));
        }
        let tell = {
            let mut dbs = st.dbs.borrow_mut();
            let e = dbs.get_mut(&name).unwrap();
            let t = &mut e.tally;
            t.groups += 1;
            for a in &answers {
                match a {
                    Answer::Results(_) => t.ok += 1,
                    Answer::Sql(_) => t.sql += 1,
                    Answer::Retry(_) => t.retry += 1,
                    Answer::Unknown(_) => t.unknown += 1,
                }
            }
            let (now, (then, at)) = (now_us(), e.told);
            let new = e.tally.since(&then);
            (new.unknown > 0 || now >= at + TELL_US).then(|| {
                e.told = (e.tally, now);
                format!("{new} in {} ms", (now - at) / 1000)
            })
        };
        if let Some(t) = tell {
            say(&format!("{name}: {t}; log at record {}", shelf.last().map_or(String::from("-"), |n| n.to_string())));
        }
        for (w, a) in waiting.iter().zip(answers) {
            w.reply.give(a);
        }
        let (changed, _) = shelf.memory().unwrap_or((0, 0));
        let t0 = now_us();
        match shelf.snapshot_if_due(&st.store).await {
            Ok(Some(seq)) => {
                let (_, cached) = shelf.memory().unwrap_or((0, 0));
                say(&format!("{name}: a snapshot at record {seq}: {} KiB of changed pages folded into its table in {} ms; {} KiB of it cached", changed >> 10, (now_us() - t0) / 1000, cached >> 10));
            }
            Ok(None) => {}
            Err(e) => say(&format!("{name}: a snapshot: {e}")),
        }
        // Given up meanwhile (drained): out of memory now.
        if serving(&st, &name).is_none() {
            shelf.drop_db();
        }
        st.dbs.borrow_mut().get_mut(&name).unwrap().shelf = Some(shelf);
    }
}

fn random32() -> [u8; 32] {
    let mut b = [0u8; 32];
    if capabi::random_get(&mut b).is_err() {
        quit("no entropy for a link's nonce");
    }
    b
}

/// The cluster's key for links between nodes: `DB_PEER_KEY` if given,
/// else `peer/key` in the store, which the first node to look writes
/// (only if there is none, so every node ends up with the same one).
/// Until it is known, this node neither sends batches to other nodes nor
/// takes theirs.
async fn peer_key(st: Rc<State>, given: Option<Key>) {
    if let Some(k) = given {
        *st.key.borrow_mut() = Some(k);
        return say("the key for links between nodes: DB_PEER_KEY");
    }
    loop {
        match st.store.get(PEER_KEY).await {
            Ok(Some((b, _))) => {
                let Some(k) = Key::parse(&b) else { return say(&format!("{PEER_KEY} in the store is not 64 hex digits: no batches to or from other nodes")) };
                *st.key.borrow_mut() = Some(k);
                return say(&format!("the key for links between nodes: {PEER_KEY} in the store"));
            }
            Ok(None) => {
                let mut body = Key(random32()).hex().into_bytes();
                body.push(b'\n');
                match st.store.put(PEER_KEY, &body, Cond::Absent).await {
                    // Read back, whoever wrote it.
                    Ok(_) | Err(PutErr::Conflict) => continue,
                    Err(PutErr::Other(e)) => say(&format!("{PEER_KEY}: {e}")),
                }
            }
            Err(e) => say(&format!("{PEER_KEY}: {e}")),
        }
        exec::sleep_until(now_us() + 1_000_000).await;
    }
}

/// Let go of idle links to other nodes kept too long, or closed.
fn prune_pool(st: &State) {
    let now = now_us();
    let mut pool = st.pool.borrow_mut();
    for idle in pool.values_mut() {
        idle.retain(|c| now < c.used + PEER_KEEP_US && c.tcp.reusable());
    }
    pool.retain(|_, v| !v.is_empty());
}

/// What came of a batch sent to another node.
enum Sent {
    Reply(Reply),
    /// It never left: no link could be set up.
    NotSent(String),
    /// It went, and no answer came back: it may have run.
    Lost(String),
}

/// One frame from `tcp`, after what is in `inb` (which keeps what comes
/// after it): its header and sealed body. The header by `first_by`, the
/// whole frame by `whole_by` (µs).
async fn read_frame(tcp: &Tcp, inb: &mut Vec<u8>, first_by: u64, whole_by: u64) -> Result<([u8; peer::HEAD], Vec<u8>), &'static str> {
    let mut b = alloc::vec![0u8; 64 << 10];
    let mut want = None;
    loop {
        if want.is_none() && inb.len() >= peer::HEAD {
            let h: [u8; peer::HEAD] = inb[..peer::HEAD].try_into().unwrap();
            want = Some(Channel::frame_len(h).map_err(|()| "a frame of a length no frame is")?);
        }
        if let Some(n) = want {
            if inb.len() >= peer::HEAD + n {
                let h: [u8; peer::HEAD] = inb[..peer::HEAD].try_into().unwrap();
                let body = inb[peer::HEAD..peer::HEAD + n].to_vec();
                inb.drain(..peer::HEAD + n);
                return Ok((h, body));
            }
        }
        let by = if inb.is_empty() { first_by } else { whole_by };
        match exec::deadline(by, tcp.read(&mut b)).await {
            Some(Ok(0)) => return Err("the link closed"),
            Some(Ok(n)) => inb.extend_from_slice(&b[..n]),
            Some(Err(e)) => return Err(e),
            None => return Err("no answer in time"),
        }
    }
}

/// A new link to the db task at `addr`, set up (`db::peer`).
async fn open_peer(addr: &str, key: &Key) -> Result<PeerConn, String> {
    let (ip, port) = lease::parse_addr(addr).ok_or("not an address")?;
    let tcp = net::with(|n| n.connect(ip, port)).map_err(|e| String::from(rt::errno_name(e)))?;
    let cn = random32();
    let go = async {
        core::future::poll_fn(|cx| tcp.poll_connected(cx)).await?;
        tcp.write_all(&peer::client_hello(&cn)).await?;
        let mut inb = Vec::new();
        let mut b = [0u8; 128];
        loop {
            match peer::parse_hello(&inb, b"") {
                Some(Ok((sn, used))) => {
                    inb.drain(..used);
                    return Ok((sn, inb));
                }
                Some(Err(())) => return Err("its hello is not one"),
                None => {}
            }
            match tcp.read(&mut b).await? {
                0 => return Err("it closed the link at once (not a db task, or it has no key yet)"),
                n => inb.extend_from_slice(&b[..n]),
            }
        }
    };
    match exec::deadline(now_us() + PEER_CONNECT_US, go).await {
        Some(Ok((sn, inb))) => Ok(PeerConn { ch: Channel::new(key, &cn, &sn, Side::Client), tcp, inb, used: now_us() }),
        Some(Err(e)) => Err(String::from(e)),
        None => Err(format!("no link within {} ms", PEER_CONNECT_US / 1000)),
    }
}

/// `req` to the db task at `addr`, on a link kept from an earlier batch
/// or a new one, and its answer.
async fn send_to(st: &Rc<State>, addr: &str, req: &[u8]) -> Sent {
    let Some(key) = st.key.borrow().clone() else { return Sent::NotSent(String::from("no key yet")) };
    let kept = {
        let mut pool = st.pool.borrow_mut();
        let idle = pool.entry(addr.to_string()).or_default();
        // The most recent first; one idle too long, or closed, is let go.
        let mut found = None;
        while let Some(c) = idle.pop() {
            if now_us() < c.used + PEER_KEEP_US && c.tcp.reusable() {
                found = Some(c);
                break;
            }
        }
        found
    };
    let mut c = match kept {
        Some(c) => c,
        None => match open_peer(addr, &key).await {
            Ok(c) => c,
            Err(e) => return Sent::NotSent(e),
        },
    };
    let frame = c.ch.seal(req);
    let by = now_us() + REQUEST_S * 1_000_000;
    let got = async {
        c.tcp.write_all(&frame).await?;
        read_frame(&c.tcp, &mut c.inb, by, by).await
    }
    .await;
    let reply = match got {
        Ok((h, b)) => c.ch.open(h, &b).ok().and_then(|m| Reply::decode(&m)),
        Err(e) => return Sent::Lost(String::from(e)),
    };
    match reply {
        Some(r) => {
            c.used = now_us();
            let mut pool = st.pool.borrow_mut();
            let idle = pool.entry(addr.to_string()).or_default();
            if idle.len() < PEER_POOL {
                idle.push(c);
            }
            Sent::Reply(r)
        }
        None => {
            c.tcp.abort();
            Sent::Lost(String::from("its answer did not open (another key?)"))
        }
    }
}

/// A link from another node (its hello read: `cn`, then `inb`): batches
/// for databases this node holds, one at a time, each answered, until it
/// closes or stays idle for a minute.
async fn peer_session(st: Rc<State>, tcp: Tcp, cn: [u8; 32], mut inb: Vec<u8>) {
    let Some(key) = st.key.borrow().clone() else { return tcp.abort() };
    if st.sessions.get() >= PEER_SESSIONS {
        return tcp.abort();
    }
    st.sessions.set(st.sessions.get() + 1);
    struct Done<'a>(&'a Cell<u32>);
    impl Drop for Done<'_> {
        fn drop(&mut self) {
            self.0.set(self.0.get() - 1);
        }
    }
    let _done = Done(&st.sessions);
    let sn = random32();
    if tcp.write_all(&peer::server_hello(&sn)).await.is_err() {
        return tcp.abort();
    }
    let mut ch = Channel::new(&key, &cn, &sn, Side::Server);
    loop {
        let (h, b) = match read_frame(&tcp, &mut inb, now_us() + PEER_IDLE_US, now_us() + REQUEST_S * 1_000_000).await {
            Ok(f) => f,
            Err(_) => return tcp.shutdown(),
        };
        let Ok(m) = ch.open(h, &b) else {
            say("a link from another node whose batch did not open (another key?): dropped");
            return tcp.abort();
        };
        let Some(req) = Request::decode(&m) else {
            say("a link from another node with a batch that is not one: dropped");
            return tcp.abort();
        };
        let reply = owner_batch(&st, req).await;
        if tcp.write_all(&ch.seal(&reply.encode())).await.is_err() {
            return tcp.abort();
        }
    }
}

/// Another node's batch: run here if this node serves its database, else
/// `retry` (certainly not run), and that node looks again.
async fn owner_batch(st: &Rc<State>, req: Request) -> Reply {
    if req.tenant == STANDBY {
        return standby_asked(st, &req.name, &req.body);
    }
    held(st, &req.name, |h| h.used = now_us());
    if serving(st, &req.name).is_none() {
        return Reply::NotHere(st.me.clone(), wire::http_answer(&Answer::Retry(format!("{} does not serve {} now", st.me, req.name))));
    }
    let batch = match wire::parse_request(&req.body) {
        Ok(b) => b,
        Err(e) => return Reply::Answer(wire::http_answer(&Answer::Sql(e))),
    };
    match run_batch(st, &req.name, batch).await {
        a @ Answer::Retry(_) => Reply::Retry(wire::http_answer(&a)),
        a => Reply::Answer(wire::http_answer(&a)),
    }
}

/// One question on the second listener: `DB NAME\n`, answered with one
/// line (the module's comment). Only reads what the lease loop left: it
/// adds no database to those this node knows of.
async fn answer_where(st: Rc<State>, link: Link) {
    let until = now_us() + 2_000_000;
    let mut inb: Vec<u8> = Vec::new();
    let mut buf = [0u8; 128];
    let name = loop {
        if let Some(i) = inb.iter().position(|&c| c == b'\n') {
            break core::str::from_utf8(&inb[..i]).ok().and_then(|l| l.strip_prefix("DB ")).map(String::from);
        }
        if inb.len() > 80 {
            break None;
        }
        match exec::deadline(until, link.read(&mut buf)).await {
            Some(Ok(k)) if k > 0 => inb.extend_from_slice(&buf[..k]),
            _ => return,
        }
    };
    let line = match name {
        Some(n) => match serving(&st, &n) {
            Some(e) => format!("here {e}\n"),
            None => match st.held.borrow().get(&n).and_then(|h| h.elsewhere.clone()) {
                Some(o) => format!("other {} {}\n", o.node, o.addr.as_deref().unwrap_or("-")),
                None => String::from("nobody\n"),
            },
        },
        None => String::from("nobody\n"),
    };
    let _ = link.write_all(line.as_bytes()).await;
    link.shutdown();
}

/// `POST /drain` (`X-Lab-Drain: peer::drain_token(key, this run)`): take
/// no database from now on, and give up each one held once its group in
/// flight is done, so that the next node to want it takes it at once (a
/// node about to be stopped). Answered once all are given up, or after a
/// lease and 2 s; `/health` answers 503 from then on, for the balancer.
async fn drain(st: &Rc<State>, req: &[u8]) -> (&'static str, String) {
    let tag = req
        .split(|&c| c == b'\n')
        .filter_map(|l| core::str::from_utf8(l).ok())
        .find_map(|l| l.trim_end_matches('\r').split_once(':').filter(|(k, _)| k.eq_ignore_ascii_case("x-lab-drain")).map(|(_, v)| v.trim().to_string()));
    let key = st.key.borrow().clone();
    match (key, tag) {
        (Some(k), Some(t)) if peer::drain_ok(&k, &st.me, t.as_bytes()) => {}
        (None, _) => return ("503 Service Unavailable", String::from("no cluster key yet: nothing can be checked\n")),
        _ => return ("403 Forbidden", format!("give X-Lab-Drain: the HMAC-SHA256 of `lab-drain/1 {}` under the cluster's key, in hex\n", st.me)),
    }
    if !st.draining.replace(true) {
        say("drained: taking no database, giving up each one held");
        if st.standby {
            let _ = st.store.s3.object("DELETE", &format!("nodes/{}", st.me), &[], b"", 0).await;
        }
    }
    let t0 = now_us();
    let until = t0 + (st.lease_ms + 2_000) * 1000;
    loop {
        let held: Vec<String> = st.held.borrow().iter().filter(|(_, h)| h.status.contains(": this node,")).map(|(n, _)| n.clone()).collect();
        if held.is_empty() {
            return ("200 OK", format!("drained: every database given up, in {} ms\n", (now_us() - t0) / 1000));
        }
        if now_us() >= until {
            return ("503 Service Unavailable", format!("still held: {}\n", held.join(" ")));
        }
        exec::sleep_until(now_us() + 50_000).await;
    }
}

/// `GET /health`, `GET /db/NAME/health` and `GET /status` on the health
/// port, and links
/// from other nodes (`LAB-PEER/1 ...`, `peer_session`).
async fn health_check(st: Rc<State>, tcp: Tcp) {
    let until = now_us() + 5_000_000;
    let mut inb = Vec::new();
    let mut b = [0u8; 1024];
    loop {
        match peer::parse_hello(&inb, peer::HELLO) {
            Some(Ok((cn, used))) if st.peers => {
                inb.drain(..used);
                return peer_session(st, tcp, cn, inb).await;
            }
            Some(Ok(_)) => return tcp.abort(),
            None if !inb.is_empty() => {}
            Some(Err(())) | None => {
                if inb.windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
        }
        if inb.len() > 4096 {
            return tcp.abort();
        }
        match exec::deadline(until, tcp.read(&mut b)).await {
            Some(Ok(n)) if n > 0 => inb.extend_from_slice(&b[..n]),
            _ => return tcp.abort(),
        }
    }
    let line = inb.split(|&c| c == b'\r').next().and_then(|l| core::str::from_utf8(l).ok()).unwrap_or("");
    let path = line.strip_prefix("GET ").and_then(|r| r.strip_suffix(" HTTP/1.1").or_else(|| r.strip_suffix(" HTTP/1.0"))).unwrap_or("");
    let (status, body) = if line == "POST /drain HTTP/1.1" {
        drain(&st, &inb).await
    } else if let Some(n) = path.strip_prefix("/db/").and_then(|r| r.strip_suffix("/health")).filter(|n| !n.is_empty() && !n.contains('/')) {
        match serving(&st, n) {
            Some(e) => ("200 OK", format!("serving {n}, epoch {e}\n")),
            None => ("503 Service Unavailable", format!("not serving {n}\n")),
        }
    } else if path == "/health" && st.draining.get() {
        ("503 Service Unavailable", String::from("draining\n"))
    } else if path == "/health" {
        ("200 OK", String::from("up\n"))
    } else if path == "/status" {
        let mut s = String::new();
        if let Some(d) = &st.disk {
            let (slots, used, reads, writes, failed) = d.counts();
            s.push_str(&format!("disk cache: {used} of {slots} slots of 256 KiB in use; {reads} chunks read, {writes} written, {failed} calls failed\n"));
        }
        for h in st.held.borrow().values() {
            s.push_str("lease ");
            s.push_str(&h.status);
            if let Some(a) = h.elsewhere.as_ref().and_then(|o| o.addr.as_ref()) {
                s.push_str(&format!(", at {a}"));
            }
            if h.sent > 0 {
                s.push_str(&format!("; {} batches sent to its owner", h.sent));
            }
            s.push_str(&format!("; {} reads of its lease while not held, {} batches turned away, {} not sent", h.reads, h.turned, h.unsent));
            if h.standing {
                s.push_str("; this node stands by for it");
            }
            if let (Some(o), true) = (&h.standby_of, h.serving.is_some()) {
                s.push_str(&format!("; its standby {} in zone {}", o.node, o.zone.as_deref().unwrap_or("-")));
            }
            s.push('\n');
        }
        for (n, e) in st.dbs.borrow().iter() {
            let mem = e.shelf.as_ref().and_then(|x| x.memory()).map_or(String::new(), |(changed, cached)| format!("; {} KiB of pages changed since its table, {} KiB of its chunks cached", changed >> 10, cached >> 10));
            let state = match e.shelf.as_ref() {
                None => String::from("in memory"),
                Some(x) if x.is_open() => String::from("in memory"),
                Some(x) => match x.warm_last() {
                    Some(r) => format!("warmed up ahead of its lease, to record {r}"),
                    None => String::from("not loaded"),
                },
            };
            s.push_str(&format!("db {n}: {state}, {} waiting, {}{mem}\n", e.queue.len(), e.tally));
        }
        ("200 OK", s)
    } else {
        ("404 Not Found", String::from("GET /health, /db/NAME/health or /status\n"))
    };
    let resp = format!("HTTP/1.1 {status}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
    let _ = tcp.write_all(resp.as_bytes()).await;
    tcp.shutdown();
}
