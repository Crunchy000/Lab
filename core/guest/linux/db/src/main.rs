//! `db s3://BUCKET[/PREFIX]?endpoint=A.B.C.D:PORT[&region=R] shards=N
//! node=NAME [health=8091] [lease_ms=10000] [snap_every=1000] [max_mib=64]
//! [steps_k=100000]` (Cargo.toml): the machine's db task (`role=db`,
//! `SQLSHARD.md`), a capability task.
//!
//! * **Leases.** It reads every shard's lease every third of a lease, renews
//!   the ones it holds, and takes one that has run out when a request for it
//!   arrives (`dbshard::lease`). `node=` names this node in the lease
//!   objects; the task adds a random suffix, so no restart reuses a name.
//! * **Requests.** Each run of a function with a database (`db=N` on its
//!   registry line) opens a link here with `db_open`; the core writes its
//!   tag first, `LAB-DB/1 TENANT NAME SHARD`, and the run writes one JSON
//!   batch as `POST /` with its length (`db::wire`); the answer ends the
//!   link. The database is `db/NAME/` in
//!   the store. A request for a shard this node does not serve wakes that
//!   shard's lease and waits up to 2 s for it; then it is answered `retry`.
//! * **Group commit.** One group in flight per database (`db::shelf`);
//!   batches that arrive meanwhile wait and form the next group.
//! * **Health.** Its own TCP port (`health=`) answers `GET
//!   /shard/N/health` 200 only while it serves shard N (the balancer's
//!   check for shard N's target group), and `GET /status` with every
//!   lease's line and the databases in memory.
//! * **Where a shard is.** On its second listener, if it has one (a second
//!   `listen=`, which the egress task reaches by `link=`), a link carries
//!   one question, `SHARD N`, and its answer: `here EPOCH`, `other NODE`
//!   (another node renewed its lease less than a lease ago), `nobody` (no
//!   lease, or one that ran out) or `none` (no such shard). The egress
//!   task sends a call to a function in a shard held elsewhere to that
//!   node, through the balancer (`SQLSHARD.md`, "Calls between functions").
//!
//! The store's keys come from `AWS_ACCESS_KEY_ID` and
//! `AWS_SECRET_ACCESS_KEY` (an `env=` file under its own `/secrets/T/`).

#![no_std]
#![no_main]

extern crate alloc;

extern crate caprt;

caprt::entry!("db", main);

use alloc::collections::BTreeMap;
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
use db::shelf::{self, Shelf};
use db::sql::{Limits, Stmt};
use db::wire::{self, Answer};
use dbshard::lease::{self, Holder, Lease};
use dbshard::{Cond, Env, PutErr};
use s3cap::s3::{self, S3};

/// The listener for the runs' links, the first descriptor after stdio.
const LISTENER: u32 = 3;
/// Its second listener, if the core gave it one (a second `listen=`):
/// where a shard is, asked by the egress task (`link=` to it).
const WHERE: u32 = 4;
/// The largest batch a run may send.
const MAX_REQUEST: usize = 4 << 20;
/// How long a run has to send its batch.
const REQUEST_S: u64 = 30;
/// How long a request waits for this node to take its shard.
const TAKE_WAIT_MS: u64 = 2_000;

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

/// One shard as the lease loop last left it, for the other tasks.
#[derive(Default)]
struct Shard {
    /// The epoch this node serves it under, and until when (µs).
    serving: Option<(u64, u64)>,
    /// A request for it came in while this node did not serve it.
    wanted: bool,
    status: String,
    /// Who holds it, as the lease loop last saw (at most 100 ms ago).
    holder: Option<Holder>,
}

/// A batch waiting for its group, and where its answer goes.
struct Waiting {
    batch: Vec<Stmt>,
    reply: Rc<Reply>,
}

#[derive(Default)]
struct Reply {
    answer: RefCell<Option<Answer>>,
    waker: RefCell<Option<Waker>>,
}

impl Reply {
    fn give(&self, a: Answer) {
        *self.answer.borrow_mut() = Some(a);
        if let Some(w) = self.waker.borrow_mut().take() {
            w.wake();
        }
    }
}

struct Wait(Rc<Reply>);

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
    shard: u32,
    shelf: Option<Shelf>,
    queue: Vec<Waiting>,
    running: bool,
}

struct State {
    store: Store,
    shards: Vec<RefCell<Shard>>,
    dbs: RefCell<BTreeMap<String, Entry>>,
    cfg: shelf::Config,
    /// Workers to start (the main loop spawns them).
    start: RefCell<Vec<String>>,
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
    let (mut shards, mut node, mut health, mut lease_ms, mut snap_every, mut max_mib, mut steps_k) = (0u32, None, 8091u16, 10_000u64, 1000u64, 64u64, 100_000u64);
    for a in rt::args().iter().skip(1) {
        let num = |v: &str, lo: u64, hi: u64| v.parse::<u64>().ok().filter(|n| (lo..=hi).contains(n)).unwrap_or_else(|| quit(&format!("{a}: out of range ({lo} to {hi})")));
        match a.split_once('=') {
            _ if a.starts_with("s3://") => url = Some(a.clone()),
            Some(("shards", v)) => shards = num(v, 1, 4096) as u32,
            Some(("node", v)) if !v.is_empty() && v.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'.') => node = Some(v.to_string()),
            Some(("health", v)) => health = num(v, 1, 65535) as u16,
            Some(("lease_ms", v)) => lease_ms = num(v, 1000, 600_000),
            Some(("snap_every", v)) => snap_every = num(v, 1, 1_000_000),
            Some(("max_mib", v)) => max_mib = num(v, 1, 4096),
            Some(("steps_k", v)) => steps_k = num(v, 1, 1 << 40),
            Some(("role", "db")) => {}
            _ => quit(&format!("{a}: not a word it takes (s3://... shards=N node=NAME [health=] [lease_ms=] [snap_every=] [max_mib=] [steps_k=])")),
        }
    }
    let url = url.unwrap_or_else(|| quit("give the store, s3://BUCKET[/PREFIX]?endpoint=A.B.C.D:PORT"));
    if shards == 0 {
        quit("give the number of shards, shards=N (the same on every node)");
    }
    let node = node.unwrap_or_else(|| quit("give this node's name, node=NAME"));
    let s3 = S3::parse(&url, rt::env).unwrap_or_else(|e| quit(&e));
    let mut seed = [0u8; 16];
    let _ = capabi::random_get(&mut seed);
    db::vfs::seed(u64::from_le_bytes(seed[..8].try_into().unwrap()));
    let me = format!("{node}-{:08x}", u32::from_le_bytes(seed[8..12].try_into().unwrap()));

    let fd = capabi::net_open().unwrap_or_else(|e| quit(&format!("no network descriptor (tcp=own): {}", rt::errno_name(e))));
    if let Err(e) = capabi::net_claim(fd, health).and_then(|()| net::Stack::start(fd, health)) {
        quit(&format!("port {health}: {}", rt::errno_name(e)));
    }
    say(&format!("node {me}: {shards} shards, leases of {lease_ms} ms in {} at {}; health on port {health}", s3.prefix(), s3.host()));
    let cfg = shelf::Config { log: dbshard::log::Config::default(), limits: Limits { max_bytes: max_mib << 20, steps_k }, snap_every };
    let st = Rc::new(State {
        store: Store { s3, max_get: ((max_mib as usize) << 20) + (1 << 20) },
        shards: (0..shards).map(|_| RefCell::new(Shard::default())).collect(),
        dbs: RefCell::new(BTreeMap::new()),
        cfg,
        start: RefCell::new(Vec::new()),
    });

    let mut ex = Exec::new();
    ex.spawn(leases(st.clone(), me, lease::Config { lease_ms }));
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
        let asks: Vec<Link> = WHERE_LINKS.with(core::mem::take);
        let names: Vec<String> = core::mem::take(&mut *st.start.borrow_mut());
        let started = !links.is_empty() || !names.is_empty() || !asks.is_empty();
        for l in links {
            ex.spawn(serve(st.clone(), l));
        }
        for l in asks {
            ex.spawn(answer_where(st.clone(), l));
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

/// Every shard's lease: read, renewed, taken when wanted.
async fn leases(st: Rc<State>, me: String, cfg: lease::Config) {
    let mut ls: Vec<Lease> = (0..st.shards.len() as u32).map(|s| Lease::new(s, &me, cfg)).collect();
    loop {
        for (i, l) in ls.iter_mut().enumerate() {
            let want = st.shards[i].borrow().wanted;
            if want && l.serving(st.store.now_ms()).is_none() {
                l.wake();
            }
            if l.due(st.store.now_ms()) {
                let before = l.serving(st.store.now_ms());
                if let Err(e) = l.step(&st.store, want).await {
                    say(&format!("shard {i}: {e}"));
                }
                let now = st.store.now_ms();
                let after = l.serving(now);
                if before != after {
                    say(&l.status(now));
                }
            }
            let now = st.store.now_ms();
            let mut sh = st.shards[i].borrow_mut();
            sh.serving = l.serving(now).zip(l.valid_until()).map(|(e, u)| (e, u * 1000));
            if sh.serving.is_some() {
                sh.wanted = false;
            }
            sh.status = l.status(now);
            sh.holder = Some(l.holder(now));
        }
        let next = ls.iter().map(|l| l.next_ms()).min().unwrap_or(0).max(st.store.now_ms() + 20);
        // Wake early for a request that wants a shard.
        let until = next.min(st.store.now_ms() + 100);
        exec::sleep_until(until * 1000).await;
    }
}

fn serving(st: &State, shard: u32) -> Option<u64> {
    let sh = st.shards[shard as usize].borrow();
    sh.serving.filter(|&(_, until)| now_us() < until).map(|(e, _)| e)
}

/// The core's tag: `LAB-DB/1 TENANT NAME SHARD\n`; (name, shard, bytes).
fn tag(b: &[u8]) -> Option<Result<(String, u32, usize), ()>> {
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
        let _tenant = w.next()?;
        let name = w.next()?.to_string();
        let shard = w.next()?.parse().ok()?;
        w.next().is_none().then_some((name, shard, end + 1))
    })();
    Some(r.ok_or(()))
}

async fn serve(st: Rc<State>, link: Link) {
    let until = now_us() + REQUEST_S * 1_000_000;
    let mut inb: Vec<u8> = Vec::new();
    let mut buf = alloc::vec![0u8; 64 << 10];
    let (name, shard, at) = loop {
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
    drop(inb);
    if shard as usize >= st.shards.len() {
        say(&format!("{name}: shard {shard}, but there are {}", st.shards.len()));
        return answer(&link, &Answer::Sql(format!("shard {shard} does not exist (shards={})", st.shards.len()))).await;
    }
    // A shard this node does not serve: ask for it, and wait a little.
    if serving(&st, shard).is_none() {
        st.shards[shard as usize].borrow_mut().wanted = true;
        let give_up = now_us() + TAKE_WAIT_MS * 1000;
        while serving(&st, shard).is_none() && now_us() < give_up {
            exec::sleep_until(now_us() + 20_000).await;
        }
        if serving(&st, shard).is_none() {
            return answer(&link, &Answer::Retry(format!("this node does not serve shard {shard} now"))).await;
        }
    }
    let reply = Rc::new(Reply::default());
    {
        let mut dbs = st.dbs.borrow_mut();
        let e = dbs.entry(name.clone()).or_insert_with(|| Entry { shard, shelf: Some(Shelf::new(&name, st.cfg)), queue: Vec::new(), running: false });
        e.shard = shard;
        e.queue.push(Waiting { batch, reply: reply.clone() });
        if !e.running {
            e.running = true;
            st.start.borrow_mut().push(name.clone());
        }
    }
    let a = Wait(reply).await;
    answer(&link, &a).await;
}

async fn answer(link: &Link, a: &Answer) {
    let _ = link.write_all(&wire::http_answer(a)).await;
    link.shutdown();
}

/// One database's groups, one at a time, while batches wait for it.
async fn worker(st: Rc<State>, name: String) {
    loop {
        let (shard, mut shelf, waiting) = {
            let mut dbs = st.dbs.borrow_mut();
            let e = dbs.get_mut(&name).unwrap();
            if e.queue.is_empty() {
                e.running = false;
                return;
            }
            (e.shard, e.shelf.take().unwrap(), core::mem::take(&mut e.queue))
        };
        let answers = match serving(&st, shard) {
            None => {
                shelf.drop_db();
                waiting.iter().map(|_| Answer::Retry(format!("this node does not serve shard {shard} now"))).collect()
            }
            Some(epoch) => {
                db::vfs::set_wall_ms(wall_us() / 1000);
                let batches: Vec<Vec<Stmt>> = waiting.iter().map(|w| w.batch.clone()).collect();
                let st2 = st.clone();
                shelf.group(&st.store, epoch, &batches, move || serving(&st2, shard) == Some(epoch)).await
            }
        };
        if let Some(n) = shelf.note() {
            say(&format!("{name}: {n}"));
        }
        let (mut ok, mut sql, mut retry, mut unknown) = (0, 0, 0, 0);
        for a in &answers {
            match a {
                Answer::Results(_) => ok += 1,
                Answer::Sql(_) => sql += 1,
                Answer::Retry(_) => retry += 1,
                Answer::Unknown(_) => unknown += 1,
            }
        }
        let at = shelf.last().map_or(String::from("-"), |n| n.to_string());
        say(&format!("{name}: a group of {}: {ok} ok, {sql} sql, {retry} retry, {unknown} unknown; log at record {at}", answers.len()));
        for (w, a) in waiting.iter().zip(answers) {
            w.reply.give(a);
        }
        match shelf.snapshot_if_due(&st.store).await {
            Ok(true) => say(&format!("{name}: a snapshot at record {}", shelf.last().unwrap_or(0))),
            Ok(false) => {}
            Err(e) => say(&format!("{name}: a snapshot: {e}")),
        }
        st.dbs.borrow_mut().get_mut(&name).unwrap().shelf = Some(shelf);
    }
}

/// One question on the second listener: `SHARD N\n`, answered with one
/// line (the module's comment).
async fn answer_where(st: Rc<State>, link: Link) {
    let until = now_us() + 2_000_000;
    let mut inb: Vec<u8> = Vec::new();
    let mut buf = [0u8; 64];
    let n = loop {
        if let Some(i) = inb.iter().position(|&c| c == b'\n') {
            break core::str::from_utf8(&inb[..i]).ok().and_then(|l| l.strip_prefix("SHARD ")).and_then(|n| n.parse::<u32>().ok());
        }
        if inb.len() > 32 {
            break None;
        }
        match exec::deadline(until, link.read(&mut buf)).await {
            Some(Ok(k)) if k > 0 => inb.extend_from_slice(&buf[..k]),
            _ => return,
        }
    };
    let line = match n {
        Some(n) if (n as usize) < st.shards.len() => match serving(&st, n) {
            Some(e) => format!("here {e}\n"),
            None => match st.shards[n as usize].borrow().holder.clone() {
                Some(Holder::Other(node)) => format!("other {node}\n"),
                _ => String::from("nobody\n"),
            },
        },
        _ => String::from("none\n"),
    };
    let _ = link.write_all(line.as_bytes()).await;
    link.shutdown();
}

/// `GET /shard/N/health` and `GET /status` on the health port.
async fn health_check(st: Rc<State>, tcp: Tcp) {
    let until = now_us() + 5_000_000;
    let mut inb = Vec::new();
    let mut b = [0u8; 1024];
    while !inb.windows(4).any(|w| w == b"\r\n\r\n") {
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
    let (status, body) = if let Some(n) = path.strip_prefix("/shard/").and_then(|r| r.strip_suffix("/health")).and_then(|n| n.parse::<u32>().ok()) {
        match (n as usize) < st.shards.len() {
            true => match serving(&st, n) {
                Some(e) => ("200 OK", format!("serving shard {n}, epoch {e}\n")),
                None => ("503 Service Unavailable", format!("not serving shard {n}\n")),
            },
            false => ("404 Not Found", format!("no shard {n}\n")),
        }
    } else if path == "/status" {
        let mut s = String::new();
        for sh in st.shards.iter() {
            s.push_str(&sh.borrow().status);
            s.push('\n');
        }
        for (n, e) in st.dbs.borrow().iter() {
            s.push_str(&format!("db {n}: shard {}, {}, {} waiting\n", e.shard, if e.shelf.as_ref().is_none_or(|x| x.is_open()) { "in memory" } else { "not loaded" }, e.queue.len()));
        }
        ("200 OK", s)
    } else {
        ("404 Not Found", String::from("GET /shard/N/health or /status\n"))
    };
    let resp = format!("HTTP/1.1 {status}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
    let _ = tcp.write_all(resp.as_bytes()).await;
    tcp.shutdown();
}
