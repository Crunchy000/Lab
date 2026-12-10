//! edge: a TLS passthrough proxy, routed by server name and ECH config_id.
//!
//! An ordinary process at EL0 under the isolation core, running its own TCP
//! (tcp=own), like any tenant. It listens on one port, reads each client's ClientHello,
//! and asks the verified `edge::decide` (../../../src/edge.rs) which backend
//! pool the connection belongs to. Then it opens a connection to a healthy
//! member of that pool and copies bytes both ways, starting with the
//! ClientHello it read. It never terminates TLS and holds no keys: with
//! Encrypted ClientHello the backend holding the ECH key decrypts the inner
//! ClientHello. The core lets it connect only to the backends on its `out=`
//! list.
//!
//! Configuration, `/etc/edge.conf`, one directive per line:
//!
//! ```text
//! listen 8443
//! pool a 10.0.2.2:9001 10.0.2.2:9011   # members, tried in turn
//! ech public.example 7 a               # outer name + ECH config_id -> pool
//! name plain.example b                 # server name (with or without ECH) -> pool
//! default b                            # anything else (omit to refuse)
//! check 1000                           # health check period, ms (0: none)
//! hello 5000                           # whole ClientHello must arrive within this, ms
//! idle 300                             # a connection quiet both ways this long is closed, s (0: never)
//! maxconn 30                           # client connections at once; more are closed at once (0: no limit)
//! perclient 8                          # client connections at once from one address (0: no limit)
//! ```
//!
//! Health checks are TCP connects; a member that refuses or times out is
//! skipped until a check succeeds again. Which member of a pool gets a
//! connection (round robin over the healthy ones) is not verified.

extern crate alloc;

#[path = "../../../../src/edge.rs"]
#[allow(dead_code, unused_imports, unused_variables, clippy::all)]
mod edge;

use apptcp as _;
use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::net::IpAddr;
use std::net::SocketAddr;
use std::rc::Rc;
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;

struct Member {
    addr: SocketAddr,
    up: Cell<bool>,
}

struct Pool {
    name: String,
    members: Vec<Member>,
    next: Cell<usize>,
}

struct Conf {
    listen: u16,
    pools: Vec<Pool>,
    rules: edge::Rules,
    check_ms: u64,
    /// The whole ClientHello must arrive within this (a client trickling
    /// bytes cannot hold a slot).
    hello_ms: u64,
    /// Close a spliced connection with no bytes either way for this long (0: never).
    idle_s: u64,
    /// Client connections at once, and per client address (0: no limit).
    maxconn: usize,
    perclient: usize,
}

fn parse_conf(text: &str) -> Result<Conf, String> {
    let mut listen = 8443;
    let mut pools: Vec<Pool> = Vec::new();
    let mut check_ms = 1000;
    let mut hello_ms = 5000;
    let mut idle_s = 300;
    // 0: no cap of its own. Each client takes two connections (client and
    // backend), and health checks one; each costs the app's own memory.
    let mut maxconn = 0;
    let mut perclient = 0;
    let mut rule_lines: Vec<(String, u16, String)> = Vec::new();
    let mut dflt: Option<String> = None;
    for (n, line) in text.lines().enumerate() {
        let line = line.split('#').next().unwrap_or("").trim();
        let w: Vec<&str> = line.split_whitespace().collect();
        let bad = || format!("edge.conf line {}: {line}", n + 1);
        match w.as_slice() {
            [] => {}
            ["listen", p] => listen = p.parse().map_err(|_| bad())?,
            ["check", ms] => check_ms = ms.parse().map_err(|_| bad())?,
            ["hello", ms] => hello_ms = ms.parse().map_err(|_| bad())?,
            ["idle", s] => idle_s = s.parse().map_err(|_| bad())?,
            ["maxconn", n] => maxconn = n.parse().map_err(|_| bad())?,
            ["perclient", n] => perclient = n.parse().map_err(|_| bad())?,
            ["pool", name, addrs @ ..] if !addrs.is_empty() => {
                let members = addrs
                    .iter()
                    .map(|a| a.parse().map(|addr| Member { addr, up: Cell::new(true) }))
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(|_| bad())?;
                pools.push(Pool { name: name.to_string(), members, next: Cell::new(0) });
            }
            ["ech", host, cid, pool] => {
                let cid: u8 = cid.parse().map_err(|_| bad())?;
                rule_lines.push((host.to_string(), cid as u16, pool.to_string()));
            }
            ["name", host, pool] => rule_lines.push((host.to_string(), edge::ANY, pool.to_string())),
            ["default", pool] => dflt = Some(pool.to_string()),
            _ => return Err(bad()),
        }
    }
    let index = |p: &str| pools.iter().position(|q| q.name == p).map(|i| i as u16).ok_or(format!("edge.conf: no pool {p}"));
    let dflt = match dflt {
        Some(p) => Some(index(&p)?),
        None => None,
    };
    let mut rules = edge::Rules::new(dflt);
    for (host, cid, pool) in &rule_lines {
        if !rules.add(host.as_bytes(), *cid, index(pool)?) {
            return Err(format!("edge.conf: rule {host} {cid} refused (invalid or repeated)"));
        }
    }
    Ok(Conf { listen, pools, rules, check_ms, hello_ms, idle_s, maxconn, perclient })
}

fn describe(m: &[u8], f: &edge::Fields) -> String {
    let name = if f.has_name { String::from_utf8_lossy(&m[f.start..f.start + f.len]).into_owned() } else { "-".into() };
    match f.ech {
        edge::Ech::Outer { config_id, .. } => format!("name={name} ech config_id={config_id}"),
        edge::Ech::Absent => format!("name={name} no-ech"),
        edge::Ech::Inner => format!("name={name} ech-inner"),
    }
}

/// Read the ClientHello and decide; the bytes read so far, and the pool.
async fn route(c: &mut TcpStream, conf: &Conf) -> Option<(Vec<u8>, u16)> {
    let mut buf = Vec::with_capacity(2048);
    let mut chunk = vec![0u8; 4096];
    loop {
        match edge::decide(&conf.rules, &buf) {
            edge::Pick::Pool { p, f } => {
                println!("edge: {} -> pool {}", describe(&buf, &f), conf.pools[p as usize].name);
                return Some((buf, p));
            }
            edge::Pick::Refuse => {
                let what = match edge::client_hello(&buf) {
                    edge::Hello::Got(f) => describe(&buf, &f),
                    _ => "not a ClientHello".into(),
                };
                println!("edge: {what} -> refused");
                return None;
            }
            edge::Pick::Wait => {}
        }
        let want = (edge::MAX_PEEK - buf.len()).min(chunk.len());
        let n = match c.read(&mut chunk[..want]).await {
            Ok(n) if n > 0 => n,
            _ => return None,
        };
        buf.extend_from_slice(&chunk[..n]);
        if debug() {
            println!("edge: read {n}, have {}", buf.len());
        }
    }
}

async fn connect(addr: SocketAddr) -> Option<TcpStream> {
    timeout(Duration::from_secs(3), TcpStream::connect(addr)).await.ok()?.ok()
}

/// A healthy member of the pool, round robin; a member that fails is marked down.
async fn open(pool: &Pool) -> Option<TcpStream> {
    let n = pool.members.len();
    for _ in 0..n {
        let i = pool.next.get() % n;
        pool.next.set(i + 1);
        let m = &pool.members[i];
        if !m.up.get() {
            continue;
        }
        if let Some(s) = connect(m.addr).await {
            return Some(s);
        }
        m.up.set(false);
        println!("edge: backend {} down (connect failed)", m.addr);
    }
    None
}

async fn serve(mut c: TcpStream, conf: Rc<Conf>) {
    let Ok(Some((hello, p))) = timeout(Duration::from_millis(conf.hello_ms), route(&mut c, &conf)).await else {
        if debug() {
            println!("edge: no routable ClientHello within {} ms", conf.hello_ms);
        }
        return;
    };
    let Some(mut b) = open(&conf.pools[p as usize]).await else {
        println!("edge: pool {} has no healthy backend", conf.pools[p as usize].name);
        return;
    };
    if b.write_all(&hello).await.is_err() {
        return;
    }
    let (cr, cw) = c.into_split();
    let (br, bw) = b.into_split();
    let last = Rc::new(Cell::new(Instant::now()));
    let both = async { tokio::join!(pump(cr, bw, last.clone()), pump(br, cw, last.clone())) };
    let idle = async {
        if conf.idle_s == 0 {
            return std::future::pending::<()>().await;
        }
        let limit = Duration::from_secs(conf.idle_s);
        loop {
            let quiet = last.get().elapsed();
            if quiet >= limit {
                return;
            }
            tokio::time::sleep(limit - quiet).await;
        }
    };
    tokio::select! {
        r = both => if debug() { println!("edge: done {r:?}") },
        _ = idle => println!("edge: closed a connection idle for {} s", conf.idle_s),
    }
}

/// Copy one way until end of stream, then pass the end on (half-close), noting
/// when bytes last moved.
async fn pump(mut r: impl AsyncRead + Unpin, mut w: impl AsyncWrite + Unpin, last: Rc<Cell<Instant>>) -> std::io::Result<u64> {
    let mut buf = vec![0u8; 16 << 10];
    let mut total = 0u64;
    loop {
        let n = r.read(&mut buf).await?;
        if n == 0 {
            w.shutdown().await?;
            return Ok(total);
        }
        w.write_all(&buf[..n]).await?;
        total += n as u64;
        last.set(Instant::now());
    }
}

/// Client connections open now, in all and per address.
#[derive(Default)]
struct Load {
    all: usize,
    per: HashMap<IpAddr, usize>,
}

/// Admit a client, or say why not. The slot is given back when the guard drops.
fn admit(load: &Rc<RefCell<Load>>, conf: &Conf, ip: IpAddr) -> Result<Slot, &'static str> {
    let mut l = load.borrow_mut();
    if conf.maxconn != 0 && l.all >= conf.maxconn {
        return Err("maxconn");
    }
    let mine = l.per.get(&ip).copied().unwrap_or(0);
    if conf.perclient != 0 && mine >= conf.perclient {
        return Err("perclient");
    }
    l.all += 1;
    l.per.insert(ip, mine + 1);
    Ok(Slot { load: load.clone(), ip })
}

struct Slot {
    load: Rc<RefCell<Load>>,
    ip: IpAddr,
}

impl Drop for Slot {
    fn drop(&mut self) {
        let mut l = self.load.borrow_mut();
        l.all = l.all.saturating_sub(1);
        if let Some(n) = l.per.get_mut(&self.ip) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                l.per.remove(&self.ip);
            }
        }
    }
}

async fn health(conf: Rc<Conf>) {
    if conf.check_ms == 0 {
        return;
    }
    loop {
        for pool in &conf.pools {
            for m in &pool.members {
                let ok = connect(m.addr).await.is_some();
                if ok != m.up.get() {
                    println!("edge: backend {} {}", m.addr, if ok { "up" } else { "down (health check)" });
                    m.up.set(ok);
                }
            }
        }
        tokio::time::sleep(Duration::from_millis(conf.check_ms)).await;
    }
}

/// `/etc/edge.debug` present: log each step of each connection.
fn debug() -> bool {
    static D: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *D.get_or_init(|| std::path::Path::new("/etc/edge.debug").exists())
}

fn main() {
    let text = std::fs::read_to_string("/etc/edge.conf").unwrap_or_default();
    let conf = match parse_conf(&text) {
        Ok(c) => Rc::new(c),
        Err(e) => {
            println!("edge: {e}");
            std::process::exit(2);
        }
    };
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    let local = tokio::task::LocalSet::new();
    local.block_on(&rt, async move {
        let l = TcpListener::bind(("0.0.0.0", conf.listen)).await.expect("edge: listen");
        println!("edge: listening on {}, {} pools", conf.listen, conf.pools.len());
        tokio::task::spawn_local(health(conf.clone()));
        let load = Rc::new(RefCell::new(Load::default()));
        loop {
            let Ok((c, peer)) = l.accept().await else {
                // Out of descriptors or connections: let one finish first.
                tokio::time::sleep(Duration::from_millis(10)).await;
                continue;
            };
            let slot = match admit(&load, &conf, peer.ip()) {
                Ok(s) => s,
                Err(why) => {
                    println!("edge: refused {peer} ({why})");
                    drop(c);
                    continue;
                }
            };
            if debug() {
                println!("edge: accepted {peer}");
            }
            let conf = conf.clone();
            tokio::task::spawn_local(async move {
                serve(c, conf).await;
                drop(slot);
            });
        }
    });
}
