//! edge: a TLS passthrough proxy, routed by server name and ECH config_id.
//!
//! An ordinary process at EL0 under the isolation core, with its own `netd`,
//! like any tenant. It listens on one port, reads each client's ClientHello,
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
//! ```
//!
//! Health checks are TCP connects; a member that refuses or times out is
//! skipped until a check succeeds again. Which member of a pool gets a
//! connection (round robin over the healthy ones) is not verified.

extern crate alloc;

#[path = "../../../../src/edge.rs"]
#[allow(dead_code, unused_imports, unused_variables, clippy::all)]
mod edge;

use std::cell::Cell;
use std::net::SocketAddr;
use std::rc::Rc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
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
}

fn parse_conf(text: &str) -> Result<Conf, String> {
    let mut listen = 8443;
    let mut pools: Vec<Pool> = Vec::new();
    let mut check_ms = 1000;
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
    Ok(Conf { listen, pools, rules, check_ms })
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
        let n = match timeout(Duration::from_secs(5), c.read(&mut chunk[..want])).await {
            Ok(Ok(n)) if n > 0 => n,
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
    let Some((hello, p)) = route(&mut c, &conf).await else { return };
    let Some(mut b) = open(&conf.pools[p as usize]).await else {
        println!("edge: pool {} has no healthy backend", conf.pools[p as usize].name);
        return;
    };
    if b.write_all(&hello).await.is_err() {
        return;
    }
    let r = tokio::io::copy_bidirectional(&mut c, &mut b).await;
    if debug() {
        println!("edge: done {r:?}");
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
        loop {
            let Ok((c, peer)) = l.accept().await else { continue };
            if debug() {
                println!("edge: accepted {peer}");
            }
            tokio::task::spawn_local(serve(c, conf.clone()));
        }
    });
}
