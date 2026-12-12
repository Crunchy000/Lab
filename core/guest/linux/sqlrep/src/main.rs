//! sqlrep: SQLite (libSQL) for an app, streamed to replicas on other
//! machines. One process per node; see `core/SQLITE.md`.
//!
//!   sqlrep id=0 primary=0 dir=/data/db rep=7000 http=8080 \
//!          peer=1@10.0.0.2:7000 peer=2@10.0.0.3:7000 [v] [core]
//!
//! or, one command line for every node, `nodes=10.0.0.1,10.0.0.2,10.0.0.3`
//! in place of id= and peer=: a node's id is its own address's place in
//! the list, and the others are its peers, on its own rep= and http= ports.
//!
//!   sqlrep restore archive=STORE dir=OUT [lsn=N | time=UNIX_MS] [check=HOST:PORT]
//!   sqlrep certs dir=DIR ids=0,1,2
//!   sqlrep side region=PATH NAME [VALUE]
//!
//! durable (with archive=): a write is answered only once the archive
//! holds its commit, reads show only what it holds, and a promoted replica
//! first shuts the old primary out of the archive and takes from it what
//! it lacks (core/SQLITE.md, "The durable mode").
//!
//! writeall: a write is answered only once every replica of the set holds
//! its commit durably, and any one node answers reads, while it holds a
//! lease (lease=MS, 1000). A replica that is down stops writes until it is
//! back or removed (POST /remove?node=ID on the primary); a removed one
//! rejoins by itself once caught up (core/SQLITE.md, "Write-all, read-one").
//! Who is out is kept on each node's disk (side file `set`), so a primary
//! restarted or newly promoted starts without them. Node ids 0 to 63.
//! It goes with durable too: answered once on every node and archived.
//!
//! A write sent to a replica is passed on to the primary over HTTP and its
//! answer passed back: peer=ID@HOST:PORT/HTTP_PORT gives a node's HTTP
//! port (default: the same as this node's http=); forward=off answers 421
//! with X-Leader instead.
//!
//! Between nodes: transport=tcp (the default: framed TCP, proto.rs), or
//! transport=grpc tls=DIR (gRPC over UDP, grpc.rs: DIR holds every node's
//! <id>.cert and this node's <id>.key, as `sqlrep certs` writes them;
//! rep= is then a UDP port).
//!
//! Optional: archive=STORE (dir:/path, or s3://bucket/prefix?endpoint=
//! host:port&region=R with AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY: the
//! primary uploads every batch and snapshots; see logship.rs), flush=MS (a
//! group of batches is uploaded at most this long after its first, 1000),
//! snapevery=N (a snapshot each N commits, 10000), hb=MS (heartbeat, 200), maxlag=N (commits before a replica is
//! reported as behind, 1000), ring=MiB (recent batches kept for replicas,
//! 64), ckpt=FRAMES (checkpoint size, 1000), sync=full|normal (fsync every
//! commit, the default, or only at checkpoints), v (log), core (on the
//! core: every fsync saves all of /data, so the chain file needs none of
//! its own), region=PATH (the database, its WAL and the side files straight
//! on a raw disk region instead of in dir: on the core `/dev/region`, the
//! process's own region of the disk; on Linux a file or device of the size
//! wanted; see region.rs), walcap=MiB (the WAL's share of a region laid out
//! for the first time: an eighth of it, 4 to 256 MiB).
//!
//! `sqlrep side` reads, or replaces, a side file (`meta`, `chain`) of a
//! region that no node has open.

#[cfg(all(target_os = "linux", target_env = "musl", any(target_arch = "aarch64", target_arch = "x86_64")))]
use apptcp as _;

mod archive;
mod grpc;
mod logship;
mod node;
mod objstore;
mod proto;
mod region;
mod server;
mod sql;

use std::net::SocketAddr;
use std::time::Duration;

fn main() {
    let mut cfg = node::Config {
        id: 0,
        primary: 0,
        peers: Vec::new(),
        dir: "db".into(),
        rep_port: 7000,
        hb: Duration::from_millis(200),
        max_lag: 1000,
        ring_bytes: 64 << 20,
        ckpt_frames: 1000,
        fsync_side: true,
        region: false,
        full_sync: true,
        verbose: false,
        tls: None,
        durable: false,
        writeall: false,
        lease: Duration::from_millis(1000),
    };
    let mut http = 8080;
    let mut store = None;
    let mut flush = Duration::from_millis(1000);
    let mut snap_every = 10000;
    let mut transport = "tcp".to_string();
    let mut region = None;
    let mut walcap = 0;
    let mut forward = true;
    let mut peer_http: Vec<(u8, Option<u16>, std::net::IpAddr)> = Vec::new();
    let mut nodes: Option<Vec<std::net::IpAddr>> = None;
    let mut id_given = false;
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().map(|a| a == "restore").unwrap_or(false) {
        restore(&args[1..]);
    }
    if args.first().map(|a| a == "certs").unwrap_or(false) {
        certs(&args[1..]);
    }
    if args.first().map(|a| a == "side").unwrap_or(false) {
        side(&args[1..]);
    }
    for a in args {
        let (k, v) = a.split_once('=').unwrap_or((&a, ""));
        let num = || v.parse::<u64>().unwrap_or_else(|_| usage(&a));
        match k {
            "id" => {
                cfg.id = num() as u8;
                id_given = true;
            }
            "nodes" => nodes = Some(writeall::nodes::parse(v).unwrap_or_else(|e| fail(&e))),
            "primary" => cfg.primary = num() as u8,
            "dir" => cfg.dir = v.into(),
            "rep" => cfg.rep_port = num() as u16,
            "http" => http = num() as u16,
            "hb" => cfg.hb = Duration::from_millis(num()),
            "maxlag" => cfg.max_lag = num(),
            "ring" => cfg.ring_bytes = (num() as usize) << 20,
            "ckpt" => cfg.ckpt_frames = num() as u32,
            "v" => cfg.verbose = true,
            "durable" => cfg.durable = true,
            "writeall" => cfg.writeall = true,
            "lease" => cfg.lease = Duration::from_millis(num()),
            "transport" if v == "tcp" || v == "grpc" => transport = v.into(),
            "tls" => cfg.tls = Some(v.into()),
            "archive" => store = Some(objstore::Store::parse(v).unwrap_or_else(|e| fail(&e))),
            "flush" => flush = Duration::from_millis(num()),
            "snapevery" => snap_every = num(),
            "core" => cfg.fsync_side = false,
            "region" => region = Some(v.to_string()),
            "walcap" => walcap = num(),
            "sync" => match v {
                "full" => cfg.full_sync = true,
                "normal" => {
                    cfg.full_sync = false;
                    cfg.fsync_side = false;
                }
                _ => usage(&a),
            },
            "peer" => {
                // ID@HOST:PORT, or ID@HOST:PORT/HTTP_PORT (default: this
                // node's own http=), for writes passed on to the primary.
                let (id, addr) = v.split_once('@').unwrap_or_else(|| usage(&a));
                let id: u8 = id.parse().unwrap_or_else(|_| usage(&a));
                let (addr, hp) = match addr.split_once('/') {
                    Some((a2, h)) => (a2, Some(h.parse::<u16>().unwrap_or_else(|_| usage(&a)))),
                    None => (addr, None),
                };
                let addr: SocketAddr = addr.parse().unwrap_or_else(|_| usage(&a));
                cfg.peers.push((id, addr));
                peer_http.push((id, hp, addr.ip()));
            }
            "forward" if v == "off" || v == "on" => forward = v == "on",
            _ => usage(&a),
        }
    }
    if let Some(nodes) = nodes {
        // One command line for every node: this node's id is its own
        // address's place in the list, and the others are its peers, on the
        // same ports as its own.
        if id_given || !cfg.peers.is_empty() {
            fail("nodes= gives the id and the peers: not with id= or peer=");
        }
        let id = writeall::nodes::own_id(&nodes, is_own).unwrap_or_else(|e| fail(&e));
        cfg.id = id as u8;
        for (j, ip) in nodes.iter().enumerate().filter(|(j, _)| *j != id) {
            cfg.peers.push((j as u8, SocketAddr::new(*ip, cfg.rep_port)));
            peer_http.push((j as u8, Some(http), *ip));
        }
        println!("sqlrep {id}: node {id} of {} (nodes=), at {}", nodes.len(), nodes[id]);
    }
    if (transport == "grpc") != cfg.tls.is_some() {
        fail("transport=grpc needs tls=DIR (the nodes' certificates and this node's key: sqlrep certs), and tls= is for transport=grpc");
    }
    if cfg.durable && store.is_none() {
        fail("durable needs archive=STORE: a write is answered once the archive holds it");
    }
    let id = cfg.id;
    if cfg.writeall && (id >= 64 || cfg.peers.iter().any(|(p, _)| *p >= 64)) {
        fail("writeall: node ids are 0 to 63");
    }
    if let Some(path) = region {
        match region::init(&path, walcap) {
            Ok(what) => println!("sqlrep {id}: database on the region {path}, {what}"),
            Err(e) => fail(&e),
        }
        cfg.region = true;
        // Each commit's sync flushes the whole region, the superblock
        // holding the chain file included.
        cfg.fsync_side = false;
    }
    let mut n = node::Node::open(cfg).unwrap_or_else(|e| {
        eprintln!("sqlrep {id}: {e}");
        std::process::exit(1)
    });
    n.archive = store.map(|s| logship::Shipper::new(s, flush, snap_every));
    n.start();
    let mut s = server::Server::new(n, http).unwrap_or_else(|e| {
        eprintln!("sqlrep {id}: {e}");
        std::process::exit(1)
    });
    if forward {
        // Without /HTTP_PORT a peer on this same host (loopback) cannot
        // share this node's port: no forwarding to it.
        s.peer_http = peer_http
            .into_iter()
            .filter(|(_, hp, ip)| hp.is_some() || !ip.is_loopback())
            .map(|(i, hp, ip)| (i, SocketAddr::new(ip, hp.unwrap_or(http))))
            .collect();
    }
    println!("sqlrep {id}: serving HTTP on {http}");
    s.run()
}

/// Whether `ip` is this machine's address: on the core, the one it gave
/// this process (`tcp=own`); elsewhere, one a socket can be bound to.
fn is_own(ip: std::net::IpAddr) -> bool {
    #[cfg(all(target_os = "linux", target_env = "musl", any(target_arch = "aarch64", target_arch = "x86_64")))]
    if let Some(a) = apptcp::own_ipv4() {
        return ip == std::net::IpAddr::from(a);
    }
    std::net::TcpListener::bind((ip, 0)).is_ok()
}

/// `sqlrep side region=PATH NAME [VALUE]`: print a side file of a region
/// no node has open, or replace it with VALUE (and a newline).
fn side(args: &[String]) -> ! {
    let (Some(path), Some(name)) = (args.first().and_then(|a| a.strip_prefix("region=")), args.get(1)) else {
        usage("side: region=PATH NAME [VALUE]")
    };
    let value = args.get(2).map(|v| format!("{v}\n"));
    match region::offline_side(path, name, value.as_deref()) {
        Ok(Some(b)) => print!("{}", String::from_utf8_lossy(&b)),
        Ok(None) if value.is_some() => {}
        Ok(None) => fail(&format!("{path}: no side file {name}")),
        Err(e) => fail(&e),
    }
    std::process::exit(0)
}

fn fail(e: &str) -> ! {
    eprintln!("sqlrep: {e}");
    std::process::exit(1)
}

/// `sqlrep restore archive=STORE dir=OUT [lsn=N | time=UNIX_MS] [check=HOST:PORT]`:
/// rebuild the database as it was at a position or time (default: the
/// newest the archive holds) into OUT, checking every object, the chain
/// hash and SQLite's integrity check; with `check=`, compare it page for
/// page with a running node at the same position.
fn restore(args: &[String]) -> ! {
    let (mut store, mut dir, mut target, mut check) = (None, None, logship::Target::Latest, None);
    for a in args {
        let (k, v) = a.split_once('=').unwrap_or((a, ""));
        match k {
            "archive" => store = Some(objstore::Store::parse(v).unwrap_or_else(|e| fail(&e))),
            "dir" => dir = Some(v.to_string()),
            "lsn" => target = logship::Target::Seq(v.parse().unwrap_or_else(|_| usage(a))),
            "time" => target = logship::Target::Time(v.parse().unwrap_or_else(|_| usage(a))),
            "check" => check = Some(v.to_string()),
            _ => usage(a),
        }
    }
    let (Some(store), Some(dir)) = (store, dir) else { usage("restore: archive= and dir= are needed") };
    let r = archive::restore(&store, &target, &dir, &mut |m| eprintln!("restore: {m}")).unwrap_or_else(|e| fail(&format!("restore: {e}")));
    println!(
        "restored position {} (term {}, time {} ms) from the snapshot at {} and {} batches; chain {}; database sha256 {}",
        r.lsn,
        r.term,
        r.time,
        r.from_snapshot,
        r.batches,
        node::hex(&r.chain),
        node::hex(&r.db_sha)
    );
    if let Some(c) = check {
        use std::io::{Read, Write};
        let get = |path: &str| -> String {
            let mut s = std::net::TcpStream::connect(&c).unwrap_or_else(|e| fail(&format!("{c}: {e}")));
            write!(s, "GET {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n").unwrap();
            let mut b = String::new();
            let _ = s.read_to_string(&mut b);
            b.split("\r\n\r\n").nth(1).unwrap_or("").trim().to_string()
        };
        let theirs = get("/dbhash");
        let ours = format!("{} {}", r.lsn, node::hex(&r.db_sha));
        if theirs != ours {
            fail(&format!("check: {c} has {theirs:?}, the restore {ours:?}"));
        }
        println!("check: identical to {c} at position {}, page for page", r.lsn);
    }
    std::process::exit(0)
}

/// `sqlrep certs dir=DIR ids=0,1,2`: a certificate and key for each node,
/// for `transport=grpc tls=DIR`.
fn certs(args: &[String]) -> ! {
    let (mut dir, mut ids) = (None, Vec::new());
    for a in args {
        let (k, v) = a.split_once('=').unwrap_or((a, ""));
        match k {
            "dir" => dir = Some(v.to_string()),
            "ids" => ids = v.split(',').map(|x| x.parse::<u8>().unwrap_or_else(|_| usage(a))).collect(),
            _ => usage(a),
        }
    }
    let Some(dir) = dir else { usage("certs: dir= is needed") };
    if ids.is_empty() {
        usage("certs: ids= is needed");
    }
    grpc::make_certs(&dir, &ids).unwrap_or_else(|e| fail(&format!("certs: {e}")));
    println!("wrote a certificate and key for each of {} nodes to {dir}: a node needs every .cert and its own .key", ids.len());
    std::process::exit(0)
}

fn usage(a: &str) -> ! {
    eprintln!("sqlrep: did not understand {a:?}; see the top of src/main.rs");
    std::process::exit(2)
}
