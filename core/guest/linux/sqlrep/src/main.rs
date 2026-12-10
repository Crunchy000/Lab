//! sqlrep: SQLite (libSQL) for an app, streamed to replicas on other
//! machines. One process per node; see `core/SQLITE.md`.
//!
//!   sqlrep id=0 primary=0 dir=/data/db rep=7000 http=8080 \
//!          peer=1@10.0.0.2:7000 peer=2@10.0.0.3:7000 [v] [core]
//!
//! Optional: hb=MS (heartbeat, 200), maxlag=N (commits before a replica is
//! reported as behind, 1000), ring=MiB (recent batches kept for replicas,
//! 64), ckpt=FRAMES (checkpoint size, 1000), sync=full|normal (fsync every
//! commit, the default, or only at checkpoints), v (log), core (on the
//! core: every fsync saves all of /data, so the chain file needs none of
//! its own).

#[cfg(target_arch = "aarch64")]
use apptcp as _;

mod node;
mod proto;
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
        full_sync: true,
        verbose: false,
    };
    let mut http = 8080;
    for a in std::env::args().skip(1) {
        let (k, v) = a.split_once('=').unwrap_or((&a, ""));
        let num = || v.parse::<u64>().unwrap_or_else(|_| usage(&a));
        match k {
            "id" => cfg.id = num() as u8,
            "primary" => cfg.primary = num() as u8,
            "dir" => cfg.dir = v.into(),
            "rep" => cfg.rep_port = num() as u16,
            "http" => http = num() as u16,
            "hb" => cfg.hb = Duration::from_millis(num()),
            "maxlag" => cfg.max_lag = num(),
            "ring" => cfg.ring_bytes = (num() as usize) << 20,
            "ckpt" => cfg.ckpt_frames = num() as u32,
            "v" => cfg.verbose = true,
            "core" => cfg.fsync_side = false,
            "sync" => match v {
                "full" => cfg.full_sync = true,
                "normal" => {
                    cfg.full_sync = false;
                    cfg.fsync_side = false;
                }
                _ => usage(&a),
            },
            "peer" => {
                let (id, addr) = v.split_once('@').unwrap_or_else(|| usage(&a));
                let id: u8 = id.parse().unwrap_or_else(|_| usage(&a));
                let addr: SocketAddr = addr.parse().unwrap_or_else(|_| usage(&a));
                cfg.peers.push((id, addr));
            }
            _ => usage(&a),
        }
    }
    let id = cfg.id;
    let n = node::Node::open(cfg).unwrap_or_else(|e| {
        eprintln!("sqlrep {id}: {e}");
        std::process::exit(1)
    });
    let mut s = server::Server::new(n, http).unwrap_or_else(|e| {
        eprintln!("sqlrep {id}: {e}");
        std::process::exit(1)
    });
    println!("sqlrep {id}: serving HTTP on {http}");
    s.run()
}

fn usage(a: &str) -> ! {
    eprintln!("sqlrep: did not understand {a:?}; see the top of src/main.rs");
    std::process::exit(2)
}
