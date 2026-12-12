//! objstore: S3-compatible object storage for an app on the core. Its
//! bytes live on the process's raw disk region (`/dev/region`, from
//! `region=<MiB>` on the core's command line) or, on Linux, in a file.
//!
//!   objstore [file=/dev/region] [size=BYTES] [extent=MiB] [port=9000]
//!            [key=ID secret=SECRET | auth=off] [s3region=us-east-1]
//!
//! Keys also come from OBJSTORE_KEY and OBJSTORE_SECRET.
//!
//! One of three nodes (`cluster.rs`): add `node=N peers=HOST:PORT,HOST:PORT`
//! (the other two nodes' cluster ports), `cport=` (this node's, default
//! the S3 port + 1) and `cluster=SECRET` (default: the S3 secret). A
//! change is acknowledged on 2 of 3; with `writeall`, on every node of the
//! set, and each node answers reads alone while it holds a lease
//! (`lease=MS`, 1000; see cluster.rs). Or, one command line for every
//! node, `nodes=A,B,C` in place of node= and peers=: a node's number is its
//! own address's place in the list, the others' cluster ports its own.
#[cfg(all(target_os = "linux", target_env = "musl", any(target_arch = "aarch64", target_arch = "x86_64")))]
use apptcp as _;

mod auth;
mod cluster;
mod http;
mod s3;
mod store;
mod xml;
#[cfg(test)]
mod tests;

fn usage(a: &str) -> ! {
    eprintln!("objstore: bad argument {a:?}\nusage: objstore [file=PATH] [size=BYTES] [extent=MiB] [port=N] [key=ID secret=S | auth=off] [s3region=R]");
    std::process::exit(2)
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

fn main() {
    let mut region = "/dev/region".to_string();
    let mut size: Option<u64> = None;
    let mut extent: u64 = 64;
    let mut port: u16 = 9000;
    let mut key = std::env::var("OBJSTORE_KEY").ok();
    let mut secret = std::env::var("OBJSTORE_SECRET").ok();
    let mut auth = true;
    let mut s3region = "us-east-1".to_string();
    let mut node: Option<u64> = None;
    let mut cport: Option<u16> = None;
    let mut peers: Vec<String> = Vec::new();
    let mut csecret = std::env::var("OBJSTORE_CLUSTER_SECRET").ok();
    let mut writeall = false;
    let mut lease: u64 = 1000;
    let mut nodes: Option<Vec<std::net::IpAddr>> = None;
    for a in std::env::args().skip(1) {
        if a == "writeall" {
            writeall = true;
            continue;
        }
        let (k, v) = a.split_once('=').unwrap_or_else(|| usage(&a));
        let num = || v.parse::<u64>().unwrap_or_else(|_| usage(&a));
        match k {
            "file" => region = v.into(),
            "size" => size = Some(num()),
            "extent" => extent = num(),
            "port" => port = num() as u16,
            "key" => key = Some(v.into()),
            "secret" => secret = Some(v.into()),
            "auth" => auth = v != "off",
            "s3region" => s3region = v.into(),
            "node" => node = Some(num()),
            "cport" => cport = Some(num() as u16),
            "peers" => peers = v.split(',').filter(|p| !p.is_empty()).map(String::from).collect(),
            "cluster" => csecret = Some(v.into()),
            "lease" => lease = num(),
            "nodes" => {
                nodes = Some(writeall::nodes::parse(v).unwrap_or_else(|e| {
                    eprintln!("objstore: {e}");
                    std::process::exit(2)
                }))
            }
            _ => usage(&a),
        }
    }
    if let Some(nodes) = nodes {
        // One command line for every node: this node's number is its own
        // address's place in the list, and the others are its peers, on
        // the same cluster port as its own.
        if node.is_some() || !peers.is_empty() {
            eprintln!("objstore: nodes= gives node= and peers=: not with them");
            std::process::exit(2)
        }
        let n = writeall::nodes::own_id(&nodes, is_own).unwrap_or_else(|e| {
            eprintln!("objstore: {e}");
            std::process::exit(2)
        });
        let cp = cport.unwrap_or(port + 1);
        peers = nodes.iter().enumerate().filter(|(j, _)| *j != n).map(|(_, ip)| std::net::SocketAddr::new(*ip, cp).to_string()).collect();
        node = Some(n as u64);
    }
    let keys = match (auth, key, secret) {
        (false, _, _) => None,
        (true, Some(id), Some(secret)) => Some(auth::Keys { id, secret }),
        _ => {
            eprintln!("objstore: give key= and secret= (or OBJSTORE_KEY, OBJSTORE_SECRET), or auth=off");
            std::process::exit(2)
        }
    };
    let disk = store::Disk::open(&region, size).unwrap_or_else(|e| {
        eprintln!("objstore: {region}: {e}");
        std::process::exit(1)
    });
    let t = std::time::Instant::now();
    let mut st = store::Store::open(disk, extent << 20).unwrap_or_else(|e| {
        eprintln!("objstore: {region}: {e}");
        std::process::exit(1)
    });
    let cluster = match (node, peers.len()) {
        (None, 0) => None,
        (Some(n), 2) if n < 16 => {
            let Some(sec) = csecret.or_else(|| keys.as_ref().map(|k| k.secret.clone())) else {
                eprintln!("objstore: a cluster needs cluster=SECRET (or secret=)");
                std::process::exit(2)
            };
            st.set_cluster(n);
            println!("objstore: node {n} of 3, peers {}, {}", peers.join(" "), if writeall { "write-all, read-one" } else { "2 of 3" });
            let cp = cport.unwrap_or(port + 1);
            let wa = writeall.then(|| std::time::Duration::from_millis(lease));
            Some(cluster::Cluster::new(&peers, cp, sec, n as u8, wa).unwrap_or_else(|e| {
                eprintln!("objstore: cluster port {cp}: {e}");
                std::process::exit(1)
            }))
        }
        _ => {
            eprintln!("objstore: a cluster is node=N (0 to 15) and peers=HOST:PORT,HOST:PORT (the other two)");
            std::process::exit(2)
        }
    };
    let s = st.stats();
    println!(
        "objstore: {region}: {} extents of {extent} MiB, {} free; {} versions, {} chunks; scanned in {} ms",
        s.extents,
        s.free,
        s.versions,
        s.chunks,
        t.elapsed().as_millis()
    );
    let mut cluster = cluster;
    if let Some(c) = cluster.as_mut() {
        c.load_removed(&st);
    }
    let mut s3 = s3::S3::new(st, keys, s3region);
    s3.cluster = cluster;
    http::serve(s3, port)
}
