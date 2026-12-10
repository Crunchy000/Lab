//! A lambda task: one copy of a pool. Every copy of the task (the
//! processes of one tenant with the same `lambda=PORT`) listens on that
//! port; the core spreads the port's connections over the copies that are
//! listening (a port group, verified to hold one tenant's copies only). It
//! runs its own TCP (`linux/apptcp`, linked in) and keeps its memory and
//! files between requests; only a restart (a crash) wipes it.
//!
//! The answer shows what this copy has kept: how many requests it has
//! served (memory) and whether a file an earlier request wrote is there.
//!   /slow   answers after 1.5 s
//!   /crash  answers, then aborts (the core restarts this copy, wiped)
use apptcp as _;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicU32, Ordering};

static SERVED: AtomicU32 = AtomicU32::new(0);
/// A connection's thread's stack (`serve` needs a few KiB).
const STACK: usize = 256 * 1024;
/// Connections being served now (one thread each).
static LIVE: AtomicU32 = AtomicU32::new(0);
/// Connections that ended before their first request (diagnostic).
static EMPTY: AtomicU32 = AtomicU32::new(0);

fn serve(mut s: TcpStream) {
    let _ = s.set_nodelay(true);
    let mut req = Vec::new();
    let mut buf = [0u8; 2048];
    let mut first = true;
    loop {
        // One request: up to the blank line.
        let end = loop {
            if let Some(i) = req.windows(4).position(|w| w == b"\r\n\r\n") {
                break i + 4;
            }
            if req.len() > 16384 {
                return;
            }
            match s.read(&mut buf) {
                Ok(0) | Err(_) if first && req.is_empty() => {
                    let n = EMPTY.fetch_add(1, Ordering::Relaxed) + 1;
                    if n.is_power_of_two() {
                        let why = match s.read(&mut buf) {
                            Ok(k) => format!("eof (again: {k})"),
                            Err(e) => format!("{e}"),
                        };
                        eprintln!(
                            "lambda: pid {}: {n} connections ended before a request; last: {why}, peer {:?}, {} being served",
                            std::process::id(),
                            s.peer_addr().ok(),
                            LIVE.load(Ordering::Relaxed)
                        );
                    }
                    return;
                }
                Ok(0) | Err(_) => return,
                Ok(n) => req.extend_from_slice(&buf[..n]),
            }
        };
        let head = String::from_utf8_lossy(&req[..end]).to_string();
        req.drain(..end);
        let path = head.split(' ').nth(1).unwrap_or("?").to_string();
        let close = head.to_ascii_lowercase().contains("connection: close");
        let n = SERVED.fetch_add(1, Ordering::Relaxed) + 1;
        let seen = std::fs::metadata("/tmp/seen").is_ok();
        let _ = std::fs::create_dir_all("/tmp");
        let _ = std::fs::write("/tmp/seen", b"x");
        if path == "/slow" {
            std::thread::sleep(std::time::Duration::from_millis(1500));
        }
        let body = format!(
            "lambda: path {path}, requests in this copy {n}, file from an earlier request {}, pid {}\n",
            if seen { "yes" } else { "no" },
            std::process::id()
        );
        let head = format!(
            "HTTP/1.1 200 OK\r\ncontent-length: {}\r\n{}\r\n",
            body.len(),
            if close || path == "/crash" { "connection: close\r\n" } else { "" }
        );
        if s.write_all(head.as_bytes()).and_then(|_| s.write_all(body.as_bytes())).is_err() {
            return;
        }
        if path == "/crash" {
            eprintln!("lambda: /crash: aborting");
            std::process::abort();
        }
        first = false;
        if close {
            return;
        }
    }
}

fn main() {
    let port: u16 = std::env::args()
        .find_map(|a| a.strip_prefix("lambda=").and_then(|v| v.parse().ok()))
        .unwrap_or(8090);
    let l = TcpListener::bind(("0.0.0.0", port)).expect("listen on the lambda port");
    eprintln!("lambda: pid {} listening on port {port}", std::process::id());
    let mut refused = 0u64;
    for s in l.incoming().flatten() {
        // A thread per connection, as many as the core gives this copy (15
        // besides this one). Each with a small stack: a copy of one 64 MiB
        // unit has 30 MiB to map, which the default 2 MiB stacks used up at
        // 14 threads, less once the TCP buffers fragment it. With no thread
        // to be had the connection is closed, not the copy: it is busy, not
        // broken (a panic here would wipe what it keeps for every request).
        LIVE.fetch_add(1, Ordering::Relaxed);
        let r = std::thread::Builder::new().stack_size(STACK).spawn(move || {
            serve(s);
            LIVE.fetch_sub(1, Ordering::Relaxed);
        });
        if let Err(e) = r {
            LIVE.fetch_sub(1, Ordering::Relaxed);
            refused += 1;
            if refused.is_power_of_two() {
                eprintln!(
                    "lambda: pid {}: no thread for a connection ({e}); {} being served; closed it ({refused} so far)",
                    std::process::id(),
                    LIVE.load(Ordering::Relaxed)
                );
            }
        }
    }
}
