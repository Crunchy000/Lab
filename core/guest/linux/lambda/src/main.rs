//! A lambda task: the core starts it for one TCP connection, already
//! accepted, on descriptor 3. It answers one HTTP request and exits; the
//! core then wipes it and loads a fresh copy for the next connection.
//!
//! The answer shows whether anything survived from an earlier run: a
//! static counter (memory) and a file in /tmp (the container's files). On a
//! fresh copy the counter is 1 and the file is not there yet.
use std::io::{Read, Write};
use std::net::{Shutdown, TcpStream};
use std::os::fd::FromRawFd;
use std::sync::atomic::{AtomicU32, Ordering};

static RUNS: AtomicU32 = AtomicU32::new(0);

fn main() {
    let runs = RUNS.fetch_add(1, Ordering::Relaxed) + 1;
    let seen = std::fs::metadata("/tmp/seen").is_ok();
    let _ = std::fs::write("/tmp/seen", b"x");
    let mut s = unsafe { TcpStream::from_raw_fd(3) };
    let mut req = Vec::new();
    let mut buf = [0u8; 1024];
    while !req.windows(4).any(|w| w == b"\r\n\r\n") && req.len() < 16384 {
        match s.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => req.extend_from_slice(&buf[..n]),
        }
    }
    let path = std::str::from_utf8(&req).ok().and_then(|r| r.split(' ').nth(1)).unwrap_or("?").to_string();
    if path == "/slow" {
        std::thread::sleep(std::time::Duration::from_millis(1500));
    }
    let body = format!(
        "lambda: path {path}, runs in this copy {runs}, file from an earlier run {}, pid {}\n",
        if seen { "yes" } else { "no" },
        std::process::id()
    );
    let head = format!("HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n", body.len());
    let _ = s.write_all(head.as_bytes());
    let _ = s.write_all(body.as_bytes());
    // Let the answer reach the client before the core drops the connection:
    // send FIN, then wait for the client's.
    let _ = s.shutdown(Shutdown::Write);
    while let Ok(n) = s.read(&mut buf) {
        if n == 0 {
            break;
        }
    }
    if path == "/crash" {
        std::process::abort();
    }
}
