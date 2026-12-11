//! A plain std UDP echo server at EL0. Nothing here knows about the core: it
//! uses `std::net::UdpSocket`, which reaches the core as Linux socket syscalls.
//!
//! Datagrams: "quit" ends the program, "other" tries to bind a UDP port this
//! process was not given (must fail), "stats" reports the counters,
//! "resolve NAME" looks NAME up with std (getaddrinfo: /etc/hosts, then the
//! nameserver in /etc/resolv.conf), anything
//! else is echoed back unchanged (up to 8184 bytes: larger than one frame arrives and leaves as IP fragments).
//!
//! With the argument `ring`, the same server runs over the core's UDP rings
//! (`ring.rs`): receive buffers and replies go through a submission ring and
//! come back through a completion ring, one syscall per batch. It first
//! checks that the core refuses a broken ring.

use std::net::UdpSocket;
use std::os::fd::AsRawFd;

mod ring;

fn main() {
    let port: u16 = std::env::args().nth(1).and_then(|p| p.parse().ok()).unwrap_or(9000);
    let s = UdpSocket::bind(("0.0.0.0", port)).expect("bind");
    if std::env::args().any(|a| a == "ring") {
        return ring_server(s, port);
    }
    println!("udp: echo server listening on {}", s.local_addr().unwrap());
    let mut buf = [0u8; 9216];
    let (mut n, mut bytes) = (0u64, 0u64);
    loop {
        let (len, from) = s.recv_from(&mut buf).expect("recv_from");
        n += 1;
        bytes += len as u64;
        let msg = &buf[..len];
        let reply: Vec<u8> = match msg {
            b"quit" => {
                let _ = s.send_to(b"bye", from);
                println!("udp: quit requested after {n} datagrams");
                return;
            }
            b"other" => {
                let other = if port == 9000 { 9001 } else { 9000 };
                match UdpSocket::bind(("0.0.0.0", other)) {
                    Ok(_) => b"bound".to_vec(),
                    Err(e) => format!("refused: errno {}", e.raw_os_error().unwrap_or(0)).into_bytes(),
                }
            }
            b"stats" => format!("datagrams: {n}, bytes: {bytes}, peer: {from}").into_bytes(),
            m if m.starts_with(b"resolve ") => {
                // musl's resolver: /etc/hosts, then /etc/resolv.conf's nameserver over UDP.
                let name = String::from_utf8_lossy(&m[8..]).to_string();
                match std::net::ToSocketAddrs::to_socket_addrs(&(name.as_str(), 0)) {
                    Ok(a) => {
                        let mut v: Vec<String> = a.map(|a| a.ip().to_string()).collect();
                        v.sort();
                        v.dedup();
                        format!("resolved {name}: {}", v.join(" ")).into_bytes()
                    }
                    Err(e) => format!("unresolved {name}: {e}").into_bytes(),
                }
            }
            _ => msg.to_vec(),
        };
        let _ = s.send_to(&reply, from);
    }
}

const ENTRIES: u32 = 64;
const BUFS: usize = 32;
const BUF: usize = 8184; // the largest UDP payload the core handles
const SEND: u64 = 1 << 32;

/// The core must refuse every broken ring and bad entry, and keep working.
fn ring_checks(fd: i32) -> u32 {
    let mut ok = 0;
    let mut check = |name: &str, good: bool| {
        if good { ok += 1 } else { println!("udp: ring check FAILED: {name}") }
    };
    check("entries not a power of two", ring::setup(fd, 0x4a00_0000, 3) == -22);
    check("ring area in core memory", ring::setup(fd, 0x4000_0000, 8) == -14);
    check("ring area not 8-aligned", ring::setup(fd, 0x4a00_0004, 8) == -22);
    let mut r = ring::Ring::new(fd, 8).expect("ring");
    check("a second ring on one socket", ring::setup(fd, r.base() as u64 + 4096, 8) == -16);
    // A tail far past the head: the core reads nothing.
    r.set_sq_tail(1000);
    check("submission count above the ring size", ring::enter(fd, false) == -22);
    r.set_sq_tail(0);
    // A bad op, a send from core memory, a receive into core memory.
    let mut bad = [0u8; 32];
    bad[0] = 9;
    bad[16] = 0x11;
    r.write_sqe_raw(bad);
    let mut e = [0u8; 32];
    e[0] = ring::OP_SEND;
    e[4] = 16;
    e[8..16].copy_from_slice(&0x4008_0000u64.to_le_bytes());
    e[16] = 0x22;
    e[24..28].copy_from_slice(&[10, 0, 2, 2]);
    e[28..30].copy_from_slice(&9u16.to_le_bytes());
    r.write_sqe_raw(e);
    e[0] = ring::OP_RECV;
    e[16] = 0x33;
    r.write_sqe_raw(e);
    let mut len_big = [0u8; 32];
    len_big[0] = ring::OP_SEND;
    len_big[4..8].copy_from_slice(&100_000u32.to_le_bytes());
    len_big[16] = 0x44;
    r.write_sqe_raw(len_big);
    let n = ring::enter(fd, false);
    let mut got = Vec::new();
    while let Some(c) = r.pop() {
        got.push((c.user_data, c.res));
    }
    check("bad entries each completed with an error",
          n == 4 && got == vec![(0x11, -22), (0x22, -14), (0x33, -14), (0x44, -22)]);
    ok
}

fn ring_server(s: UdpSocket, port: u16) {
    let fd = s.as_raw_fd();
    // The checks use their own socket, so the server's ring starts clean.
    let t = unsafe { ring::sys(ring::SOCKET, 2, 2, 0) } as i32; // socket(AF_INET, SOCK_DGRAM), unbound
    let ok = ring_checks(t);
    unsafe { ring::sys(ring::CLOSE, t as u64, 0, 0) };
    println!("udp: ring checks: {ok} of 6 held");
    let mut r = ring::Ring::new(fd, ENTRIES).expect("ring setup");
    println!("udp: ring echo server ({ENTRIES} entries) listening on {}", s.local_addr().unwrap());
    let rx: Vec<Vec<u8>> = (0..BUFS).map(|_| vec![0u8; BUF]).collect();
    let mut tx: Vec<Vec<u8>> = (0..BUFS).map(|_| Vec::new()).collect();
    let mut tx_free: Vec<usize> = (0..BUFS).collect();
    for i in 0..BUFS {
        r.push(ring::OP_RECV, &rx[i], BUF, i as u64, [0; 4], 0);
    }
    let (mut n, mut bytes, mut calls) = (0u64, 0u64, 0u64);
    let mut quitting = false;
    loop {
        let k = ring::enter(fd, true);
        calls += 1;
        assert!(k >= 0, "ring_enter: {k}");
        while let Some(c) = r.pop() {
            if c.user_data & SEND != 0 {
                tx_free.push((c.user_data & 0xffff) as usize);
                if quitting {
                    println!("udp: quit requested after {n} datagrams ({calls} ring calls)");
                    return;
                }
                continue;
            }
            let i = c.user_data as usize;
            if c.res < 0 {
                r.push(ring::OP_RECV, &rx[i], BUF, i as u64, [0; 4], 0);
                continue;
            }
            n += 1;
            bytes += c.res as u64;
            let msg = &rx[i][..c.res as usize];
            let reply: Vec<u8> = match msg {
                b"quit" => {
                    quitting = true;
                    b"bye".to_vec()
                }
                b"stats" => format!("datagrams: {n}, bytes: {bytes}, ring calls: {calls}, peer: {}.{}.{}.{}:{}",
                                    c.ip[0], c.ip[1], c.ip[2], c.ip[3], c.port).into_bytes(),
                _ => msg.to_vec(),
            };
            r.push(ring::OP_RECV, &rx[i], BUF, i as u64, [0; 4], 0);
            if let Some(j) = tx_free.pop() {
                tx[j] = reply;
                r.push(ring::OP_SEND, &tx[j], tx[j].len(), SEND | j as u64, c.ip, c.port);
            }
        }
        let _ = port;
    }
}
