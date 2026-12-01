//! A plain std UDP echo server at EL0. Nothing here knows about the core: it
//! uses `std::net::UdpSocket`, which reaches the core as Linux socket syscalls.
//!
//! Datagrams: "quit" ends the program, "other" tries to bind a UDP port this
//! process was not given (must fail), "stats" reports the counters, anything
//! else is echoed back unchanged (up to 8184 bytes: larger than one frame arrives and leaves as IP fragments).

use std::net::UdpSocket;

fn main() {
    let port: u16 = std::env::args().nth(1).and_then(|p| p.parse().ok()).unwrap_or(9000);
    let s = UdpSocket::bind(("0.0.0.0", port)).expect("bind");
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
            _ => msg.to_vec(),
        };
        let _ = s.send_to(&reply, from);
    }
}
