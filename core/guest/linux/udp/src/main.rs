//! A plain std UDP echo server at EL0. Nothing here knows about the core: it
//! uses `std::net::UdpSocket`, whose socket calls `apptcp` (linked in)
//! answers with the UDP inside the app; the core hands it the datagrams
//! for its ports and checks every one it sends.
//!
//! Datagrams: "quit" ends the program, "other" tries to bind a UDP port this
//! process was not given (must fail), "stats" reports the counters,
//! "resolve NAME" looks NAME up with std (getaddrinfo: /etc/hosts, then the
//! nameserver in /etc/resolv.conf), anything
//! else is echoed back unchanged (up to 8184 bytes: larger than one frame arrives and leaves as IP fragments).

// UDP inside the app (`tcp=own`), as TCP is: `linux/apptcp`.
use apptcp as _;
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
