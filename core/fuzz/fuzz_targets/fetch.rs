//! Outgoing requests (`fetch.rs`) against what ASSURANCE.md claims of them,
//! from references written here:
//!
//! * `Fetches`: a run's count against a plain counter: `take` grants
//!   exactly while fewer than the cap were made and fewer than six are
//!   open, says Spent once the cap is reached (whatever is open), and
//!   counts only what it grants; `start` begins again at the tenant's cap
//!   (never past `MAX_CAP`); `give_back` undoes one grant, never below 0.
//! * `public_dest`: exactly the addresses outside IANA's special-purpose
//!   ranges (the table below, written from the registry as CIDR text), on
//!   ports 80, 443, 8080 or 8443, outside the node's own network and every
//!   `deny=` range; and never an address the standard library calls
//!   private, loopback, link-local, multicast, documentation, broadcast,
//!   unspecified or shared.
#![no_main]

use core_fuzz::fetch::{self, Fetches, Take, MAX_CAP, MAX_OPEN};
use core_fuzz::Input;
use libfuzzer_sys::fuzz_target;
use std::net::Ipv4Addr;

/// IANA's IPv4 special-purpose ranges a request may not reach, and the
/// multicast and reserved blocks.
const RESERVED: [&str; 15] = [
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.0.0.0/24",
    "192.0.2.0/24",
    "192.88.99.0/24",
    "192.168.0.0/16",
    "198.18.0.0/15",
    "198.51.100.0/24",
    "203.0.113.0/24",
    "224.0.0.0/4",
    "240.0.0.0/4",
];

fn cidr(s: &str) -> (u32, u8) {
    let (a, p) = s.split_once('/').unwrap();
    (u32::from(a.parse::<Ipv4Addr>().unwrap()), p.parse().unwrap())
}

/// `ip` in `net/prefix`, by masks (a prefix past 32 counts as 32).
fn within(ip: u32, net: u32, prefix: u8) -> bool {
    let p = prefix.min(32) as u32;
    let mask = if p == 0 { 0 } else { u32::MAX << (32 - p) };
    ip & mask == net & mask
}

fn reference(ip: u32, port: u16, own: u32, own_prefix: u8, deny: &[(u32, u8)]) -> bool {
    [80, 443, 8080, 8443].contains(&port)
        && !RESERVED.iter().any(|c| {
            let (n, p) = cidr(c);
            within(ip, n, p)
        })
        && !within(ip, own, own_prefix)
        && !deny.iter().any(|&(n, p)| within(ip, n, p))
}

/// An address where the answer changes: the first, last, one before and
/// one past a range, or any.
fn addr(i: &mut Input) -> u32 {
    let (n, p) = cidr(RESERVED[i.below(RESERVED.len())]);
    let size = if p == 0 { u32::MAX } else { (1u32 << (32 - p as u32)) - 1 };
    match i.below(6) {
        0 => n,
        1 => n.wrapping_add(size),
        2 => n.wrapping_sub(1),
        3 => n.wrapping_add(size).wrapping_add(1),
        4 => n.wrapping_add(i.u64() as u32 & size),
        _ => i.u64() as u32,
    }
}

fuzz_target!(|data: &[u8]| {
    let mut i = Input(data);
    // The count.
    let mut f = Fetches::none();
    let (mut cap, mut used) = (0u32, 0u32);
    assert_eq!((f.cap(), f.used()), (0, 0));
    let mut steps = 0;
    while !i.done() && steps < 200 {
        steps += 1;
        match i.below(4) {
            0 => {
                let c = match i.below(3) {
                    0 => i.below(8) as u32,
                    1 => MAX_CAP - 2 + i.below(5) as u32,
                    _ => i.u64() as u32,
                };
                f.start(c);
                cap = c.min(MAX_CAP);
                used = 0;
            }
            1 | 2 => {
                let open = if i.bool() { i.below(9) as u32 } else { i.u64() as u32 };
                let r = f.take(open);
                let want = if used >= cap {
                    "Spent"
                } else if open >= MAX_OPEN {
                    "Busy"
                } else {
                    used += 1;
                    "Granted"
                };
                let got = match r {
                    Take::Granted => "Granted",
                    Take::Spent => "Spent",
                    Take::Busy => "Busy",
                };
                assert_eq!(got, want, "take({open}) with {used} of {cap} used");
            }
            _ => {
                f.give_back();
                used = used.saturating_sub(1);
            }
        }
        assert_eq!((f.cap(), f.used()), (cap, used));
        assert!(used <= cap);
    }

    // The destination check.
    let ip = addr(&mut i);
    let port = match i.below(3) {
        0 => [80, 443, 8080, 8443][i.below(4)],
        1 => [0, 22, 79, 81, 442, 444, 8079, 8081, 8442, 8444, 65535][i.below(11)],
        _ => i.u16(),
    };
    let own = if i.bool() { addr(&mut i) } else { u32::from(Ipv4Addr::new(10, 0, 2, 15)) };
    let own_prefix = match i.below(3) {
        0 => 24,
        1 => i.below(34) as u8,
        _ => i.u8(),
    };
    let n = i.below(4);
    let deny: Vec<(u32, u8)> = (0..n)
        .map(|_| {
            let net = if i.bool() { ip ^ (1u32 << i.below(32)) } else { addr(&mut i) };
            (net, if i.bool() { i.below(34) as u8 } else { i.u8() })
        })
        .collect();
    let got = fetch::public_dest(ip, port, own, own_prefix, &deny);
    assert_eq!(got, reference(ip, port, own, own_prefix, &deny), "{} port {port}, own {}/{own_prefix}, deny {deny:?}", Ipv4Addr::from(ip), Ipv4Addr::from(own));
    let a = Ipv4Addr::from(ip);
    let shared = within(ip, u32::from(Ipv4Addr::new(100, 64, 0, 0)), 10);
    if a.is_private() || a.is_loopback() || a.is_link_local() || a.is_multicast() || a.is_documentation() || a.is_broadcast() || a.is_unspecified() || shared {
        assert!(!got, "{a} is not public");
    }
    assert_eq!(fetch::is_in_net(ip, own, own_prefix), within(ip, own, own_prefix));
});
