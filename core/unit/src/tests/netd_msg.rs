//! `netd_msg.rs`: what a TCP server (`netd`) may tell the core. A `netd` is
//! an ordinary process that may be compromised, so every message is read
//! as if an attacker wrote it.
//!
//! Proven (ASSURANCE.md, "The TCP server cannot spoof"): the parse reads
//! only inside the message; a frame is let out only if it is no longer
//! than one Ethernet frame, carries our MAC as its source, and is IPv4 from
//! our address or ARP whose sender is our MAC and our address; the other
//! messages are read only when they are long enough to hold their fields.
//! (Which TCP ports a frame may come from is `netown::netd_egress`, tested
//! in `netown.rs`.)
//!
//! Not proven: that the fields are where `netd` writes them (the proof says
//! a state message is at least 14 bytes long, not which bytes are the
//! port), and that a good message is taken at all.
//!
//! Added here: messages written as `guest/linux/netd` writes them, the
//! other end of this protocol, and read back field by field; each way a
//! frame can claim to be someone else's, one bit at a time; each length
//! met and missed by one.
//!
//! Not pinned down: what follows the fields of a state message or an
//! acknowledgement (`netd` sends nothing there), and whether a frame must
//! be more than the bytes that show whose it is (`netd_egress` asks for a
//! whole TCP segment anyway).

use crate::netd_msg::*;
use crate::support::{cases, Rng};
use crate::wire::{Arp, Packet, Tcp, ARP_REPLY, PEER, PEER_MAC, US, US_MAC};

/// What the core makes of a message, as plain values.
#[derive(Debug, PartialEq)]
enum Said {
    Frame,
    State { id: u32, st: u8, lport: u16, rip: [u8; 4], rport: u16 },
    Data { id: u32 },
    Ack { id: u32, n: u32 },
    Ignore,
}

fn said(m: &[u8]) -> Said {
    match parse_netd(m, US, US_MAC) {
        NetdMsg::Frame => Said::Frame,
        NetdMsg::State { id, st, lport, rip, rport } => Said::State { id, st, lport, rip, rport },
        NetdMsg::Data { id } => Said::Data { id },
        NetdMsg::Ack { id, n } => Said::Ack { id, n },
        NetdMsg::Ignore => Said::Ignore,
    }
}

// The messages as `guest/linux/netd/src/main.rs` writes them.

fn frame(f: &[u8]) -> Vec<u8> {
    [&[1u8][..], f].concat()
}

fn state(id: u32, st: u8, lport: u16, rip: [u8; 4], rport: u16) -> Vec<u8> {
    let mut m = vec![2u8];
    m.extend(id.to_le_bytes());
    m.push(st);
    m.extend(lport.to_le_bytes());
    m.extend(rip);
    m.extend(rport.to_le_bytes());
    m
}

fn data(id: u32, bytes: &[u8]) -> Vec<u8> {
    let mut m = vec![3u8];
    m.extend(id.to_le_bytes());
    m.extend(bytes);
    m
}

fn ack(id: u32, n: u32) -> Vec<u8> {
    let mut m = vec![4u8];
    m.extend(id.to_le_bytes());
    m.extend(n.to_le_bytes());
    m
}

/// A SYN-ACK from us to the neighbour, as `netd` would hand it over.
fn our_segment() -> Vec<u8> {
    let mut p = Tcp::new(8080, 50000).to_us();
    (p.eth_dst, p.eth_src, p.src, p.dst) = (PEER_MAC, US_MAC, US, PEER);
    p.bytes()
}

/// "10.0.2.15 is at our MAC", from us to the neighbour.
fn our_arp() -> Arp {
    let mut a = Arp::who_has(PEER, US_MAC, US);
    (a.op, a.eth_dst, a.target_mac) = (ARP_REPLY, PEER_MAC, PEER_MAC);
    a
}

/// Each message as `netd` writes it is read with its fields where it put
/// them.
#[test]
fn a_message_is_read_as_netd_writes_it() {
    assert_eq!(said(&frame(&our_segment())), Said::Frame, "a TCP segment from us");
    assert_eq!(said(&frame(&our_arp().bytes())), Said::Frame, "ARP from us about us");
    let m = state(0x0403_0201, 4, 8080, [93, 184, 216, 34], 50000);
    assert_eq!(m.len(), 14);
    assert_eq!(said(&m), Said::State { id: 0x0403_0201, st: 4, lport: 8080, rip: [93, 184, 216, 34], rport: 50000 });
    assert_eq!(said(&state(7, 1, 443, [0; 4], 0)), Said::State { id: 7, st: 1, lport: 443, rip: [0; 4], rport: 0 }, "listening, no peer");
    assert_eq!(said(&data(0xdead_beef, b"GET / HTTP/1.1\r\n")), Said::Data { id: 0xdead_beef });
    assert_eq!(said(&data(1, b"x")), Said::Data { id: 1 }, "one byte of data");
    assert_eq!(said(&ack(0x0102_0304, 0x0001_0000)), Said::Ack { id: 0x0102_0304, n: 0x0001_0000 });
}

/// A message too short to hold its fields is ignored, at every length
/// short of them; nothing is read from bytes that are not there.
#[test]
fn a_message_too_short_for_its_fields_is_ignored() {
    let whole = [
        ("a state", state(1, 4, 80, PEER, 1234)),
        ("an acknowledgement", ack(1, 100)),
        ("data", data(1, b"d")),
        ("a frame", frame(&our_segment())),
        ("an ARP frame", frame(&our_arp().bytes())),
    ];
    for (what, m) in whole {
        assert_ne!(said(&m), Said::Ignore, "{what}");
        // A frame needs its Ethernet header and the bytes that say whose it
        // is: the IPv4 source address, or ARP's sender.
        let need = match m[0] {
            1 if m[13..15] == [0x08, 0x00] => 1 + 14 + 16,
            1 => 1 + 14 + 18,
            _ => m.len(),
        };
        for len in 0..need {
            assert_eq!(said(&m[..len]), Said::Ignore, "{what} cut to {len} bytes");
        }
    }
}

/// A frame goes out only as ours: our MAC as its source, and for IPv4 our
/// address, for ARP our MAC and our address as the sender. Any one bit of
/// any of them wrong, and it does not go out.
#[test]
fn a_frame_goes_out_only_as_ours() {
    let ip = our_segment();
    let arp = our_arp().bytes();
    let mut spoofs: Vec<(String, Vec<u8>)> = Vec::new();
    for bit in 0..48 {
        let flip = |f: &[u8], at: usize| {
            let mut f = f.to_vec();
            f[at + bit / 8] ^= 1 << (bit % 8);
            f
        };
        spoofs.push((format!("IPv4 with Ethernet source bit {bit} wrong"), flip(&ip, 6)));
        spoofs.push((format!("ARP with Ethernet source bit {bit} wrong"), flip(&arp, 6)));
        spoofs.push((format!("ARP with sender MAC bit {bit} wrong"), flip(&arp, 22)));
        if bit < 32 {
            spoofs.push((format!("IPv4 with source address bit {bit} wrong"), flip(&ip, 26)));
            spoofs.push((format!("ARP with sender address bit {bit} wrong"), flip(&arp, 28)));
        }
    }
    // ARP that would teach a neighbour a false mapping: someone else's
    // address at our MAC, or our address at someone else's.
    let mut a = our_arp();
    a.sender_ip = PEER;
    spoofs.push(("ARP saying the neighbour's address is at our MAC".into(), a.bytes()));
    let mut a = our_arp();
    a.sender_mac = PEER_MAC;
    spoofs.push(("ARP saying our address is at the neighbour's MAC".into(), a.bytes()));
    // Kinds of frame the core does not send for a netd at all.
    for ethertype in [0x86dd_u16, 0x8100, 0x8035, 0x88cc, 0x0000] {
        let mut f = ip.clone();
        f[12..14].copy_from_slice(&ethertype.to_be_bytes());
        spoofs.push((format!("ethertype {ethertype:#06x}"), f));
    }
    assert_eq!(said(&frame(&ip)), Said::Frame);
    assert_eq!(said(&frame(&arp)), Said::Frame);
    for (what, f) in spoofs {
        assert_eq!(said(&frame(&f)), Said::Ignore, "{what}");
    }
}

/// A frame is at most one Ethernet frame (1514 bytes without its checksum).
#[test]
fn a_frame_is_at_most_one_ethernet_frame() {
    let longest = {
        let mut p = Packet::to_us(6, vec![0; MAX_FRAME - 34]);
        (p.eth_dst, p.eth_src, p.src, p.dst) = (PEER_MAC, US_MAC, US, PEER);
        p.bytes()
    };
    assert_eq!(longest.len(), 1514);
    assert_eq!(said(&frame(&longest)), Said::Frame);
    let mut longer = longest.clone();
    longer.push(0);
    assert_eq!(said(&frame(&longer)), Said::Ignore, "a byte more than a frame");
    let mut arp = our_arp();
    arp.pad = vec![0; 1514 - 42];
    assert_eq!(said(&frame(&arp.bytes())), Said::Frame);
    arp.pad.push(0);
    assert_eq!(said(&frame(&arp.bytes())), Said::Ignore, "ARP padded a byte past a frame");
}

/// A message of a kind `netd` does not send is ignored, however long.
#[test]
fn a_message_of_no_known_kind_is_ignored() {
    assert_eq!(said(&[]), Said::Ignore, "an empty message");
    for kind in std::iter::once(0).chain(5..=255) {
        let mut m = state(1, 4, 80, PEER, 1234);
        m[0] = kind;
        m.extend([0x55; 40]);
        assert_eq!(said(&m), Said::Ignore, "kind {kind}");
    }
}

/// Any message is read as the protocol says: the frame gate by the
/// offsets of Ethernet, IPv4 and ARP, the rest by `netd`'s layout. The
/// messages are `netd`'s own with faults planted in them.
#[test]
fn any_message_is_read_as_the_protocol_says() {
    let mut kinds = [0u32; 5];
    cases(200, |r: &mut Rng| {
        for _ in 0..50 {
            let m = some_message(r);
            let got = said(&m);
            let may = may_say(&m);
            assert!(may.contains(&got), "{m:02x?}: the core says {got:?}, the protocol allows {may:?}");
            kinds[match got {
                Said::Frame => 0,
                Said::State { .. } => 1,
                Said::Data { .. } => 2,
                Said::Ack { .. } => 3,
                Said::Ignore => 4,
            }] += 1;
        }
    });
    assert!(kinds.iter().all(|&n| n > 300), "frames, states, data, acknowledgements, ignored: {kinds:?}");
}

/// What the core may make of a message, read the plain way. A frame that
/// is ours but not as `netd` writes one (cut short, or with bytes changed
/// past the ones that say whose it is) may go either way: what more the
/// gate asks of a frame than that it be ours is left open. So may a state
/// or an acknowledgement with bytes after its fields.
fn may_say(m: &[u8]) -> Vec<Said> {
    let le32 = |at: usize| u32::from_le_bytes(m[at..at + 4].try_into().unwrap());
    let le16 = |at: usize| u16::from_le_bytes([m[at], m[at + 1]]);
    let either = |fields: Said, exact: bool| if exact { vec![fields] } else { vec![fields, Said::Ignore] };
    match m.first() {
        Some(1) => {
            let f = &m[1..];
            if f.len() < 14 || f.len() > 1514 || f[6..12] != US_MAC {
                return vec![Said::Ignore];
            }
            let ours = match [f[12], f[13]] {
                [0x08, 0x00] => f.len() >= 30 && f[26..30] == US,
                [0x08, 0x06] => f.len() >= 32 && f[22..28] == US_MAC && f[28..32] == US,
                _ => false,
            };
            match ours {
                false => vec![Said::Ignore],
                true => either(Said::Frame, f == our_segment() || f == our_arp().bytes()),
            }
        }
        Some(2) if m.len() >= 14 => {
            let fields = Said::State { id: le32(1), st: m[5], lport: le16(6), rip: m[8..12].try_into().unwrap(), rport: le16(12) };
            either(fields, m.len() == 14)
        }
        Some(3) if m.len() > 5 => vec![Said::Data { id: le32(1) }],
        Some(4) if m.len() >= 9 => either(Said::Ack { id: le32(1), n: le32(5) }, m.len() == 9),
        _ => vec![Said::Ignore],
    }
}

fn some_message(r: &mut Rng) -> Vec<u8> {
    let (id, n, port) = (r.u64() as u32, r.u64() as u32, r.u64() as u16);
    let mut m = match r.below(5) {
        0 => frame(&our_segment()),
        1 => frame(&our_arp().bytes()),
        2 => state(id, r.below(11) as u8, port, PEER, r.u64() as u16),
        3 => {
            let len = r.below(40) as usize;
            data(id, &r.bytes(len))
        }
        _ => ack(id, n),
    };
    match r.below(6) {
        0 => {
            let at = r.below(m.len() as u64) as usize;
            m[at] ^= 1 << r.below(8);
        }
        1 => {
            let len = r.below(m.len() as u64 + 1) as usize;
            m.truncate(len);
        }
        2 => {
            let more = r.pick(&[1, 20, 1600]);
            m.extend(r.bytes(more));
        }
        3 => m[0] = r.u64() as u8,
        _ => {}
    }
    m
}
