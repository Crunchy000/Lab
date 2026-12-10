//! `egress.rs`: the gate for a frame an app hands the core to send
//! (`0x1005`: a kind byte, 1, then the Ethernet frame). An app that runs its
//! own TCP may be compromised, so every message is read as if an attacker
//! wrote it.
//!
//! Proven (ASSURANCE.md, "An app cannot spoof"): the check reads only inside
//! the message; a frame is let out only if it is no longer than one Ethernet
//! frame, carries our MAC as its source, and is IPv4 from our address or ARP
//! whose sender is our MAC and our address. (Which TCP ports a frame may
//! come from is `netown::app_frame_kind`, tested in `netown.rs`.)
//!
//! Not proven: that a good frame is let out at all.
//!
//! Added here: frames written as an app's TCP writes them, let out; each way
//! a frame can claim to be someone else's, one bit at a time; each length
//! met and missed by one.
//!
//! Not pinned down: whether a frame must be more than the bytes that show
//! whose it is (`app_frame_kind` asks for a whole TCP segment anyway).

use crate::egress::*;
use crate::support::{cases, Rng};
use crate::wire::{Arp, Packet, Tcp, ARP_REPLY, PEER, PEER_MAC, US, US_MAC};

/// What the core makes of a message.
#[derive(Debug, PartialEq)]
enum Said {
    Frame,
    Ignore,
}

fn said(m: &[u8]) -> Said {
    if frame_ok(m, US, US_MAC) { Said::Frame } else { Said::Ignore }
}

/// A frame as an app hands it over: the kind byte, then the frame.
fn frame(f: &[u8]) -> Vec<u8> {
    [&[1u8][..], f].concat()
}

/// A SYN-ACK from us to the neighbour, as an app's TCP would hand it over.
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

/// A frame from us goes out as it is.
#[test]
fn our_frames_go_out() {
    assert_eq!(said(&frame(&our_segment())), Said::Frame, "a TCP segment from us");
    assert_eq!(said(&frame(&our_arp().bytes())), Said::Frame, "ARP from us about us");
}

/// A message too short to show whose frame it is goes nowhere, at every
/// length short of that; nothing is read from bytes that are not there.
#[test]
fn a_message_too_short_to_show_whose_it_is_is_ignored() {
    for (what, m, need) in [
        ("a TCP segment", frame(&our_segment()), 1 + 14 + 16),
        ("an ARP frame", frame(&our_arp().bytes()), 1 + 14 + 18),
    ] {
        assert_eq!(said(&m), Said::Frame, "{what}");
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
    // Kinds of frame the core does not send for an app at all.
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

/// A message of any kind but a frame goes nowhere, however long.
#[test]
fn a_message_of_another_kind_is_ignored() {
    assert_eq!(said(&[]), Said::Ignore, "an empty message");
    for kind in std::iter::once(0).chain(2..=255) {
        for f in [our_segment(), our_arp().bytes()] {
            let mut m = frame(&f);
            m[0] = kind;
            assert_eq!(said(&m), Said::Ignore, "kind {kind}");
        }
    }
}

/// Any message is read as the protocol says, by the offsets of Ethernet,
/// IPv4 and ARP. The messages are an app's own frames with faults planted
/// in them.
#[test]
fn any_message_is_read_as_the_protocol_says() {
    let mut kinds = [0u32; 2];
    cases(200, |r: &mut Rng| {
        for _ in 0..50 {
            let m = some_message(r);
            let got = said(&m);
            let may = may_say(&m);
            assert!(may.contains(&got), "{m:02x?}: the core says {got:?}, the protocol allows {may:?}");
            kinds[(got == Said::Ignore) as usize] += 1;
        }
    });
    assert!(kinds.iter().all(|&n| n > 1000), "let out, ignored: {kinds:?}");
}

/// What the core may make of a message, read the plain way. A frame that
/// is ours but not as an app writes one (cut short, or with bytes changed
/// past the ones that say whose it is) may go either way: what more the
/// gate asks of a frame than that it be ours is left open.
fn may_say(m: &[u8]) -> Vec<Said> {
    if m.first() != Some(&1) {
        return vec![Said::Ignore];
    }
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
        true if f == our_segment() || f == our_arp().bytes() => vec![Said::Frame],
        true => vec![Said::Frame, Said::Ignore],
    }
}

fn some_message(r: &mut Rng) -> Vec<u8> {
    let mut m = match r.below(2) {
        0 => frame(&our_segment()),
        _ => frame(&our_arp().bytes()),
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
