//! The IPv4, ICMP, ARP and TCP-routing parsers and the replies built from
//! them, against independent references (RFC 791/792/826/1071).
//!   parse_ip / parse_tcp_route / parse_arp: accept exactly what the
//!     reference accepts, with the same fields.
//!   echo_reply: answers only a valid echo request for us, and the reply is a
//!     valid IPv4 + ICMP echo reply (both checksums) to the sender with the
//!     request's identifier, sequence and data.
//!   port_unreachable: a valid ICMP type 3 code 3 to the sender quoting
//!     exactly the offending IP header and the next 8 bytes.
#![no_main]

use core_fuzz::{be16, csum, ip, Input};
use libfuzzer_sys::fuzz_target;

const OUR: [u8; 4] = [10, 0, 2, 15];
const MAC: [u8; 6] = [0x52, 0x54, 0, 0x12, 0x34, 0x56];

/// IPv4 for us with a valid header: (ihl, total, proto, flags_off).
fn ref_ip(f: &[u8]) -> Option<(usize, usize, u8, u16)> {
    if f.len() < 34 || f.len() > 65535 || be16(f, 12) != 0x0800 {
        return None;
    }
    let ip = &f[14..];
    let ihl = (ip[0] & 15) as usize * 4;
    let total = be16(ip, 2) as usize;
    if ip[0] >> 4 != 4 || ihl < 20 || ihl > ip.len() || total < ihl || total > ip.len() || ip[16..20] != OUR {
        return None;
    }
    if csum(0, &ip[..ihl]) != 0xffff {
        return None;
    }
    Some((ihl, total, ip[9], be16(ip, 6)))
}

/// A frame we built: a valid IPv4 header from us to `to`, protocol 1. Returns the ICMP message.
fn check_ours<'a>(v: &'a [u8], to_mac: &[u8], to_ip: &[u8]) -> &'a [u8] {
    assert_eq!(&v[0..6], to_mac, "reply not sent back to the requester's MAC");
    assert_eq!(&v[6..12], &MAC, "reply not from our MAC");
    assert_eq!(be16(v, 12), 0x0800);
    let ip = &v[14..];
    assert_eq!(ip[0], 0x45);
    assert_eq!(be16(ip, 2) as usize, ip.len(), "IP total length is not the packet's length");
    assert_eq!(csum(0, &ip[..20]), 0xffff, "reply has a bad IP header checksum");
    assert_eq!(be16(ip, 6) & 0x3fff, 0, "reply is a fragment");
    assert_eq!(ip[9], 1);
    assert_eq!(&ip[12..16], &OUR);
    assert_eq!(&ip[16..20], to_ip);
    let icmp = &ip[20..];
    assert_eq!(csum(0, icmp), 0xffff, "reply has a bad ICMP checksum: {:02x?}", icmp);
    icmp
}

fn fix_ip(f: &mut [u8]) {
    if f.len() < 34 {
        return;
    }
    let ihl = (f[14] & 15) as usize * 4;
    if ihl >= 20 && 14 + ihl <= f.len() {
        f[24..26].fill(0);
        let c = !csum(0, &f[14..14 + ihl]);
        f[24..26].copy_from_slice(&c.to_be_bytes());
    }
}

fuzz_target!(|data: &[u8]| {
    let mut i = Input(data);
    let mode = i.u8();
    let mut f = i.rest().to_vec();
    if mode & 1 == 1 && f.len() >= 34 {
        f[12] = 8;
        f[13] = 0;
        f[14] = 0x45;
        f[30..34].copy_from_slice(&OUR);
        let total = (f.len() - 14 - (mode as usize >> 5)).min(65535) as u16;
        f[16..18].copy_from_slice(&total.to_be_bytes());
        if mode & 2 == 2 {
            f[20] &= 0x80; // no fragment flags, offset 0 (keep the evil bit)
            f[21] = 0;
        }
        f[23] = [1, 6, 17, f[23]][(mode as usize >> 2) & 3];
        if f[23] == 1 && mode & 16 == 16 && f.len() >= 42 {
            // An echo request with a right ICMP checksum.
            f[34] = 8;
            f[35] = 0;
            f[36..38].fill(0);
            let t = 14 + be16(&f, 16) as usize;
            let c = !csum(0, &f[34..t]);
            f[36..38].copy_from_slice(&c.to_be_bytes());
        }
        if f.len() % 2 == 1 {
            f[33] ^= 1; // right in every way but not for us
        }
        fix_ip(&mut f);
    }
    if mode & 128 == 128 && f.len() >= 42 {
        // ARP
        f[12..22].copy_from_slice(&[8, 6, 0, 1, 8, 0, 6, 4, 0, 1 + (mode & 1)]);
        f[38..42].copy_from_slice(&OUR);
        if f.len() % 2 == 1 {
            // One field of the ARP header wrong (its first byte picks which).
            let k = [12, 15, 17, 18, 19, 21, 38, 41][f[0] as usize % 8];
            f[k] ^= 1 + (f[1] & 0x80);
        }
    }

    let r = ref_ip(&f);
    let got = ip::parse_ip(&f, OUR);
    match (got, r) {
        (None, None) => {}
        (Some(g), Some((ihl, total, proto, fo))) => {
            assert_eq!((g.ihl, g.payload_off, g.payload_len, g.proto, g.flags_off), (ihl, 14 + ihl, total - ihl, proto, fo));
            assert_eq!(g.src_ip, f[26..30]);
        }
        (g, r) => panic!("parse_ip accepts={} reference accepts={}", g.is_some(), r.is_some()),
    }

    // TCP routing: a whole packet, TCP, header that fits.
    let want = r.and_then(|(ihl, total, proto, fo)| {
        let off = 14 + ihl;
        let doff = if total - ihl >= 20 { (f[off + 12] >> 4) as usize * 4 } else { 0 };
        (proto == 6 && fo & 0x3fff == 0 && total - ihl >= 20 && doff >= 20 && doff <= total - ihl)
            .then(|| (be16(&f, off), be16(&f, off + 2)))
    });
    let got = ip::parse_tcp_route(&f, OUR).map(|t| (t.src_port, t.dst_port));
    assert_eq!(got, want, "parse_tcp_route");

    // ARP
    let want = (f.len() >= 42 && f.len() <= 65535 && f[12..20] == [8, 6, 0, 1, 8, 0, 6, 4]
        && matches!(be16(&f, 20), 1 | 2) && f[38..42] == OUR)
        .then(|| (be16(&f, 20), f[22..28].to_vec(), f[28..32].to_vec()));
    let got = ip::parse_arp(&f, OUR).map(|a| (a.op, a.sender_mac.to_vec(), a.sender_ip.to_vec()));
    assert_eq!(got, want, "parse_arp");
    if let Some(a) = ip::parse_arp(&f, OUR) {
        let v = ip::arp_reply(a, MAC, OUR);
        assert_eq!(&v[0..6], &f[22..28]);
        assert_eq!(&v[6..12], &MAC);
        assert_eq!(&v[22..28], &MAC);
        assert_eq!(&v[28..32], &OUR);
        assert_eq!(&v[32..42], &f[22..32]);
    }

    // Echo
    if let Some(v) = ip::echo_reply(&f, OUR, MAC) {
        let (ihl, total, proto, fo) = r.expect("echo_reply answered a packet that is not valid IPv4 for us");
        let req = &f[14 + ihl..14 + total];
        assert!(proto == 1 && fo & 0x3fff == 0 && req.len() >= 8 && req[0] == 8 && req[1] == 0);
        assert_eq!(csum(0, req), 0xffff, "echo_reply answered a request with a bad ICMP checksum");
        let icmp = check_ours(&v, &f[6..12], &f[26..30]);
        assert_eq!((icmp[0], icmp[1]), (0, 0));
        assert_eq!(&icmp[4..], &req[4..], "echo reply does not return the request's identifier, sequence and data");
    }

    // Port unreachable
    if let Some(v) = ip::port_unreachable(&f, OUR, MAC) {
        let (ihl, total, proto, fo) = r.expect("port_unreachable answered a packet that is not valid IPv4 for us");
        assert!(proto == 17 && fo & 0x1fff == 0 && total - ihl >= 8);
        let icmp = check_ours(&v, &f[6..12], &f[26..30]);
        assert_eq!((icmp[0], icmp[1]), (3, 3));
        assert_eq!(&icmp[8..], &f[14..14 + ihl + 8], "port unreachable must quote exactly the header and 8 bytes");
    }
});
