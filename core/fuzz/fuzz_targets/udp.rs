//! `udp::parse` against an independent UDP/IPv4 parser (RFC 768/791, RFC
//! 1071 checksums), and `udp::build` round-tripped through both. The claims
//! (ASSURANCE.md, "UDP/IP in the core"): never reads outside the frame; the
//! payload is inside the frame and the packet's own lengths; an accepted
//! frame has a valid IPv4 header checksum, is not a fragment, is UDP for us;
//! the ports are the ones in the bytes. The reference also decides *which*
//! frames to accept, so a spec that lets a bad frame through disagrees here.
#![no_main]

use core_fuzz::{be16, csum, udp, Input};
use libfuzzer_sys::fuzz_target;

const OUR: [u8; 4] = [10, 0, 2, 15];

/// (src port, dst port, payload offset, payload length) or None.
fn reference(f: &[u8], our: [u8; 4]) -> Option<(u16, u16, usize, usize)> {
    if f.len() < 14 + 20 + 8 || f.len() > 65535 || be16(f, 12) != 0x0800 {
        return None;
    }
    let ip = &f[14..];
    let (ver, ihl) = (ip[0] >> 4, (ip[0] & 15) as usize * 4);
    let total = be16(ip, 2) as usize;
    if ver != 4 || ihl < 20 || ihl + 8 > ip.len() || total < ihl + 8 || total > ip.len() {
        return None;
    }
    if be16(ip, 6) & 0x3fff != 0 || ip[9] != 17 || ip[16..20] != our {
        return None;
    }
    if csum(0, &ip[..ihl]) != 0xffff {
        return None;
    }
    let u = &ip[ihl..total];
    let ulen = be16(u, 4) as usize;
    if ulen < 8 || ulen > u.len() {
        return None;
    }
    if be16(u, 6) != 0 {
        let mut pseudo = Vec::new();
        pseudo.extend_from_slice(&ip[12..20]);
        pseudo.extend_from_slice(&[0, 17]);
        pseudo.extend_from_slice(&(ulen as u16).to_be_bytes());
        pseudo.extend_from_slice(&u[..ulen]);
        if csum(0, &pseudo) != 0xffff {
            return None;
        }
    }
    Some((be16(u, 0), be16(u, 2), 14 + ihl + 8, ulen - 8))
}

/// Make the checksums right (most random frames would fail them, and the
/// interesting cases are the ones that get past them).
fn fix(f: &mut [u8], udp_sum: bool) {
    if f.len() < 34 {
        return;
    }
    let ihl = (f[14] & 15) as usize * 4;
    if ihl >= 20 && 14 + ihl <= f.len() {
        f[24] = 0;
        f[25] = 0;
        let c = !csum(0, &f[14..14 + ihl]);
        f[24..26].copy_from_slice(&c.to_be_bytes());
        let u = 14 + ihl;
        if udp_sum && u + 8 <= f.len() {
            let ulen = be16(f, u + 4) as usize;
            if ulen >= 8 && u + ulen <= f.len() {
                f[u + 6] = 0;
                f[u + 7] = 0;
                let mut p = Vec::new();
                p.extend_from_slice(&f[26..34]);
                p.extend_from_slice(&[0, 17]);
                p.extend_from_slice(&(ulen as u16).to_be_bytes());
                p.extend_from_slice(&f[u..u + ulen]);
                let mut c = !csum(0, &p);
                if c == 0 {
                    c = 0xffff;
                }
                f[u + 6..u + 8].copy_from_slice(&c.to_be_bytes());
            }
        }
    }
}

fuzz_target!(|data: &[u8]| {
    let mut i = Input(data);
    let mode = i.u8();
    let mut f = i.rest().to_vec();
    if mode & 1 == 1 && f.len() >= 34 {
        // Steer toward frames that are nearly right.
        f[12] = 8;
        f[13] = 0;
        f[23] = 17;
        f[30..34].copy_from_slice(&OUR);
        if mode & 2 == 2 {
            f[14] = 0x45;
        }
        fix(&mut f, mode & 4 == 4);
        if mode & 16 == 16 && f.len() >= 42 {
            // One field wrong in a frame otherwise right, checksum fixed after:
            // each of `parse`'s refusals, not only the first that fails.
            let total = ((f.len() - 14).min(65535) as u16).to_be_bytes();
            f[16..18].copy_from_slice(&total);
            f[20] &= 0x80;
            f[21] = 0;
            match mode >> 5 {
                0 => f[16] ^= 0x80,                                      // total length
                1 => f[20] |= 0x20,                                      // more fragments
                2 => f[23] = 6,                                          // not UDP
                3 => f[33] ^= 1,                                         // not for us
                5 => {}                                                  // (below)
                _ => f[14] = 0x46,                                       // options
            }
            fix(&mut f, false);
            if mode >> 5 == 5 {
                f[25] ^= 1; // the IP header checksum
            }
        }
    }
    let got = udp::parse(&f, OUR);
    let want = reference(&f, OUR);
    match (got, want) {
        (None, None) => {}
        (Some(d), Some((sp, dp, off, len))) => {
            assert_eq!((d.src_port, d.dst_port, d.off, d.len), (sp, dp, off, len), "fields differ");
            assert!(d.off + d.len <= f.len());
            assert_eq!(d.src_ip, [f[26], f[27], f[28], f[29]]);
            assert_eq!(d.src_mac, f[6..12]);
        }
        (g, w) => panic!("udp::parse accepts={} but the reference accepts={} for {:02x?}", g.is_some(), w.is_some(), f),
    }

    // build then parse: exactly the requested datagram comes back.
    if mode & 8 == 8 {
        let mut j = Input(data);
        let (sp, dp) = (j.u16(), j.u16());
        let payload = &data[data.len().min(4)..];
        let mut payload = payload[..payload.len().min(udp::MAX_UDP_PAYLOAD)].to_vec();
        let n = payload.len();
        if mode & 16 == 16 && n >= 2 && n % 2 == 0 {
            // Choose the last word so the UDP checksum computes to 0, which
            // RFC 768 says to send as 0xffff (0 means "no checksum").
            let mut p = vec![10, 0, 2, 2, OUR[0], OUR[1], OUR[2], OUR[3], 0, 17];
            p.extend_from_slice(&((8 + n) as u16).to_be_bytes());
            p.extend_from_slice(&sp.to_be_bytes());
            p.extend_from_slice(&dp.to_be_bytes());
            p.extend_from_slice(&((8 + n) as u16).to_be_bytes());
            p.extend_from_slice(&[0, 0]);
            p.extend_from_slice(&payload[..n - 2]);
            let w = !csum(0, &p);
            payload[n - 2..].copy_from_slice(&w.to_be_bytes());
        }
        let payload = &payload[..];
        let v = udp::build([1, 2, 3, 4, 5, 6], [2, 2, 2, 2, 2, 2], [10, 0, 2, 2], OUR, sp, dp, payload);
        assert_eq!(v.len(), 42 + payload.len());
        let r = reference(&v, OUR).expect("a built frame is refused by the reference");
        let d = udp::parse(&v, OUR).expect("a built frame is refused by udp::parse");
        assert_eq!((d.src_port, d.dst_port, &v[d.off..d.off + d.len]), (sp, dp, payload));
        assert_eq!((r.2, r.3), (d.off, d.len));
        assert_ne!(be16(&v, 40), 0, "a built datagram says it has no checksum");
    }
});
