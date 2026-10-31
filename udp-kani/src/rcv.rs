//! The IPv4 UDP receive path.
//!
//! Ported from `udp_rcv()` and `udp4_csum_init()` in net/ipv4/udp.c, with the
//! checksum steps from `skb_checksum_init_zero_check()`,
//! `__skb_checksum_validate_complete()` (include/linux/skbuff.h),
//! `inet_compute_pseudo()` (include/net/ip.h) and `__skb_checksum_complete()`
//! (net/core/skbuff.c).
//!
//! Model simplifications:
//! - The skb is a byte slice holding the IP payload, and the device gives no
//!   checksum help (CHECKSUM_NONE).
//! - The checksum is verified as soon as the header is accepted. The kernel
//!   does this for datagrams up to CHECKSUM_BREAK (76) bytes and defers longer
//!   ones until just before the ICMP reply or the copy to user space, where a
//!   bad checksum also drops the datagram. The outcome is the same.
//! - BPF socket steering (`inet_steal_sock()`), IPsec policy checks, and
//!   multicast/broadcast delivery (`__udp4_lib_mcast_deliver()`) are not
//!   ported. Multicast and broadcast packets come back as `Multicast`.
//! - Queueing to the socket (`udp_unicast_rcv_skb()`) is out of scope: the
//!   result says which socket gets which payload.

use crate::csum::{csum_add, csum_fold, csum_partial, csum_tcpudp_nofold, Wsum};
use crate::hdr::{udp_validate_len, DropReason, UdpHdr, UDP_HDR_LEN};
use crate::lookup::{udp4_lib_lookup, Key, Sock, UdpNet};
use crate::{Ipv4Addr, IPPROTO_UDP};

/// What the IP layer knows about a received packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
pub struct IpInfo {
    /// `ip_hdr(skb)->saddr`.
    pub saddr: Ipv4Addr,
    /// `ip_hdr(skb)->daddr`.
    pub daddr: Ipv4Addr,
    /// `inet_iif(skb)`.
    pub dif: i32,
    /// `inet_sdif(skb)`.
    pub sdif: i32,
    /// `rt->rt_flags & (RTCF_BROADCAST|RTCF_MULTICAST)`.
    pub mcast_or_bcast: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RcvOutcome<'a> {
    /// Queue `payload` on socket `table[sk]`.
    Deliver {
        sk: usize,
        uh: UdpHdr,
        payload: &'a [u8],
    },
    /// Handed to `__udp4_lib_mcast_deliver()`, which is not ported.
    Multicast,
    /// Dropped. `DropReason::NoSocket` means an ICMP port unreachable was sent.
    Drop(DropReason),
}

/// `inet_compute_pseudo()`: the unfolded pseudo-header sum for this datagram.
fn inet_compute_pseudo(saddr: Ipv4Addr, daddr: Ipv4Addr, len: usize) -> Wsum {
    csum_tcpudp_nofold(saddr, daddr, len as u32, IPPROTO_UDP, 0)
}

/// `udp4_csum_init()` with a CHECKSUM_NONE skb. Returns true if the datagram
/// must be dropped with SKB_DROP_REASON_UDP_CSUM.
///
/// `skb_checksum_init_zero_check()`: a check field of 0 means the sender sent
/// no checksum, so the skb becomes CHECKSUM_UNNECESSARY. Otherwise the
/// pseudo-header sum is stored and `__skb_checksum_complete()` checks that
/// `csum_fold(csum_add(pseudo, sum of datagram)) == 0`.
pub fn udp4_csum_init(uh: &UdpHdr, dgram: &[u8], saddr: Ipv4Addr, daddr: Ipv4Addr) -> bool {
    if uh.check == 0 {
        return false;
    }
    let psum = inet_compute_pseudo(saddr, daddr, dgram.len());
    let csum = csum_partial(dgram, 0);
    csum_fold(csum_add(psum, csum)) != 0
}

/// `udp_rcv()` from net/ipv4/udp.c. `skb` is the IP payload; `table` the
/// UDP sockets in hash chain order.
pub fn udp_rcv<'a>(net: &UdpNet, table: &[Sock], ip: &IpInfo, skb: &'a [u8]) -> RcvOutcome<'a> {
    // Validate the packet.
    let (uh, dgram) = match udp_validate_len(skb) {
        Ok(v) => v,
        Err(r) => return RcvOutcome::Drop(r),
    };

    if udp4_csum_init(&uh, dgram, ip.saddr, ip.daddr) {
        return RcvOutcome::Drop(DropReason::UdpCsum);
    }

    // inet_steal_sock(): no BPF socket assignment in this model.

    if ip.mcast_or_bcast {
        return RcvOutcome::Multicast;
    }

    let k = Key {
        saddr: ip.saddr,
        sport: uh.source,
        daddr: ip.daddr,
        dport: uh.dest,
        dif: ip.dif,
        sdif: ip.sdif,
    };
    if let Some(sk) = udp4_lib_lookup(net, table, &k) {
        return RcvOutcome::Deliver {
            sk,
            uh,
            payload: &dgram[UDP_HDR_LEN..],
        };
    }

    // No socket. The checksum was already verified above, so this is the
    // "send ICMP port unreachable and drop" path.
    RcvOutcome::Drop(DropReason::NoSocket)
}

#[cfg(kani)]
mod proofs {
    use super::*;
    use crate::csum::spec;
    use crate::lookup::accepts;
    use crate::send::{udp_send_skb, Flow};

    const N: usize = 16;
    const S: usize = 2;

    fn key(ip: &IpInfo, uh: &UdpHdr) -> Key {
        Key {
            saddr: ip.saddr,
            sport: uh.source,
            daddr: ip.daddr,
            dport: uh.dest,
            dif: ip.dif,
            sdif: ip.sdif,
        }
    }

    /// The RFC 768 rule, written from the RFC: a non-zero check field is
    /// valid when the checksum over pseudo-header + datagram is 0 (the
    /// one's-complement sum is all ones).
    fn rfc768_ok(dgram: &[u8], saddr: u32, daddr: u32) -> bool {
        let check = u16::from_be_bytes([dgram[6], dgram[7]]);
        if check == 0 {
            return true;
        }
        let s = saddr.to_be_bytes();
        let d = daddr.to_be_bytes();
        let l = (dgram.len() as u16).to_be_bytes();
        let pseudo = [
            s[0],
            s[1],
            s[2],
            s[3],
            d[0],
            d[1],
            d[2],
            d[3],
            0,
            IPPROTO_UDP,
            l[0],
            l[1],
        ];
        let total =
            spec::ones_complement_sum(&pseudo) as u64 + spec::ones_complement_sum(dgram) as u64;
        // Sums of the two halves can be combined because the pseudo-header
        // has even length.
        !spec::fold64(total) == 0
    }

    /// For every input of up to 16 bytes, every IP header, and every table of
    /// two sockets, udp_rcv() never panics, and:
    /// - it delivers only datagrams with a valid length and a valid (or
    ///   absent) checksum, to a socket that accepts them, with the payload
    ///   being exactly bytes 8..length of the input;
    /// - it drops for a bad checksum only when the RFC 768 check fails;
    /// - it sends port unreachable only when no socket accepts the datagram.
    #[kani::proof]
    #[kani::unwind(18)]
    fn proof_udp_rcv() {
        let net: UdpNet = kani::any();
        let table: [Sock; S] = kani::any();
        let ip: IpInfo = kani::any();
        let buf: [u8; N] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= N);
        let skb = &buf[..len];

        let out = udp_rcv(&net, &table, &ip, skb);
        let valid_len = |skb: &[u8]| {
            skb.len() >= UDP_HDR_LEN && {
                let f = u16::from_be_bytes([skb[4], skb[5]]) as usize;
                f >= UDP_HDR_LEN && f <= skb.len()
            }
        };
        match out {
            RcvOutcome::Deliver { sk, uh, payload } => {
                assert!(valid_len(skb));
                let ulen = uh.len as usize;
                assert!(rfc768_ok(&skb[..ulen], ip.saddr, ip.daddr));
                assert!(!ip.mcast_or_bcast);
                assert!(sk < S && accepts(&table[sk], &net, &key(&ip, &uh)));
                assert!(payload.len() == ulen - UDP_HDR_LEN);
                assert!(payload.as_ptr() == skb[UDP_HDR_LEN..].as_ptr());
            }
            RcvOutcome::Multicast => {
                assert!(ip.mcast_or_bcast);
            }
            RcvOutcome::Drop(DropReason::NotSpecified) => {
                assert!(len < UDP_HDR_LEN);
            }
            RcvOutcome::Drop(DropReason::PktTooSmall) => {
                assert!(len >= UDP_HDR_LEN && !valid_len(skb));
            }
            RcvOutcome::Drop(DropReason::UdpCsum) => {
                let ulen = u16::from_be_bytes([skb[4], skb[5]]) as usize;
                assert!(valid_len(skb) && !rfc768_ok(&skb[..ulen], ip.saddr, ip.daddr));
            }
            RcvOutcome::Drop(DropReason::NoSocket) => {
                let uh = UdpHdr::pull(skb).unwrap();
                assert!(!ip.mcast_or_bcast);
                assert!(rfc768_ok(&skb[..uh.len as usize], ip.saddr, ip.daddr));
                let mut j = 0;
                while j < S {
                    assert!(!accepts(&table[j], &net, &key(&ip, &uh)));
                    j += 1;
                }
            }
        }
    }

    /// End to end: a datagram built by udp_send_skb() (checksum on or off)
    /// and received by a host with a socket that accepts it is delivered
    /// with the same ports and the exact payload that was sent.
    #[kani::proof]
    #[kani::unwind(18)]
    fn proof_send_then_receive() {
        let mut buf: [u8; N] = kani::any();
        let sent = buf;
        let len: usize = kani::any();
        kani::assume(len >= UDP_HDR_LEN && len <= N);
        let fl4: Flow = kani::any();
        let no_check: bool = kani::any();
        udp_send_skb(&mut buf[..len], &fl4, no_check).unwrap();

        let net: UdpNet = kani::any();
        let table: [Sock; 1] = kani::any();
        let mut ip: IpInfo = kani::any();
        ip.saddr = fl4.saddr;
        ip.daddr = fl4.daddr;
        ip.mcast_or_bcast = false;
        let k = Key {
            saddr: fl4.saddr,
            sport: fl4.sport,
            daddr: fl4.daddr,
            dport: fl4.dport,
            dif: ip.dif,
            sdif: ip.sdif,
        };
        kani::assume(accepts(&table[0], &net, &k));

        match udp_rcv(&net, &table, &ip, &buf[..len]) {
            RcvOutcome::Deliver { sk, uh, payload } => {
                assert_eq!(sk, 0);
                assert_eq!(uh.source, fl4.sport);
                assert_eq!(uh.dest, fl4.dport);
                assert_eq!(payload.len(), len - UDP_HDR_LEN);
                let mut i = 0;
                while i < payload.len() {
                    assert_eq!(payload[i], sent[UDP_HDR_LEN + i]);
                    i += 1;
                }
            }
            _ => panic!("valid datagram not delivered"),
        }
    }

    fn sent_datagram() -> ([u8; N], usize, Flow) {
        let mut buf: [u8; N] = kani::any();
        let len: usize = kani::any();
        kani::assume(len >= UDP_HDR_LEN && len <= N);
        let fl4: Flow = kani::any();
        udp_send_skb(&mut buf[..len], &fl4, false).unwrap();
        (buf, len, fl4)
    }

    fn rcv_csum_drops(buf: &[u8], saddr: u32, daddr: u32) -> bool {
        let net: UdpNet = kani::any();
        let table: [Sock; 1] = kani::any();
        let mut ip: IpInfo = kani::any();
        ip.saddr = saddr;
        ip.daddr = daddr;
        udp_rcv(&net, &table, &ip, buf) == RcvOutcome::Drop(DropReason::UdpCsum)
    }

    /// Any single flipped bit in the ports or the payload of a checksummed
    /// datagram is caught: the receiver drops it as a checksum error.
    #[kani::proof]
    #[kani::unwind(18)]
    fn proof_bitflip_in_ports_or_payload_detected() {
        let (mut buf, len, fl4) = sent_datagram();
        let pos: usize = kani::any();
        let bit: u8 = kani::any();
        kani::assume(pos < len && bit < 8);
        kani::assume(pos < 4 || pos >= UDP_HDR_LEN);
        buf[pos] ^= 1 << bit;
        assert!(rcv_csum_drops(&buf[..len], fl4.saddr, fl4.daddr));
    }

    /// A single flipped bit in either IP address (which the pseudo-header
    /// covers) is caught too.
    #[kani::proof]
    #[kani::unwind(18)]
    fn proof_bitflip_in_addresses_detected() {
        let (buf, len, fl4) = sent_datagram();
        let bit: u32 = kani::any();
        let which: bool = kani::any();
        kani::assume(bit < 32);
        let (mut s, mut d) = (fl4.saddr, fl4.daddr);
        if which {
            s ^= 1 << bit;
        } else {
            d ^= 1 << bit;
        }
        assert!(rcv_csum_drops(&buf[..len], s, d));
    }

    /// A flipped bit in the check field is caught unless it turns the field
    /// into 0, which the zero-checksum rule then reads as "no checksum". This
    /// is a known weakness of UDP over IPv4, not a bug in the port.
    #[kani::proof]
    #[kani::unwind(18)]
    fn proof_bitflip_in_check_field() {
        let (mut buf, len, fl4) = sent_datagram();
        let pos: usize = kani::any();
        let bit: u8 = kani::any();
        kani::assume((pos == 6 || pos == 7) && bit < 8);
        buf[pos] ^= 1 << bit;
        let check = u16::from_be_bytes([buf[6], buf[7]]);
        assert!(check == 0 || rcv_csum_drops(&buf[..len], fl4.saddr, fl4.daddr));
    }

    /// A flipped bit in the length field is not always caught. Kani found a
    /// counterexample to "always dropped": shrinking the length also removes
    /// trailing payload words from the sum, and those can cancel the change.
    /// For example a 10-byte datagram whose payload is ff fb, with the length
    /// bit 1 flipped (10 -> 8), passes the checksum and is delivered with an
    /// empty payload (see the `length_flip_truncates` unit test).
    ///
    /// What does hold: a flip that grows the length is always dropped as too
    /// short, and when a flip is accepted, the delivered payload is a prefix
    /// of the payload that was sent. No corrupted byte reaches the socket;
    /// the datagram can only arrive truncated.
    #[kani::proof]
    #[kani::unwind(18)]
    fn proof_bitflip_in_length_field() {
        let (mut buf, len, fl4) = sent_datagram();
        let orig = buf;
        let pos: usize = kani::any();
        let bit: u8 = kani::any();
        kani::assume((pos == 4 || pos == 5) && bit < 8);
        buf[pos] ^= 1 << bit;
        let grew = buf[pos] > orig[pos];
        let net: UdpNet = kani::any();
        let table: [Sock; 1] = kani::any();
        let mut ip: IpInfo = kani::any();
        ip.saddr = fl4.saddr;
        ip.daddr = fl4.daddr;
        match udp_rcv(&net, &table, &ip, &buf[..len]) {
            RcvOutcome::Drop(DropReason::PktTooSmall) | RcvOutcome::Drop(DropReason::UdpCsum) => {}
            RcvOutcome::Deliver { payload, .. } => {
                assert!(!grew);
                assert!(payload.len() < len - UDP_HDR_LEN);
                let mut i = 0;
                while i < payload.len() {
                    assert_eq!(payload[i], orig[UDP_HDR_LEN + i]);
                    i += 1;
                }
            }
            RcvOutcome::Multicast => {
                assert!(!grew && ip.mcast_or_bcast);
            }
            RcvOutcome::Drop(_) => {
                assert!(!grew);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lookup::{Family, SkState};
    use crate::send::{udp_send_skb, Flow};

    #[test]
    fn known_packet_checksum() {
        // 10.0.0.1:1234 -> 10.0.0.2:53, payload "hi". Checksum worked out by
        // hand: pseudo 0a00+0001+0a00+0002+0011+000a, header 04d2+0035+000a,
        // payload 6869 -> sum 0x8198, check = !0x8198 = 0x7e67.
        let mut d = [0u8; 10];
        d[8..].copy_from_slice(b"hi");
        let fl4 = Flow {
            saddr: 0x0a000001,
            daddr: 0x0a000002,
            sport: 1234,
            dport: 53,
        };
        udp_send_skb(&mut d, &fl4, false).unwrap();
        assert_eq!(&d[..8], &[0x04, 0xd2, 0x00, 0x35, 0x00, 0x0a, 0x7e, 0x67]);

        let net = UdpNet {
            id: 0,
            l3mdev_accept: false,
            cpu: 0,
        };
        let sk = Sock {
            net: 0,
            family: Family::Inet,
            ipv6only: false,
            num: 53,
            rcv_saddr: 0,
            daddr: 0,
            dport: 0,
            bound_dev_if: 0,
            incoming_cpu: -1,
            state: SkState::Close,
        };
        let ip = IpInfo {
            saddr: fl4.saddr,
            daddr: fl4.daddr,
            dif: 1,
            sdif: 0,
            mcast_or_bcast: false,
        };
        match udp_rcv(&net, &[sk], &ip, &d) {
            RcvOutcome::Deliver { sk: 0, payload, .. } => assert_eq!(payload, b"hi"),
            o => panic!("{o:?}"),
        }
        d[9] ^= 1;
        assert_eq!(
            udp_rcv(&net, &[sk], &ip, &d),
            RcvOutcome::Drop(DropReason::UdpCsum)
        );
        d[6] = 0;
        d[7] = 0; // no checksum: accepted even though the payload changed
        assert!(matches!(
            udp_rcv(&net, &[sk], &ip, &d),
            RcvOutcome::Deliver { .. }
        ));
        assert_eq!(
            udp_rcv(&net, &[], &ip, &d),
            RcvOutcome::Drop(DropReason::NoSocket)
        );
    }

    #[test]
    fn length_flip_truncates() {
        // The counterexample from proof_bitflip_in_length_field.
        let fl4 = Flow {
            saddr: 0x0a000001,
            daddr: 0x0a000002,
            sport: 1234,
            dport: 53,
        };
        let mut d = [0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xfb];
        udp_send_skb(&mut d, &fl4, false).unwrap();
        d[5] ^= 0b10; // length 10 -> 8
        let net = UdpNet {
            id: 0,
            l3mdev_accept: false,
            cpu: 0,
        };
        let sk = Sock {
            net: 0,
            family: Family::Inet,
            ipv6only: false,
            num: 53,
            rcv_saddr: 0,
            daddr: 0,
            dport: 0,
            bound_dev_if: 0,
            incoming_cpu: -1,
            state: SkState::Close,
        };
        let ip = IpInfo {
            saddr: fl4.saddr,
            daddr: fl4.daddr,
            dif: 1,
            sdif: 0,
            mcast_or_bcast: false,
        };
        match udp_rcv(&net, &[sk], &ip, &d) {
            RcvOutcome::Deliver { payload, .. } => {
                assert!(payload.is_empty());
            }
            o => panic!("{o:?}"),
        }
    }
}
