//! The UDP header (`struct udphdr`, include/uapi/linux/udp.h) and the length
//! checks at the top of `udp_rcv()`.

/// `sizeof(struct udphdr)`.
pub const UDP_HDR_LEN: usize = 8;

/// `struct udphdr`, with each field converted to host order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
pub struct UdpHdr {
    pub source: u16,
    pub dest: u16,
    pub len: u16,
    pub check: u16,
}

impl UdpHdr {
    /// `pskb_may_pull(skb, sizeof(struct udphdr))` followed by `udp_hdr(skb)`:
    /// returns the header only if all 8 bytes are present.
    pub fn pull(skb: &[u8]) -> Option<UdpHdr> {
        if skb.len() < UDP_HDR_LEN {
            return None;
        }
        Some(UdpHdr {
            source: u16::from_be_bytes([skb[0], skb[1]]),
            dest: u16::from_be_bytes([skb[2], skb[3]]),
            len: u16::from_be_bytes([skb[4], skb[5]]),
            check: u16::from_be_bytes([skb[6], skb[7]]),
        })
    }

    /// Write the header in network order.
    pub fn write(&self, out: &mut [u8; UDP_HDR_LEN]) {
        out[0..2].copy_from_slice(&self.source.to_be_bytes());
        out[2..4].copy_from_slice(&self.dest.to_be_bytes());
        out[4..6].copy_from_slice(&self.len.to_be_bytes());
        out[6..8].copy_from_slice(&self.check.to_be_bytes());
    }
}

/// `udp_get_len()` from include/linux/udp.h, for a non-GSO skb: the length
/// field, or 0 if the field is 0. (A zero field means "BIG TCP" only for GSO
/// packets, which this port does not model, so 0 is then rejected as short.)
pub fn udp_get_len(uh: &UdpHdr) -> usize {
    uh.len as usize
}

/// Why the receive path dropped a packet: the subset of `enum skb_drop_reason`
/// (include/net/dropreason-core.h) that `udp_rcv()` uses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DropReason {
    /// SKB_DROP_REASON_NOT_SPECIFIED: fewer than 8 bytes, no header.
    NotSpecified,
    /// SKB_DROP_REASON_PKT_TOO_SMALL: the `short_packet` label.
    PktTooSmall,
    /// SKB_DROP_REASON_UDP_CSUM: the `csum_error` label.
    UdpCsum,
    /// SKB_DROP_REASON_NO_SOCKET: no socket, ICMP port unreachable sent.
    NoSocket,
}

/// The length validation block of `udp_rcv()` (net/ipv4/udp.c):
///
/// ```c
/// if (!pskb_may_pull(skb, sizeof(struct udphdr)))
///         goto drop;
/// ulen = udp_get_len(skb, uh, 0);
/// if (ulen > skb->len)          goto short_packet;
/// if (ulen < sizeof(*uh))       goto short_packet;
/// if (ulen < skb->len) pskb_trim_rcsum(skb, ulen);
/// ```
///
/// `skb` is the IP payload. On success it returns the header and the datagram
/// trimmed to `ulen` bytes (header included), which drops any link-layer or IP
/// padding after the UDP datagram.
pub fn udp_validate_len(skb: &[u8]) -> Result<(UdpHdr, &[u8]), DropReason> {
    let uh = match UdpHdr::pull(skb) {
        Some(uh) => uh,
        None => return Err(DropReason::NotSpecified), // No space for header.
    };
    let ulen = udp_get_len(&uh);
    if ulen > skb.len() {
        return Err(DropReason::PktTooSmall);
    }
    if ulen < UDP_HDR_LEN {
        return Err(DropReason::PktTooSmall);
    }
    // pskb_trim_rcsum(skb, ulen): cannot fail for a linear buffer.
    let skb = &skb[..ulen];
    Ok((uh, skb))
}

#[cfg(kani)]
mod proofs {
    use super::*;

    const N: usize = 24;

    /// For any input of up to 24 bytes, length validation never panics or
    /// reads out of bounds, and it accepts exactly when
    /// 8 <= length field <= bytes received. When it accepts, the datagram it
    /// returns is exactly `length field` bytes long and is a prefix of the
    /// input.
    #[kani::proof]
    fn proof_validate_len() {
        let buf: [u8; N] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= N);
        let skb = &buf[..len];

        let res = udp_validate_len(skb);
        if len < UDP_HDR_LEN {
            assert_eq!(res, Err(DropReason::NotSpecified));
            return;
        }
        let field = u16::from_be_bytes([skb[4], skb[5]]) as usize;
        let ok = field >= UDP_HDR_LEN && field <= len;
        match res {
            Ok((uh, dgram)) => {
                assert!(ok);
                assert_eq!(uh.len as usize, field);
                assert_eq!(dgram.len(), field);
                assert!(dgram.as_ptr() == skb.as_ptr());
            }
            Err(r) => {
                assert!(!ok);
                assert_eq!(r, DropReason::PktTooSmall);
            }
        }
    }

    /// Writing a header and pulling it back gives the same header.
    #[kani::proof]
    fn proof_header_roundtrip() {
        let uh: UdpHdr = kani::any();
        let mut b = [0u8; UDP_HDR_LEN];
        uh.write(&mut b);
        assert_eq!(UdpHdr::pull(&b), Some(uh));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trims_padding() {
        // Length 9 (one payload byte) followed by 3 bytes of padding.
        let pkt = [0, 53, 0, 53, 0, 9, 0, 0, 0xaa, 0, 0, 0];
        let (uh, d) = udp_validate_len(&pkt).unwrap();
        assert_eq!(uh.len, 9);
        assert_eq!(d, &pkt[..9]);
    }

    #[test]
    fn rejects_bad_lengths() {
        assert_eq!(udp_validate_len(&[0; 7]), Err(DropReason::NotSpecified));
        assert_eq!(
            udp_validate_len(&[0, 1, 0, 2, 0, 7, 0, 0]),
            Err(DropReason::PktTooSmall)
        );
        assert_eq!(
            udp_validate_len(&[0, 1, 0, 2, 0, 9, 0, 0]),
            Err(DropReason::PktTooSmall)
        );
        assert_eq!(
            udp_validate_len(&[0, 1, 0, 2, 0, 0, 0, 0]),
            Err(DropReason::PktTooSmall)
        );
    }
}
