//! Building an outgoing UDP datagram.
//!
//! Ported from the length check in `udp_sendmsg()` and the header and
//! software-checksum part of `udp_send_skb()` (net/ipv4/udp.c). Hardware
//! checksum offload (CHECKSUM_PARTIAL, `udp4_hwcsum()`), corking and UDP GSO
//! are not modeled.

use crate::csum::{csum_partial, csum_tcpudp_magic, Wsum, CSUM_MANGLED_0};
use crate::hdr::{UdpHdr, UDP_HDR_LEN};
use crate::{Ipv4Addr, IPPROTO_UDP};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SendError {
    /// -EMSGSIZE.
    MsgSize,
    /// -EINVAL: the buffer has no room for the header.
    Inval,
}

/// The addressing for one datagram: `inet->inet_sport` and the `flowi4`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
pub struct Flow {
    pub saddr: Ipv4Addr,
    pub daddr: Ipv4Addr,
    pub sport: u16,
    pub dport: u16,
}

/// `udp_csum()` from include/net/udp.h, for a linear buffer: the unfolded sum
/// of the whole datagram, header included (with the check field still 0).
pub fn udp_csum(dgram: &[u8]) -> Wsum {
    csum_partial(dgram, 0)
}

/// `udp_sendmsg()`'s size check plus `udp_send_skb()`.
///
/// `dgram` is the whole datagram: 8 bytes reserved for the header, followed by
/// the payload. The header is written in place. `no_check_tx` is
/// `sk->sk_no_check_tx` (SO_NO_CHECK), which sends a zero checksum.
pub fn udp_send_skb(dgram: &mut [u8], fl4: &Flow, no_check_tx: bool) -> Result<(), SendError> {
    if dgram.len() < UDP_HDR_LEN {
        return Err(SendError::Inval);
    }
    // udp_sendmsg(): if (len > 0xFFFF) return -EMSGSIZE;
    let datalen = dgram.len() - UDP_HDR_LEN;
    if datalen > 0xFFFF {
        return Err(SendError::MsgSize);
    }
    // The kernel relies on the IP layer to reject datagrams that do not fit
    // in 16 bits (udp_set_len_short() only warns). This port has no IP layer,
    // so it checks here.
    let len = dgram.len();
    if len > 0xFFFF {
        return Err(SendError::MsgSize);
    }

    // Create a UDP header
    let mut uh = UdpHdr {
        source: fl4.sport,
        dest: fl4.dport,
        len: len as u16,
        check: 0,
    };
    let hdr: &mut [u8; UDP_HDR_LEN] = (&mut dgram[..UDP_HDR_LEN]).try_into().unwrap();
    uh.write(hdr);

    if no_check_tx {
        // UDP csum off: CHECKSUM_NONE, check stays 0.
        return Ok(());
    }

    // add protocol-dependent pseudo-header
    uh.check = csum_tcpudp_magic(
        fl4.saddr,
        fl4.daddr,
        len as u32,
        IPPROTO_UDP,
        udp_csum(dgram),
    );
    if uh.check == 0 {
        uh.check = CSUM_MANGLED_0;
    }
    let hdr: &mut [u8; UDP_HDR_LEN] = (&mut dgram[..UDP_HDR_LEN]).try_into().unwrap();
    uh.write(hdr);
    Ok(())
}

#[cfg(kani)]
mod proofs {
    use super::*;

    const N: usize = 20;

    /// With checksums on, the sender never puts 0 in the check field, since
    /// the receiver would read 0 as "no checksum". With SO_NO_CHECK it always
    /// sends 0. The length field always equals the datagram length.
    #[kani::proof]
    #[kani::unwind(22)]
    fn proof_send_header_fields() {
        let mut buf: [u8; N] = kani::any();
        let len: usize = kani::any();
        kani::assume(len >= UDP_HDR_LEN && len <= N);
        let fl4: Flow = kani::any();
        let no_check: bool = kani::any();
        let payload_before: [u8; N] = buf;

        assert!(udp_send_skb(&mut buf[..len], &fl4, no_check).is_ok());
        let uh = UdpHdr::pull(&buf[..len]).unwrap();
        assert_eq!(uh.source, fl4.sport);
        assert_eq!(uh.dest, fl4.dport);
        assert_eq!(uh.len as usize, len);
        if no_check {
            assert_eq!(uh.check, 0);
        } else {
            assert!(uh.check != 0);
        }
        // The payload is not modified.
        let mut i = UDP_HDR_LEN;
        while i < len {
            assert_eq!(buf[i], payload_before[i]);
            i += 1;
        }
    }
}
