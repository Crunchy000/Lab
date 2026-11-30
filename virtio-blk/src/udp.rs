//! Verified UDP/IP receive and send for the isolation core.
//!
//! The core's network role shrinks to this: it parses what comes off the wire
//! (untrusted bytes from the device or from anywhere on the network), decides
//! which process owns the destination port, and builds frames for sending.
//! Transport protocols above UDP (QUIC for HTTP/3, or a TCP stack) belong to
//! the processes at EL0, so a bug in them harms only that process.
//!
//! Proven here, for every possible frame:
//!
//! * `parse` never reads outside the frame, and the payload it returns lies
//!   inside the frame and inside the IP packet's own length, whatever the
//!   header fields claim (lying lengths, short frames, header lengths below
//!   the minimum, wrapping arithmetic);
//! * a frame accepted by `parse` has a valid IPv4 header checksum, is not a
//!   fragment, is addressed to us, is UDP, and has a UDP length that fits;
//! * the ports it reports are the ones in the bytes at the proven offsets;
//! * `build` produces a frame whose length, ports, payload and IP total length
//!   are exactly what was asked for, and checksums are computed without overflow.
//!
//! That the checksum algorithm is the right one (ones-complement, RFC 1071) is
//! checked by the boot self-test and the host tests, not proven.

#![allow(unused_imports)]

use alloc::vec::Vec;
use vstd::prelude::*;

verus! {

pub const ETH_HDR: usize = 14;
pub const UDP_HDR: usize = 8;
pub const IP_MIN: usize = 20;
/// Largest payload we build: a full Ethernet frame (1514) minus headers.
pub const MAX_PAYLOAD: usize = 1472;
/// Largest UDP payload we send (as several IP fragments if it exceeds one frame).
pub const MAX_UDP_PAYLOAD: usize = 8184;

pub open spec fn be16(s: Seq<u8>, i: int) -> int {
    s[i] as int * 256 + s[i + 1] as int
}

/// Sum of the 16-bit big-endian words of `s[from..to)`, a trailing odd byte
/// padded with zero (RFC 1071), as an unbounded integer.
pub open spec fn sum16(s: Seq<u8>, from: int, to: int) -> int
    decreases to - from,
{
    if from + 1 < to {
        be16(s, from) + sum16(s, from + 2, to)
    } else if from < to {
        s[from] as int * 256
    } else {
        0
    }
}

/// A sum is a valid checksum total (ones-complement folds to 0xffff).
pub open spec fn sum_ok(sum: int) -> bool {
    sum > 0 && sum % 65535 == 0
}

pub fn rd16(b: &[u8], i: usize) -> (r: u16)
    requires
        i + 1 < b.len(),
    ensures
        r as int == be16(b@, i as int),
{
    (b[i] as u16) * 256 + (b[i + 1] as u16)
}

/// The sum of `b[from..to)`, exactly as `sum16` says.
pub fn sum_words(b: &[u8], from: usize, to: usize) -> (r: u64)
    requires
        from <= to <= b.len(),
        b.len() <= 65535,
    ensures
        r as int == sum16(b@, from as int, to as int),
        r <= 65535 * 65536,
{
    let mut acc: u64 = 0;
    let mut i = from;
    while i + 1 < to
        invariant
            from <= i,
            i <= to <= b.len(),
            b.len() <= 65535,
            acc as int + sum16(b@, i as int, to as int) == sum16(b@, from as int, to as int),
            acc <= 65535 * (i - from),
        decreases to - i,
    {
        acc = acc + rd16(b, i) as u64;
        i += 2;
    }
    if i < to {
        acc = acc + (b[i] as u64) * 256;
    }
    acc
}

pub fn valid(sum: u64) -> (r: bool)
    ensures
        r == sum_ok(sum as int),
{
    sum > 0 && sum % 65535 == 0
}

#[derive(Clone, Copy)]
pub struct Datagram {
    pub src_mac: [u8; 6],
    pub src_ip: [u8; 4],
    pub src_port: u16,
    pub dst_port: u16,
    /// Where the payload starts in the frame, and its length.
    pub off: usize,
    pub len: usize,
}

/// Parse an Ethernet frame as a UDP datagram addressed to `our_ip`. Anything
/// else (not IPv4, a fragment, another address, not UDP, a bad checksum, a
/// length that does not fit) is `None`.
pub fn parse(f: &[u8], our_ip: [u8; 4]) -> (r: Option<Datagram>)
    ensures
        match r {
            Some(d) => {
                &&& d.off >= ETH_HDR + IP_MIN + UDP_HDR
                &&& d.off + d.len <= f@.len()
                &&& d.src_port as int == be16(f@, d.off as int - 8)
                &&& d.dst_port as int == be16(f@, d.off as int - 6)
                &&& be16(f@, d.off as int - 4) == d.len as int + 8
                &&& sum_ok(sum16(f@, ETH_HDR as int, d.off as int - 8))
                &&& f@[ETH_HDR + 9] == 17
                &&& (be16(f@, ETH_HDR as int + 6) as u16) & 0x3fffu16 == 0
                &&& f@[ETH_HDR + 16] == our_ip[0] && f@[ETH_HDR + 17] == our_ip[1]
                &&& f@[ETH_HDR + 18] == our_ip[2] && f@[ETH_HDR + 19] == our_ip[3]
            },
            None => true,
        },
{
    if f.len() < ETH_HDR + IP_MIN + UDP_HDR || f.len() > 65535 {
        return None;
    }
    if rd16(f, 12) != 0x0800 {
        return None;
    }
    let vihl = f[ETH_HDR];
    if vihl >> 4 != 4 {
        return None;
    }
    let ihl = ((vihl & 15) as usize) * 4;
    if ihl < IP_MIN || ETH_HDR + ihl + UDP_HDR > f.len() {
        return None;
    }
    let total = rd16(f, ETH_HDR + 2) as usize;
    if total < ihl + UDP_HDR || ETH_HDR + total > f.len() {
        return None;
    }
    // More-fragments or a fragment offset: a piece of a bigger datagram. Not supported.
    if rd16(f, ETH_HDR + 6) & 0x3fff != 0 {
        return None;
    }
    if f[ETH_HDR + 9] != 17 {
        return None;
    }
    if f[ETH_HDR + 16] != our_ip[0] || f[ETH_HDR + 17] != our_ip[1] || f[ETH_HDR + 18] != our_ip[2]
        || f[ETH_HDR + 19] != our_ip[3] {
        return None;
    }
    let u = ETH_HDR + ihl;
    if !valid(sum_words(f, ETH_HDR, u)) {
        return None;
    }
    let ulen = rd16(f, u + 4) as usize;
    if ulen < UDP_HDR || u + ulen > ETH_HDR + total {
        return None;
    }
    let c = rd16(f, u + 6);
    if c != 0 {
        // Pseudo header: source and destination address, protocol, UDP length.
        let pseudo: u64 = rd16(f, ETH_HDR + 12) as u64 + rd16(f, ETH_HDR + 14) as u64 + rd16(f, ETH_HDR + 16) as u64
            + rd16(f, ETH_HDR + 18) as u64 + 17 + ulen as u64;
        if !valid(pseudo + sum_words(f, u, u + ulen)) {
            return None;
        }
    }
    Some(Datagram {
        src_mac: [f[6], f[7], f[8], f[9], f[10], f[11]],
        src_ip: [f[ETH_HDR + 12], f[ETH_HDR + 13], f[ETH_HDR + 14], f[ETH_HDR + 15]],
        src_port: rd16(f, u),
        dst_port: rd16(f, u + 2),
        off: u + UDP_HDR,
        len: ulen - UDP_HDR,
    })
}

pub fn put16(v: &mut Vec<u8>, i: usize, x: u16)
    requires
        i + 1 < old(v)@.len(),
        old(v)@.len() <= 65535,
    ensures
        final(v)@.len() == old(v)@.len(),
        be16(final(v)@, i as int) == x as int,
        forall|k: int| 0 <= k < old(v)@.len() && k != i && k != i + 1 ==> final(v)@[k] == old(v)@[k],
{
    let hi = (x / 256) as u8;
    let lo = (x % 256) as u8;
    v.set(i, hi);
    v.set(i + 1, lo);
    proof {
        assert((x / 256) as int * 256 + (x % 256) as int == x as int) by (nonlinear_arith);
    }
}

pub fn put8(v: &mut Vec<u8>, i: usize, x: u8)
    requires
        i < old(v)@.len(),
    ensures
        final(v)@.len() == old(v)@.len(),
        final(v)@[i as int] == x,
        forall|k: int| 0 <= k < old(v)@.len() && k != i ==> final(v)@[k] == old(v)@[k],
{
    v.set(i, x);
}

/// An Ethernet + IPv4 + UDP frame carrying `payload`.
pub fn build(
    dst_mac: [u8; 6],
    src_mac: [u8; 6],
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> (v: Vec<u8>)
    requires
        payload.len() <= MAX_UDP_PAYLOAD,
    ensures
        v@.len() == ETH_HDR + IP_MIN + UDP_HDR + payload.len(),
        v@.len() <= 65535,
        be16(v@, 16) == IP_MIN + UDP_HDR + payload.len(),
        be16(v@, 34) == src_port as int,
        be16(v@, 36) == dst_port as int,
        be16(v@, 38) == UDP_HDR + payload.len(),
        forall|k: int| 0 <= k < payload.len() ==> v@[42 + k] == payload@[k],
{
    let plen = payload.len();
    let n = ETH_HDR + IP_MIN + UDP_HDR + plen;
    let mut v: Vec<u8> = Vec::new();
    let mut z = 0;
    while z < n
        invariant
            z <= n,
            v@.len() == z,
        decreases n - z,
    {
        v.push(0);
        z += 1;
    }
    // Payload first, so the checksums see it.
    let mut k = 0;
    while k < plen
        invariant
            k <= plen,
            plen == payload@.len(),
            n <= 65535,
            n == 42 + plen,
            v@.len() == n,
            forall|m: int| 0 <= m < k ==> v@[42 + m] == payload@[m],
        decreases plen - k,
    {
        put8(&mut v, 42 + k, payload[k]);
        k += 1;
    }
    let mut j = 0;
    while j < 6
        invariant
            j <= 6,
            plen == payload@.len(),
            n <= 65535,
            n == 42 + plen,
            v@.len() == n,
            forall|m: int| 0 <= m < plen ==> v@[42 + m] == payload@[m],
        decreases 6 - j,
    {
        put8(&mut v, j, dst_mac[j]);
        put8(&mut v, 6 + j, src_mac[j]);
        j += 1;
    }
    put16(&mut v, 12, 0x0800);
    put8(&mut v, 14, 0x45);
    put16(&mut v, 16, (IP_MIN + UDP_HDR + plen) as u16);
    put8(&mut v, 22, 64);
    put8(&mut v, 23, 17);
    let mut j = 0;
    while j < 4
        invariant
            j <= 4,
            plen == payload@.len(),
            n <= 65535,
            n == 42 + plen,
            v@.len() == n,
            be16(v@, 16) == IP_MIN + UDP_HDR + plen,
            be16(v@, 12) == 0x0800,
            forall|m: int| 0 <= m < plen ==> v@[42 + m] == payload@[m],
        decreases 4 - j,
    {
        put8(&mut v, 26 + j, src_ip[j]);
        put8(&mut v, 30 + j, dst_ip[j]);
        j += 1;
    }
    put16(&mut v, 34, src_port);
    put16(&mut v, 36, dst_port);
    put16(&mut v, 38, (UDP_HDR + plen) as u16);
    // IP header checksum (field is zero while summing).
    let s = sum_words(&v, ETH_HDR, ETH_HDR + IP_MIN);
    let c = ((65535 - s % 65535) % 65535) as u16;
    put16(&mut v, 24, c);
    // UDP checksum over the pseudo header and the segment.
    let pseudo: u64 = ((src_ip[0] as u64) * 256 + src_ip[1] as u64) + ((src_ip[2] as u64) * 256 + src_ip[3] as u64)
        + ((dst_ip[0] as u64) * 256 + dst_ip[1] as u64) + ((dst_ip[2] as u64) * 256 + dst_ip[3] as u64) + 17
        + (UDP_HDR + plen) as u64;
    let su = pseudo + sum_words(&v, 34, n);
    let mut cu = ((65535 - su % 65535) % 65535) as u16;
    if cu == 0 {
        cu = 0xffff;
    }
    put16(&mut v, 40, cu);
    v
}

} // verus!
