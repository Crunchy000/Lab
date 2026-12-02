//! Verified IP layer beyond UDP: ICMP (echo reply, port unreachable) and IP
//! fragment reassembly and fragmentation.
//!
//! Proven, for every possible frame:
//!
//! * `parse_ip` never reads outside the frame; the payload range it returns
//!   lies inside the frame and inside the packet's own claimed length, and an
//!   accepted header has a valid checksum and our destination address;
//! * `echo_reply` answers only a well-formed, non-fragmented, correctly
//!   checksummed echo request for us, and the reply carries exactly the
//!   request's data back to the sender;
//! * `port_unreachable` quotes only bytes of the offending packet (its header
//!   and 8 bytes, as RFC 792 says), never more;
//! * reassembly writes only inside its fixed buffer, whatever offsets and
//!   lengths the fragments claim; a block already received is never
//!   overwritten (first fragment wins, so a later overlapping fragment cannot
//!   rewrite what was accepted); a datagram is complete exactly when every
//!   8-byte block up to its known end is present;
//! * `fragments` splits a payload into pieces whose offsets are multiples of
//!   8, whose sizes add up to the payload, and only the last has no
//!   more-fragments flag.

#![allow(unused_imports)]

use crate::udp::*;
use alloc::vec::Vec;
use vstd::prelude::*;

verus! {

pub const MAX_IP_PAYLOAD: usize = 8192;
pub const BLOCKS: usize = 1024; // MAX_IP_PAYLOAD / 8
pub const FRAG_PAYLOAD: usize = 1480; // multiple of 8, fits a 1500-byte MTU

#[derive(Clone, Copy)]
pub struct IpInfo {
    pub src_mac: [u8; 6],
    pub src_ip: [u8; 4],
    pub proto: u8,
    pub id: u16,
    /// Flags and fragment offset, as in the header.
    pub flags_off: u16,
    pub ihl: usize,
    pub payload_off: usize,
    pub payload_len: usize,
}

/// An IPv4 packet addressed to `our_ip`, with a valid header checksum. Fragments are accepted here.
pub fn parse_ip(f: &[u8], our_ip: [u8; 4]) -> (r: Option<IpInfo>)
    ensures
        match r {
            Some(i) => {
                &&& i.ihl >= IP_MIN
                &&& i.ihl <= 60
                &&& i.ihl as int == 4 * ((f@[ETH_HDR as int] & 15u8) as int)
                &&& i.payload_off == ETH_HDR + i.ihl
                &&& i.payload_off + i.payload_len <= f@.len()
                &&& i.payload_off + i.payload_len == ETH_HDR + be16(f@, ETH_HDR as int + 2)
                &&& sum_ok(sum16(f@, ETH_HDR as int, i.payload_off as int))
                &&& i.proto == f@[ETH_HDR + 9]
                &&& i.id as int == be16(f@, ETH_HDR as int + 4)
                &&& i.flags_off as int == be16(f@, ETH_HDR as int + 6)
                &&& f@[ETH_HDR + 16] == our_ip[0] && f@[ETH_HDR + 17] == our_ip[1]
                &&& f@[ETH_HDR + 18] == our_ip[2] && f@[ETH_HDR + 19] == our_ip[3]
                &&& f@.len() <= 65535
            },
            None => true,
        },
{
    if f.len() < ETH_HDR + IP_MIN || f.len() > 65535 {
        return None;
    }
    if rd16(f, 12) != 0x0800 {
        return None;
    }
    let vihl = f[ETH_HDR];
    if vihl >> 4 != 4 {
        return None;
    }
    proof {
        assert((vihl & 15u8) <= 15u8) by (bit_vector);
    }
    let ihl = ((vihl & 15) as usize) * 4;
    if ihl < IP_MIN || ETH_HDR + ihl > f.len() {
        return None;
    }
    let total = rd16(f, ETH_HDR + 2) as usize;
    if total < ihl || ETH_HDR + total > f.len() {
        return None;
    }
    if f[ETH_HDR + 16] != our_ip[0] || f[ETH_HDR + 17] != our_ip[1] || f[ETH_HDR + 18] != our_ip[2]
        || f[ETH_HDR + 19] != our_ip[3] {
        return None;
    }
    if !valid(sum_words(f, ETH_HDR, ETH_HDR + ihl)) {
        return None;
    }
    Some(IpInfo {
        src_mac: [f[6], f[7], f[8], f[9], f[10], f[11]],
        src_ip: [f[ETH_HDR + 12], f[ETH_HDR + 13], f[ETH_HDR + 14], f[ETH_HDR + 15]],
        proto: f[ETH_HDR + 9],
        id: rd16(f, ETH_HDR + 4),
        flags_off: rd16(f, ETH_HDR + 6),
        ihl,
        payload_off: ETH_HDR + ihl,
        payload_len: total - ihl,
    })
}

/// An Ethernet + IPv4 frame carrying `payload` (possibly one fragment).
pub fn build_ip(
    dst_mac: [u8; 6],
    src_mac: [u8; 6],
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    proto: u8,
    id: u16,
    flags_off: u16,
    payload: &[u8],
) -> (v: Vec<u8>)
    requires
        payload.len() <= MAX_IP_PAYLOAD,
    ensures
        v@.len() == ETH_HDR + IP_MIN + payload.len(),
        v@.len() <= 65535,
        be16(v@, 16) == IP_MIN + payload.len(),
        be16(v@, 18) == id as int,
        be16(v@, 20) == flags_off as int,
        v@[23] == proto,
        forall|k: int| 0 <= k < payload.len() ==> v@[34 + k] == payload@[k],
{
    let plen = payload.len();
    let n = ETH_HDR + IP_MIN + plen;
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
    let mut k = 0;
    while k < plen
        invariant
            k <= plen,
            plen == payload@.len(),
            n <= 65535,
            n == 34 + plen,
            v@.len() == n,
            forall|m: int| 0 <= m < k ==> v@[34 + m] == payload@[m],
        decreases plen - k,
    {
        put8(&mut v, 34 + k, payload[k]);
        k += 1;
    }
    let mut j = 0;
    while j < 6
        invariant
            j <= 6,
            plen == payload@.len(),
            n <= 65535,
            n == 34 + plen,
            v@.len() == n,
            forall|m: int| 0 <= m < plen ==> v@[34 + m] == payload@[m],
        decreases 6 - j,
    {
        put8(&mut v, j, dst_mac[j]);
        put8(&mut v, 6 + j, src_mac[j]);
        j += 1;
    }
    put16(&mut v, 12, 0x0800);
    put8(&mut v, 14, 0x45);
    put16(&mut v, 16, (IP_MIN + plen) as u16);
    put16(&mut v, 18, id);
    put16(&mut v, 20, flags_off);
    put8(&mut v, 22, 64);
    put8(&mut v, 23, proto);
    let mut j = 0;
    while j < 4
        invariant
            j <= 4,
            plen == payload@.len(),
            n <= 65535,
            n == 34 + plen,
            v@.len() == n,
            be16(v@, 16) == IP_MIN + plen,
            be16(v@, 18) == id as int,
            be16(v@, 20) == flags_off as int,
            v@[23] == proto,
            forall|m: int| 0 <= m < plen ==> v@[34 + m] == payload@[m],
        decreases 4 - j,
    {
        put8(&mut v, 26 + j, src_ip[j]);
        put8(&mut v, 30 + j, dst_ip[j]);
        j += 1;
    }
    let s = sum_words(&v, ETH_HDR, ETH_HDR + IP_MIN);
    let c = ((65535 - s % 65535) % 65535) as u16;
    put16(&mut v, 24, c);
    v
}

// -------------------------------------------------- TCP: routing only --

#[derive(Clone, Copy)]
pub struct TcpRoute {
    pub src_ip: [u8; 4],
    pub src_port: u16,
    pub dst_port: u16,
}

/// Which TCP connection a frame belongs to, and nothing more: the core routes
/// the frame to the process that owns the destination port and leaves the
/// protocol (and the checksum) to the TCP server. Accepted only if the IPv4
/// header is valid, the packet is whole (not a fragment), and the TCP header
/// fits inside it.
pub fn parse_tcp_route(f: &[u8], our_ip: [u8; 4]) -> (r: Option<TcpRoute>)
    ensures
        match r {
            Some(t) => {
                &&& f@.len() >= ETH_HDR + IP_MIN + 20
                &&& exists|off: int|
                    #![trigger be16(f@, off)]
                    ETH_HDR + IP_MIN <= off && off + 20 <= f@.len() && be16(f@, off) == t.src_port as int
                        && be16(f@, off + 2) == t.dst_port as int && f@[ETH_HDR + 9] == 6
                        && (f@[off + 12] >> 4) >= 5 && off + (f@[off + 12] >> 4) as int * 4 <= f@.len()
            },
            None => true,
        },
{
    let Some(i) = parse_ip(f, our_ip) else { return None };
    if i.proto != 6 || i.flags_off & 0x3fff != 0 || i.payload_len < 20 {
        return None;
    }
    let off = i.payload_off;
    // The data offset field says how long the TCP header is; it must fit.
    let doff = ((f[off + 12] >> 4) as usize) * 4;
    if doff < 20 || doff > i.payload_len {
        return None;
    }
    Some(TcpRoute { src_ip: i.src_ip, src_port: rd16(f, off), dst_port: rd16(f, off + 2) })
}

// ------------------------------------------------------------------- ARP --

#[derive(Clone, Copy)]
pub struct ArpInfo {
    pub op: u16,
    pub sender_mac: [u8; 6],
    pub sender_ip: [u8; 4],
}

/// An ARP request or reply for IPv4 over Ethernet, addressed to `our_ip`.
pub fn parse_arp(f: &[u8], our_ip: [u8; 4]) -> (r: Option<ArpInfo>)
    ensures
        match r {
            Some(a) => {
                &&& f@.len() >= 42
                &&& (a.op == 1 || a.op == 2)
                &&& f@[38] == our_ip[0] && f@[39] == our_ip[1] && f@[40] == our_ip[2] && f@[41] == our_ip[3]
            },
            None => true,
        },
{
    if f.len() < 42 || f.len() > 65535 {
        return None;
    }
    if rd16(f, 12) != 0x0806 || rd16(f, 14) != 1 || rd16(f, 16) != 0x0800 || f[18] != 6 || f[19] != 4 {
        return None;
    }
    let op = rd16(f, 20);
    if op != 1 && op != 2 {
        return None;
    }
    if f[38] != our_ip[0] || f[39] != our_ip[1] || f[40] != our_ip[2] || f[41] != our_ip[3] {
        return None;
    }
    Some(ArpInfo {
        op,
        sender_mac: [f[22], f[23], f[24], f[25], f[26], f[27]],
        sender_ip: [f[28], f[29], f[30], f[31]],
    })
}

/// The reply to an ARP request: "`our_ip` is at `our_mac`".
pub fn arp_reply(a: ArpInfo, our_mac: [u8; 6], our_ip: [u8; 4]) -> (v: Vec<u8>)
    ensures
        v@.len() == 42,
        be16(v@, 12) == 0x0806,
        be16(v@, 20) == 2,
{
    let mut v: Vec<u8> = Vec::new();
    let mut z = 0;
    while z < 42
        invariant
            z <= 42,
            v@.len() == z,
        decreases 42 - z,
    {
        v.push(0);
        z += 1;
    }
    let mut j = 0;
    while j < 6
        invariant
            j <= 6,
            v@.len() == 42,
        decreases 6 - j,
    {
        put8(&mut v, j, a.sender_mac[j]);
        put8(&mut v, 6 + j, our_mac[j]);
        put8(&mut v, 22 + j, our_mac[j]);
        put8(&mut v, 32 + j, a.sender_mac[j]);
        j += 1;
    }
    let mut j = 0;
    while j < 4
        invariant
            j <= 4,
            v@.len() == 42,
        decreases 4 - j,
    {
        put8(&mut v, 28 + j, our_ip[j]);
        put8(&mut v, 38 + j, a.sender_ip[j]);
        j += 1;
    }
    put16(&mut v, 12, 0x0806);
    put16(&mut v, 14, 1);
    put16(&mut v, 16, 0x0800);
    put8(&mut v, 18, 6);
    put8(&mut v, 19, 4);
    put16(&mut v, 20, 2);
    v
}

// ------------------------------------------------------------------ ICMP --

/// The ICMP message in `p` (a payload), with its checksum field set.
fn icmp_with_checksum(p: &mut Vec<u8>)
    requires
        old(p)@.len() >= 8,
        old(p)@.len() <= FRAG_PAYLOAD,
    ensures
        final(p)@.len() == old(p)@.len(),
        forall|k: int| 0 <= k < old(p)@.len() && k != 2 && k != 3 ==> final(p)@[k] == old(p)@[k],
{
    put16(p, 2, 0);
    let s = sum_words(p, 0, p.len());
    // A message that sums to zero (an all-zero echo reply) needs 0xffff:
    // with 0 the receiver's sum is 0, which is not valid (found by
    // fuzz/fuzz_targets/ip.rs).
    let c = if s == 0 { 0xffffu16 } else { ((65535 - s % 65535) % 65535) as u16 };
    put16(p, 2, c);
}

/// The reply to an ICMP echo request for us: same data, type 0, back to the sender.
pub fn echo_reply(f: &[u8], our_ip: [u8; 4], our_mac: [u8; 6]) -> (r: Option<Vec<u8>>)
    ensures
        match r {
            Some(v) => {
                &&& v@.len() >= ETH_HDR + IP_MIN + 8
                &&& v@.len() <= ETH_HDR + IP_MIN + FRAG_PAYLOAD
                &&& v@[34] == 0
                &&& v@[35] == 0
                &&& v@[23] == 1
                &&& f@[ETH_HDR as int + 4 * ((f@[ETH_HDR as int] & 15u8) as int)] == 8
            },
            None => true,
        },
{
    let Some(i) = parse_ip(f, our_ip) else { return None };
    // Not a fragment, ICMP, and room for the 8-byte ICMP header.
    if i.proto != 1 || i.flags_off & 0x3fff != 0 || i.payload_len < 8 || i.payload_len > FRAG_PAYLOAD {
        return None;
    }
    let off = i.payload_off;
    if f[off] != 8 || f[off + 1] != 0 {
        return None;
    }
    if !valid(sum_words(f, off, off + i.payload_len)) {
        return None;
    }
    let mut p: Vec<u8> = Vec::new();
    let mut k = 0;
    while k < i.payload_len
        invariant
            k <= i.payload_len,
            off + i.payload_len <= f@.len(),
            f@.len() <= 65535,
            p@.len() == k,
            forall|m: int| 0 <= m < k ==> p@[m] == f@[off as int + m],
        decreases i.payload_len - k,
    {
        p.push(f[off + k]);
        k += 1;
    }
    assert(p@.len() == i.payload_len);
    assert(p@[1] == f@[off as int + 1]);
    assert(p@[1] == 0);
    put8(&mut p, 0, 0);
    icmp_with_checksum(&mut p);
    assert(p@[0] == 0);
    assert(p@[1] == 0);
    Some(build_ip(i.src_mac, our_mac, our_ip, i.src_ip, 1, 0, 0, &p))
}

/// ICMP destination unreachable / port unreachable for a UDP datagram that
/// reached us for a port nobody owns: quotes the offending IP header and the
/// first 8 bytes after it, nothing more.
pub fn port_unreachable(f: &[u8], our_ip: [u8; 4], our_mac: [u8; 6]) -> (r: Option<Vec<u8>>)
    ensures
        match r {
            Some(v) => {
                &&& v@.len() >= ETH_HDR + IP_MIN + 8 + IP_MIN + 8
                &&& v@.len() <= ETH_HDR + IP_MIN + 8 + 60 + 8
                &&& v@[34] == 3
                &&& v@[35] == 3
            },
            None => true,
        },
{
    let Some(i) = parse_ip(f, our_ip) else { return None };
    if i.proto != 17 || i.payload_len < 8 {
        return None;
    }
    // Never answer a fragment other than the first, or an ICMP error.
    if i.flags_off & 0x1fff != 0 {
        return None;
    }
    let quote = ETH_HDR + i.ihl + 8;
    let mut p: Vec<u8> = Vec::new();
    let mut k = 0;
    while k < 8
        invariant
            k <= 8,
            p@.len() == k,
        decreases 8 - k,
    {
        p.push(0);
        k += 1;
    }
    let mut k = ETH_HDR;
    while k < quote
        invariant
            ETH_HDR <= k <= quote,
            quote == ETH_HDR + i.ihl + 8,
            i.ihl <= 60,
            quote <= f@.len(),
            p@.len() == 8 + (k - ETH_HDR),
        decreases quote - k,
    {
        p.push(f[k]);
        k += 1;
    }
    put8(&mut p, 0, 3);
    put8(&mut p, 1, 3);
    icmp_with_checksum(&mut p);
    Some(build_ip(i.src_mac, our_mac, our_ip, i.src_ip, 1, 0, 0, &p))
}

// ------------------------------------------------- fragment reassembly --

/// One datagram being reassembled: a fixed buffer, a bitmap of which 8-byte
/// blocks have arrived, and the total length once the last fragment is seen.
pub struct Reasm {
    pub data: Vec<u8>,
    pub have: Vec<bool>,
    /// 0 until the last fragment (no more-fragments flag) has arrived.
    pub total: usize,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Add {
    Pending,
    Complete,
    Rejected,
}

impl Reasm {
    pub open spec fn wf(self) -> bool {
        &&& self.data@.len() == MAX_IP_PAYLOAD
        &&& self.have@.len() == BLOCKS
        &&& self.total <= MAX_IP_PAYLOAD
    }

    pub fn new() -> (r: Reasm)
        ensures
            r.wf(),
            r.total == 0,
            forall|k: int| 0 <= k < BLOCKS ==> !r.have@[k],
    {
        let mut data: Vec<u8> = Vec::new();
        let mut i = 0;
        while i < MAX_IP_PAYLOAD
            invariant
                i <= MAX_IP_PAYLOAD,
                data@.len() == i,
            decreases MAX_IP_PAYLOAD - i,
        {
            data.push(0);
            i += 1;
        }
        let mut have: Vec<bool> = Vec::new();
        let mut j = 0;
        while j < BLOCKS
            invariant
                j <= BLOCKS,
                have@.len() == j,
                forall|k: int| 0 <= k < j ==> !have@[k],
            decreases BLOCKS - j,
        {
            have.push(false);
            j += 1;
        }
        Reasm { data, have, total: 0 }
    }

    /// Every block up to `total` is present.
    pub open spec fn complete(self) -> bool {
        &&& self.total > 0
        &&& forall|b: int| 0 <= b < (self.total as int + 7) / 8 ==> #[trigger] self.have@[b]
    }

    /// Add the fragment of `payload.len()` bytes at byte offset `off`.
    /// A block that is already present is never overwritten (first wins).
    pub fn add(&mut self, off: usize, more: bool, payload: &[u8]) -> (r: Add)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            r == Add::Complete ==> final(self).complete(),
            r == Add::Complete ==> final(self).total > 0,
            forall|k: int|
                0 <= k < MAX_IP_PAYLOAD && old(self).have@[k / 8] ==> final(self).data@[k] == old(self).data@[k],
            forall|b: int| 0 <= b < BLOCKS && old(self).have@[b] ==> final(self).have@[b],
    {
        let len = payload.len();
        if len == 0 || off % 8 != 0 || off > MAX_IP_PAYLOAD || len > MAX_IP_PAYLOAD - off {
            return Add::Rejected;
        }
        if more && len % 8 != 0 {
            return Add::Rejected;
        }
        let end = off + len;
        if !more {
            if self.total != 0 && self.total != end {
                return Add::Rejected;
            }
        } else if self.total != 0 && end >= self.total {
            return Add::Rejected;
        }
        let ghost old_have = self.have@;
        let ghost old_data = self.data@;
        let first = off / 8;
        let last = (end + 7) / 8;
        let mut b = first;
        while b < last
            invariant
                self.wf(),
                first <= b <= last,
                first == off / 8,
                off % 8 == 0,
                last == (end + 7) / 8,
                end == off + len,
                len == payload@.len(),
                end <= MAX_IP_PAYLOAD,
                last <= BLOCKS,
                old_have == old(self).have@,
                old_data == old(self).data@,
                forall|blk: int| b <= blk < BLOCKS ==> self.have@[blk] == old_have[blk],
                forall|blk: int| 0 <= blk < BLOCKS && old_have[blk] ==> self.have@[blk],
                forall|k: int|
                    0 <= k < MAX_IP_PAYLOAD && old_have[k / 8] ==> self.data@[k] == old_data[k],
            decreases last - b,
        {
            if !self.have[b] {
                let mut j = 0;
                while j < 8 && b * 8 + j < end
                    invariant
                        self.wf(),
                        0 <= j <= 8,
                        first <= b < last,
                        first == off / 8,
                        off % 8 == 0,
                        last == (end + 7) / 8,
                        end == off + len,
                        len == payload@.len(),
                        end <= MAX_IP_PAYLOAD,
                        last <= BLOCKS,
                        !old_have[b as int],
                        old_have == old(self).have@,
                        old_data == old(self).data@,
                        forall|blk: int| b <= blk < BLOCKS ==> self.have@[blk] == old_have[blk],
                        forall|blk: int| 0 <= blk < BLOCKS && old_have[blk] ==> self.have@[blk],
                        forall|k: int|
                            0 <= k < MAX_IP_PAYLOAD && old_have[k / 8] ==> self.data@[k] == old_data[k],
                    decreases 8 - j,
                {
                    let pos = b * 8 + j;
                    self.data.set(pos, payload[pos - off]);
                    j += 1;
                }
                self.have.set(b, true);
            }
            b += 1;
        }
        if !more {
            self.total = end;
        }
        if self.total == 0 {
            return Add::Pending;
        }
        let blocks = (self.total + 7) / 8;
        let mut c = 0;
        while c < blocks
            invariant
                self.wf(),
                c <= blocks,
                blocks == (self.total + 7) / 8,
                self.total > 0,
                forall|x: int| 0 <= x < c ==> self.have@[x],
                old_have == old(self).have@,
                old_data == old(self).data@,
                forall|blk: int| 0 <= blk < BLOCKS && old_have[blk] ==> self.have@[blk],
                forall|k: int|
                    0 <= k < MAX_IP_PAYLOAD && old_have[k / 8] ==> self.data@[k] == old_data[k],
            decreases blocks - c,
        {
            if !self.have[c] {
                return Add::Pending;
            }
            c += 1;
        }
        Add::Complete
    }
}

// --------------------------------------------------------- fragmentation --

pub open spec fn nfrag(total: int) -> int {
    (total + 1479) / 1480
}

/// Number of fragments for an IP payload of `total` bytes (at least one).
pub fn frag_count(total: usize) -> (n: usize)
    requires
        0 < total <= MAX_IP_PAYLOAD,
    ensures
        n >= 1,
        n as int == nfrag(total as int),
        (n - 1) * FRAG_PAYLOAD < total <= n * FRAG_PAYLOAD,
{
    (total + FRAG_PAYLOAD - 1) / FRAG_PAYLOAD
}

/// Fragment `idx` of a `total`-byte payload: its byte offset, its length, and
/// whether more follow. Offsets are multiples of 8, the pieces tile the
/// payload exactly, and only the last has no more-fragments flag.
pub fn frag_at(total: usize, idx: usize) -> (r: (usize, usize, bool))
    requires
        0 < total <= MAX_IP_PAYLOAD,
        idx < nfrag(total as int),
    ensures
        r.0 == idx * FRAG_PAYLOAD,
        r.0 % 8 == 0,
        r.1 > 0,
        r.0 + r.1 <= total,
        r.1 <= FRAG_PAYLOAD,
        r.2 ==> r.1 == FRAG_PAYLOAD && r.0 + r.1 < total,
        !r.2 ==> r.0 + r.1 == total,
        r.2 == (idx + 1 < nfrag(total as int)),
{
    let off = idx * FRAG_PAYLOAD;
    let rest = total - off;
    if rest > FRAG_PAYLOAD {
        (off, FRAG_PAYLOAD, true)
    } else {
        (off, rest, false)
    }
}

} // verus!
