//! Frames as the standards lay them out, for the tests of the modules that
//! read and write them (`udp.rs`, `ip.rs`).
//!
//! Written from the RFCs and not from the core's sources: Ethernet II
//! (RFC 894), ARP (RFC 826), IPv4 (RFC 791), ICMP (RFC 792), UDP (RFC 768),
//! the first bytes of a TCP header (RFC 9293, 3.1) and the Internet checksum
//! (RFC 1071). A packet is written field by field, and any field can be set
//! wrong on purpose (`None` in a field means "what a correct sender puts
//! there"); `read_ip` and the readers on top of it take a frame apart again
//! the plain way and say why a frame is not what they read.

use std::ops::Range;

/// The machine under test and a neighbour, as QEMU's user network has them.
pub const US: [u8; 4] = [10, 0, 2, 15];
pub const US_MAC: [u8; 6] = [0x52, 0x54, 0x00, 0x12, 0x34, 0x56];
pub const PEER: [u8; 4] = [10, 0, 2, 2];
pub const PEER_MAC: [u8; 6] = [0x52, 0x55, 0x0a, 0x00, 0x02, 0x02];

pub const ETHERTYPE_IPV4: u16 = 0x0800;
pub const ETHERTYPE_ARP: u16 = 0x0806;
pub const ICMP: u8 = 1;
pub const TCP: u8 = 6;
pub const UDP: u8 = 17;
/// "More fragments" and "do not fragment", in the flags and offset field.
pub const MF: u16 = 0x2000;
pub const DF: u16 = 0x4000;

pub fn be16(b: &[u8], at: usize) -> u16 {
    u16::from_be_bytes([b[at], b[at + 1]])
}

/// The Internet checksum of `b` (RFC 1071): the ones-complement of the
/// ones-complement sum of its 16-bit words, an odd last byte padded with a
/// zero. Over bytes that hold their own checksum the answer is 0.
pub fn checksum(b: &[u8]) -> u16 {
    let mut sum = 0u32;
    for word in b.chunks(2) {
        sum += u32::from(word[0]) << 8 | u32::from(*word.get(1).unwrap_or(&0));
        sum = (sum & 0xffff) + (sum >> 16); // the end-around carry
    }
    !(sum as u16)
}

// ------------------------------------------------------------------ IPv4 --

/// An IPv4 packet in an Ethernet frame.
#[derive(Clone, Debug)]
pub struct Packet {
    pub eth_dst: [u8; 6],
    pub eth_src: [u8; 6],
    pub ethertype: u16,
    pub version: u8,
    /// The header length in 32-bit words; `None` is what the options make it.
    pub ihl: Option<u8>,
    pub tos: u8,
    /// The total length; `None` is the header and the payload.
    pub total: Option<u16>,
    pub id: u16,
    pub flags_off: u16,
    pub ttl: u8,
    pub proto: u8,
    /// The header checksum; `None` is the right one.
    pub sum: Option<u16>,
    pub src: [u8; 4],
    pub dst: [u8; 4],
    /// Options: a multiple of four bytes, forty at most.
    pub options: Vec<u8>,
    pub payload: Vec<u8>,
    /// Bytes after the packet, as Ethernet pads a short frame.
    pub pad: Vec<u8>,
}

impl Packet {
    /// A packet from the neighbour to us, as a correct stack sends it.
    pub fn to_us(proto: u8, payload: Vec<u8>) -> Packet {
        Packet {
            eth_dst: US_MAC,
            eth_src: PEER_MAC,
            ethertype: ETHERTYPE_IPV4,
            version: 4,
            ihl: None,
            tos: 0,
            total: None,
            id: 0x1c46,
            flags_off: DF,
            ttl: 64,
            proto,
            sum: None,
            src: PEER,
            dst: US,
            options: Vec::new(),
            payload,
            pad: Vec::new(),
        }
    }

    /// The header length the frame will claim, in bytes.
    pub fn header_len(&self) -> usize {
        match self.ihl {
            Some(words) => usize::from(words & 15) * 4,
            None => 20 + self.options.len(),
        }
    }

    /// The frame, byte for byte.
    pub fn bytes(&self) -> Vec<u8> {
        assert!(self.options.len() % 4 == 0 && self.options.len() <= 40, "options are whole words, ten at most");
        let ihl = self.ihl.unwrap_or(5 + (self.options.len() / 4) as u8);
        let total = self.total.unwrap_or((20 + self.options.len() + self.payload.len()) as u16);
        let mut ip = vec![self.version << 4 | ihl & 15, self.tos];
        ip.extend(total.to_be_bytes());
        ip.extend(self.id.to_be_bytes());
        ip.extend(self.flags_off.to_be_bytes());
        ip.extend([self.ttl, self.proto, 0, 0]);
        ip.extend(self.src);
        ip.extend(self.dst);
        ip.extend(&self.options);
        ip.extend(&self.payload);
        // The right checksum is right for the header the receiver will take
        // this to have, which is as long as `ihl` says.
        let covered = self.header_len().clamp(20, ip.len());
        let sum = self.sum.unwrap_or_else(|| checksum(&ip[..covered]));
        ip[10..12].copy_from_slice(&sum.to_be_bytes());
        let mut f = Vec::new();
        f.extend(self.eth_dst);
        f.extend(self.eth_src);
        f.extend(self.ethertype.to_be_bytes());
        f.extend(ip);
        f.extend(&self.pad);
        f
    }
}

/// What a receiver at address `us` reads from a frame that is an IPv4
/// packet for it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ip {
    pub src_mac: [u8; 6],
    pub src: [u8; 4],
    pub proto: u8,
    pub id: u16,
    pub flags_off: u16,
    /// Where the header and the payload lie in the frame.
    pub header: Range<usize>,
    pub payload: Range<usize>,
}

impl Ip {
    /// Is this a piece of a larger datagram (more to come, or not the start)?
    pub fn is_fragment(&self) -> bool {
        self.flags_off & MF != 0 || self.flags_off & 0x1fff != 0
    }
}

/// Read a frame as an IPv4 packet for `us` (RFC 791, and RFC 1122 3.2.1 for
/// what a host must check), or say why it is not one.
pub fn read_ip(f: &[u8], us: [u8; 4]) -> Result<Ip, &'static str> {
    if f.len() < 14 {
        return Err("shorter than an Ethernet header");
    }
    if be16(f, 12) != ETHERTYPE_IPV4 {
        return Err("not IPv4 by its ethertype");
    }
    let ip = &f[14..];
    if ip.len() < 20 {
        return Err("shorter than an IPv4 header");
    }
    if ip[0] >> 4 != 4 {
        return Err("not version 4");
    }
    let header = usize::from(ip[0] & 15) * 4;
    if header < 20 {
        return Err("a header length below five words");
    }
    if header > ip.len() {
        return Err("a header that runs past the frame");
    }
    let total = usize::from(be16(ip, 2));
    if total < header {
        return Err("a total length shorter than its header");
    }
    if total > ip.len() {
        return Err("a total length longer than the frame");
    }
    if checksum(&ip[..header]) != 0 {
        return Err("a wrong header checksum");
    }
    if ip[16..20] != us {
        return Err("not addressed to us");
    }
    Ok(Ip {
        src_mac: f[6..12].try_into().unwrap(),
        src: ip[12..16].try_into().unwrap(),
        proto: ip[9],
        id: be16(ip, 4),
        flags_off: be16(ip, 6),
        header: 14..14 + header,
        payload: 14 + header..14 + total,
    })
}

/// A frame whose IPv4 header claims to be `words` words long (two to four:
/// fewer than any IPv4 header has), laid out so that a reader who believed
/// that would find nothing else wrong. The claimed words add up as a header
/// checksum must, and what follows them is a UDP header with no checksum
/// and then `data`. Returned with the address such a reader would take the
/// frame to be for: the bytes that lie where a destination address does.
pub fn short_header(words: usize, data: &[u8]) -> (Vec<u8>, [u8; 4]) {
    assert!((2..5).contains(&words));
    let at = 4 * words;
    let mut ip = vec![0u8; at + 8 + data.len()];
    ip[8] = 64;
    ip[9] = UDP;
    ip[12..16].copy_from_slice(&PEER);
    // From port 12305 (whose low byte is the protocol number, for the case
    // where it lies where the protocol does) to port 12345.
    ip[at..at + 4].copy_from_slice(&[0x30, UDP, 0x30, 0x39]);
    ip[at + 4..at + 6].copy_from_slice(&((8 + data.len()) as u16).to_be_bytes());
    ip[at + 8..].copy_from_slice(data);
    ip[0] = 0x40 | words as u8;
    let total = ip.len() as u16;
    ip[2..4].copy_from_slice(&total.to_be_bytes());
    // What makes the claimed words add up goes in the checksum field when
    // they reach that far, and in the identification when they do not.
    let slack = if words >= 3 { 10 } else { 4 };
    ip[slack..slack + 2].copy_from_slice(&[0, 0]);
    let sum = checksum(&ip[..at]);
    ip[slack..slack + 2].copy_from_slice(&sum.to_be_bytes());
    let for_whom = ip[16..20].try_into().unwrap();
    let mut f = Vec::new();
    f.extend(US_MAC);
    f.extend(PEER_MAC);
    f.extend(ETHERTYPE_IPV4.to_be_bytes());
    f.extend(ip);
    (f, for_whom)
}

// ------------------------------------------------------------------- UDP --

/// A UDP segment (RFC 768).
#[derive(Clone, Debug)]
pub struct Udp {
    pub src_port: u16,
    pub dst_port: u16,
    /// The length field; `None` is the header and the data.
    pub len: Option<u16>,
    /// The checksum field; `None` is the right one. 0 means none was sent.
    pub sum: Option<u16>,
    pub data: Vec<u8>,
}

/// The checksum of a UDP segment sent from `src` to `dst`: over a pseudo
/// header (the addresses, a zero, the protocol and the UDP length) and the
/// segment itself.
pub fn udp_checksum(src: [u8; 4], dst: [u8; 4], segment: &[u8]) -> u16 {
    let mut b = Vec::new();
    b.extend(src);
    b.extend(dst);
    b.extend([0, UDP]);
    b.extend((segment.len() as u16).to_be_bytes());
    b.extend(segment);
    checksum(&b)
}

impl Udp {
    pub fn new(src_port: u16, dst_port: u16, data: &[u8]) -> Udp {
        Udp { src_port, dst_port, len: None, sum: None, data: data.to_vec() }
    }

    /// The segment's bytes, sent from `src` to `dst`.
    pub fn segment(&self, src: [u8; 4], dst: [u8; 4]) -> Vec<u8> {
        let len = self.len.unwrap_or((8 + self.data.len()) as u16);
        let mut s = Vec::new();
        s.extend(self.src_port.to_be_bytes());
        s.extend(self.dst_port.to_be_bytes());
        s.extend(len.to_be_bytes());
        s.extend([0, 0]);
        s.extend(&self.data);
        // The right checksum covers what the length field says is there.
        let covered = usize::from(len).clamp(8, s.len());
        let sum = self.sum.unwrap_or_else(|| match udp_checksum(src, dst, &s[..covered]) {
            0 => 0xffff, // a sum that comes to 0 is sent as all ones
            c => c,
        });
        s[6..8].copy_from_slice(&sum.to_be_bytes());
        s
    }

    /// The segment in a packet from the neighbour to us.
    pub fn to_us(&self) -> Packet {
        Packet::to_us(UDP, self.segment(PEER, US))
    }
}

/// What a receiver reads from a frame that is a whole UDP datagram for it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UdpIn {
    pub ip: Ip,
    pub src_port: u16,
    pub dst_port: u16,
    /// Where the data lies in the frame.
    pub data: Range<usize>,
}

/// Read a frame as a UDP datagram for `us`, or say why it is not one.
pub fn read_udp(f: &[u8], us: [u8; 4]) -> Result<UdpIn, &'static str> {
    let ip = read_ip(f, us)?;
    if ip.is_fragment() {
        return Err("a fragment");
    }
    if ip.proto != UDP {
        return Err("not UDP");
    }
    let s = &f[ip.payload.clone()];
    if s.len() < 8 {
        return Err("no room for a UDP header");
    }
    let len = usize::from(be16(s, 4));
    if len < 8 {
        return Err("a UDP length shorter than its header");
    }
    if len > s.len() {
        return Err("a UDP length longer than the packet");
    }
    if be16(s, 6) != 0 && udp_checksum(ip.src, us, &s[..len]) != 0 {
        return Err("a wrong UDP checksum");
    }
    let at = ip.payload.start;
    Ok(UdpIn { src_port: be16(s, 0), dst_port: be16(s, 2), data: at + 8..at + len, ip })
}

// ------------------------------------------------------------------ ICMP --

/// An ICMP message (RFC 792): type, code, checksum, four bytes whose meaning
/// depends on the type, then data.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Icmp {
    pub ty: u8,
    pub code: u8,
    /// The checksum field; `None` is the right one.
    pub sum: Option<u16>,
    pub rest: [u8; 4],
    pub data: Vec<u8>,
}

pub const ECHO_REPLY: u8 = 0;
pub const UNREACHABLE: u8 = 3;
pub const PORT_UNREACHABLE: u8 = 3;
pub const ECHO_REQUEST: u8 = 8;

impl Icmp {
    /// An echo request ("ping") with this identifier, sequence number and data.
    pub fn echo_request(id: u16, seq: u16, data: &[u8]) -> Icmp {
        let rest = [id.to_be_bytes(), seq.to_be_bytes()].concat().try_into().unwrap();
        Icmp { ty: ECHO_REQUEST, code: 0, sum: None, rest, data: data.to_vec() }
    }

    pub fn bytes(&self) -> Vec<u8> {
        let mut m = vec![self.ty, self.code, 0, 0];
        m.extend(self.rest);
        m.extend(&self.data);
        let sum = self.sum.unwrap_or_else(|| checksum(&m));
        m[2..4].copy_from_slice(&sum.to_be_bytes());
        m
    }

    /// The message in a packet from the neighbour to us.
    pub fn to_us(&self) -> Packet {
        Packet::to_us(ICMP, self.bytes())
    }
}

/// Read the payload of an IP packet as an ICMP message, or say why it is
/// not one.
pub fn read_icmp(m: &[u8]) -> Result<Icmp, &'static str> {
    if m.len() < 8 {
        return Err("shorter than an ICMP header");
    }
    if checksum(m) != 0 {
        return Err("a wrong ICMP checksum");
    }
    Ok(Icmp { ty: m[0], code: m[1], sum: Some(be16(m, 2)), rest: m[4..8].try_into().unwrap(), data: m[8..].to_vec() })
}

// ------------------------------------------------------------------- TCP --

/// A TCP segment as far as routing looks at it (RFC 9293, 3.1): the ports,
/// and the data offset that says how long the header is.
#[derive(Clone, Debug)]
pub struct Tcp {
    pub src_port: u16,
    pub dst_port: u16,
    /// The header length in 32-bit words; five without options.
    pub data_offset: u8,
    /// What follows the first twenty bytes: options, then data.
    pub rest: Vec<u8>,
}

impl Tcp {
    pub fn new(src_port: u16, dst_port: u16) -> Tcp {
        Tcp { src_port, dst_port, data_offset: 5, rest: Vec::new() }
    }

    pub fn bytes(&self) -> Vec<u8> {
        let mut s = Vec::new();
        s.extend(self.src_port.to_be_bytes());
        s.extend(self.dst_port.to_be_bytes());
        s.extend([0, 0, 0, 1, 0, 0, 0, 0]); // sequence and acknowledgement numbers
        s.extend([self.data_offset << 4, 0x02]); // SYN
        s.extend([0xff, 0xff, 0, 0, 0, 0]); // window, checksum (not the core's to check), urgent pointer
        s.extend(&self.rest);
        s
    }

    /// The segment in a packet from the neighbour to us.
    pub fn to_us(&self) -> Packet {
        Packet::to_us(TCP, self.bytes())
    }
}

/// Read a frame as a whole TCP segment for `us`, as far as routing needs:
/// the packet and the two ports, or why it is not one.
pub fn read_tcp_ports(f: &[u8], us: [u8; 4]) -> Result<(Ip, u16, u16), &'static str> {
    let ip = read_ip(f, us)?;
    if ip.is_fragment() {
        return Err("a fragment");
    }
    if ip.proto != TCP {
        return Err("not TCP");
    }
    let s = &f[ip.payload.clone()];
    if s.len() < 20 {
        return Err("no room for a TCP header");
    }
    let header = usize::from(s[12] >> 4) * 4;
    if header < 20 {
        return Err("a data offset below five words");
    }
    if header > s.len() {
        return Err("a TCP header that runs past the packet");
    }
    Ok((ip, be16(s, 0), be16(s, 2)))
}

// ------------------------------------------------------------------- ARP --

/// An ARP packet in its Ethernet frame (RFC 826).
#[derive(Clone, Debug)]
pub struct Arp {
    pub eth_dst: [u8; 6],
    pub eth_src: [u8; 6],
    pub ethertype: u16,
    /// Hardware type (1 is Ethernet) and protocol type (0x0800 is IPv4).
    pub htype: u16,
    pub ptype: u16,
    /// The lengths of a hardware address (6) and of a protocol address (4).
    pub hlen: u8,
    pub plen: u8,
    /// 1 is a request, 2 a reply.
    pub op: u16,
    pub sender_mac: [u8; 6],
    pub sender_ip: [u8; 4],
    pub target_mac: [u8; 6],
    pub target_ip: [u8; 4],
    pub pad: Vec<u8>,
}

pub const ARP_REQUEST: u16 = 1;
pub const ARP_REPLY: u16 = 2;

impl Arp {
    /// "Who has `target_ip`? Tell `sender_ip`", broadcast by `sender_mac`.
    pub fn who_has(target_ip: [u8; 4], sender_mac: [u8; 6], sender_ip: [u8; 4]) -> Arp {
        Arp {
            eth_dst: [0xff; 6],
            eth_src: sender_mac,
            ethertype: ETHERTYPE_ARP,
            htype: 1,
            ptype: ETHERTYPE_IPV4,
            hlen: 6,
            plen: 4,
            op: ARP_REQUEST,
            sender_mac,
            sender_ip,
            target_mac: [0; 6],
            target_ip,
            pad: Vec::new(),
        }
    }

    pub fn bytes(&self) -> Vec<u8> {
        let mut f = Vec::new();
        f.extend(self.eth_dst);
        f.extend(self.eth_src);
        f.extend(self.ethertype.to_be_bytes());
        f.extend(self.htype.to_be_bytes());
        f.extend(self.ptype.to_be_bytes());
        f.extend([self.hlen, self.plen]);
        f.extend(self.op.to_be_bytes());
        f.extend(self.sender_mac);
        f.extend(self.sender_ip);
        f.extend(self.target_mac);
        f.extend(self.target_ip);
        f.extend(&self.pad);
        f
    }
}

/// Read a frame as an ARP packet for IPv4 over Ethernet, or say why it is
/// not one. (Whom it asks about is the caller's to judge.)
pub fn read_arp(f: &[u8]) -> Result<Arp, &'static str> {
    if f.len() < 14 + 28 {
        return Err("shorter than an ARP packet");
    }
    if be16(f, 12) != ETHERTYPE_ARP {
        return Err("not ARP by its ethertype");
    }
    let a = &f[14..];
    if be16(a, 0) != 1 || be16(a, 2) != ETHERTYPE_IPV4 || a[4] != 6 || a[5] != 4 {
        return Err("not for IPv4 over Ethernet");
    }
    Ok(Arp {
        eth_dst: f[0..6].try_into().unwrap(),
        eth_src: f[6..12].try_into().unwrap(),
        ethertype: ETHERTYPE_ARP,
        htype: 1,
        ptype: ETHERTYPE_IPV4,
        hlen: 6,
        plen: 4,
        op: be16(a, 6),
        sender_mac: a[8..14].try_into().unwrap(),
        sender_ip: a[14..18].try_into().unwrap(),
        target_mac: a[18..24].try_into().unwrap(),
        target_ip: a[24..28].try_into().unwrap(),
        pad: f[42..].to_vec(),
    })
}
