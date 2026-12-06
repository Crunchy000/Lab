//! `ip.rs`: the rest of what the core takes off the wire and answers
//! itself: IPv4 packets, ARP, echo requests ("ping"), port unreachable,
//! the routing of TCP segments to the server that runs them, and IP
//! fragments, sent and reassembled.
//!
//! Proven (ASSURANCE.md, "ICMP and IP fragments" and "ARP and TCP
//! routing"): for every frame, nothing is read outside it; a packet is
//! taken only for our address and with a header that adds up; an echo
//! request is answered only when it is whole, adds up and is for us, and
//! the answer carries its data; a port unreachable quotes the offending
//! header and 8 bytes and never more; a TCP segment is routed only from a
//! whole packet with room for its header; reassembly writes only inside its
//! buffer, never overwrites a block that has arrived, and is complete
//! exactly when every block up to the end is there; the pieces a datagram
//! is cut into tile it.
//!
//! Not proven: that the answers are packets another machine takes (the
//! answer to an all-zero ping once carried a checksum no receiver accepts,
//! as ASSURANCE.md records), that they go back to whoever asked, that an
//! ARP reply says what ARP says, that a good packet is taken at all, and
//! that a datagram the core cuts into fragments comes back whole when they
//! are put together again. The nightly fuzz targets `ip` and `reasm` hold
//! much of this against readers of their own.
//!
//! Added here: frames written from the RFCs (`wire.rs`) and read back the
//! plain way; one fault at a time; each limit met and passed by one; every
//! datagram length cut into pieces, sent through the core's own builders
//! and parsers and put back together in any order; reassembly against a
//! model of 8-byte blocks that keeps the first piece of each.
//!
//! Not pinned down: the identification, the flags and the exact time to
//! live of the packets the core sends; what the core makes of a source
//! address no machine should send from, or of the Ethernet addresses of a
//! frame (the device filters those); whether a datagram whose UDP checksum
//! is wrong gets a port unreachable (the glue asks only for datagrams
//! `udp::parse` took); what reassembly does with a piece that runs past an
//! end it does not know yet, and what it answers once a datagram is
//! complete (the glue takes the datagram away then).

use std::ops::Range;

use crate::ip::*;
use crate::support::{cases, Rng};
use crate::udp::{self, ETH_HDR};
use crate::wire::{
    self, be16, read_arp, read_icmp, read_ip, read_tcp_ports, Arp, Icmp, Packet, Tcp, Udp, ARP_REPLY, ARP_REQUEST, DF,
    ECHO_REPLY, ECHO_REQUEST, MF, PEER, PEER_MAC, PORT_UNREACHABLE, UNREACHABLE, US, US_MAC,
};

// ------------------------------------------------------------------ IPv4 --

/// What the core reads from a frame as a packet for us, as plain numbers:
/// source MAC and address, protocol, identification, flags and offset, and
/// where the header and the payload lie in the frame.
type Info = ([u8; 6], [u8; 4], u8, u16, u16, Range<usize>, Range<usize>);

fn info(f: &[u8]) -> Option<Info> {
    parse_ip(f, US).map(|i| {
        let payload = i.payload_off..i.payload_off + i.payload_len;
        (i.src_mac, i.src_ip, i.proto, i.id, i.flags_off, ETH_HDR..ETH_HDR + i.ihl, payload)
    })
}

/// What the reference reads from the same frame.
fn wanted_info(f: &[u8]) -> Option<Info> {
    read_ip(f, US).ok().map(|i| (i.src_mac, i.src, i.proto, i.id, i.flags_off, i.header, i.payload))
}

/// Packets for us, as a correct sender may send them, are read as their
/// headers say: a piece of a larger datagram (fragments are this
/// function's business), options, padding after the packet, a packet with
/// nothing in it.
#[test]
fn a_packet_for_us_is_read_as_its_header_says() {
    let mut p = Packet::to_us(wire::UDP, (0..800u32).map(|i| i as u8).collect());
    p.options = vec![0x94, 0x04, 0x00, 0x00]; // router alert (RFC 2113)
    (p.id, p.flags_off) = (0xbeef, MF | 185);
    let f = p.bytes();
    assert_eq!(info(&f), Some((PEER_MAC, PEER, 17, 0xbeef, MF | 185, 14..38, 38..838)));
    assert_eq!(wanted_info(&f), info(&f), "and the reference reads the same");

    // The last piece of a datagram, in a frame padded past the packet: the
    // payload ends where the total length says.
    let mut p = Packet::to_us(253, vec![7; 3]);
    (p.flags_off, p.pad) = (370, vec![0; 23]);
    assert_eq!(info(&p.bytes()), Some((PEER_MAC, PEER, 253, p.id, 370, 14..34, 34..37)));

    // Nothing after the header; and the longest header there is.
    assert_eq!(info(&Packet::to_us(253, vec![]).bytes()).map(|i| i.6), Some(34..34));
    let mut p = Packet::to_us(253, vec![1; 5]);
    p.options = vec![1; 40];
    assert_eq!(info(&p.bytes()).map(|i| (i.5, i.6)), Some((14..74, 74..79)));
}

/// Each thing that can be wrong with a packet, one at a time.
#[test]
fn a_packet_is_refused_for_each_thing_wrong_with_it() {
    let good = || Packet::to_us(253, vec![0xa5; 12]);
    let right = be16(&good().bytes(), 24);
    assert!(right != 0 && info(&good().bytes()).is_some());
    let faults: Vec<(&str, Box<dyn Fn(&mut Packet)>)> = vec![
        ("an ARP frame by its ethertype", Box::new(|p| p.ethertype = 0x0806)),
        ("IPv6 by its ethertype", Box::new(|p| p.ethertype = 0x86dd)),
        ("version 6 under the IPv4 ethertype", Box::new(|p| p.version = 6)),
        ("version 0", Box::new(|p| p.version = 0)),
        ("a header of four words, less than any IPv4 header", Box::new(|p| p.ihl = Some(4))),
        ("a header of no length", Box::new(|p| p.ihl = Some(0))),
        ("a header that runs past the end of the frame", Box::new(|p| p.ihl = Some(9))),
        ("the longest header, in a frame too short for it", Box::new(|p| p.ihl = Some(15))),
        ("a total length shorter than the header", Box::new(|p| p.total = Some(19))),
        ("a total length of zero", Box::new(|p| p.total = Some(0))),
        ("a total length a byte longer than the frame", Box::new(|p| p.total = Some(33))),
        ("a total length of 65535", Box::new(|p| p.total = Some(0xffff))),
        ("a header checksum that is off by one", Box::new(move |p| p.sum = Some(right ^ 1))),
        ("a header checksum left at zero", Box::new(|p| p.sum = Some(0))),
        ("a packet for the machine next to us", Box::new(|p| p.dst = [10, 0, 2, 16])),
        ("a broadcast", Box::new(|p| p.dst = [255; 4])),
    ];
    for (what, spoil) in &faults {
        let mut p = good();
        spoil(&mut p);
        let f = p.bytes();
        assert_eq!(wanted_info(&f), None, "{what}: the reference takes this, so it is no fault");
        assert_eq!(info(&f), None, "{what} was taken as a packet for us");
    }
    // Our address and no other: every address a bit away is refused.
    for bit in 0..32 {
        let mut p = good();
        p.dst[bit / 8] ^= 1 << (bit % 8);
        assert_eq!(info(&p.bytes()), None, "a packet for {:?}", p.dst);
    }
    // A header shorter than five words is refused for that alone, though
    // the words it claims add up and the frame is "for us" where an address
    // would be.
    for words in 2..5 {
        let (f, us) = wire::short_header(words, &[0x55; 32]);
        assert!(parse_ip(&f, us).is_none(), "a header of {words} words");
    }
    // Cut short anywhere.
    let f = good().bytes();
    for len in 0..f.len() {
        assert_eq!(info(&f[..len]), None, "the first {len} bytes");
    }
}

/// What the core builds is a packet any receiver takes, with the fields
/// asked for, a header that adds up and the payload after it.
#[test]
fn a_packet_the_core_builds_is_one_any_receiver_takes() {
    cases(200, |r: &mut Rng| {
        let len = match r.below(4) {
            0 => r.below(3),
            1 => MAX_IP_PAYLOAD as u64 - r.below(3),
            _ => r.below(MAX_IP_PAYLOAD as u64 + 1),
        } as usize;
        let payload = r.bytes(len);
        let (to_mac, from_mac): ([u8; 6], [u8; 6]) = (r.bytes(6).try_into().unwrap(), r.bytes(6).try_into().unwrap());
        let (from, to): ([u8; 4], [u8; 4]) = (r.bytes(4).try_into().unwrap(), r.bytes(4).try_into().unwrap());
        let (proto, id) = (r.u64() as u8, r.u64() as u16);
        let flags_off = r.pick(&[0, DF, MF, MF | 185, 370, 0x1fff]);
        let f = build_ip(to_mac, from_mac, from, to, proto, id, flags_off, &payload);
        assert_eq!(f.len(), 34 + len);
        assert_eq!((&f[0..6], &f[6..12]), (&to_mac[..], &from_mac[..]), "to and from on the link");
        let got = read_ip(&f, to).unwrap_or_else(|why| panic!("a receiver refuses the packet: {why}"));
        assert_eq!((got.src, got.proto, got.id, got.flags_off), (from, proto, id, flags_off));
        assert_eq!((got.header, got.payload.clone()), (14..34, 34..34 + len), "a plain header, then the payload to the end");
        assert_eq!(f[got.payload], payload[..]);
        assert!(f[22] >= 1, "a time to live that lets it be delivered");
    });
}

// ------------------------------------------------------------------ ICMP --

/// The ICMP message the core sent in answer to `request`, after checking
/// that it is one: back on the link to whoever asked, from us, one whole
/// IPv4 packet that adds up, holding one ICMP message that adds up.
fn answer_to(request: &[u8], answer: &[u8]) -> Icmp {
    let asked = read_ip(request, US).expect("the request is a packet for us");
    assert_eq!(answer[0..6], request[6..12], "on the link, back to whoever asked");
    assert_eq!(answer[6..12], US_MAC, "from us");
    let ip = read_ip(answer, asked.src).unwrap_or_else(|why| panic!("the answer is no packet for the asker: {why}"));
    assert_eq!((ip.src, ip.proto), (US, wire::ICMP), "ICMP, from our address");
    assert!(!ip.is_fragment(), "one whole packet");
    assert!(answer[22] >= 1, "a time to live that lets it be delivered");
    assert_eq!(ip.payload.end, answer.len(), "nothing after the packet");
    read_icmp(&answer[ip.payload]).unwrap_or_else(|why| panic!("the answer is no ICMP message: {why}"))
}

/// Should the core answer this frame as an echo request? RFC 792 and RFC
/// 1122 3.2.2.6, read plainly, and the core's one limit: the answer must
/// fit one frame.
fn echo_wanted(f: &[u8]) -> bool {
    let Ok(ip) = read_ip(f, US) else { return false };
    let m = &f[ip.payload.clone()];
    ip.proto == wire::ICMP
        && !ip.is_fragment()
        && m.len() <= FRAG_PAYLOAD
        && read_icmp(m).is_ok_and(|i| i.ty == ECHO_REQUEST && i.code == 0)
}

/// A ping is answered with its identifier, sequence number and data.
#[test]
fn an_echo_request_is_answered_with_its_identifier_sequence_and_data() {
    for data in [&b"abcdefghijklmnopqrstuvwabcdefghi"[..], b"", b"odd", &[0; 56]] {
        let ping = Icmp::echo_request(0x0001, 0x0042, data);
        let f = ping.to_us().bytes();
        let a = echo_reply(&f, US, US_MAC).unwrap_or_else(|| panic!("no answer to a ping with {} bytes of data", data.len()));
        let got = answer_to(&f, &a);
        assert_eq!((got.ty, got.code, got.rest, &got.data[..]), (ECHO_REPLY, 0, ping.rest, data));
    }
    // The ping that once got an answer no one would take: all zeros, so the
    // answer's checksum must be ffff, not 0000.
    let f = Icmp::echo_request(0, 0, &[]).to_us().bytes();
    let a = echo_reply(&f, US, US_MAC).expect("an answer to an all-zero ping");
    assert_eq!(be16(&a, 36), 0xffff);
    answer_to(&f, &a);
    // Options in the request: the message is read from after them.
    let mut p = Icmp::echo_request(9, 9, b"x").to_us();
    p.options = vec![1; 8];
    let f = p.bytes();
    assert_eq!(answer_to(&f, &echo_reply(&f, US, US_MAC).expect("an answer")).data, b"x");
}

/// The longest ping one frame holds is answered, in a frame as long; one
/// byte more and the answer would not fit, so there is none.
#[test]
fn the_longest_ping_one_frame_holds_is_answered_and_no_longer() {
    let f = Icmp::echo_request(1, 1, &vec![0x5a; FRAG_PAYLOAD - 8]).to_us().bytes();
    assert_eq!(f.len(), 1514, "a full Ethernet frame");
    let a = echo_reply(&f, US, US_MAC).expect("an answer");
    assert_eq!(a.len(), 1514);
    assert_eq!(answer_to(&f, &a).data, vec![0x5a; FRAG_PAYLOAD - 8]);
    let f = Icmp::echo_request(1, 1, &vec![0x5a; FRAG_PAYLOAD - 7]).to_us().bytes();
    assert!(echo_reply(&f, US, US_MAC).is_none());
}

/// Each thing that makes a frame no ping to answer, one at a time.
#[test]
fn only_a_whole_ping_for_us_that_adds_up_is_answered() {
    let ping = || Icmp::echo_request(7, 1, b"0123456789");
    let with = |change: &dyn Fn(&mut Icmp)| {
        let mut i = ping();
        change(&mut i);
        i.to_us().bytes()
    };
    let sent = |spoil: &dyn Fn(&mut Packet)| {
        let mut p = ping().to_us();
        spoil(&mut p);
        p.bytes()
    };
    assert_ne!(be16(&ping().bytes(), 2), 0x1234);
    let faults: Vec<(&str, Vec<u8>)> = vec![
        ("an echo reply (answering it would start a game of ping-pong)", with(&|i| i.ty = ECHO_REPLY)),
        ("a timestamp request", with(&|i| i.ty = 13)),
        ("a destination unreachable", with(&|i| i.ty = UNREACHABLE)),
        ("an echo request with a code other than 0", with(&|i| i.code = 1)),
        ("a wrong ICMP checksum", with(&|i| i.sum = Some(0x1234))),
        ("one byte more than one frame holds", with(&|i| i.data = vec![0; FRAG_PAYLOAD - 7])),
        ("the first piece of a larger ping", sent(&|p| p.flags_off = MF)),
        ("a later piece", sent(&|p| p.flags_off = 185)),
        ("the last piece", sent(&|p| p.flags_off = 370)),
        ("fewer bytes than an ICMP header", sent(&|p| p.payload.truncate(7))),
        ("a ping's bytes as UDP", sent(&|p| p.proto = wire::UDP)),
        ("a ping for the machine next to us", sent(&|p| p.dst = [10, 0, 2, 16])),
        ("a wrong header checksum", sent(&|p| p.sum = Some(0x1234))),
    ];
    assert!(echo_reply(&ping().to_us().bytes(), US, US_MAC).is_some());
    for (what, f) in faults {
        assert!(!echo_wanted(&f), "{what}: the reference would answer this");
        assert!(echo_reply(&f, US, US_MAC).is_none(), "{what} was answered");
    }
}

/// Should the core answer this frame with a port unreachable, if it asked?
/// A UDP datagram for us, or its first piece, which holds the ports.
fn unreachable_wanted(f: &[u8]) -> bool {
    let Ok(ip) = read_ip(f, US) else { return false };
    ip.proto == wire::UDP && ip.payload.len() >= 8 && ip.flags_off & 0x1fff == 0
}

/// A datagram for a port nobody has is answered with its header and the
/// first eight bytes after it (RFC 792), and nothing more.
#[test]
fn a_datagram_for_a_closed_port_is_answered_with_its_header_and_eight_bytes() {
    for words in [0, 1, 10] {
        let mut p = Udp::new(50000, 9, b"is anyone there?").to_us();
        p.options = vec![1; 4 * words];
        let f = p.bytes();
        let a = port_unreachable(&f, US, US_MAC).expect("an answer");
        let got = answer_to(&f, &a);
        assert_eq!((got.ty, got.code, got.rest), (UNREACHABLE, PORT_UNREACHABLE, [0; 4]));
        assert_eq!(got.data, f[14..14 + 20 + 4 * words + 8], "the offending header and eight bytes, and nothing more");
    }
    // A datagram with no data: the eight bytes are its UDP header.
    let f = Udp::new(1, 2, b"").to_us().bytes();
    assert_eq!(answer_to(&f, &port_unreachable(&f, US, US_MAC).expect("an answer")).data, f[14..42]);
    // The first piece of a larger datagram holds the ports.
    let mut p = Udp::new(1, 2, &[3; 100]).to_us();
    p.flags_off = MF;
    let f = p.bytes();
    assert_eq!(answer_to(&f, &port_unreachable(&f, US, US_MAC).expect("an answer")).data, f[14..42]);
}

/// Nothing else gets a port unreachable: not an ICMP message (an error is
/// never answered with an error), not TCP, not a later piece of a datagram,
/// not a packet too short to hold a UDP header.
#[test]
fn port_unreachable_answers_only_what_holds_a_udp_header_for_us() {
    let datagram = || Udp::new(50000, 9, b"hello").to_us();
    let sent = |spoil: &dyn Fn(&mut Packet)| {
        let mut p = datagram();
        spoil(&mut p);
        p.bytes()
    };
    let error = Icmp { ty: UNREACHABLE, code: PORT_UNREACHABLE, sum: None, rest: [0; 4], data: vec![0x45; 28] };
    let faults: Vec<(&str, Vec<u8>)> = vec![
        ("an ICMP error", error.to_us().bytes()),
        ("a TCP segment", Tcp::new(50000, 9).to_us().bytes()),
        ("a later piece of a datagram", sent(&|p| p.flags_off = MF | 185)),
        ("the last piece of a datagram", sent(&|p| p.flags_off = 185)),
        ("seven bytes of UDP", sent(&|p| p.total = Some(27))),
        ("a datagram for the machine next to us", sent(&|p| p.dst = [10, 0, 2, 16])),
        ("a wrong header checksum", sent(&|p| p.sum = Some(0x1234))),
    ];
    assert!(port_unreachable(&datagram().bytes(), US, US_MAC).is_some());
    for (what, f) in faults {
        assert!(!unreachable_wanted(&f), "{what}: the reference would answer this");
        assert!(port_unreachable(&f, US, US_MAC).is_none(), "{what} was answered");
    }
}

// ------------------------------------------------------------------- TCP --

fn route(f: &[u8]) -> Option<([u8; 4], u16, u16)> {
    parse_tcp_route(f, US).map(|t| (t.src_ip, t.src_port, t.dst_port))
}

fn route_wanted(f: &[u8]) -> Option<([u8; 4], u16, u16)> {
    read_tcp_ports(f, US).ok().map(|(ip, from, to)| (ip.src, from, to))
}

/// A segment goes to whoever holds its destination port, read from where
/// TCP puts it, after any IP options; TCP's own options do not move it.
#[test]
fn a_tcp_segment_is_routed_by_the_ports_in_its_header() {
    assert_eq!(route(&Tcp::new(50000, 443).to_us().bytes()), Some((PEER, 50000, 443)));
    for words in [1, 10] {
        let mut p = Tcp::new(50000, 443).to_us();
        p.options = vec![1; 4 * words];
        assert_eq!(route(&p.bytes()), Some((PEER, 50000, 443)), "{words} words of IP options");
    }
    for offset in 5..=15 {
        let mut t = Tcp::new(50000, 443);
        t.data_offset = offset;
        t.rest = vec![1; (usize::from(offset) - 5) * 4 + 3];
        assert_eq!(route(&t.to_us().bytes()), Some((PEER, 50000, 443)), "a TCP header of {offset} words");
        t.rest.truncate((usize::from(offset) - 5) * 4);
        assert_eq!(route(&t.to_us().bytes()), Some((PEER, 50000, 443)), "a TCP header of {offset} words that fills the packet");
    }
}

/// A segment is routed only when it is whole and has room for its header.
#[test]
fn a_tcp_segment_is_routed_only_whole_and_with_room_for_its_header() {
    let sent = |t: &Tcp, spoil: &dyn Fn(&mut Packet)| {
        let mut p = t.to_us();
        spoil(&mut p);
        p.bytes()
    };
    let syn = Tcp::new(50000, 443);
    let header = syn.bytes();
    let offset = |o: u8| Tcp { data_offset: o, ..Tcp::new(50000, 443) };
    let mut faults: Vec<(String, Vec<u8>)> = vec![
        ("the first piece of a segment cut into fragments".into(), sent(&syn, &|p| p.flags_off = MF)),
        ("a later piece".into(), sent(&syn, &|p| p.flags_off = MF | 185)),
        ("the last piece".into(), sent(&syn, &|p| p.flags_off = 185)),
        ("a UDP datagram whose bytes would pass for a TCP header".into(), Packet::to_us(wire::UDP, vec![0x50; 28]).bytes()),
        ("an ICMP message likewise".into(), Packet::to_us(wire::ICMP, vec![0x50; 28]).bytes()),
        ("nineteen bytes of TCP, then a byte after the packet".into(), sent(&syn, &|p| p.total = Some(39))),
        ("twelve bytes of TCP at the very end of the frame".into(), sent(&syn, &|p| p.payload = header[..12].to_vec())),
        ("no TCP at all, at the very end of the frame".into(), sent(&syn, &|p| p.payload.clear())),
        ("a header longer than the packet".into(), offset(6).to_us().bytes()),
        ("the longest header, in a packet too short for it".into(), Tcp { rest: vec![1; 36], ..offset(15) }.to_us().bytes()),
        ("a segment for the machine next to us".into(), sent(&syn, &|p| p.dst = [10, 0, 2, 16])),
        ("a wrong header checksum".into(), sent(&syn, &|p| p.sum = Some(0x1234))),
    ];
    for o in 0..5 {
        faults.push((format!("a data offset of {o} words, less than any TCP header"), Tcp { rest: vec![0; 40], ..offset(o) }.to_us().bytes()));
    }
    assert!(route(&syn.to_us().bytes()).is_some());
    for (what, f) in faults {
        assert_eq!(route_wanted(&f), None, "{what}: the reference routes this");
        assert_eq!(route(&f), None, "{what} was routed");
    }
}

// ------------------------------------------------------------------- ARP --

fn arp_taken(f: &[u8]) -> Option<(u16, [u8; 6], [u8; 4])> {
    parse_arp(f, US).map(|a| (a.op, a.sender_mac, a.sender_ip))
}

/// What the core should take from a frame as ARP: a request or a reply
/// about our address, for IPv4 over Ethernet (RFC 826).
fn arp_wanted(f: &[u8]) -> Option<(u16, [u8; 6], [u8; 4])> {
    read_arp(f)
        .ok()
        .filter(|a| (a.op == ARP_REQUEST || a.op == ARP_REPLY) && a.target_ip == US)
        .map(|a| (a.op, a.sender_mac, a.sender_ip))
}

/// "Who has 10.0.2.15?" is answered "10.0.2.15 is at our MAC", to whoever
/// asked. A reply about our address is taken too: the glue passes it on.
#[test]
fn an_arp_request_for_us_is_answered_with_our_address() {
    let f = Arp::who_has(US, PEER_MAC, PEER).bytes();
    #[rustfmt::skip]
    let on_the_wire = [
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff,  0x52, 0x55, 0x0a, 0x00, 0x02, 0x02,  0x08, 0x06,
        0x00, 0x01,  0x08, 0x00,  6, 4,  0x00, 0x01,
        0x52, 0x55, 0x0a, 0x00, 0x02, 0x02,  10, 0, 2, 2,
        0, 0, 0, 0, 0, 0,  10, 0, 2, 15,
    ];
    assert_eq!(f, on_the_wire, "the request the tests send is the one written out here");
    let a = parse_arp(&f, US).expect("a request for our address");
    assert_eq!((a.op, a.sender_mac, a.sender_ip), (ARP_REQUEST, PEER_MAC, PEER));
    let answer = arp_reply(a, US_MAC, US);
    assert_eq!(answer.len(), 42);
    let got = read_arp(&answer).expect("the answer is ARP for IPv4 over Ethernet");
    assert_eq!((got.eth_dst, got.eth_src), (PEER_MAC, US_MAC), "on the link, to whoever asked");
    assert_eq!(got.op, ARP_REPLY);
    assert_eq!((got.sender_mac, got.sender_ip), (US_MAC, US), "our address is at our MAC");
    assert_eq!((got.target_mac, got.target_ip), (PEER_MAC, PEER), "said to whoever asked");

    // Padded to the shortest Ethernet frame, as it arrives on the wire.
    let mut ask = Arp::who_has(US, PEER_MAC, PEER);
    ask.pad = vec![0; 18];
    assert_eq!(arp_taken(&ask.bytes()), Some((ARP_REQUEST, PEER_MAC, PEER)));
    // A reply about us.
    let mut told = Arp::who_has(US, PEER_MAC, PEER);
    (told.op, told.target_mac, told.eth_dst) = (ARP_REPLY, US_MAC, US_MAC);
    assert_eq!(arp_taken(&told.bytes()), Some((ARP_REPLY, PEER_MAC, PEER)));
}

/// ARP is taken only for IPv4 over Ethernet, as a request or a reply, and
/// only about our address.
#[test]
fn arp_is_taken_only_for_ipv4_over_ethernet_and_our_address() {
    let ask = || Arp::who_has(US, PEER_MAC, PEER);
    let with = |change: &dyn Fn(&mut Arp)| {
        let mut a = ask();
        change(&mut a);
        a.bytes()
    };
    let mut faults: Vec<(String, Vec<u8>)> = vec![
        ("IPv4's ethertype".into(), with(&|a| a.ethertype = 0x0800)),
        ("RARP's ethertype".into(), with(&|a| a.ethertype = 0x8035)),
        ("IEEE 802 hardware".into(), with(&|a| a.htype = 6)),
        ("IPv6 addresses".into(), with(&|a| a.ptype = 0x86dd)),
        ("hardware addresses of 8 bytes".into(), with(&|a| a.hlen = 8)),
        ("protocol addresses of 16 bytes".into(), with(&|a| a.plen = 16)),
        ("operation 0".into(), with(&|a| a.op = 0)),
        ("a RARP request".into(), with(&|a| a.op = 3)),
        ("a RARP reply".into(), with(&|a| a.op = 4)),
        ("an InARP request".into(), with(&|a| a.op = 8)),
        ("a frame a byte too short to hold an ARP packet".into(), ask().bytes()[..41].to_vec()),
    ];
    for bit in 0..32 {
        let mut a = ask();
        a.target_ip[bit / 8] ^= 1 << (bit % 8);
        faults.push((format!("a question about {:?}", a.target_ip), a.bytes()));
    }
    assert!(arp_taken(&ask().bytes()).is_some());
    for (what, f) in faults {
        assert_eq!(arp_wanted(&f), None, "{what}: the reference takes this");
        assert_eq!(arp_taken(&f), None, "{what} was taken");
    }
}

// ------------------------------------------------------- any frame at all --

/// Every reader and every answer agrees with the plain reading of the same
/// frame, for frames of every kind with faults of every kind planted in
/// them and then a bit changed at random.
#[test]
fn any_frame_is_read_routed_and_answered_as_plain_readers_would() {
    let mut taken = [0u32; 5];
    cases(400, |r: &mut Rng| {
        for _ in 0..40 {
            let f = some_frame(r);
            let want = wanted_info(&f);
            assert_eq!(info(&f), want, "parse_ip on {f:02x?}");
            taken[0] += want.is_some() as u32;

            let want = route_wanted(&f);
            assert_eq!(route(&f), want, "parse_tcp_route on {f:02x?}");
            taken[1] += want.is_some() as u32;

            let want = arp_wanted(&f);
            assert_eq!(arp_taken(&f), want, "parse_arp on {f:02x?}");
            taken[2] += want.is_some() as u32;

            let want = echo_wanted(&f);
            match echo_reply(&f, US, US_MAC) {
                Some(a) => {
                    assert!(want, "echo_reply answered {f:02x?}");
                    let ping = read_icmp(&f[read_ip(&f, US).unwrap().payload]).unwrap();
                    let got = answer_to(&f, &a);
                    assert_eq!((got.ty, got.code, got.rest, got.data), (ECHO_REPLY, 0, ping.rest, ping.data));
                    taken[3] += 1;
                }
                None => assert!(!want, "echo_reply did not answer {f:02x?}"),
            }

            let want = unreachable_wanted(&f);
            match port_unreachable(&f, US, US_MAC) {
                Some(a) => {
                    assert!(want, "port_unreachable answered {f:02x?}");
                    let ip = read_ip(&f, US).unwrap();
                    let got = answer_to(&f, &a);
                    assert_eq!((got.ty, got.code, got.rest), (UNREACHABLE, PORT_UNREACHABLE, [0; 4]));
                    assert_eq!(got.data, f[ip.header.start..ip.payload.start + 8]);
                    taken[4] += 1;
                }
                None => assert!(!want, "port_unreachable did not answer {f:02x?}"),
            }
        }
    });
    assert!(taken.iter().all(|&n| n > 150), "packets, segments routed, ARP, pings answered, unreachables: {taken:?}");
}

/// A frame of some kind, nearly right or plainly wrong.
fn some_frame(r: &mut Rng) -> Vec<u8> {
    if r.chance(1, 6) {
        return some_arp(r);
    }
    let (proto, payload) = match r.below(5) {
        0 => {
            let (from, to, len) = (r.u64() as u16, r.u64() as u16, r.below(40) as usize);
            (wire::UDP, Udp::new(from, to, &r.bytes(len)).segment(PEER, US))
        }
        1 => {
            let mut t = Tcp::new(r.u64() as u16, r.u64() as u16);
            t.data_offset = if r.chance(1, 2) { 5 } else { r.below(16) as u8 };
            let rest = r.below(64) as usize;
            t.rest = r.bytes(rest);
            (wire::TCP, t.bytes())
        }
        2 => {
            let len = r.pick(&[0, 1, 32, 56, FRAG_PAYLOAD - 9, FRAG_PAYLOAD - 8, FRAG_PAYLOAD - 7]);
            let (id, seq) = (r.u64() as u16, r.u64() as u16);
            let mut i = Icmp::echo_request(id, seq, &r.bytes(len));
            if r.chance(1, 4) {
                i.ty = r.pick(&[ECHO_REPLY, UNREACHABLE, 13, 9]);
            }
            if r.chance(1, 8) {
                i.code = 1;
            }
            if r.chance(1, 8) {
                i.sum = Some(r.u64() as u16);
            }
            (wire::ICMP, i.bytes())
        }
        _ => {
            let (proto, len) = (r.pick(&[wire::UDP, wire::TCP, wire::ICMP, 253]), r.below(40) as usize);
            (proto, r.bytes(len))
        }
    };
    let mut p = Packet::to_us(proto, payload);
    let (words, pad) = (r.pick(&[0, 0, 0, 1, 2, 10]), r.pick(&[0, 0, 1, 18]));
    (p.options, p.pad) = (r.bytes(4 * words), r.bytes(pad));
    (p.tos, p.id, p.ttl) = (r.u64() as u8, r.u64() as u16, r.u64() as u8);
    p.flags_off = r.pick(&[0, 0, DF, DF, MF, 185, MF | 185, 0x1fff]);
    let header = 20 + p.options.len() as u64;
    let whole = header + p.payload.len() as u64;
    for _ in 0..r.pick(&[0, 0, 0, 1, 1, 2]) {
        match r.below(7) {
            0 => p.ethertype = r.pick(&[0x0806, 0x86dd, 0]),
            1 => p.version = r.below(16) as u8,
            2 => p.ihl = Some(r.below(16) as u8),
            3 => p.total = Some(r.near(&[0, 20, header, whole]) as u16),
            4 => p.proto = r.pick(&[wire::UDP, wire::TCP, wire::ICMP, 0, 255]),
            5 => p.dst = r.pick(&[[10, 0, 2, 14], [10, 0, 2, 16], [255; 4], PEER]),
            _ => p.sum = Some(r.u64() as u16),
        }
    }
    let mut f = p.bytes();
    if r.chance(1, 8) {
        // Anywhere but the Ethernet header, which is the device's to judge.
        let at = 14 + r.below(f.len() as u64 - 14) as usize;
        f[at] ^= 1 << r.below(8);
    }
    if r.chance(1, 10) {
        let len = r.below(f.len() as u64 + 1) as usize;
        f.truncate(len);
    }
    f
}

fn some_arp(r: &mut Rng) -> Vec<u8> {
    let mut a = Arp::who_has(US, PEER_MAC, PEER);
    if r.chance(1, 3) {
        (a.op, a.target_mac) = (ARP_REPLY, US_MAC);
    }
    let pad = r.pick(&[0, 0, 18]);
    a.pad = r.bytes(pad);
    for _ in 0..r.pick(&[0, 0, 1, 2]) {
        match r.below(7) {
            0 => a.ethertype = r.pick(&[0x0800, 0x8035]),
            1 => a.htype = r.pick(&[0, 6]),
            2 => a.ptype = r.pick(&[0x86dd, 0]),
            3 => a.hlen = r.pick(&[0, 8]),
            4 => a.plen = r.pick(&[0, 16]),
            5 => a.op = r.below(10) as u16,
            _ => a.target_ip = r.pick(&[[10, 0, 2, 16], [11, 0, 2, 15], [10, 0, 2, 14], PEER]),
        }
    }
    let mut f = a.bytes();
    if r.chance(1, 8) {
        let at = 14 + r.below(f.len() as u64 - 14) as usize;
        f[at] ^= 1 << r.below(8);
    }
    if r.chance(1, 10) {
        let len = r.below(f.len() as u64 + 1) as usize;
        f.truncate(len);
    }
    f
}

// ------------------------------------------------- cutting and reassembly --

fn name(a: Add) -> &'static str {
    match a {
        Add::Pending => "Pending",
        Add::Complete => "Complete",
        Add::Rejected => "Rejected",
    }
}

/// A datagram of any length the core sends is cut into pieces that follow
/// each other with no gap and no overlap, start at multiples of 8 (offsets
/// count 8-byte blocks), fit one frame, and say "more to come" exactly
/// when one does, which is when they are whole blocks (RFC 791).
#[test]
fn a_datagram_is_cut_into_pieces_that_tile_it() {
    for total in 1..=MAX_IP_PAYLOAD {
        let n = frag_count(total);
        assert!(n >= 1 && (n - 1) * FRAG_PAYLOAD < total && total <= n * FRAG_PAYLOAD, "{n} pieces for {total} bytes: not the fewest that hold it");
        let mut next = 0;
        for idx in 0..n {
            let (off, len, more) = frag_at(total, idx);
            assert_eq!(off, next, "piece {idx} of {total} bytes starts where the one before it ended");
            assert!(off % 8 == 0 && len > 0 && len <= FRAG_PAYLOAD, "piece {idx} of {total} bytes: {off} + {len}");
            assert_eq!(more, idx + 1 < n, "piece {idx} of {n} ({total} bytes): more to come?");
            assert!(!more || len % 8 == 0, "piece {idx} of {total} bytes has more to come and is not whole blocks");
            next = off + len;
        }
        assert_eq!(next, total, "{total} bytes");
    }
    assert_eq!((frag_count(FRAG_PAYLOAD), frag_count(FRAG_PAYLOAD + 1), frag_count(MAX_IP_PAYLOAD)), (1, 2, 6));
    assert_eq!(frag_at(FRAG_PAYLOAD, 0), (0, FRAG_PAYLOAD, false), "a datagram that fills one piece has no more to come");
}

/// A UDP datagram the core sends in pieces, each built by the core, comes
/// back whole when the core reads the pieces off the wire and puts them
/// together, in whatever order they arrive and however often: the same
/// path the glue takes (`udp_send` and `reassemble`), less the device.
#[test]
fn a_datagram_sent_in_pieces_comes_back_whole_in_any_order() {
    cases(300, |r: &mut Rng| {
        let len = r.near(&[0, 1, 1472, 1473, 2952, 2953, 8183, 8184]).min(udp::MAX_UDP_PAYLOAD as u64) as usize;
        let data = r.bytes(len);
        let (from, to, id) = (r.u64() as u16, r.u64() as u16, r.u64() as u16);
        let body = udp::build(US_MAC, PEER_MAC, PEER, US, from, to, &data)[34..].to_vec();
        let n = frag_count(body.len());
        let pieces: Vec<Vec<u8>> = (0..n)
            .map(|idx| {
                let (off, len, more) = frag_at(body.len(), idx);
                let flags_off = (off / 8) as u16 | if more { MF } else { 0 };
                build_ip(US_MAC, PEER_MAC, PEER, US, wire::UDP, id, flags_off, &body[off..off + len])
            })
            .collect();
        for (idx, f) in pieces.iter().enumerate() {
            assert!(f.len() <= 1514, "piece {idx} does not fit one frame");
            let got = read_ip(f, US).expect("each piece is a packet a receiver takes");
            assert_eq!((got.id, got.is_fragment()), (id, n > 1), "piece {idx} of {n}");
        }
        // Every piece once, in any order, some of them twice.
        let mut order: Vec<usize> = (0..n).collect();
        for i in (1..n).rev() {
            order.swap(i, r.below(i as u64 + 1) as usize);
        }
        for _ in 0..r.below(3) {
            let (at, again) = (r.below(order.len() as u64) as usize, order[r.below(order.len() as u64) as usize]);
            order.insert(at, again);
        }
        let mut re = Reasm::new();
        let mut seen = vec![false; n];
        let mut whole = false;
        for &idx in &order {
            let i = parse_ip(&pieces[idx], US).expect("the core takes each piece");
            let (off, more) = (usize::from(i.flags_off & 0x1fff) * 8, i.flags_off & MF != 0);
            let a = re.add(off, more, &pieces[idx][i.payload_off..i.payload_off + i.payload_len]);
            seen[idx] = true;
            let all = seen.iter().all(|&s| s);
            assert_eq!(name(a), if all { "Complete" } else { "Pending" }, "after pieces {order:?} up to {idx}");
            if all {
                whole = true;
                break;
            }
        }
        assert!(whole);
        assert_eq!(re.total, body.len());
        assert_eq!(re.data[..re.total], body[..]);
        // Rebuilt as the glue rebuilds it, it is the datagram that was sent.
        let full = build_ip(US_MAC, PEER_MAC, PEER, US, wire::UDP, id, 0, &re.data[..re.total]);
        let d = udp::parse(&full, US).expect("the datagram put back together is one the core takes");
        assert_eq!((d.src_port, d.dst_port, &full[d.off..d.off + d.len]), (from, to, &data[..]));
    });
}

/// Pieces that cannot belong to any datagram are refused, and change
/// nothing: no bytes, an offset that is not a whole number of blocks, a
/// piece past the end of the largest datagram, a piece with more to come
/// that is not whole blocks.
#[test]
fn a_piece_no_datagram_can_have_is_refused_and_changes_nothing() {
    let impossible: [(usize, bool, usize, &str); 9] = [
        (0, true, 0, "no bytes"),
        (8, false, 0, "no bytes, said to be the last"),
        (4, true, 8, "an offset that is not a multiple of 8"),
        (MAX_IP_PAYLOAD - 4, false, 4, "an offset that is not a multiple of 8, at the end"),
        (MAX_IP_PAYLOAD, false, 1, "a byte past the largest datagram"),
        (MAX_IP_PAYLOAD - 8, false, 16, "a piece that runs past the largest datagram"),
        (usize::MAX & !7, false, 16, "an offset at the top of memory"),
        (0, true, 12, "more to come, and not whole blocks"),
        (16, true, 1, "more to come, and less than a block"),
    ];
    for (off, more, len, what) in impossible {
        let mut re = Reasm::new();
        assert_eq!(name(re.add(0, true, &[1; 8])), "Pending");
        let before = (re.data.clone(), re.have.clone(), re.total);
        assert_eq!(name(re.add(off, more, &vec![9; len])), "Rejected", "{what}");
        assert!((re.data.clone(), re.have.clone(), re.total) == before, "{what} changed the datagram");
    }
    // The limits themselves: the last block there is, and the largest
    // datagram in one piece.
    let mut re = Reasm::new();
    assert_eq!(name(re.add(MAX_IP_PAYLOAD - 8, true, &[1; 8])), "Pending", "the last block there is, more to come");
    let mut re = Reasm::new();
    assert_eq!(name(re.add(0, false, &vec![2; MAX_IP_PAYLOAD])), "Complete");
    assert_eq!(re.total, MAX_IP_PAYLOAD);
}

/// Once the last piece has said where the datagram ends, nothing moves the
/// end: another last piece must agree, and a piece with more to come must
/// end before it.
#[test]
fn once_the_end_is_known_no_piece_moves_it() {
    let mut re = Reasm::new();
    assert_eq!(name(re.add(0, true, b"AAAAAAAA")), "Pending");
    assert_eq!(name(re.add(16, false, b"CCCC")), "Pending", "the end is 20; bytes 8 to 16 are missing");
    for (off, more, bytes, what) in [
        (16, false, &b"CCCCCCCC"[..], "a last piece that ends at 24"),
        (8, false, b"BBBB", "a last piece that ends at 12"),
        (8, true, b"BBBBBBBBBBBBBBBB", "a piece with more to come that ends past the end"),
        (16, true, b"CCCCCCCC", "a piece with more to come that ends past the end, over the last piece"),
    ] {
        let before = (re.data.clone(), re.have.clone(), re.total);
        assert_eq!(name(re.add(off, more, bytes)), "Rejected", "{what}");
        assert!((re.data.clone(), re.have.clone(), re.total) == before, "{what} changed the datagram");
    }
    assert_eq!(name(re.add(16, false, b"DDDD")), "Pending", "the last piece again, with the same end");
    assert_eq!(name(re.add(8, true, b"BBBBBBBB")), "Complete");
    assert_eq!((re.total, &re.data[..20]), (20, &b"AAAAAAAABBBBBBBBCCCC"[..]), "the first last piece is the one kept");
}

/// The first piece to bring a block keeps it: a later piece that covers it
/// too, with other bytes, changes nothing there. That is what keeps an
/// attacker who sends overlapping pieces from rewriting what was accepted.
#[test]
fn the_first_piece_to_bring_a_block_keeps_it() {
    let mut re = Reasm::new();
    assert_eq!(name(re.add(0, true, b"AAAAAAAA")), "Pending");
    assert_eq!(name(re.add(0, true, b"XXXXXXXXYYYYYYYY")), "Pending", "block 0 is kept, block 1 is new");
    assert_eq!(name(re.add(8, true, b"BBBBBBBB")), "Pending", "block 1 is kept");
    assert_eq!(name(re.add(16, false, b"CCCC")), "Complete");
    assert_eq!(&re.data[..re.total], b"AAAAAAAAYYYYYYYYCCCC");
}

/// What a receiver should make of the pieces of one datagram: 8-byte
/// blocks, each kept from the first piece that brought it, and the end,
/// once a last piece has said where it is.
struct Blocks {
    kept: Vec<Option<Vec<u8>>>,
    end: Option<usize>,
}

impl Blocks {
    fn bring(&mut self, off: usize, more: bool, bytes: &[u8]) -> &'static str {
        let end = off + bytes.len();
        for b in off / 8..end.div_ceil(8) {
            if self.kept[b].is_none() {
                self.kept[b] = Some(bytes[b * 8 - off..end.min(b * 8 + 8) - off].to_vec());
            }
        }
        if !more {
            self.end = Some(end);
        }
        match self.end {
            Some(e) if (0..e.div_ceil(8)).all(|b| self.kept[b].is_some()) => "Complete",
            _ => "Pending",
        }
    }

    fn datagram(&self) -> Vec<u8> {
        let mut d: Vec<u8> = self.kept.iter().map_while(|b| b.clone()).flatten().collect();
        d.truncate(self.end.unwrap());
        d
    }
}

/// Reassembly against the model, with pieces as real senders cut them
/// (whole blocks, the last piece to the end, overlaps, repeats, any
/// order), pieces with other bytes over the same places, pieces no
/// datagram can have, and pieces that disagree about a known end.
#[test]
fn reassembly_keeps_the_first_piece_of_each_block_and_is_complete_when_all_are_there() {
    let (mut complete, mut refused, mut overridden) = (0, 0, 0);
    cases(300, |r: &mut Rng| {
        let len = r.near(&[1, 8, 9, FRAG_PAYLOAD as u64, 4000, MAX_IP_PAYLOAD as u64]).clamp(1, MAX_IP_PAYLOAD as u64) as usize;
        let truth = r.bytes(len);
        let blocks = len.div_ceil(8);
        let mut re = Reasm::new();
        let mut m = Blocks { kept: vec![None; BLOCKS], end: None };
        for _ in 0..400 {
            // A piece as some sender might cut it: from the first block
            // still missing, or from anywhere.
            let first = match r.below(10) {
                0..=5 => (0..blocks).find(|&b| m.kept[b].is_none()).unwrap_or(0),
                _ => r.below(blocks as u64) as usize,
            };
            let span = r.pick(&[1, 1, 2, 2, 8, 185]) as usize;
            let (off, end) = (first * 8, (first * 8 + span * 8).min(len));
            let more = end < len;
            let other = r.chance(1, 4);
            let bytes = if other { r.bytes(end - off) } else { truth[off..end].to_vec() };

            let (off, more, bytes, possible) = match r.below(8) {
                0 => {
                    // No datagram has this piece.
                    let (off, more, bytes) = match r.below(4) {
                        0 => (off, more, vec![]),
                        1 => (off + 1 + r.below(7) as usize, more, bytes),
                        2 => {
                            let n = 9 + r.below(8) as usize;
                            (MAX_IP_PAYLOAD - 8, false, r.bytes(n))
                        }
                        _ => {
                            let n = 8 * r.below(4) as usize + 1 + r.below(7) as usize;
                            (off, true, r.bytes(n))
                        }
                    };
                    (off, more, bytes, false)
                }
                1 if m.end.is_some() => {
                    // It disagrees with the end that is known.
                    if r.chance(1, 2) {
                        let d = r.pick(&[-8i64, -1, 1, 8]);
                        let to = (len as i64 + d).clamp(off as i64 + 1, MAX_IP_PAYLOAD as i64) as usize;
                        if to == len {
                            continue;
                        }
                        (off, false, r.bytes(to - off), false)
                    } else {
                        let off = (len - 1) / 8 * 8 - 8 * r.below(2).min(((len - 1) / 8) as u64) as usize;
                        let to = (len.div_ceil(8) * 8 + 8 * r.below(2) as usize).min(MAX_IP_PAYLOAD);
                        (off, true, r.bytes(to - off), false)
                    }
                }
                _ => (off, more, bytes, true),
            };

            let before = (re.data.clone(), re.have.clone(), re.total);
            let got = name(re.add(off, more, &bytes));
            if !possible {
                assert_eq!(got, "Rejected", "a piece at {off}, more {more}, {} bytes, for a datagram of {len}", bytes.len());
                assert!((re.data.clone(), re.have.clone(), re.total) == before, "a refused piece changed the datagram");
                refused += 1;
                continue;
            }
            if other && (off / 8..(off + bytes.len()).div_ceil(8)).any(|b| m.kept[b].is_some()) {
                overridden += 1;
            }
            let want = m.bring(off, more, &bytes);
            assert_eq!(got, want, "a piece at {off}, more {more}, {} bytes, for a datagram of {len}", bytes.len());
            if want == "Complete" {
                assert_eq!(re.total, len);
                assert!(re.data[..len] == m.datagram()[..], "the datagram is not made of the first piece of each block");
                complete += 1;
                return;
            }
        }
        panic!("a datagram of {len} bytes was never complete");
    });
    assert!(complete == 300 && refused > 300 && overridden > 100, "{complete} complete, {refused} refused, {overridden} pieces over kept blocks");
}
