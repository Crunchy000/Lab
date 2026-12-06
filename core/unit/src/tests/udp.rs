//! `udp.rs`: the UDP datagrams the core takes off the wire and the ones it
//! puts on it. Every byte of a frame comes from another machine, so nothing
//! in it is trusted.
//!
//! Proven (ASSURANCE.md, "UDP/IP in the core"): for every frame, `parse`
//! reads only inside it; the payload it returns lies inside the frame and
//! inside the packet's own length; a frame it accepts has a header whose
//! checksum adds up, is not a fragment, is addressed to us and is UDP; the
//! ports are the ones in the bytes. `build` gives a frame with the length,
//! the ports and the payload asked for.
//!
//! Not proven: that the sum the proof speaks of is the Internet checksum,
//! that a good datagram is accepted at all, that the UDP checksum is looked
//! at, and that what `build` writes is a frame another machine would take.
//! The nightly fuzz target `udp` holds `parse` against a reader of its own.
//!
//! Added here: the checksum against the worked example of RFC 1071 and a
//! header from a capture; one datagram and each way it can be wrong, one at
//! a time; what a correct peer may send that looks odd (options, padding,
//! no checksum, a length shorter than the packet); and the frames the core
//! builds, read back by a reader written from the RFCs (`wire.rs`).
//!
//! Not pinned down: what `parse` makes of the reserved flag bit, of a
//! source address or port no machine should send from, and of a frame
//! longer than any device delivers.

use crate::support::{cases, Rng};
use crate::udp::*;
use crate::wire::{self, be16, checksum, read_udp, Packet, Udp, DF, MF, PEER, PEER_MAC, US, US_MAC};

/// The core's answer for a frame, as plain numbers: source MAC, source
/// address, the two ports, and where the payload lies in the frame.
type Parsed = ([u8; 6], [u8; 4], u16, u16, std::ops::Range<usize>);

fn parsed(f: &[u8]) -> Option<Parsed> {
    parse(f, US).map(|d| (d.src_mac, d.src_ip, d.src_port, d.dst_port, d.off..d.off + d.len))
}

/// What the reference reads from the same frame.
fn wanted(f: &[u8]) -> Result<Parsed, &'static str> {
    read_udp(f, US).map(|u| (u.ip.src_mac, u.ip.src, u.src_port, u.dst_port, u.data))
}

/// A datagram as a DNS client might send one: 28 bytes of query.
fn query() -> Udp {
    Udp::new(49200, 53, b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x03lab\x00\x00\x01\x00\x01\x00\x00\x00\x00\x00\x00\x00")
}

// -------------------------------------------------------------- checksum --

/// The checksum is the Internet checksum. RFC 1071 section 3 works one out
/// by hand: the words 0001 f203 f4f5 f6f7 add up to 2ddf0, which folds to
/// ddf2, and the checksum is its complement, 220d.
#[test]
fn the_checksum_is_the_one_rfc_1071_works_out() {
    let data = [0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7];
    assert_eq!(sum_words(&data, 0, 8), 0x2ddf0);
    assert_eq!(checksum(&data), 0x220d, "the reference agrees with the RFC");
    assert!(!valid(sum_words(&data, 0, 8)), "the data alone does not add up");
    let with_sum = [&data[..], &[0x22, 0x0d]].concat();
    assert!(valid(sum_words(&with_sum, 0, 10)), "the data and its checksum do");

    // A range is summed from where it starts, and an odd last byte counts as
    // the high half of a word.
    assert_eq!(sum_words(&data, 2, 6), 0xf203 + 0xf4f5);
    assert_eq!(sum_words(&data, 1, 4), 0x01f2 + 0x0300);
    assert_eq!(sum_words(&data, 3, 3), 0);
    assert_eq!(sum_words(&[0xab], 0, 1), 0xab00);
    assert_eq!(rd16(&data, 2), 0xf203);

    // Nothing adds up to a valid packet out of zeros: an all-zero header
    // would need the checksum ffff, not 0000.
    assert!(!valid(0) && !valid(sum_words(&[0; 20], 0, 20)));
    assert!(valid(0xffff) && valid(2 * 0xffff) && !valid(0xfffe) && !valid(0x1_0000));
}

/// A header from a capture (the example in most descriptions of the IPv4
/// checksum: 192.168.0.1 to 192.168.0.199, UDP, checksum b861) adds up, and
/// no change to a single bit of it does.
#[test]
fn a_real_header_adds_up_and_no_single_wrong_bit_does() {
    let header = [0x45, 0x00, 0x00, 0x73, 0x00, 0x00, 0x40, 0x00, 0x40, 0x11, 0xb8, 0x61, 0xc0, 0xa8, 0x00, 0x01, 0xc0, 0xa8, 0x00, 0xc7];
    assert!(valid(sum_words(&header, 0, 20)));
    for bit in 0..160 {
        let mut h = header;
        h[bit / 8] ^= 1 << (bit % 8);
        assert!(!valid(sum_words(&h, 0, 20)), "bit {bit} flipped");
    }
}

/// Over any bytes, the core's sum says "valid" exactly when the reference
/// checksum of the same bytes is 0.
#[test]
fn the_sum_agrees_with_the_reference_over_any_bytes() {
    let mut right = 0;
    cases(300, |r: &mut Rng| {
        let len = r.below(80) as usize;
        let mut b = r.bytes(len);
        let (from, to) = {
            let (x, y) = (r.below(b.len() as u64 + 1) as usize, r.below(b.len() as u64 + 1) as usize);
            (x.min(y), x.max(y))
        };
        if to - from >= 2 && r.chance(1, 2) {
            // Make the last whole word of the range the checksum of the rest.
            let at = from + (to - from - 2) / 2 * 2;
            b[at..at + 2].copy_from_slice(&[0, 0]);
            let c = checksum(&b[from..to]);
            b[at..at + 2].copy_from_slice(&c.to_be_bytes());
        }
        let want = checksum(&b[from..to]) == 0;
        assert_eq!(valid(sum_words(&b, from, to)), want, "bytes {:02x?}", &b[from..to]);
        right += want as u32;
    });
    assert!(right > 50, "only {right} of the ranges tried added up");
}

// ---------------------------------------------------------------- receive --

/// One datagram, byte for byte, and what the core reads from it.
#[test]
fn a_datagram_for_us_is_read_as_its_bytes_say() {
    let f = query().to_us().bytes();
    #[rustfmt::skip]
    let on_the_wire = [
        // Ethernet: to us, from the neighbour, IPv4
        0x52, 0x54, 0x00, 0x12, 0x34, 0x56,  0x52, 0x55, 0x0a, 0x00, 0x02, 0x02,  0x08, 0x00,
        // IPv4: version 4, five words; 20 + 8 + 28 bytes; do not fragment; TTL 64; UDP; 10.0.2.2 to 10.0.2.15
        0x45, 0x00, 0x00, 0x38, 0x1c, 0x46, 0x40, 0x00, 0x40, 0x11, 0x06, 0x5f,  10, 0, 2, 2,  10, 0, 2, 15,
        // UDP: from port 49200 to port 53, 8 + 28 bytes
        0xc0, 0x30, 0x00, 0x35, 0x00, 0x24,
    ];
    assert_eq!(f[..40], on_the_wire, "the frame the tests send is the one written out here");
    assert_eq!(parsed(&f), Some((PEER_MAC, PEER, 49200, 53, 42..70)));
    assert_eq!(f[42..70], query().data[..]);
    assert_eq!(wanted(&f), Ok((PEER_MAC, PEER, 49200, 53, 42..70)), "and the reference reads the same");
}

/// Each thing that can be wrong with a datagram, one at a time. Every one
/// of these frames is refused; the same frame without the fault is taken.
#[test]
fn a_frame_is_refused_for_each_thing_wrong_with_it() {
    type Spoil = fn(&mut Udp, &mut Packet);
    let good = query().to_us().bytes();
    assert_eq!(be16(&good, 24), 0x065f, "the header checksum that one fault below is one off from");
    assert_ne!(be16(&good, 40), 0x1234, "the UDP checksum that one fault below replaces");
    let faults: [(&str, Spoil); 27] = [
        ("an ARP frame by its ethertype", |_, p| p.ethertype = 0x0806),
        ("IPv6 by its ethertype", |_, p| p.ethertype = 0x86dd),
        ("version 6 under the IPv4 ethertype", |_, p| p.version = 6),
        ("version 0", |_, p| p.version = 0),
        ("a header of four words, less than any IPv4 header", |_, p| p.ihl = Some(4)),
        ("a header of no length", |_, p| p.ihl = Some(0)),
        ("a header that runs past the end of the frame", |_, p| p.ihl = Some(15)),
        ("a total length that leaves no room for a UDP header", |_, p| p.total = Some(27)),
        ("a total length of zero", |_, p| p.total = Some(0)),
        ("a total length a byte longer than the frame", |_, p| p.total = Some(57)),
        ("a total length of 65535", |_, p| p.total = Some(0xffff)),
        ("the first fragment of a larger datagram", |_, p| p.flags_off = MF),
        ("a fragment from the middle", |_, p| p.flags_off = MF | 185),
        ("a last fragment", |_, p| p.flags_off = 370),
        ("a fragment that claims the last place there is", |_, p| p.flags_off = 0x1fff),
        ("TCP", |_, p| p.proto = wire::TCP),
        ("ICMP", |_, p| p.proto = wire::ICMP),
        ("UDP-Lite", |_, p| p.proto = 136),
        ("a datagram for the machine next to us", |_, p| p.dst = [10, 0, 2, 16]),
        ("a broadcast", |_, p| p.dst = [255; 4]),
        ("a datagram for our subnet's broadcast address", |_, p| p.dst = [10, 0, 2, 255]),
        ("a header checksum that is off by one", |_, p| p.sum = Some(0x0660)),
        ("a header checksum left at zero", |_, p| p.sum = Some(0)),
        ("a UDP length shorter than a UDP header", |u, _| u.len = Some(7)),
        ("a UDP length of zero", |u, _| u.len = Some(0)),
        ("a UDP length a byte longer than the packet", |u, _| u.len = Some(37)),
        ("a UDP checksum that is wrong", |u, _| u.sum = Some(0x1234)),
    ];
    for (what, spoil) in faults {
        let mut u = query();
        let mut p = u.to_us();
        spoil(&mut u, &mut p);
        p.payload = u.segment(p.src, p.dst);
        let f = p.bytes();
        assert!(wanted(&f).is_err(), "{what}: the reference takes this frame, so it is no fault");
        assert!(parsed(&f).is_none(), "{what} was taken as a datagram for us");
    }
    assert!(parsed(&good).is_some());

    // The address is ours and no other: every address a bit away is refused.
    for bit in 0..32 {
        let mut p = query().to_us();
        p.dst[bit / 8] ^= 1 << (bit % 8);
        p.payload = query().segment(p.src, p.dst);
        assert!(parsed(&p.bytes()).is_none(), "a datagram for {:?}", p.dst);
    }
    // And "ours" is what the caller says it is.
    assert!(parse(&good, PEER).is_none() && parse(&good, [0; 4]).is_none());
}

/// A header shorter than five words is refused for that alone. These frames
/// have everything else a reader who believed the length would check: the
/// claimed words add up, a UDP header follows them, and the frame is "for
/// us" where the address would be. Such a reader would hand a process bytes
/// of the header as its datagram's ports.
#[test]
fn a_header_shorter_than_any_ipv4_header_is_refused_whatever_follows() {
    for words in 2..5 {
        let (f, us) = wire::short_header(words, &[0x55; 32]);
        assert_eq!(read_udp(&f, us).err(), Some("a header length below five words"));
        assert!(parse(&f, us).is_none(), "a header of {words} words");
    }
}

/// A change to any one bit that a checksum covers is noticed: the header's
/// own bytes by the header checksum, and the addresses, the UDP header and
/// the data by the UDP checksum.
#[test]
fn a_datagram_with_any_bit_wrong_is_refused() {
    let good = query().to_us().bytes();
    // (A UDP checksum with one bit set would become "no checksum" with that
    // bit flipped. This one has more.)
    assert!(be16(&good, 40).count_ones() > 1);
    for bit in 12 * 8..good.len() * 8 {
        let mut f = good.clone();
        f[bit / 8] ^= 1 << (bit % 8);
        assert!(parsed(&f).is_none(), "byte {} with bit {} flipped", bit / 8, bit % 8);
    }
    // Where the frame came from on the link is not under any checksum: it is
    // reported as it is. Whom it was sent to on the link is the device's to
    // filter.
    let mut f = good.clone();
    f[6] ^= 0x80;
    f[0] ^= 0x01;
    assert_eq!(parsed(&f).map(|p| p.0), Some([0xd2, 0x55, 0x0a, 0x00, 0x02, 0x02]));
}

/// What a correct sender may put on the wire that the simplest reader would
/// trip over. Each of these is a good datagram and is read as one.
#[test]
fn what_a_correct_sender_may_do_is_accepted() {
    let data = query().data;
    let at = |f: &[u8]| parsed(f).map(|p| p.4);

    // No UDP checksum (RFC 768: a zero there means none was computed).
    let mut u = query();
    u.sum = Some(0);
    assert_eq!(at(&u.to_us().bytes()), Some(42..70), "no UDP checksum");

    // A checksum that comes to zero travels as ffff. The last two bytes of
    // the data are chosen to make it so.
    let mut u = query();
    u.data.extend([0, 0]);
    let mut s = u.segment(PEER, US);
    s[6..8].copy_from_slice(&[0, 0]);
    let fill = wire::udp_checksum(PEER, US, &s);
    let n = u.data.len();
    u.data[n - 2..].copy_from_slice(&fill.to_be_bytes());
    let f = u.to_us().bytes();
    assert_eq!(be16(&f, 40), 0xffff, "this datagram's checksum is the all-ones one");
    assert_eq!(at(&f), Some(42..72), "a UDP checksum of ffff");

    // IP options: the UDP header starts after them.
    for words in 1..=10 {
        let mut p = query().to_us();
        p.options = vec![1; words * 4]; // "no operation", repeated
        let f = p.bytes();
        let start = 42 + words * 4;
        assert_eq!(at(&f), Some(start..start + 28), "{words} words of IP options");
        assert_eq!(f[start..start + 28], data[..]);
    }

    // Ethernet pads a short frame; what follows the packet is not payload.
    let mut p = Udp::new(7, 9, b"hi").to_us();
    p.pad = vec![0xee; 16];
    assert_eq!(p.bytes().len(), 60, "the shortest frame Ethernet carries");
    assert_eq!(at(&p.bytes()), Some(42..44), "a padded frame");

    // A UDP length shorter than the packet: the datagram ends where UDP says.
    let mut u = query();
    u.len = Some(8 + 20);
    assert_eq!(at(&u.to_us().bytes()), Some(42..62), "a UDP length that stops short of the packet's end");

    // No data at all.
    assert_eq!(at(&Udp::new(1, 2, b"").to_us().bytes()), Some(42..42), "an empty datagram");

    // Fields a receiver has no business refusing on: the type of service,
    // the identification, "do not fragment" set or clear, any TTL.
    for (tos, id, flags, ttl) in [(0, 0, 0, 1), (0xb8, 0xffff, DF, 255), (0x03, 7, 0, 64)] {
        let mut p = query().to_us();
        (p.tos, p.id, p.flags_off, p.ttl) = (tos, id, flags, ttl);
        assert_eq!(at(&p.bytes()), Some(42..70), "tos {tos:#x}, id {id}, flags {flags:#x}, ttl {ttl}");
    }
}

/// A frame cut short anywhere is refused: nothing is read from bytes that
/// did not arrive, and a datagram is whole or it is not a datagram.
#[test]
fn a_frame_cut_short_anywhere_is_refused() {
    let mut p = query().to_us();
    p.options = vec![1; 8];
    let whole = p.bytes();
    assert!(parsed(&whole).is_some());
    for len in 0..whole.len() {
        assert!(parsed(&whole[..len]).is_none(), "the first {len} bytes of a {}-byte frame", whole.len());
    }
    // With padding after it, the packet is whole as soon as its own bytes are.
    p.pad = vec![0; 10];
    let padded = p.bytes();
    for len in 0..padded.len() {
        assert_eq!(parsed(&padded[..len]).is_some(), len >= whole.len(), "the first {len} bytes");
    }
}

/// Any frame is taken or refused as the reference would, and read the same.
/// The frames are datagrams with faults of every kind planted in them, and
/// then some bytes changed at random.
#[test]
fn any_frame_is_read_or_refused_as_a_plain_reader_would() {
    let (mut taken, mut refused) = (0, 0);
    cases(400, |r: &mut Rng| {
        for _ in 0..50 {
            let f = some_frame(r);
            let want = wanted(&f);
            assert_eq!(parsed(&f), want.clone().ok(), "frame {f:02x?}\nthe reference says: {want:?}");
            if let Ok((.., data)) = want {
                assert!(data.end <= f.len());
                taken += 1;
            } else {
                refused += 1;
            }
        }
    });
    assert!(taken > 4000 && refused > 4000, "{taken} frames taken and {refused} refused");
}

/// A datagram that is right, nearly right or plainly wrong.
fn some_frame(r: &mut Rng) -> Vec<u8> {
    let len = match r.below(4) {
        0 => r.below(4),
        1 => MAX_PAYLOAD as u64 - r.below(3),
        _ => r.below(64),
    };
    let mut u = Udp::new(r.u64() as u16, r.u64() as u16, &r.bytes(len as usize));
    let mut p = u.to_us();
    let (words, pad) = (r.pick(&[0, 0, 0, 1, 2, 10]), r.pick(&[0, 0, 1, 18]));
    p.options = r.bytes(4 * words);
    p.pad = r.bytes(pad);
    (p.tos, p.id, p.ttl) = (r.u64() as u8, r.u64() as u16, r.u64() as u8);
    p.flags_off = r.pick(&[0, DF]);
    let real = 28 + p.options.len() as u64 + len;
    for _ in 0..r.pick(&[0, 0, 0, 1, 1, 2]) {
        match r.below(12) {
            0 => p.ethertype = r.pick(&[0x0806, 0x86dd, 0x0801, 0]),
            1 => p.version = r.below(16) as u8,
            2 => p.ihl = Some(r.below(16) as u8),
            3 => p.total = Some(r.near(&[0, 20, 28, real]) as u16),
            4 => p.flags_off = r.pick(&[MF, 1, MF | 1, 0x1fff, DF | MF, 0x8000 | MF]),
            5 => p.proto = r.pick(&[wire::TCP, wire::ICMP, 0, 16, 18, 255]),
            6 => p.dst = r.pick(&[[10, 0, 2, 14], [10, 0, 2, 16], [255; 4], [0; 4], PEER]),
            7 => p.sum = Some(r.u64() as u16),
            8 => u.len = Some(r.near(&[0, 8, 8 + len]) as u16),
            9 => {
                let any = r.u64() as u16;
                u.sum = Some(r.pick(&[0, 0, 0xffff, any]));
            }
            10 => p.src = r.pick(&[[10, 0, 2, 3], [192, 168, 1, 1], [8, 8, 8, 8]]),
            _ => p.eth_src = [r.u64() as u8; 6],
        }
    }
    p.payload = u.segment(p.src, p.dst);
    let mut f = p.bytes();
    // The reserved flag bit is left alone: what it does is not pinned down.
    if r.chance(1, 8) {
        let at = r.below(f.len() as u64) as usize;
        if at != 20 {
            f[at] ^= 1 << r.below(8);
        }
    }
    if r.chance(1, 10) {
        f.truncate(r.below(f.len() as u64 + 1) as usize);
    }
    f
}

// ------------------------------------------------------------------- send --

/// What the core sends is the datagram it was asked to send, in a frame
/// any receiver takes: read back by the reference, every field is the one
/// asked for and both checksums add up.
#[test]
fn what_the_core_sends_is_what_was_asked_for_in_a_frame_any_receiver_takes() {
    cases(300, |r: &mut Rng| {
        let len = match r.below(6) {
            0 => r.below(3),
            1 => MAX_PAYLOAD as u64 - r.below(3),
            2 => MAX_UDP_PAYLOAD as u64 - r.below(3),
            3 => r.below(MAX_UDP_PAYLOAD as u64 + 1),
            _ => r.below(200),
        } as usize;
        let payload = r.bytes(len);
        let (to_mac, from_mac): ([u8; 6], [u8; 6]) = (r.bytes(6).try_into().unwrap(), r.bytes(6).try_into().unwrap());
        let (from, to): ([u8; 4], [u8; 4]) = (r.bytes(4).try_into().unwrap(), r.bytes(4).try_into().unwrap());
        let (sport, dport) = (r.u64() as u16, r.u64() as u16);
        let f = build(to_mac, from_mac, from, to, sport, dport, &payload);

        assert_eq!(f.len(), ETH_HDR + IP_MIN + UDP_HDR + len);
        assert_eq!((&f[0..6], &f[6..12]), (&to_mac[..], &from_mac[..]), "to and from on the link");
        let got = read_udp(&f, to).unwrap_or_else(|why| panic!("the receiver refuses the frame: {why}\n{f:02x?}"));
        assert_eq!((got.ip.src, got.src_port, got.dst_port), (from, sport, dport));
        assert_eq!(f[got.data.clone()], payload[..], "the payload");
        assert_eq!(got.data, 42..42 + len, "a plain header with no options, and nothing after the payload");
        assert!(!got.ip.is_fragment(), "one whole datagram");
        assert!(f[22] >= 1, "a time to live that lets it be delivered");
        assert_ne!(be16(&f, 40), 0, "a UDP checksum is always sent");
        // And the core takes its own frame back.
        let d = parse(&f, to).expect("the core refuses the frame it built");
        assert_eq!((d.src_mac, d.src_ip, d.src_port, d.dst_port, d.off, d.len), (from_mac, from, sport, dport, 42, len));
    });
}

/// A datagram whose checksum comes to zero goes out with ffff, because a
/// zero in that field would say "no checksum" (RFC 768).
#[test]
fn a_checksum_that_comes_to_zero_is_sent_as_all_ones() {
    cases(50, |r: &mut Rng| {
        let n = 2 * (1 + r.below(40)) as usize;
        let mut payload = r.bytes(n);
        payload[n - 2..].copy_from_slice(&[0, 0]);
        let (sport, dport) = (r.u64() as u16, r.u64() as u16);
        // The segment with a zero checksum field and two zero bytes at the
        // end: what is missing for the whole to come to ffff goes there.
        let mut u = Udp::new(sport, dport, &payload);
        u.sum = Some(0);
        let fill = wire::udp_checksum(US, PEER, &u.segment(US, PEER));
        payload[n - 2..].copy_from_slice(&fill.to_be_bytes());

        let f = build(PEER_MAC, US_MAC, US, PEER, sport, dport, &payload);
        assert_eq!(be16(&f, 40), 0xffff, "payload {payload:02x?}");
        assert!(read_udp(&f, PEER).is_ok(), "and the receiver takes it");
    });
}

/// The sizes the limits name. The longest payload that needs no fragments
/// makes exactly a full Ethernet frame; the longest payload there is makes
/// an IP packet of 8212 bytes, whose lengths still fit their 16-bit fields.
#[test]
fn the_longest_datagrams_are_built_whole() {
    for (len, frame) in [(0, 42), (1, 43), (MAX_PAYLOAD, 1514), (MAX_PAYLOAD + 1, 1515), (MAX_UDP_PAYLOAD, 8226)] {
        let payload: Vec<u8> = (0..len).map(|i| (i * 7 + 1) as u8).collect();
        let f = build(PEER_MAC, US_MAC, US, PEER, 1, 2, &payload);
        assert_eq!(f.len(), frame, "a payload of {len} bytes");
        assert_eq!((be16(&f, 16) as usize, be16(&f, 38) as usize), (len + 28, len + 8), "the IP and UDP lengths");
        let got = read_udp(&f, PEER).expect("a frame the receiver takes");
        assert_eq!(f[got.data], payload[..]);
    }
}

/// `put16` and `put8` write the bytes they name, big end first, and no
/// others.
#[test]
fn a_field_is_written_big_end_first_and_nothing_else_changes() {
    let mut v = vec![0xaa; 6];
    put16(&mut v, 1, 0x1234);
    put8(&mut v, 4, 0x56);
    assert_eq!(v, [0xaa, 0x12, 0x34, 0xaa, 0x56, 0xaa]);
    assert_eq!(rd16(&v, 1), 0x1234);
}
