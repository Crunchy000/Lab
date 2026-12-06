//! `edge.rs`: which pool of backends a TLS connection goes to, read from
//! the first bytes the client sends, without decrypting anything. Every
//! byte comes from the client, who may be anyone.
//!
//! Proven (ASSURANCE.md, "Edge proxy routing"): for every byte string, the
//! parse never panics, reads outside its input or wraps, and looks at one
//! record at most; a server name it reads lies inside the ClientHello after
//! its fixed fields and is a valid host name of at most 253 bytes; a
//! `config_id` is the byte at its place in an outer ECH extension whose
//! fields fill it exactly; the decision depends only on the name and the
//! ECH fields, and the rules apply in order: a rule for (name,
//! `config_id`), else one for the name, else the default pool; an inner ECH
//! hello on the wire is refused.
//!
//! Not proven: that the name and `config_id` read are the ones a TLS
//! library would read (the proof says where they may lie, not that the
//! parse found the right extension), that a hello with the same extension
//! twice is refused, and that a good hello is routed at all.
//!
//! Added here: the ClientHello of RFC 8448 (example TLS 1.3 handshakes),
//! byte for byte; hellos written from RFC 8446 4.1.2, RFC 6066 3 and RFC
//! 9849 (ECH), with every length that can lie made to lie, one at a time;
//! the longest name and record met and passed by one; the rules against
//! the order the module documents, in hellos of every shape.
//!
//! Not pinned down: what the parse makes of fields it has no use for being
//! malformed (a session id longer than 32 bytes, an odd number of cipher
//! suite bytes, no compression method, another extension twice), what it
//! makes of entries after the first in the server name list and of bytes
//! after the list (today it reads the first entry and ignores the rest),
//! and which of two equally bad answers it gives.

use crate::edge::*;
use crate::support::{cases, Rng};

/// The ClientHello of RFC 8448, section 3 ("Simple 1-RTT Handshake"), as
/// the client sends it: one handshake record of 201 bytes, for the server
/// name "server", with no ECH.
#[rustfmt::skip]
const RFC_8448_HELLO: [u8; 201] = [
    0x16, 0x03, 0x01, 0x00, 0xc4, 0x01, 0x00, 0x00, 0xc0, 0x03, 0x03, 0xcb, 0x34, 0xec, 0xb1, 0xe7,
    0x81, 0x63, 0xba, 0x1c, 0x38, 0xc6, 0xda, 0xcb, 0x19, 0x6a, 0x6d, 0xff, 0xa2, 0x1a, 0x8d, 0x99,
    0x12, 0xec, 0x18, 0xa2, 0xef, 0x62, 0x83, 0x02, 0x4d, 0xec, 0xe7, 0x00, 0x00, 0x06, 0x13, 0x01,
    0x13, 0x03, 0x13, 0x02, 0x01, 0x00, 0x00, 0x91, 0x00, 0x00, 0x00, 0x0b, 0x00, 0x09, 0x00, 0x00,
    0x06, 0x73, 0x65, 0x72, 0x76, 0x65, 0x72, 0xff, 0x01, 0x00, 0x01, 0x00, 0x00, 0x0a, 0x00, 0x14,
    0x00, 0x12, 0x00, 0x1d, 0x00, 0x17, 0x00, 0x18, 0x00, 0x19, 0x01, 0x00, 0x01, 0x01, 0x01, 0x02,
    0x01, 0x03, 0x01, 0x04, 0x00, 0x23, 0x00, 0x00, 0x00, 0x33, 0x00, 0x26, 0x00, 0x24, 0x00, 0x1d,
    0x00, 0x20, 0x99, 0x38, 0x1d, 0xe5, 0x60, 0xe4, 0xbd, 0x43, 0xd2, 0x3d, 0x8e, 0x43, 0x5a, 0x7d,
    0xba, 0xfe, 0xb3, 0xc0, 0x6e, 0x51, 0xc1, 0x3c, 0xae, 0x4d, 0x54, 0x13, 0x69, 0x1e, 0x52, 0x9a,
    0xaf, 0x2c, 0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04, 0x00, 0x0d, 0x00, 0x20, 0x00, 0x1e, 0x04,
    0x03, 0x05, 0x03, 0x06, 0x03, 0x02, 0x03, 0x08, 0x04, 0x08, 0x05, 0x08, 0x06, 0x04, 0x01, 0x05,
    0x01, 0x06, 0x01, 0x02, 0x01, 0x04, 0x02, 0x05, 0x02, 0x06, 0x02, 0x02, 0x02, 0x00, 0x2d, 0x00,
    0x02, 0x01, 0x01, 0x00, 0x1c, 0x00, 0x02, 0x40, 0x01,
];

// ----------------------------------------------- a ClientHello, written out --

/// A TLS extension: its type, its length (`None` is the length of its
/// body), and its body.
#[derive(Clone)]
struct Ext {
    ty: u16,
    len: Option<u16>,
    body: Vec<u8>,
}

fn ext(ty: u16, body: &[u8]) -> Ext {
    Ext { ty, len: None, body: body.to_vec() }
}

/// server_name (RFC 6066, 3).
const SERVER_NAME: u16 = 0;
/// padding (RFC 7685).
const PADDING: u16 = 21;
/// encrypted_client_hello (RFC 9849, 11.1).
const ECH: u16 = 0xfe0d;
/// A GREASE extension (RFC 8701): a type nobody knows, sent so that
/// servers keep ignoring what they do not know.
const GREASE: u16 = 0x1a1a;

/// The server_name extension for one host name: a list (two bytes of
/// length) of entries, each a name type (0 is host_name) and the name (two
/// bytes of length).
fn sni(name: &[u8]) -> Ext {
    let mut entry = vec![0];
    entry.extend((name.len() as u16).to_be_bytes());
    entry.extend(name);
    let mut body = (entry.len() as u16).to_be_bytes().to_vec();
    body.extend(entry);
    Ext { ty: SERVER_NAME, len: None, body }
}

/// An outer encrypted_client_hello (RFC 9849, 5): type 0, the HPKE suite
/// (KDF, AEAD), the `config_id` naming the server's key, then `enc` and
/// `payload`, each with two bytes of length.
fn ech_outer(config_id: u8, kdf: u16, aead: u16, enc: &[u8], payload: &[u8]) -> Ext {
    let mut body = vec![0];
    body.extend(kdf.to_be_bytes());
    body.extend(aead.to_be_bytes());
    body.push(config_id);
    body.extend((enc.len() as u16).to_be_bytes());
    body.extend(enc);
    body.extend((payload.len() as u16).to_be_bytes());
    body.extend(payload);
    Ext { ty: ECH, len: None, body }
}

/// The inner kind, which belongs only inside the encrypted payload.
fn ech_inner() -> Ext {
    ext(ECH, &[1])
}

/// A ClientHello in a handshake record (RFC 8446, 4.1.2 and 5.1), every
/// length computed unless it is set wrong on purpose.
#[derive(Clone)]
struct ClientHello {
    record_type: u8,
    record_len: Option<u16>,
    msg_type: u8,
    hello_len: Option<u32>,
    session_id: Vec<u8>,
    suites: Vec<u8>,
    compression: Vec<u8>,
    /// `None`: no extensions block at all, as TLS 1.2 allows.
    exts: Option<Vec<Ext>>,
    exts_len: Option<u16>,
    /// Bytes left in the extensions block after the last extension.
    stray: Vec<u8>,
    /// Bytes after the record: the client's next records.
    after: Vec<u8>,
}

impl ClientHello {
    fn with(exts: Vec<Ext>) -> ClientHello {
        ClientHello {
            record_type: 22,
            record_len: None,
            msg_type: 1,
            hello_len: None,
            session_id: vec![0xe0; 32],
            suites: vec![0x13, 0x01, 0x13, 0x02, 0x13, 0x03],
            compression: vec![0],
            exts: Some(exts),
            exts_len: None,
            stray: Vec::new(),
            after: Vec::new(),
        }
    }

    /// What a browser sends: GREASE, the name, groups, signature
    /// algorithms, ALPN, supported versions and a key share; then ECH.
    fn browser(name: &[u8], ech: Option<Ext>) -> ClientHello {
        let mut share = vec![0, 36, 0, 0x1d, 0, 32];
        share.extend([0x99; 32]);
        let mut exts = vec![
            ext(GREASE, &[]),
            sni(name),
            ext(10, &[0, 6, 0x1a, 0x1a, 0, 0x1d, 0, 0x17]),
            ext(13, &[0, 8, 4, 3, 8, 4, 4, 1, 5, 3]),
            ext(16, b"\x00\x0c\x02h2\x08http/1.1"),
            ext(43, &[4, 3, 4, 3, 3]),
            ext(51, &share),
        ];
        exts.extend(ech);
        ClientHello::with(exts)
    }

    fn bytes(&self) -> Vec<u8> {
        let mut body = vec![0x03, 0x03]; // legacy_version
        body.extend([0x5a; 32]); // random
        body.push(self.session_id.len() as u8);
        body.extend(&self.session_id);
        body.extend((self.suites.len() as u16).to_be_bytes());
        body.extend(&self.suites);
        body.push(self.compression.len() as u8);
        body.extend(&self.compression);
        if let Some(exts) = &self.exts {
            let mut block = Vec::new();
            for e in exts {
                block.extend(e.ty.to_be_bytes());
                block.extend(e.len.unwrap_or(e.body.len() as u16).to_be_bytes());
                block.extend(&e.body);
            }
            block.extend(&self.stray);
            body.extend(self.exts_len.unwrap_or(block.len() as u16).to_be_bytes());
            body.extend(block);
        }
        let mut hello = vec![self.msg_type];
        hello.extend(&self.hello_len.unwrap_or(body.len() as u32).to_be_bytes()[1..]);
        hello.extend(body);
        let mut m = vec![self.record_type, 0x03, 0x01];
        m.extend(self.record_len.unwrap_or(hello.len() as u16).to_be_bytes());
        m.extend(hello);
        m.extend(&self.after);
        m
    }
}

/// A host name of `len` letters and dots.
fn name_of(len: usize) -> Vec<u8> {
    (0..len).map(|i| if i % 64 == 63 { b'.' } else { b'a' + (i % 26) as u8 }).collect()
}

// ------------------------------------------------- what the core makes of it --

#[derive(Clone, Copy, Debug, PartialEq)]
enum Seen {
    Absent,
    Outer { config_id: u8, kdf: u16, aead: u16 },
    Inner,
}

#[derive(Clone, Debug, PartialEq)]
enum Read {
    Got { name: Option<Vec<u8>>, ech: Seen },
    NeedMore,
    Bad,
}

fn read(m: &[u8]) -> Read {
    match client_hello(m) {
        Hello::Got(f) => {
            assert!(f.has_name || (f.start, f.len) == (0, 0));
            let ech = match f.ech {
                Ech::Absent => Seen::Absent,
                Ech::Outer { config_id, kdf, aead } => Seen::Outer { config_id, kdf, aead },
                Ech::Inner => Seen::Inner,
            };
            Read::Got { name: f.has_name.then(|| m[f.start..f.start + f.len].to_vec()), ech }
        }
        Hello::NeedMore => Read::NeedMore,
        Hello::Bad => Read::Bad,
    }
}

fn got(name: Option<&[u8]>, ech: Seen) -> Read {
    Read::Got { name: name.map(|n| n.to_vec()), ech }
}

#[derive(Debug, PartialEq)]
enum Went {
    Pool(u16),
    Wait,
    Refuse,
}

fn went(rules: &Rules, m: &[u8]) -> Went {
    match decide(rules, m) {
        Pick::Pool { p, f } => {
            assert!(client_hello(m) == Hello::Got(f), "the fields the decision went by are the ones read");
            Went::Pool(p)
        }
        Pick::Wait => Went::Wait,
        Pick::Refuse => Went::Refuse,
    }
}

fn rules(dflt: Option<u16>, list: &[(&str, u16, u16)]) -> Rules {
    let mut r = Rules::new(dflt);
    for &(name, cid, pool) in list {
        assert!(r.add(name.as_bytes(), cid, pool), "the rule for {name} and {cid}");
    }
    r
}

// ------------------------------------------------------------------ tests --

/// The ClientHello of RFC 8448 is read for its name, "server", where the
/// server_name extension puts it; it waits while it arrives; what follows
/// it is not looked at.
#[test]
fn the_client_hello_of_rfc_8448_is_read_for_its_server_name() {
    let m = &RFC_8448_HELLO[..];
    let Hello::Got(f) = client_hello(m) else { panic!("the hello of RFC 8448 is not read") };
    assert!((f.has_name, f.start, f.len) == (true, 65, 6) && f.ech == Ech::Absent, "the name is bytes 65 to 71, and there is no ECH");
    assert_eq!(read(m), got(Some(b"server"), Seen::Absent));
    assert_eq!(went(&rules(Some(9), &[("other", ANY, 2), ("server", ANY, 1)]), m), Went::Pool(1));
    let r = rules(None, &[("server", ANY, 1)]);
    for len in 0..m.len() {
        assert_eq!(read(&m[..len]), Read::NeedMore, "the first {len} bytes");
        assert_eq!(went(&r, &m[..len]), Went::Wait, "the first {len} bytes");
    }
    let mut more = m.to_vec();
    more.extend([0x17, 0x03, 0x03, 0x00, 0x05, 1, 2, 3, 4, 5]);
    assert_eq!(read(&more), read(m), "the record after it");
}

/// With ECH the name on the wire is the outer one, and the `config_id`
/// says whose key the rest is encrypted under; either may come without the
/// other, in any place among the extensions.
#[test]
fn an_ech_hello_is_read_for_its_outer_name_and_the_key_it_names() {
    let outer = ech_outer(0x2a, 0x0001, 0x0001, &[7; 32], &[9; 200]);
    let m = ClientHello::browser(b"public.example", Some(outer.clone())).bytes();
    assert_eq!(read(&m), got(Some(b"public.example"), Seen::Outer { config_id: 0x2a, kdf: 1, aead: 1 }));
    let mut h = ClientHello::with(vec![ech_outer(0xff, 0x0003, 0x0002, &[], &[1]), ext(GREASE, &[0; 5]), sni(b"x")]);
    h.session_id.clear();
    assert_eq!(read(&h.bytes()), got(Some(b"x"), Seen::Outer { config_id: 0xff, kdf: 3, aead: 2 }), "ECH first, no enc, one byte of payload");
    assert_eq!(read(&ClientHello::with(vec![outer]).bytes()), got(None, Seen::Outer { config_id: 0x2a, kdf: 1, aead: 1 }), "ECH without a name");
    assert_eq!(read(&ClientHello::browser(b"plain.example", None).bytes()), got(Some(b"plain.example"), Seen::Absent));
    let mut h = ClientHello::with(vec![]);
    assert_eq!(read(&h.bytes()), got(None, Seen::Absent), "an empty extensions block");
    h.exts = None;
    assert_eq!(read(&h.bytes()), got(None, Seen::Absent), "no extensions block");
    let inner = ClientHello::with(vec![sni(b"a.example"), ech_inner()]).bytes();
    assert_eq!(read(&inner), got(Some(b"a.example"), Seen::Inner), "the inner kind, read as such (and refused below)");
}

/// The rules, in the order the module states them: the rule for the name
/// and the key, else the rule for the name, else the default pool, if any.
/// Names match in any case. An inner ECH hello is refused whatever the rules.
#[test]
fn a_connection_goes_by_its_ech_rule_then_its_name_rule_then_the_default() {
    let table = [("public.example", 0x2a, 1), ("public.example", ANY, 2), ("plain.example", ANY, 3)];
    let (with_default, without) = (rules(Some(9), &table), rules(None, &table));
    let ech = |cid: u8| Some(ech_outer(cid, 1, 1, &[7; 32], &[9; 64]));
    let hello = |name: &[u8], e: Option<Ext>| ClientHello::browser(name, e).bytes();
    let unnamed = |e: Option<Ext>| ClientHello::with(e.into_iter().collect()).bytes();
    let cases = [
        (hello(b"public.example", ech(0x2a)), Went::Pool(1), Went::Pool(1), "the rule for its name and its key"),
        (hello(b"PUBLIC.Example", ech(0x2a)), Went::Pool(1), Went::Pool(1), "the same, in another case"),
        (hello(b"public.example", ech(0x2b)), Went::Pool(2), Went::Pool(2), "a key with no rule: the name's rule"),
        (hello(b"public.example", None), Went::Pool(2), Went::Pool(2), "no ECH: the name's rule"),
        (hello(b"plain.example", ech(0x2a)), Went::Pool(3), Went::Pool(3), "a key ruled only for another name"),
        (hello(b"other.example", ech(0x2a)), Went::Pool(9), Went::Refuse, "no rule for the name"),
        (unnamed(ech(0x2a)), Went::Pool(9), Went::Refuse, "ECH without a name: rules go by name"),
        (unnamed(None), Went::Pool(9), Went::Refuse, "no name at all"),
        (hello(b"public.example", Some(ech_inner())), Went::Refuse, Went::Refuse, "an inner ECH hello on the wire"),
        (b"GET / HTTP/1.1\r\nHost: public.example\r\n\r\n".to_vec(), Went::Refuse, Went::Refuse, "not TLS"),
    ];
    for (m, dflt, none, why) in cases {
        assert_eq!(went(&with_default, &m), dflt, "{why}, with a default pool");
        assert_eq!(went(&without, &m), none, "{why}, with no default pool");
    }
}

/// Each length that can lie, made to lie, one at a time; each rule of the
/// format broken. Every one of these is refused. Two server names or two
/// ECH extensions matter most: the proxy could route by one while the
/// backend's TLS library reads the other (RFC 8446 4.2 allows one of each).
#[test]
fn a_hello_that_lies_about_a_length_or_breaks_the_format_is_refused() {
    // A small hello: offsets 43 (session id length), 76 (cipher suites
    // length) and 84 (compression methods length); 48 bytes of extensions.
    let base = || ClientHello::with(vec![sni(b"a.example"), ech_outer(1, 1, 1, &[7; 8], &[9; 8])]);
    let patch = |at: usize, v: &[u8]| {
        let mut m = base().bytes();
        m[at..at + v.len()].copy_from_slice(v);
        m
    };
    let with = |change: &dyn Fn(&mut ClientHello)| {
        let mut h = base();
        change(&mut h);
        h.bytes()
    };
    let alone = |e: Ext| ClientHello::with(vec![e]).bytes();
    let changed = |mut e: Ext, change: &dyn Fn(&mut Ext)| {
        change(&mut e);
        alone(e)
    };
    let real = base().bytes().len() as u16 - 5;
    let ech = || ech_outer(1, 1, 1, &[7; 8], &[9; 8]);
    let faults: Vec<(&str, Vec<u8>)> = vec![
        ("an application data record", with(&|h| h.record_type = 23)),
        ("an alert", with(&|h| h.record_type = 21)),
        ("plain HTTP", b"GET / HTTP/1.1\r\n\r\n".to_vec()),
        ("an SSL 2 hello", vec![0x80, 0x2e, 0x01, 0x03, 0x01]),
        ("a ServerHello", with(&|h| h.msg_type = 2)),
        ("a record longer than TLS allows", with(&|h| h.record_len = Some(16385))),
        ("a record too short to hold a handshake header", with(&|h| h.record_len = Some(3))),
        ("a hello a byte longer than its record", with(&|h| h.hello_len = Some(real as u32 - 4 + 1))),
        ("a hello that runs a byte past its record into the next", with(&|h| (h.record_len, h.after) = (Some(real - 1), vec![0x17, 3, 3, 0, 1, 0]))),
        ("a session id that runs past the hello", patch(43, &[255])),
        ("cipher suites that run past the hello", patch(76, &[0xff, 0xff])),
        ("compression methods that run past the hello", patch(84, &[0xff])),
        ("an extensions block a byte short of the hello", with(&|h| h.exts_len = Some(47))),
        ("an extensions block a byte past the hello", with(&|h| h.exts_len = Some(49))),
        ("an extension that runs past the block", with(&|h| h.exts.as_mut().unwrap()[1].len = Some(27))),
        ("half an extension header left at the end of the block", with(&|h| h.stray = vec![0, 0])),
        ("the server name twice", with(&|h| h.exts.as_mut().unwrap().push(sni(b"b.example")))),
        ("the same server name twice", with(&|h| h.exts.as_mut().unwrap().push(sni(b"a.example")))),
        ("the ECH extension twice", with(&|h| h.exts.as_mut().unwrap().push(ech()))),
        ("an outer and an inner ECH extension", with(&|h| h.exts.as_mut().unwrap().push(ech_inner()))),
        // The server name.
        ("a name entry that is not a host name", changed(sni(b"a.example"), &|e| e.body[2] = 1)),
        ("an empty name", alone(sni(b""))),
        ("a name of 254 bytes", alone(sni(&name_of(254)))),
        ("a name with an underscore", alone(sni(b"a_b.example"))),
        ("a name with a space", alone(sni(b"a b.example"))),
        ("a name with a NUL", alone(sni(b"a\0.example"))),
        ("a name with a byte above 127", alone(sni("caf\u{e9}.example".as_bytes()))),
        ("a name with a slash", alone(sni(b"a.example/x"))),
        ("a name with a port", alone(sni(b"a.example:443"))),
        ("a name list that runs past its extension", changed(sni(b"a.example"), &|e| e.body[1] += 1)),
        ("a name that runs past its list into the rest of the extension", changed(sni(b"a.example"), &|e| {
            e.body[4] += 1;
            e.body.push(b'x');
        })),
        ("a server_name too short for its list length", alone(ext(SERVER_NAME, &[0]))),
        ("a name list with no entry", alone(ext(SERVER_NAME, &[0, 0]))),
        ("an entry too short for its name length", alone(ext(SERVER_NAME, &[0, 2, 0, 0]))),
        // ECH.
        ("an ECH extension of no bytes", alone(ext(ECH, &[]))),
        ("an ECH type that is neither outer nor inner", changed(ech(), &|e| e.body[0] = 2)),
        ("an outer ECH too short for its fixed fields", alone(ext(ECH, &[0, 0, 1, 0, 1, 7, 0, 0, 0]))),
        ("an outer ECH with an empty payload", alone(ech_outer(1, 1, 1, &[7; 8], &[]))),
        ("an outer ECH whose payload stops a byte short of the extension", changed(ech(), &|e| e.body.push(0))),
        ("an outer ECH whose payload runs a byte past the extension", changed(ech(), &|e| {
            e.body.pop();
        })),
        ("an outer ECH whose enc runs past the extension", changed(ech(), &|e| e.body[7] = 0xff)),
        ("an inner ECH with a byte after its type", alone(ext(ECH, &[1, 0]))),
    ];
    let r = rules(Some(9), &[("a.example", ANY, 1), ("a.example", 1, 2)]);
    assert_eq!(read(&base().bytes()), got(Some(b"a.example"), Seen::Outer { config_id: 1, kdf: 1, aead: 1 }));
    assert_eq!(went(&r, &base().bytes()), Went::Pool(2));
    for (what, m) in faults {
        assert_eq!(read(&m), Read::Bad, "{what}");
        assert_eq!(went(&r, &m), Went::Refuse, "{what}");
    }
}

/// A hello cut short, with the lengths of its record and its handshake
/// made to agree with the cut, is refused at every cut but one: the one
/// that leaves out the whole extensions block, which TLS 1.2 allows (RFC
/// 5246 7.4.1.2).
#[test]
fn a_hello_cut_short_is_refused_unless_it_stops_where_its_extensions_would_start() {
    let m = ClientHello::browser(b"a.example", None).bytes();
    let mut h = ClientHello::browser(b"a.example", None);
    h.exts = None;
    let bare = h.bytes();
    assert!(m[9..bare.len()] == bare[9..], "the same hello up to its extensions");
    for cut in 9..m.len() {
        let mut c = m[..cut].to_vec();
        c[3..5].copy_from_slice(&((cut - 5) as u16).to_be_bytes());
        c[6..9].copy_from_slice(&((cut - 9) as u32).to_be_bytes()[1..]);
        let want = if cut == bare.len() { got(None, Seen::Absent) } else { Read::Bad };
        assert_eq!(read(&c), want, "a hello of {} bytes", cut - 9);
    }
}

/// The longest name is read and one byte more is refused; so is the
/// longest record TLS allows, and one byte more.
#[test]
fn the_longest_name_and_record_are_read_and_one_byte_more_is_not() {
    let long = name_of(MAX_NAME);
    assert_eq!(read(&ClientHello::browser(&long, None).bytes()), got(Some(&long), Seen::Absent));
    assert_eq!(read(&ClientHello::browser(&name_of(MAX_NAME + 1), None).bytes()), Read::Bad);
    let filled = |record: usize| {
        let mut h = ClientHello::browser(b"a.example", None);
        let now = h.bytes().len() - 5;
        h.exts.as_mut().unwrap().push(ext(PADDING, &vec![0; record - now - 4]));
        h.bytes()
    };
    let m = filled(1 << 14);
    assert_eq!(m.len(), MAX_PEEK, "a record of 2^14 bytes and its header");
    assert_eq!(read(&m), got(Some(b"a.example"), Seen::Absent));
    assert_eq!(went(&rules(Some(1), &[]), &m[..MAX_PEEK - 1]), Went::Wait);
    assert_eq!(read(&filled((1 << 14) + 1)), Read::Bad, "a record a byte longer than TLS allows");
    let mut over = m.clone();
    over.push(0x17);
    assert_eq!(read(&over), Read::Bad, "more than the most that is looked at");
}

/// A rule is one per (name, key), names in any case; a rule that is not
/// one is refused and changes nothing; a full table takes no more.
#[test]
fn a_rule_is_one_per_name_and_key_and_a_bad_one_changes_nothing() {
    let mut r = Rules::new(None);
    assert!(r.add(b"example.com", ANY, 1));
    assert!(!r.add(b"EXAMPLE.COM", ANY, 2), "the same name in another case");
    assert!(r.add(b"example.com", 7, 3), "the same name for one key");
    assert!(!r.add(b"Example.Com", 7, 4));
    assert!(r.add(b"example.com", 255, 5) && r.add(b"example.net", ANY, 6));
    assert!(!r.add(b"example.org", ANY + 1, 7), "a key number past ANY");
    for bad in [&b""[..], b"a_b.example", b"a b", "caf\u{e9}.example".as_bytes(), &name_of(MAX_NAME + 1)] {
        assert!(!r.add(bad, ANY, 8), "the name {:?}", String::from_utf8_lossy(bad));
    }
    assert!(r.add(&name_of(MAX_NAME), ANY, 8), "the longest name");
    let hello = |name: &[u8], cid: Option<u8>| ClientHello::browser(name, cid.map(|c| ech_outer(c, 1, 1, &[7; 32], &[9; 64]))).bytes();
    for (name, cid, to) in [
        (&b"Example.COM"[..], None, Went::Pool(1)),
        (b"example.com", Some(7), Went::Pool(3)),
        (b"example.com", Some(255), Went::Pool(5)),
        (b"example.com", Some(8), Went::Pool(1)),
        (b"example.net", Some(7), Went::Pool(6)),
        (b"example.org", None, Went::Refuse),
    ] {
        assert_eq!(went(&r, &hello(name, cid)), to, "{} with key {cid:?}", String::from_utf8_lossy(name));
    }
    let mut r = Rules::new(None);
    for k in 0..MAX_RULES {
        assert!(r.add(format!("h{k}.example").as_bytes(), ANY, k as u16));
    }
    assert!(!r.add(b"one.more.example", ANY, 999), "a rule more than the table holds");
    assert_eq!(went(&r, &hello(b"one.more.example", None)), Went::Refuse);
    assert_eq!(went(&r, &hello(b"H255.example", None)), Went::Pool(255));
}

/// Hellos of every shape (any extensions in any order, a name in any case
/// or none, ECH of either kind or none) go where the rules say, for tables
/// of every shape; and any first part of one waits for the rest.
#[test]
fn hellos_of_every_shape_go_where_the_rules_say() {
    let names: [&[u8]; 4] = [b"a.example", b"b.example", b"public.example", b"x"];
    let mut by = [0u32; 4];
    cases(300, |r: &mut Rng| {
        let dflt = r.chance(1, 2).then_some(100);
        let mut table: Vec<(Vec<u8>, u16, u16)> = Vec::new();
        let mut rs = Rules::new(dflt);
        for _ in 0..r.below(12) {
            let name = r.pick(&names).to_vec();
            let cid = if r.chance(1, 2) { ANY } else { r.below(3) as u16 };
            let pool = r.below(50) as u16;
            let fresh = !table.iter().any(|t| t.0 == name && t.1 == cid);
            assert_eq!(rs.add(&cased(r, &name), cid, pool), fresh);
            if fresh {
                table.push((name, cid, pool));
            }
        }
        for _ in 0..20 {
            let name = if r.chance(4, 5) {
                let n = r.pick(&names);
                Some(cased(r, n))
            } else {
                None
            };
            let ech = match r.below(8) {
                0 | 1 => Seen::Absent,
                2 => Seen::Inner,
                _ => Seen::Outer { config_id: r.below(4) as u8, kdf: r.pick(&[1, 2, 3]), aead: r.pick(&[1, 2, 3]) },
            };
            let mut exts = Vec::new();
            for _ in 0..r.below(6) {
                let (ty, len) = (r.pick(&[GREASE, 0x2a2a, 10, 13, 16, 43, 45, 51, PADDING, 0xff01, 0x4469]), r.below(40) as usize);
                exts.push(ext(ty, &r.bytes(len)));
            }
            if let Some(n) = &name {
                let at = r.below(exts.len() as u64 + 1) as usize;
                exts.insert(at, sni(n));
            }
            let e = match ech {
                Seen::Absent => None,
                Seen::Inner => Some(ech_inner()),
                Seen::Outer { config_id, kdf, aead } => {
                    let (enc, payload) = (r.pick(&[0, 32]), 1 + r.below(100) as usize);
                    Some(ech_outer(config_id, kdf, aead, &r.bytes(enc), &r.bytes(payload)))
                }
            };
            if let Some(e) = e {
                let at = r.below(exts.len() as u64 + 1) as usize;
                exts.insert(at, e);
            }
            let none = exts.is_empty() && r.chance(1, 2);
            let mut h = ClientHello::with(exts);
            let (sid, suites) = (r.pick(&[0, 32]), 2 * (1 + r.below(20)) as usize);
            (h.session_id, h.suites) = (r.bytes(sid), r.bytes(suites));
            if none {
                h.exts = None;
            }
            let m = h.bytes();
            assert_eq!(read(&m), got(name.as_deref(), ech), "{m:02x?}");
            let (want, rule) = should_go(&table, dflt, name.as_deref(), ech);
            assert_eq!(went(&rs, &m), want, "{m:02x?}");
            by[rule] += 1;
            let cut = r.below(m.len() as u64) as usize;
            assert_eq!(went(&rs, &m[..cut]), Went::Wait, "the first {cut} bytes");
        }
    });
    assert!(by.iter().all(|&n| n > 200), "by an ECH rule, a name rule, the default, refused: {by:?}");
}

/// Where the rules send a connection, read off the module's documentation:
/// and which rule did it (0 an ECH rule, 1 a name rule, 2 the default, 3
/// none).
fn should_go(table: &[(Vec<u8>, u16, u16)], dflt: Option<u16>, name: Option<&[u8]>, ech: Seen) -> (Went, usize) {
    if ech == Seen::Inner {
        return (Went::Refuse, 3);
    }
    if let Some(n) = name {
        let n = n.to_ascii_lowercase();
        let rule = |cid: u16| table.iter().find(|t| t.0 == n && t.1 == cid).map(|t| t.2);
        if let Seen::Outer { config_id, .. } = ech {
            if let Some(p) = rule(config_id as u16) {
                return (Went::Pool(p), 0);
            }
        }
        if let Some(p) = rule(ANY) {
            return (Went::Pool(p), 1);
        }
    }
    match dflt {
        Some(p) => (Went::Pool(p), 2),
        None => (Went::Refuse, 3),
    }
}

fn cased(r: &mut Rng, name: &[u8]) -> Vec<u8> {
    name.iter().map(|&b| if r.chance(1, 3) { b.to_ascii_uppercase() } else { b }).collect()
}
