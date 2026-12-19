//! What one node's db task says to another's: a run's batch for a database
//! the other node holds, and its answer (`SQLSHARD.md`, "Batches from any
//! node"). A function's run can then be on any node: only its database
//! calls go to the database's owner, as a Worker's D1 calls do.
//!
//! The link is a TCP connection to the owner's health port (the address in
//! its lease), kept open for later batches. It is encrypted and
//! authenticated with a key every node of the cluster holds (`Key`):
//!
//! ```text
//! node → owner   LAB-PEER/1 CLIENT_NONCE\n        (32 random bytes, in hex)
//! owner → node   SERVER_NONCE\n                   (32 random bytes, in hex)
//! then frames    LEN (4 bytes, big-endian) SEALED (LEN bytes)
//! ```
//!
//! Each direction has its own key, `HMAC-SHA256(K, "lab-peer/1 c2s" | CN | SN)`
//! and `... "s2c" ...`, and each frame is sealed with ChaCha20-Poly1305 (ring)
//! under the next number of its direction as the nonce, its length header
//! as associated data. So a frame opens only on that connection, in that
//! direction, in its place: one copied from another connection, sent back
//! the other way, repeated, dropped or reordered fails to open, and the
//! link ends. Whoever lacks the key can neither read a batch nor answer
//! one. The server's fresh nonce keeps an old connection's frames from
//! opening on a new one.
//!
//! A request is the core's tag as the node's own core wrote it, which the
//! owner trusts as it trusts its own core's, then the run's JSON batch:
//!
//! ```text
//! request   TENANT NAME\n BATCH
//! answer    KIND HTTP_ANSWER        (KIND: b'A' an answer to pass on, b'R' retry)
//!           N NODE\n HTTP_ANSWER    (not served here, by run NODE)
//! ```
//!
//! `R` (retry) is certainly not applied: the owner did not serve the
//! database when the batch came, so the node may look again for where it is.
//! `N` is the same, and names the run that answered: if the lease names
//! another run at this address, that run is gone (`dbshard::lease`,
//! "Sooner, when the owner is provably gone").

use alloc::string::{String, ToString};
use alloc::vec::Vec;

use ring::aead::{self, Aad, LessSafeKey, Nonce, UnboundKey};
use ring::hmac;

/// The first bytes a node sends on a link to another's health port.
pub const HELLO: &[u8] = b"LAB-PEER/1 ";
/// The longest frame (a 4 MiB batch, its tag, and room).
pub const MAX_FRAME: usize = (4 << 20) + 4096;
/// The length header of a frame.
pub const HEAD: usize = 4;
/// The Poly1305 tag at the end of each sealed frame.
pub const TAG: usize = 16;

/// The cluster's key: 32 bytes, as 64 hex digits wherever it is kept.
#[derive(Clone, PartialEq, Eq)]
pub struct Key(pub [u8; 32]);

impl core::fmt::Debug for Key {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Key(..)")
    }
}

impl Key {
    /// 64 hex digits (a trailing newline allowed).
    pub fn parse(s: &[u8]) -> Option<Key> {
        let s = s.strip_suffix(b"\n").unwrap_or(s);
        Some(Key(unhex32(s)?))
    }
    pub fn hex(&self) -> String {
        hex(&self.0)
    }
}

/// What a drain request (`POST /drain` on the health port) carries for run
/// `node`: `X-Lab-Drain: HEX`, HMAC-SHA256 of `lab-drain/1 NODE` under the
/// cluster's key. Whoever lacks the key cannot make a node give its
/// databases up, and a token drains only the run it names.
pub fn drain_token(key: &Key, node: &str) -> String {
    let k = hmac::Key::new(hmac::HMAC_SHA256, &key.0);
    hex(hmac::sign(&k, alloc::format!("lab-drain/1 {node}").as_bytes()).as_ref())
}

/// Whether `tag` (hex) is run `node`'s drain token under `key`, compared in
/// constant time.
pub fn drain_ok(key: &Key, node: &str, tag: &[u8]) -> bool {
    let Some(t) = unhex32(tag) else { return false };
    let k = hmac::Key::new(hmac::HMAC_SHA256, &key.0);
    hmac::verify(&k, alloc::format!("lab-drain/1 {node}").as_bytes(), &t).is_ok()
}

pub fn hex(b: &[u8]) -> String {
    const D: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(b.len() * 2);
    for &c in b {
        s.push(D[(c >> 4) as usize] as char);
        s.push(D[(c & 15) as usize] as char);
    }
    s
}

/// Exactly 64 hex digits (either case) as 32 bytes.
pub fn unhex32(s: &[u8]) -> Option<[u8; 32]> {
    if s.len() != 64 {
        return None;
    }
    let d = |c: u8| -> Option<u8> {
        match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            b'A'..=b'F' => Some(c - b'A' + 10),
            _ => None,
        }
    };
    let mut o = [0u8; 32];
    for (i, b) in o.iter_mut().enumerate() {
        *b = d(s[2 * i])? << 4 | d(s[2 * i + 1])?;
    }
    Some(o)
}

/// The client's first line: `HELLO`, its nonce in hex, a newline.
pub fn client_hello(nonce: &[u8; 32]) -> Vec<u8> {
    let mut v = HELLO.to_vec();
    v.extend_from_slice(hex(nonce).as_bytes());
    v.push(b'\n');
    v
}

/// The server's line: its nonce in hex, a newline.
pub fn server_hello(nonce: &[u8; 32]) -> Vec<u8> {
    let mut v = hex(nonce).into_bytes();
    v.push(b'\n');
    v
}

/// A hello line from the bytes read so far (`client_hello` with `HELLO`
/// first, `server_hello` without): `None`, not all of it yet; else the
/// nonce and the bytes it took, or `Err` if it is not one.
pub fn parse_hello(b: &[u8], prefix: &[u8]) -> Option<Result<([u8; 32], usize), ()>> {
    let len = prefix.len() + 64 + 1;
    let n = b.len().min(len);
    // What has come so far must be the start of a hello.
    let p = prefix.len().min(n);
    if b[..p] != prefix[..p] || b[p..n.min(prefix.len() + 64)].iter().any(|c| !c.is_ascii_hexdigit()) {
        return Some(Err(()));
    }
    if b.len() < len {
        return None;
    }
    if b[len - 1] != b'\n' {
        return Some(Err(()));
    }
    Some(unhex32(&b[prefix.len()..prefix.len() + 64]).map(|k| (k, len)).ok_or(()))
}

/// Which end of a link this is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Side {
    /// The node that sends batches.
    Client,
    /// The owner that answers them.
    Server,
}

/// One link's keys and frame numbers, each direction its own.
pub struct Channel {
    seal: LessSafeKey,
    open: LessSafeKey,
    sent: u64,
    got: u64,
}

fn direction_key(key: &Key, label: &[u8], cn: &[u8; 32], sn: &[u8; 32]) -> LessSafeKey {
    let k = hmac::Key::new(hmac::HMAC_SHA256, &key.0);
    let mut c = hmac::Context::with_key(&k);
    c.update(label);
    c.update(cn);
    c.update(sn);
    let t = c.sign();
    LessSafeKey::new(UnboundKey::new(&aead::CHACHA20_POLY1305, t.as_ref()).expect("32 bytes"))
}

fn nonce(n: u64) -> Nonce {
    let mut b = [0u8; 12];
    b[4..].copy_from_slice(&n.to_be_bytes());
    Nonce::assume_unique_for_key(b)
}

impl Channel {
    /// The link between the client whose nonce is `cn` and the server
    /// whose nonce is `sn`, as `side` sees it.
    pub fn new(key: &Key, cn: &[u8; 32], sn: &[u8; 32], side: Side) -> Channel {
        let c2s = direction_key(key, b"lab-peer/1 c2s", cn, sn);
        let s2c = direction_key(key, b"lab-peer/1 s2c", cn, sn);
        let (seal, open) = match side {
            Side::Client => (c2s, s2c),
            Side::Server => (s2c, c2s),
        };
        Channel { seal, open, sent: 0, got: 0 }
    }

    /// `msg` as the next frame this end sends: its length, then it sealed.
    pub fn seal(&mut self, msg: &[u8]) -> Vec<u8> {
        let len = (msg.len() + TAG) as u32;
        let head = len.to_be_bytes();
        let mut v = Vec::with_capacity(HEAD + len as usize);
        v.extend_from_slice(&head);
        let mut body = msg.to_vec();
        self.seal.seal_in_place_append_tag(nonce(self.sent), Aad::from(head), &mut body).expect("a frame under 4 GiB");
        self.sent += 1;
        v.extend_from_slice(&body);
        v
    }

    /// The length of the frame whose header is `head` (its first 4 bytes),
    /// or `Err` if no frame is that long or that short.
    pub fn frame_len(head: [u8; HEAD]) -> Result<usize, ()> {
        let n = u32::from_be_bytes(head) as usize;
        if !(TAG..=MAX_FRAME + TAG).contains(&n) {
            return Err(());
        }
        Ok(n)
    }

    /// The next frame from the other end, `head` its header and `body` the
    /// sealed bytes after it: what it says, or `Err` if it does not open
    /// (the wrong key, a frame out of place, or changed on the way). After
    /// an `Err` the link is no good: the caller drops it.
    pub fn open(&mut self, head: [u8; HEAD], body: &[u8]) -> Result<Vec<u8>, ()> {
        if Self::frame_len(head)? != body.len() {
            return Err(());
        }
        let mut b = body.to_vec();
        let n = self.open.open_in_place(nonce(self.got), Aad::from(head), &mut b).map_err(|_| ())?.len();
        self.got += 1;
        b.truncate(n);
        Ok(b)
    }
}

/// A batch sent to the owner: the core's tag on the node it came from,
/// and the run's request body (JSON, `wire::parse_request`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Request {
    pub tenant: String,
    pub name: String,
    pub body: Vec<u8>,
}

fn word_ok(w: &str) -> bool {
    !w.is_empty() && w.len() <= 128 && w.bytes().all(|c| c.is_ascii_graphic())
}

impl Request {
    pub fn encode(&self) -> Vec<u8> {
        let mut v = alloc::format!("{} {}\n", self.tenant, self.name).into_bytes();
        v.extend_from_slice(&self.body);
        v
    }

    pub fn decode(b: &[u8]) -> Option<Request> {
        let end = b.iter().take(400).position(|&c| c == b'\n')?;
        let line = core::str::from_utf8(&b[..end]).ok()?;
        let mut w = line.split(' ');
        let tenant = w.next().filter(|t| word_ok(t))?.to_string();
        let name = w.next().filter(|t| word_ok(t))?.to_string();
        if w.next().is_some() {
            return None;
        }
        Some(Request { tenant, name, body: b[end + 1..].to_vec() })
    }
}

/// What the owner answered a batch sent to it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Reply {
    /// An answer for the run, as `wire::http_answer` gave it.
    Answer(Vec<u8>),
    /// Certainly not applied: the owner did not serve the database. The run
    /// gets these bytes if the node gives up.
    Retry(Vec<u8>),
    /// The same, from a db task that does not serve the database at all: the
    /// run that answered (its name in leases).
    NotHere(String, Vec<u8>),
}

impl Reply {
    pub fn encode(&self) -> Vec<u8> {
        let (k, b) = match self {
            Reply::Answer(b) => (b'A', b),
            Reply::Retry(b) => (b'R', b),
            Reply::NotHere(node, b) => {
                let mut v = alloc::format!("N{node}\n").into_bytes();
                v.extend_from_slice(b);
                return v;
            }
        };
        let mut v = Vec::with_capacity(1 + b.len());
        v.push(k);
        v.extend_from_slice(b);
        v
    }

    pub fn decode(b: &[u8]) -> Option<Reply> {
        let (&k, rest) = b.split_first()?;
        if k == b'N' {
            let end = rest.iter().take(130).position(|&c| c == b'\n')?;
            let node = core::str::from_utf8(&rest[..end]).ok().filter(|n| word_ok(n))?.to_string();
            let http = &rest[end + 1..];
            return http.starts_with(b"HTTP/1.1 ").then(|| Reply::NotHere(node, http.to_vec()));
        }
        if !rest.starts_with(b"HTTP/1.1 ") {
            return None;
        }
        match k {
            b'A' => Some(Reply::Answer(rest.to_vec())),
            b'R' => Some(Reply::Retry(rest.to_vec())),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    fn pair(key: &Key, other: &Key) -> (Channel, Channel) {
        let (cn, sn) = ([1u8; 32], [2u8; 32]);
        (Channel::new(key, &cn, &sn, Side::Client), Channel::new(other, &cn, &sn, Side::Server))
    }

    fn split(f: &[u8]) -> ([u8; HEAD], &[u8]) {
        (f[..HEAD].try_into().unwrap(), &f[HEAD..])
    }

    #[test]
    fn frames_open_at_the_other_end_in_order_both_ways() {
        let k = Key([7; 32]);
        let (mut c, mut s) = pair(&k, &k);
        for i in 0..50u32 {
            let msg = vec![i as u8; i as usize * 37];
            let f = c.seal(&msg);
            assert_eq!(f.len(), HEAD + msg.len() + TAG);
            let (h, b) = split(&f);
            assert_eq!(Channel::frame_len(h), Ok(b.len()));
            assert_eq!(s.open(h, b).unwrap(), msg);
            let back = s.seal(b"answer");
            let (h, b) = split(&back);
            assert_eq!(c.open(h, b).unwrap(), b"answer");
        }
    }

    #[test]
    fn a_frame_opens_only_with_the_key_on_its_link_in_its_place_and_direction() {
        let k = Key([7; 32]);
        // The wrong key.
        let (mut c, mut s) = pair(&k, &Key([8; 32]));
        let f = c.seal(b"batch");
        let (h, b) = split(&f);
        assert!(s.open(h, b).is_err(), "another key");
        // Any bit changed, the header's too.
        let (mut c, _) = pair(&k, &k);
        let f = c.seal(b"INSERT INTO t VALUES (1)");
        for i in 0..f.len() * 8 {
            let mut g = f.clone();
            g[i / 8] ^= 1 << (i % 8);
            let (_, mut s) = pair(&k, &k);
            let (h, b) = split(&g);
            assert!(s.open(h, b).is_err(), "bit {i}");
        }
        // Replayed, or out of order.
        let (mut c, mut s) = pair(&k, &k);
        let (f1, f2) = (c.seal(b"one"), c.seal(b"two"));
        let (h2, b2) = split(&f2);
        assert!(pair(&k, &k).1.open(h2, b2).is_err(), "the second frame first");
        let (h1, b1) = split(&f1);
        assert_eq!(s.open(h1, b1).unwrap(), b"one");
        assert!(s.open(h1, b1).is_err(), "the first again");
        // Sent back the way it came: the other direction's key.
        let (mut c, _) = pair(&k, &k);
        let f = c.seal(b"reflected");
        let (h, b) = split(&f);
        assert!(pair(&k, &k).0.open(h, b).is_err());
        // On another link (another server nonce).
        let mut c = Channel::new(&k, &[1; 32], &[2; 32], Side::Client);
        let mut s = Channel::new(&k, &[1; 32], &[3; 32], Side::Server);
        let f = c.seal(b"batch");
        let (h, b) = split(&f);
        assert!(s.open(h, b).is_err(), "another link's frame");
        // A length that is not the body's, or out of bounds.
        let (mut c, mut s) = pair(&k, &k);
        let f = c.seal(b"batch");
        let (h, b) = split(&f);
        assert!(s.open(h, &b[..b.len() - 1]).is_err());
        assert!(Channel::frame_len(0u32.to_be_bytes()).is_err());
        assert!(Channel::frame_len(((MAX_FRAME + TAG + 1) as u32).to_be_bytes()).is_err());
        assert!(Channel::frame_len(u32::MAX.to_be_bytes()).is_err());
    }

    #[test]
    fn hellos_and_keys_parse_strictly() {
        let n = [0xab; 32];
        let h = client_hello(&n);
        assert_eq!(parse_hello(&h, HELLO), Some(Ok((n, h.len()))));
        let mut more = h.clone();
        more.extend_from_slice(b"\x00\x00\x00\x10");
        assert_eq!(parse_hello(&more, HELLO), Some(Ok((n, h.len()))), "frames may follow");
        for k in 0..h.len() {
            assert_eq!(parse_hello(&h[..k], HELLO), None, "{k} bytes: not all of it yet");
        }
        assert_eq!(parse_hello(b"GET /status HTTP/1.1\r\n", HELLO), Some(Err(())), "not a hello");
        assert_eq!(parse_hello(b"LAB-PEER/1 zz", HELLO), Some(Err(())), "not hex: refused at once");
        let mut bad = h.clone();
        *bad.last_mut().unwrap() = b' ';
        assert_eq!(parse_hello(&bad, HELLO), Some(Err(())));
        let s = server_hello(&n);
        assert_eq!(parse_hello(&s, b""), Some(Ok((n, 65))));
        assert_eq!(Key::parse(Key([0x5a; 32]).hex().as_bytes()), Some(Key([0x5a; 32])));
        assert_eq!(Key::parse(b"5A5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a\n"), Some(Key([0x5a; 32])));
        assert_eq!(Key::parse(&[b'0'; 63]), None);
        assert_eq!(Key::parse(&[b'0'; 65]), None);
        assert_eq!(Key::parse(&[b'g'; 64]), None);
    }

    #[test]
    fn requests_and_replies_round_trip_and_refuse_what_is_not_one() {
        let r = Request { tenant: "20".into(), name: "alpha".into(), body: b"{\"batch\": []}\n x".to_vec() };
        assert_eq!(Request::decode(&r.encode()), Some(r));
        for bad in [&b"20\n{}"[..], b"20 alpha 1\n{}", b"20 alpha \n{}", b"20  alpha\n{}", b"20 alpha", b" alpha\n", b"20 al\xffpha\n"] {
            assert_eq!(Request::decode(bad), None, "{:?}", core::str::from_utf8(bad));
        }
        let a = Reply::Answer(b"HTTP/1.1 200 OK\r\n\r\n".to_vec());
        assert_eq!(Reply::decode(&a.encode()), Some(a));
        let n = Reply::NotHere("node2-0a1b2c3d".into(), b"HTTP/1.1 503 Service Unavailable\r\n\r\n".to_vec());
        assert_eq!(Reply::decode(&n.encode()), Some(n));
        assert_eq!(Reply::decode(b"Nnode2\nnot http"), None);
        assert_eq!(Reply::decode(b"Nno newline HTTP/1.1 503"), None);
        assert_eq!(Reply::decode(b"Nnode two\nHTTP/1.1 503 x"), None, "a run's name is one word");
        let (k, other) = (Key([7; 32]), Key([8; 32]));
        let tok = drain_token(&k, "node1-00ff");
        assert!(drain_ok(&k, "node1-00ff", tok.as_bytes()));
        assert!(!drain_ok(&other, "node1-00ff", tok.as_bytes()), "another key");
        assert!(!drain_ok(&k, "node1-00fe", tok.as_bytes()), "another run");
        assert!(!drain_ok(&k, "node1-00ff", &tok.as_bytes()[1..]), "cut short");
        let t = Reply::Retry(b"HTTP/1.1 503 Service Unavailable\r\n\r\n".to_vec());
        assert_eq!(Reply::decode(&t.encode()), Some(t));
        assert_eq!(Reply::decode(b"XHTTP/1.1 200 OK"), None);
        assert_eq!(Reply::decode(b"Anope"), None);
        assert_eq!(Reply::decode(b""), None);
    }
}
