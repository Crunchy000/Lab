//! WebSockets through the shared gateway (`gateway.rs`'s upgrade, `ws.rs`'s
//! `Session`, both verified), driven the way the relay drives them, with
//! every input chosen by the fuzzer, against references written here from
//! RFC 6455:
//!
//! * the handshake: a client's opening handshake, its link opened, the
//!   handler's `101` (with a forged `Sec-WebSocket-Accept` and extensions
//!   of its own) becomes exactly RFC 6455 4.2.2's answer, its accept value
//!   computed here (SHA-1 from FIPS 180-4, base64 from RFC 4648), the
//!   handler's other lines kept; what either side sent past the heads is
//!   handed on whole;
//! * then a session: the client's frames (masked, fragmented, with pings,
//!   pongs and a close among them, in pieces) and the handler's records
//!   (fragmented too, a close among them), now and then one of either
//!   that breaks a rule, and the timer. What the handler is sent parses as
//!   records and what the client is sent parses as RFC 6455 server frames
//!   (unmasked, the fewest length bytes, control frames whole and short);
//!   the handler gets exactly the client's data and close frames, in
//!   order, unmasked; the client gets exactly the handler's records, and a
//!   pong for its pings (some may be dropped, never invented); nothing
//!   follows a close either way; a broken frame is answered with a close
//!   of the code RFC 6455 gives for it (1002, or 1009 for a message that
//!   is too big; 1011 for a handler's broken record).
#![no_main]

use core_fuzz::gateway::{Conn, Step, Then};
use core_fuzz::ws::{Session, MAX_MSG};
use core_fuzz::Input;
use libfuzzer_sys::fuzz_target;

// ---------------------------------------------------------------- SHA-1 --

/// SHA-1 (FIPS 180-4 6.1), for the accept value only.
fn sha1(m: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0];
    let mut msg = m.to_vec();
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&((m.len() as u64) * 8).to_be_bytes());
    for block in msg.chunks(64) {
        let mut w = [0u32; 80];
        for t in 0..16 {
            w[t] = u32::from_be_bytes([block[4 * t], block[4 * t + 1], block[4 * t + 2], block[4 * t + 3]]);
        }
        for t in 16..80 {
            w[t] = (w[t - 3] ^ w[t - 8] ^ w[t - 14] ^ w[t - 16]).rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = h;
        for (t, &wt) in w.iter().enumerate() {
            let (f, k) = match t {
                0..=19 => ((b & c) | (!b & d), 0x5A827999),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDC),
                _ => (b ^ c ^ d, 0xCA62C1D6),
            };
            let tmp = a.rotate_left(5).wrapping_add(f).wrapping_add(e).wrapping_add(k).wrapping_add(wt);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = tmp;
        }
        for (x, y) in h.iter_mut().zip([a, b, c, d, e]) {
            *x = x.wrapping_add(y);
        }
    }
    let mut out = [0u8; 20];
    for (i, x) in h.iter().enumerate() {
        out[4 * i..4 * i + 4].copy_from_slice(&x.to_be_bytes());
    }
    out
}

/// Base64 with padding (RFC 4648 4).
fn base64(b: &[u8]) -> Vec<u8> {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = Vec::new();
    for c in b.chunks(3) {
        let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
        out.push(A[(n >> 18) as usize & 63]);
        out.push(A[(n >> 12) as usize & 63]);
        out.push(if c.len() > 1 { A[(n >> 6) as usize & 63] } else { b'=' });
        out.push(if c.len() > 2 { A[n as usize & 63] } else { b'=' });
    }
    out
}

/// RFC 6455 4.2.2: base64(SHA-1(key + the GUID)).
fn accept(key: &[u8]) -> Vec<u8> {
    let mut m = key.to_vec();
    m.extend_from_slice(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
    base64(&sha1(&m))
}

// --------------------------------------------------- frames and records --

#[derive(Clone, Debug, PartialEq)]
struct Msg {
    fin: bool,
    op: u8,
    p: Vec<u8>,
}

/// A client frame (RFC 6455 5.2): masked, the length in the fewest bytes,
/// unless `form` says otherwise (7, 16 or 64 bits).
fn client_frame(out: &mut Vec<u8>, b0: u8, p: &[u8], key: [u8; 4], masked: bool, form: Option<u8>) {
    out.push(b0);
    let m = if masked { 0x80 } else { 0 };
    let n = p.len() as u64;
    match form.unwrap_or(if n < 126 { 7 } else if n < 65536 { 16 } else { 64 }) {
        7 => out.push(m | n as u8),
        16 => {
            out.push(m | 126);
            out.extend_from_slice(&(n as u16).to_be_bytes());
        }
        _ => {
            out.push(m | 127);
            out.extend_from_slice(&n.to_be_bytes());
        }
    }
    if masked {
        out.extend_from_slice(&key);
        out.extend(p.iter().enumerate().map(|(i, &b)| b ^ key[i % 4]));
    } else {
        out.extend_from_slice(p);
    }
}

fn record(out: &mut Vec<u8>, fin: bool, op: u8, p: &[u8]) {
    out.push(if fin { 0x80 } else { 0 } | op);
    out.extend_from_slice(&(p.len() as u32).to_be_bytes());
    out.extend_from_slice(p);
}

/// Records as a handler reads them; whether the last was cut short.
fn read_records(s: &[u8]) -> (Vec<Msg>, bool) {
    let mut v = Vec::new();
    let mut at = 0;
    while at < s.len() {
        if s.len() - at < 5 {
            return (v, true);
        }
        let b0 = s[at];
        assert_eq!(b0 & 0x70, 0, "a record's first byte is FIN and an opcode");
        let op = b0 & 0x0f;
        assert!(matches!(op, 0 | 1 | 2 | 8), "a record of opcode {op}");
        let n = u32::from_be_bytes([s[at + 1], s[at + 2], s[at + 3], s[at + 4]]) as usize;
        assert!(n as u64 <= MAX_MSG, "a record of {n} bytes");
        if op == 8 {
            assert!(b0 & 0x80 != 0 && n <= 125, "a close record that is not one whole close frame");
        }
        if s.len() - at - 5 < n {
            return (v, true);
        }
        v.push(Msg { fin: b0 & 0x80 != 0, op, p: s[at + 5..at + 5 + n].to_vec() });
        at += 5 + n;
    }
    (v, false)
}

/// Server frames as a client reads them (RFC 6455 5.2: never masked, no
/// reserved bit, the fewest length bytes, control frames whole and at most
/// 125 bytes); whether the last was cut short.
fn read_frames(s: &[u8]) -> (Vec<Msg>, bool) {
    let mut v = Vec::new();
    let mut at = 0;
    while at < s.len() {
        if s.len() - at < 2 {
            return (v, true);
        }
        let (b0, b1) = (s[at], s[at + 1]);
        assert_eq!(b0 & 0x70, 0, "a reserved bit in a server frame");
        assert_eq!(b1 & 0x80, 0, "a masked server frame");
        let op = b0 & 0x0f;
        assert!(matches!(op, 0 | 1 | 2 | 8 | 9 | 10), "a server frame of opcode {op}");
        let (n, h) = match b1 & 0x7f {
            126 => {
                if s.len() - at < 4 {
                    return (v, true);
                }
                let n = u16::from_be_bytes([s[at + 2], s[at + 3]]) as u64;
                assert!(n >= 126, "a 16-bit length for {n} bytes");
                (n, 4)
            }
            127 => {
                if s.len() - at < 10 {
                    return (v, true);
                }
                let n = u64::from_be_bytes(s[at + 2..at + 10].try_into().unwrap());
                assert!(n >= 65536, "a 64-bit length for {n} bytes");
                (n, 10)
            }
            n => (n as u64, 2),
        };
        assert!(n <= MAX_MSG, "a server frame of {n} bytes");
        if op >= 8 {
            assert!(b0 & 0x80 != 0 && n <= 125, "a control frame cut up or too long");
        }
        let n = n as usize;
        if s.len() - at - h < n {
            return (v, true);
        }
        v.push(Msg { fin: b0 & 0x80 != 0, op, p: s[at + h..at + h + n].to_vec() });
        at += h + n;
    }
    (v, false)
}

fn close_code(p: &[u8]) -> Option<u16> {
    (p.len() >= 2).then(|| u16::from_be_bytes([p[0], p[1]]))
}

// ------------------------------------------------------------- scripts --

/// A rule a client frame breaks, and the close code RFC 6455 gives it.
#[derive(Clone, Copy, Debug)]
enum Broken {
    Unmasked,
    Reserved,
    UnknownOp,
    LongPing,
    CutPing,
    LoneContinuation,
    DataInFragments,
    LongLength,
    TooBig,
    BadCloseCode,
    OneByteClose,
}

impl Broken {
    fn codes(self) -> &'static [u16] {
        match self {
            Broken::TooBig => &[1009],
            // The fewest bytes, or a length past the message limit.
            Broken::LongLength => &[1002, 1009],
            _ => &[1002],
        }
    }
}

struct Client {
    bytes: Vec<u8>,
    /// Where each frame ends in `bytes`, with what the handler should get
    /// for it (data and close frames), and the ping it carries.
    ends: Vec<(usize, Option<Msg>, Option<Vec<u8>>)>,
    /// The broken frame: where it ends, and the rule.
    broken: Option<(usize, Broken)>,
    closes: bool,
}

fn payload(inp: &mut Input, max: usize) -> Vec<u8> {
    let n = match inp.below(12) {
        0 => 0,
        1 => 125 + inp.below(3),
        2 => 65535 + inp.below(3).min(max.saturating_sub(65535)),
        _ => inp.below(200),
    }
    .min(max);
    (0..n).map(|i| (i as u8).wrapping_mul(31) ^ inp.u8()).collect()
}

fn client_script(inp: &mut Input) -> Client {
    let mut c = Client { bytes: Vec::new(), ends: Vec::new(), broken: None, closes: false };
    let key = |inp: &mut Input| [inp.u8(), inp.u8(), inp.u8(), inp.u8()];
    let mut frag = false; // a fragmented message open
    for _ in 0..inp.below(12) {
        if inp.below(16) == 0 {
            let b = match inp.below(11) {
                0 => Broken::Unmasked,
                1 => Broken::Reserved,
                2 => Broken::UnknownOp,
                3 => Broken::LongPing,
                4 => Broken::CutPing,
                5 => Broken::LoneContinuation,
                6 => Broken::DataInFragments,
                7 => Broken::LongLength,
                8 => Broken::TooBig,
                9 => Broken::BadCloseCode,
                _ => Broken::OneByteClose,
            };
            let k = key(inp);
            let out = &mut c.bytes;
            match b {
                Broken::Unmasked => client_frame(out, 0x81, b"hi", k, false, None),
                Broken::Reserved => client_frame(out, 0x81 | (0x10 << inp.below(3)), b"hi", k, true, None),
                Broken::UnknownOp => client_frame(out, 0x80 | [3u8, 4, 7, 11, 15][inp.below(5)], b"", k, true, None),
                Broken::LongPing => client_frame(out, 0x89, &[7u8; 126], k, true, None),
                Broken::CutPing => client_frame(out, 0x09, b"p", k, true, None),
                Broken::LoneContinuation if !frag => client_frame(out, 0x80, b"x", k, true, None),
                Broken::DataInFragments if frag => client_frame(out, 0x82, b"x", k, true, None),
                Broken::LoneContinuation | Broken::DataInFragments => {
                    // Not broken where we are: break it another way.
                    client_frame(out, 0x81, b"hi", k, false, None);
                    let at = c.bytes.len();
                    c.broken = Some((at, Broken::Unmasked));
                    return c;
                }
                Broken::LongLength => client_frame(out, 0x81, b"short", k, true, Some([16, 64][inp.below(2)])),
                Broken::TooBig => {
                    // Only the header: the gateway answers before the payload.
                    out.push(0x82);
                    out.push(0xff);
                    out.extend_from_slice(&(MAX_MSG + 1 + inp.below(1000) as u64).to_be_bytes());
                    out.extend_from_slice(&k);
                }
                Broken::BadCloseCode => {
                    let code = [0u16, 999, 1004, 1005, 1006, 1015, 2000, 2999, 5000][inp.below(9)];
                    client_frame(out, 0x88, &code.to_be_bytes(), k, true, None);
                }
                Broken::OneByteClose => client_frame(out, 0x88, b"x", k, true, None),
            }
            c.broken = Some((c.bytes.len(), b));
            return c;
        }
        let k = key(inp);
        match inp.below(8) {
            0 => {
                let p = payload(inp, 125);
                client_frame(&mut c.bytes, 0x89, &p, k, true, None);
                c.ends.push((c.bytes.len(), None, Some(p)));
            }
            1 => {
                let p = payload(inp, 125);
                client_frame(&mut c.bytes, 0x8a, &p, k, true, None);
                c.ends.push((c.bytes.len(), None, None));
            }
            _ => {
                let op = if frag { 0 } else { 1 + inp.below(2) as u8 };
                let fin = inp.below(3) != 0;
                let p = payload(inp, 70000);
                client_frame(&mut c.bytes, if fin { 0x80 } else { 0 } | op, &p, k, true, None);
                c.ends.push((c.bytes.len(), Some(Msg { fin, op, p }), None));
                frag = !fin;
            }
        }
    }
    if inp.below(3) == 0 {
        let k = key(inp);
        let mut p = [1000u16, 1001, 3000, 4999][inp.below(4)].to_be_bytes().to_vec();
        p.extend_from_slice(&payload(inp, 20));
        if inp.below(5) == 0 {
            p.clear();
        }
        client_frame(&mut c.bytes, 0x88, &p, k, true, None);
        c.ends.push((c.bytes.len(), Some(Msg { fin: true, op: 8, p }), None));
        c.closes = true;
    }
    c
}

struct Handler {
    bytes: Vec<u8>,
    msgs: Vec<Msg>,
    /// Where a broken record starts.
    broken: Option<usize>,
    closes: bool,
}

fn handler_script(inp: &mut Input) -> Handler {
    let mut h = Handler { bytes: Vec::new(), msgs: Vec::new(), broken: None, closes: false };
    let mut frag = false;
    for _ in 0..inp.below(10) {
        if inp.below(20) == 0 {
            h.broken = Some(h.bytes.len());
            let b = &mut h.bytes;
            match inp.below(5) {
                0 => record(b, true, 9, b""),
                1 => record(b, true, [3u8, 10, 15][inp.below(3)], b"x"),
                2 => {
                    b.push(0x82);
                    b.extend_from_slice(&(MAX_MSG as u32 + 1).to_be_bytes());
                }
                3 => record(b, false, 8, &1000u16.to_be_bytes()),
                _ => {
                    b.push(0x82 | 0x40);
                    b.extend_from_slice(&1u32.to_be_bytes());
                    b.push(0);
                }
            }
            return h;
        }
        let op = if frag { 0 } else { 1 + inp.below(2) as u8 };
        let fin = inp.below(3) != 0;
        let p = payload(inp, 70000);
        record(&mut h.bytes, fin, op, &p);
        h.msgs.push(Msg { fin, op, p });
        frag = !fin;
    }
    if inp.below(3) == 0 {
        let mut p = [1000u16, 1001, 4000][inp.below(3)].to_be_bytes().to_vec();
        p.extend_from_slice(b"bye");
        record(&mut h.bytes, true, 8, &p);
        h.msgs.push(Msg { fin: true, op: 8, p });
        h.closes = true;
    }
    h
}

// ------------------------------------------------------------ handshake --

/// The handshake through `gateway::Conn`; the client's and the handler's
/// bytes past their heads (what the session starts from).
fn handshake(inp: &mut Input, client_extra: &[u8], handler_extra: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let raw: Vec<u8> = if inp.below(8) == 0 { b"the sample nonce".to_vec() } else { (0..16).map(|_| inp.u8()).collect() };
    let key = base64(&raw);
    if raw == b"the sample nonce" {
        assert_eq!(accept(&key), b"s3pPLMBiTxaQ9kYGzzhZRbK+xOo=", "RFC 6455 1.3's example");
    }
    let mut req = Vec::new();
    req.extend_from_slice(b"GET /chat HTTP/1.1\r\nHost: acme.example\r\nUpgrade: websocket\r\nConnection: keep-alive, Upgrade\r\nSec-WebSocket-Key: ");
    req.extend_from_slice(&key);
    req.extend_from_slice(b"\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: chat\r\n\r\n");
    let head_len = req.len();
    let mut cl = req.clone();
    cl.extend_from_slice(client_extra);
    let mut hd = b"HTTP/1.1 101 Switching Protocols\r\nSec-WebSocket-Accept: forged\r\nSec-WebSocket-Protocol: chat\r\nSec-WebSocket-Extensions: permessage-deflate\r\nConnection: close\r\nX-Kept: 1\r\n\r\n".to_vec();
    let hhead = hd.len();
    hd.extend_from_slice(handler_extra);

    let mut c = Conn::new();
    let mut step: Step = c.next();
    let mut to_handler = Vec::new();
    let mut to_client = Vec::new();
    let (mut sent, mut hsent) = (0, 0);
    let mut gen = None;
    for _ in 0..10_000 {
        to_handler.extend_from_slice(&step.to_handler);
        to_client.extend_from_slice(&step.to_client);
        match step.then {
            Then::Upgrade => {
                assert!(c.is_upgraded());
                // The request's head went to the handler, nothing after it.
                assert_eq!(to_handler, req, "the handler got more or less than the handshake's head");
                let mut want = b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ".to_vec();
                want.extend_from_slice(&accept(&key));
                want.extend_from_slice(b"\r\nSec-WebSocket-Protocol: chat\r\nX-Kept: 1\r\n\r\n");
                assert_eq!(String::from_utf8_lossy(&to_client), String::from_utf8_lossy(&want), "the 101 the client got");
                assert_eq!(c.client_rest(), &cl[head_len..sent], "the client's bytes past its head");
                assert_eq!(c.handler_rest(), &hd[hhead..hsent], "the handler's bytes past its 101");
                let mut cr = c.client_rest().to_vec();
                cr.extend_from_slice(&cl[sent..]);
                let mut hr = c.handler_rest().to_vec();
                hr.extend_from_slice(&hd[hsent..]);
                return (cr, hr);
            }
            Then::Go => step = c.next(),
            Then::Open => {
                assert_eq!(c.tenant(), b"acme");
                gen = Some(c.gen());
                step = c.linked(c.gen());
            }
            Then::Wait => {
                let wc = c.wants_client() && sent < cl.len();
                let wh = c.wants_handler() && gen.is_some() && hsent < hd.len() && to_handler.len() >= head_len;
                if wh && (!wc || inp.bool()) {
                    let m = 1 + inp.below(hd.len() - hsent);
                    step = c.handler(gen.unwrap(), &hd[hsent..hsent + m]);
                    hsent += m;
                } else if wc {
                    let m = 1 + inp.below(cl.len() - sent);
                    step = c.client(&cl[sent..sent + m]);
                    sent += m;
                } else {
                    panic!("the handshake stalled: {} of {} client bytes, {} of {} handler bytes", sent, cl.len(), hsent, hd.len());
                }
            }
            _ => panic!("the handshake ended after {:?}", String::from_utf8_lossy(&to_client)),
        }
    }
    panic!("no progress");
}

// -------------------------------------------------------------- session --

fuzz_target!(|data: &[u8]| {
    let mut inp = Input(data);
    let cs = client_script(&mut inp);
    let hs = handler_script(&mut inp);
    // Some of each side's bytes come with the heads (the same TCP segment).
    let ck = inp.below(cs.bytes.len() + 1).min(if inp.bool() { 0 } else { usize::MAX });
    let hk = inp.below(hs.bytes.len() + 1).min(if inp.bool() { 0 } else { usize::MAX });
    let ck = ck.min(cs.bytes.len());
    let hk = hk.min(hs.bytes.len());
    let (mut cl, mut hd) = handshake(&mut inp, &cs.bytes[..ck], &hs.bytes[..hk]);
    cl.extend_from_slice(&cs.bytes[ck..]);
    hd.extend_from_slice(&hs.bytes[hk..]);
    assert_eq!(cl, cs.bytes);
    assert_eq!(hd, hs.bytes);

    let mut s = Session::new();
    let mut th: Vec<u8> = Vec::new(); // what the handler got
    let mut tc: Vec<u8> = Vec::new(); // what the client got
    let mut shut = false;
    let (mut sent, mut hsent) = (0usize, 0usize);
    let mut quiet_idles = 0; // idles since the client last sent
    let mut ended: Option<bool> = None; // Some(reset)
    let apply = |step: Step, th: &mut Vec<u8>, tc: &mut Vec<u8>, shut: &mut bool| -> Option<bool> {
        assert!(!(*shut && !step.to_handler.is_empty()), "bytes to the handler after its link was shut");
        th.extend_from_slice(&step.to_handler);
        *shut |= step.shut_handler;
        tc.extend_from_slice(&step.to_client);
        match step.then {
            Then::Wait => None,
            Then::Close => Some(false),
            Then::Reset => {
                assert!(step.to_client.is_empty() && step.to_handler.is_empty(), "a reset that sends");
                Some(true)
            }
            _ => panic!("a session step that is not Wait, Close or Reset"),
        }
    };
    let mut steps = 0;
    while ended.is_none() && (sent < cl.len() || hsent < hd.len()) {
        steps += 1;
        assert!(steps < 100_000, "no progress");
        let wc = s.wants_client() && sent < cl.len();
        let wh = s.wants_handler() && hsent < hd.len();
        let pick = inp.below(40);
        let step = if pick == 0 {
            // The timer: a ping, or (a ping unanswered) a reset.
            quiet_idles += 1;
            s.idle()
        } else if wh && (!wc || inp.bool()) {
            let m = 1 + inp.below(hd.len() - hsent);
            hsent += m;
            s.handler(&hd[hsent - m..hsent])
        } else if wc {
            let m = 1 + inp.below(cl.len() - sent);
            sent += m;
            quiet_idles = 0;
            s.client(&cl[sent - m..sent])
        } else {
            break;
        };
        ended = apply(step, &mut th, &mut tc, &mut shut);
    }
    let all_in = sent == cl.len() && hsent == hd.len();
    let open_after = ended.is_none();
    // The ends: the handler's link, then the client's.
    if ended.is_none() {
        ended = apply(s.handler_eof(), &mut th, &mut tc, &mut shut);
    }
    if ended.is_none() {
        ended = apply(s.client_eof(), &mut th, &mut tc, &mut shut);
    }
    let reset = ended.expect("the client's end did not end the session");
    assert!(s.wants_client() == false && s.wants_handler() == false, "a session that ended still wants bytes");

    // What the handler got: records, nothing after a close.
    let (recs, cut) = read_records(&th);
    if let Some(i) = recs.iter().position(|m| m.op == 8) {
        assert_eq!(i, recs.len() - 1, "a record after the close record");
        assert!(!cut, "bytes after the close record");
    }
    // ... exactly the client's data and close frames, in order: a prefix,
    // since the gateway stops forwarding once the handler or it has
    // closed, and the client's close (which goes on even after data that
    // came after the gateway's own close was dropped, RFC 6455 5.5.1).
    let want: Vec<Msg> = cs.ends.iter().filter_map(|(_, m, _)| m.clone()).collect();
    let body = match recs.last() {
        Some(m) if m.op == 8 => {
            assert_eq!(Some(m), want.last(), "a close record that is not the client's close");
            &recs[..recs.len() - 1]
        }
        _ => &recs[..],
    };
    assert!(body.len() <= want.len() && body[..] == want[..body.len()], "the handler got other records than the client's frames:\n{:?}\n{:?}", recs, want);
    if cut {
        // The one part way is the next of the client's, so far.
        let next = &want[recs.len()];
        let at: usize = recs.iter().map(|m| 5 + m.p.len()).sum();
        let part = &th[at..];
        let mut whole = Vec::new();
        record(&mut whole, next.fin, next.op, &next.p);
        assert!(whole.starts_with(part), "the record part way is not the client's next frame");
    }
    // What the client got: server frames, nothing after a close.
    let (frames, fcut) = read_frames(&tc);
    assert!(!fcut || reset, "a server frame cut short, and the connection closed (not reset)");
    if let Some(i) = frames.iter().position(|m| m.op == 8) {
        assert_eq!(i, frames.len() - 1, "a frame after the close frame");
        assert!(!fcut, "bytes after the close frame");
    }
    // ... the handler's records as frames, in order (a prefix).
    let data: Vec<&Msg> = frames.iter().filter(|m| m.op <= 2).collect();
    let hwant: Vec<&Msg> = hs.msgs.iter().filter(|m| m.op <= 2).collect();
    assert!(data.len() <= hwant.len() && data[..] == hwant[..data.len()], "the client got other frames than the handler's records");
    // ... pongs for its pings, some perhaps dropped, none invented; the
    // gateway's own pings empty.
    let pings: Vec<&Vec<u8>> = cs.ends.iter().filter_map(|(_, _, p)| p.as_ref()).collect();
    let mut k = 0;
    for f in frames.iter() {
        match f.op {
            10 => {
                while k < pings.len() && *pings[k] != f.p {
                    k += 1;
                }
                assert!(k < pings.len(), "a pong for no ping of the client's");
                k += 1;
            }
            9 => assert!(f.p.is_empty(), "the gateway's ping carries a payload"),
            _ => {}
        }
    }
    let close = frames.last().filter(|m| m.op == 8);
    if let Some(c) = close {
        assert!(c.p.is_empty() || c.p.len() >= 2, "a close frame with one byte");
    }

    // Nothing went wrong and neither side closed:
    // the handler got all of the client's frames and the client all of
    // the handler's records.
    if all_in && open_after && cs.broken.is_none() && hs.broken.is_none() && !cs.closes && !hs.closes {
        assert_eq!(recs, want, "the handler did not get every frame");
        assert_eq!(data, hwant, "the client did not get every record");
        assert!(!cut && !fcut);
    }
    // A client frame that broke a rule, the first thing to end the
    // session (no close from either side, no reset before it): answered
    // with a close of the code for it.
    if let Some((end, b)) = cs.broken {
        let first = !hs.closes && hs.broken.is_none() && !cs.closes && sent >= end;
        if first && !reset && quiet_idles == 0 {
            let c = close.expect("a broken frame not answered with a close");
            let code = close_code(&c.p).expect("a close for a broken frame with no code");
            assert!(b.codes().contains(&code), "{:?} answered with {code}", b);
        }
    }
    // A handler's broken record, the first thing to end the session:
    // 1011 to the client, or a reset.
    if let Some(at) = hs.broken {
        if hsent >= at + 5 && cs.broken.is_none() && !cs.closes && !hs.closes && !reset && quiet_idles == 0 {
            let c = close.expect("a broken record not answered with a close");
            assert_eq!(close_code(&c.p), Some(1011), "a broken record answered with another code");
        }
    }
});
