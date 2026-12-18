//! The shared gateway's verified HTTP/1.1 heads (`h1.rs`, `gateway.rs`):
//! `parse_head` (a load balancer's request), `response_head` and
//! `resp_field` (a handler's response) against a reference written here,
//! line by line, from RFC 9112 (sections 2.2, 3, 5, 6.3) and the strict
//! rules `h1.rs` states: the same answer, the same status code for a
//! refusal, the same end, tenant, body length, HEAD and `Connection: close`
//! on heads built from the input (then perhaps broken in one byte, or cut
//! short) and on any bytes. Every strict prefix of a whole head is `More`
//! (the gateway waits, never decides early), and bytes after the head never
//! change the answer. An Upgrade line is taken only as RFC 6455 4.1's
//! WebSocket handshake (its key where the head says), and a handler's
//! `101` only when the request asked to upgrade.
#![no_main]

use core_fuzz::h1::{self, Keep, Parse, Resp, MAX_BODY, MAX_HEAD, MAX_METHOD, MAX_NAME, MAX_TENANT};
use core_fuzz::Input;
use libfuzzer_sys::fuzz_target;

#[derive(Debug, PartialEq)]
enum R {
    More,
    Ok { end: usize, first: usize, tenant: (usize, usize), body: u64, cl: bool, head: bool, close: bool, ws: Option<usize> },
    Bad(u16),
}

/// RFC 6455 4.1: a Sec-WebSocket-Key value (after the colon) whose
/// trimmed value is 16 bytes in base64: 22 base64 characters and `==`;
/// where it starts.
fn ws_key(val: &[u8]) -> Option<usize> {
    let lead = val.iter().take_while(|&&b| ows(b)).count();
    let t = &val[lead..];
    let trail = t.iter().rev().take_while(|&&b| ows(b)).count();
    let k = &t[..t.len() - trail];
    let b64 = |b: u8| b.is_ascii_alphanumeric() || b == b'+' || b == b'/';
    (k.len() == 24 && k[..22].iter().all(|&b| b64(b)) && &k[22..] == b"==").then_some(lead)
}

/// A header value, trimmed of OWS, equal to `w` ignoring case.
fn value_is(val: &[u8], w: &[u8]) -> bool {
    let lead = val.iter().take_while(|&&b| ows(b)).count();
    let t = &val[lead..];
    let trail = t.iter().rev().take_while(|&&b| ows(b)).count();
    t[..t.len() - trail].eq_ignore_ascii_case(w)
}

fn blank(s: &[u8]) -> Option<usize> {
    s.windows(4).position(|w| w == b"\r\n\r\n").map(|i| i + 4)
}

/// Every byte of `h` where it may be: CR only before LF, LF only after CR,
/// SP and HTAB only inside a line, else visible ASCII.
fn clean(h: &[u8]) -> bool {
    (0..h.len()).all(|i| match h[i] {
        b'\r' => h.get(i + 1) == Some(&b'\n'),
        b'\n' => i > 0 && h[i - 1] == b'\r',
        b' ' | b'\t' => i > 0 && h[i - 1] != b'\n',
        b => (0x21..=0x7e).contains(&b),
    })
}

/// The lines of a clean head of `end` bytes (blank line left out), each
/// with where it starts.
fn lines(s: &[u8], end: usize) -> Vec<(usize, &[u8])> {
    let mut v = Vec::new();
    let mut at = 0;
    for l in s[..end - 4].split(|&b| b == b'\r') {
        let l = l.strip_prefix(b"\n").unwrap_or(l);
        v.push((at, l));
        at += l.len() + 2;
    }
    v
}

fn ows(b: u8) -> bool {
    b == b' ' || b == b'\t'
}

fn tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'-'
}

/// A header line's name in lower case, and where its value starts (just
/// after the colon); `None` for a line that is not `name ":" value`.
fn name_of(l: &[u8]) -> Option<(Vec<u8>, usize)> {
    let c = l.iter().position(|&b| b == b':')?;
    let n = &l[..c];
    if n.is_empty() || n.len() > MAX_NAME || !n.iter().all(|&b| tchar(b)) {
        return None;
    }
    Some((n.to_ascii_lowercase(), c + 1))
}

fn reference(s: &[u8]) -> R {
    let Some(end) = blank(s) else {
        return if s.len() < MAX_HEAD { R::More } else { R::Bad(431) };
    };
    if end > MAX_HEAD {
        return R::Bad(431);
    }
    if !clean(&s[..end]) {
        return R::Bad(400);
    }
    let ls = lines(s, end);
    // METHOD SP /target SP HTTP/1.1
    let (_, rl) = ls[0];
    let m = rl.iter().take_while(|b| b.is_ascii_uppercase()).count();
    let rest = &rl[m..];
    let Some(target) = rest.strip_prefix(b" ").and_then(|r| r.strip_suffix(b" HTTP/1.1")) else { return R::Bad(400) };
    if m == 0 || m > MAX_METHOD || !target.starts_with(b"/") || !target.iter().all(|&b| (0x21..=0x7e).contains(&b)) {
        return R::Bad(400);
    }
    let first = rl.len() + 2;
    let head = &rl[..m] == b"HEAD";
    let mut host: Option<(usize, usize)> = None;
    let mut cl: Option<u64> = None;
    let mut close = false;
    let mut upgrade: Option<bool> = None;
    let mut key: Option<Option<usize>> = None;
    let mut version = false;
    let mut conn_up = false;
    for &(at, l) in &ls[1..] {
        let Some((name, v)) = name_of(l) else { return R::Bad(400) };
        let val = &l[v..];
        match &name[..] {
            b"transfer-encoding" => return R::Bad(501),
            b"expect" => return R::Bad(417),
            b"upgrade" => {
                if upgrade.is_some() {
                    return R::Bad(400);
                }
                upgrade = Some(value_is(val, b"websocket"));
            }
            b"sec-websocket-key" => {
                if key.is_some() {
                    return R::Bad(400);
                }
                key = Some(ws_key(val).map(|k| at + v + k));
            }
            b"sec-websocket-version" => version |= value_is(val, b"13"),
            b"host" => {
                let lead = val.iter().take_while(|&&b| ows(b)).count();
                let t = &val[lead..];
                let n = t.iter().take_while(|&&b| tchar(b)).count();
                if n == 0 || n > MAX_TENANT {
                    return R::Bad(400);
                }
                let after = &t[n..];
                let tail = match after.first() {
                    None => after,
                    Some(&b) if ows(b) => after,
                    Some(b'.') | Some(b':') => {
                        let k = after.iter().take_while(|&&b| tchar(b) || b == b'.' || b == b':').count();
                        &after[k..]
                    }
                    Some(_) => return R::Bad(400),
                };
                if !tail.iter().all(|&b| ows(b)) {
                    return R::Bad(400);
                }
                if host.is_some() {
                    return R::Bad(400);
                }
                host = Some((at + v + lead, n));
            }
            b"content-length" => {
                let lead = val.iter().take_while(|&&b| ows(b)).count();
                let d = &val[lead..];
                let n = d.iter().take_while(|b| b.is_ascii_digit()).count();
                if n == 0 || n > 12 || !d[n..].iter().all(|&b| ows(b)) {
                    return R::Bad(400);
                }
                let x: u64 = std::str::from_utf8(&d[..n]).unwrap().parse().unwrap();
                if x > MAX_BODY {
                    return R::Bad(413);
                }
                if cl.is_some() {
                    return R::Bad(400);
                }
                cl = Some(x);
            }
            b"connection" => {
                close |= val.split(|&b| ows(b) || b == b',').any(|t| t.eq_ignore_ascii_case(b"close"));
                conn_up |= val.split(|&b| ows(b) || b == b',').any(|t| t.eq_ignore_ascii_case(b"upgrade"));
            }
            _ => {}
        }
    }
    let Some(tenant) = host else { return R::Bad(400) };
    let ws = match upgrade {
        None => None,
        Some(websocket) => {
            let k = match key {
                Some(Some(k)) if websocket && &rl[..m] == b"GET" && cl.is_none() && conn_up => k,
                _ => return R::Bad(400),
            };
            if !version {
                return R::Bad(426);
            }
            Some(k)
        }
    };
    R::Ok { end, first, tenant, body: cl.unwrap_or(0), cl: cl.is_some(), head, close, ws }
}

fn ours(s: &[u8]) -> R {
    match h1::parse_head(s) {
        Parse::More => R::More,
        Parse::Bad(c) => R::Bad(c),
        Parse::Ok(h) => {
            // What the proof promises of the fields not compared directly.
            assert_eq!(h.cl.is_some(), h.ndigits > 0);
            if let Some(c) = h.cl {
                assert!(s[c..].to_ascii_lowercase().starts_with(b"content-length:"));
            }
            assert!(s[h.host..].to_ascii_lowercase().starts_with(b"host:"));
            if h.ws {
                assert!(s[h.upgrade..].to_ascii_lowercase().starts_with(b"upgrade:"));
                assert!(s[h.key_line..].to_ascii_lowercase().starts_with(b"sec-websocket-key:"));
            }
            R::Ok {
                end: h.end,
                first: h.first,
                tenant: (h.tenant, h.tenant_len),
                body: h.body,
                cl: h.cl.is_some(),
                head: h.head_method,
                close: h.close,
                ws: h.ws.then_some(h.key),
            }
        }
    }
}

#[derive(Debug, PartialEq)]
enum Q {
    More,
    Ok { end: usize, first: usize, code: u16, fields: Vec<Keep2> },
    Bad,
}

#[derive(Debug, PartialEq, Clone, Copy)]
enum Keep2 {
    Keep,
    Drop,
    Bad,
}

fn reference_resp(s: &[u8], upgrade: bool) -> Q {
    let Some(end) = blank(s) else {
        return if s.len() < MAX_HEAD { Q::More } else { Q::Bad };
    };
    if end > MAX_HEAD || !clean(&s[..end]) {
        return Q::Bad;
    }
    let ls = lines(s, end);
    let (_, sl) = ls[0];
    // HTTP/1.1 SP [2-5]DIGIT DIGIT SP reason CRLF, at most 256 bytes; or
    // 101 if the request asked to upgrade.
    let ok = sl.len() >= 13
        && sl.len() + 2 <= 256
        && sl.starts_with(b"HTTP/1.1 ")
        && ((b'2'..=b'5').contains(&sl[9]) || (upgrade && &sl[9..12] == b"101"))
        && sl[10].is_ascii_digit()
        && sl[11].is_ascii_digit()
        && sl[12] == b' '
        && sl[13..].iter().all(|&b| b == b'\t' || (0x20..=0x7e).contains(&b));
    if !ok {
        return Q::Bad;
    }
    let code = (sl[9] - b'0') as u16 * 100 + (sl[10] - b'0') as u16 * 10 + (sl[11] - b'0') as u16;
    let fields = ls[1..]
        .iter()
        .map(|&(_, l)| match name_of(l) {
            None => Keep2::Bad,
            Some((n, _)) => match &n[..] {
                b"content-length" | b"transfer-encoding" | b"connection" | b"keep-alive" | b"upgrade" | b"trailer" => Keep2::Drop,
                // The gateway's own, on a 101.
                b"sec-websocket-accept" | b"sec-websocket-extensions" => Keep2::Drop,
                _ => Keep2::Keep,
            },
        })
        .collect();
    Q::Ok { end, first: sl.len() + 2, code, fields }
}

fn ours_resp(s: &[u8], upgrade: bool) -> Q {
    match h1::response_head(s, upgrade) {
        Resp::More => Q::More,
        Resp::Bad => Q::Bad,
        Resp::Ok(end, first, code) => {
            let mut fields = Vec::new();
            let mut p = first;
            while p < end - 2 {
                let (k, next) = h1::resp_field(s, end, p);
                assert!(next > p && next <= end - 2);
                fields.push(match k {
                    Keep::Keep => Keep2::Keep,
                    Keep::Drop => Keep2::Drop,
                    Keep::Bad => Keep2::Bad,
                });
                p = next;
            }
            Q::Ok { end, first, code, fields }
        }
    }
}

/// Some letters of `w` in upper case.
fn cases(inp: &mut Input, w: &[u8]) -> Vec<u8> {
    let m = inp.u8();
    w.iter().enumerate().map(|(i, &b)| if m >> (i % 8) & 1 == 1 { b.to_ascii_uppercase() } else { b }).collect()
}

fn sp(inp: &mut Input) -> &'static [u8] {
    [&b""[..], b" ", b"  ", b"\t", b" \t"][inp.below(5)]
}

/// A request head from the input: mostly one a balancer would send, with
/// the cases the rules are about mixed in.
fn build(inp: &mut Input) -> Vec<u8> {
    let mut s = Vec::new();
    let methods: [&[u8]; 7] = [b"GET", b"POST", b"HEAD", b"PUT", b"DELETE", b"OPTIONS", b"get"];
    s.extend_from_slice(methods[inp.below(7)]);
    s.extend_from_slice([&b" /"[..], b" /a/b?c=d", b" *", b" http://x/", b"  /"][inp.below(5)]);
    s.extend_from_slice([&b" HTTP/1.1"[..], b" HTTP/1.0", b" http/1.1", b"HTTP/1.1"][inp.below(4)]);
    s.extend_from_slice(b"\r\n");
    for _ in 0..inp.below(8) {
        let w: &[u8] = match inp.below(18) {
            0..=2 => b"host",
            3 | 4 => b"content-length",
            5 => b"transfer-encoding",
            6 => b"expect",
            7 | 14 => b"upgrade",
            8 | 9 => b"connection",
            10 => b"x-forwarded-for",
            11 => b"hos",
            12 => b"host ",
            15 => b"sec-websocket-key",
            16 => b"sec-websocket-version",
            17 => b"sec-websocket-keys",
            _ => b"x_y",
        };
        let name = cases(inp, w);
        s.extend_from_slice(&name);
        s.push(b':');
        s.extend_from_slice(sp(inp));
        match &w[..] {
            b"host" | b"hos" | b"host " => {
                let tn = [&b"acme"[..], b"beta", b"Acme", b"a-1", b"", b"a_b"][inp.below(6)];
                s.extend_from_slice(tn);
                if inp.bool() {
                    s.extend_from_slice(b"x".repeat(inp.below(70)).as_slice());
                }
                s.extend_from_slice([&b""[..], b".example.com", b":8080", b".x:1", b" x", b"/", b".a_b"][inp.below(7)]);
            }
            b"content-length" => {
                match inp.below(6) {
                    0 => s.extend_from_slice(format!("{}", inp.u16()).as_bytes()),
                    1 => s.extend_from_slice(format!("{}", inp.u64() % 1_000_000_000_000_0).as_bytes()),
                    2 => s.extend_from_slice(format!("{}", MAX_BODY + inp.below(3) as u64 - 1).as_bytes()),
                    3 => s.extend_from_slice(b"5, 5"),
                    4 => s.extend_from_slice(b"+5"),
                    _ => s.extend_from_slice(b"000000000007"),
                }
            }
            b"connection" => {
                s.extend_from_slice(
                    [&b"close"[..], b"keep-alive", b"Keep-Alive, CLOSE", b"closed", b"x,close", b"", b"Upgrade", b"keep-alive, upgrade", b"upgrades", b"close,Upgrade"]
                        [inp.below(10)],
                );
            }
            b"upgrade" => s.extend_from_slice([&b"websocket"[..], b"WebSocket", b"h2c", b"websocket, h2c", b"websockets", b""][inp.below(6)]),
            b"sec-websocket-key" | b"sec-websocket-keys" => {
                let k: &[u8] = [&b"dGhlIHNhbXBsZSBub25jZQ=="[..], b"AQIDBAUGBwgJCgsMDQ4PEA==", b"dGhlIHNhbXBsZSBub25jZQ=", b"dGhlIHNhbXBsZSBub25jZQ", b"dGhlIHNhbXBsZSBub25jZQ===", b"dGhl-HNhbXBsZSBub25jZQ==", b"dGhlIHNhbXBsZSBub25jZQ== x", b""][inp.below(8)];
                s.extend_from_slice(k);
            }
            b"sec-websocket-version" => s.extend_from_slice([&b"13"[..], b"8", b"13, 8", b"013", b""][inp.below(5)]),
            _ => s.extend_from_slice([&b"1.2.3.4"[..], b"chunked", b"100-continue", b"websocket", b""][inp.below(5)]),
        }
        s.extend_from_slice(sp(inp));
        s.extend_from_slice([&b"\r\n"[..], b"\r\n", b"\r\n", b"\n", b"\r\n "][inp.below(5)]);
    }
    s.extend_from_slice(b"\r\n");
    // Perhaps one byte changed.
    if inp.below(4) == 0 && !s.is_empty() {
        let i = inp.below(s.len());
        s[i] = inp.u8();
    }
    s
}

fn response(inp: &mut Input) -> Vec<u8> {
    let mut s = Vec::new();
    s.extend_from_slice([&b"HTTP/1.1 "[..], b"HTTP/1.0 ", b"HTTP/1.1  "][inp.below(3)]);
    s.extend_from_slice([&b"200"[..], b"404", b"599", b"100", b"600", b"20", b"101", b"101"][inp.below(8)]);
    s.extend_from_slice([&b" OK"[..], b" ", b"", b" Not\tFound", b" \x80"][inp.below(5)]);
    if inp.bool() {
        s.extend_from_slice(b"x".repeat(inp.below(300)).as_slice());
    }
    s.extend_from_slice(b"\r\n");
    for _ in 0..inp.below(6) {
        let w: &[u8] = [
            &b"content-length"[..], b"transfer-encoding", b"connection", b"keep-alive", b"upgrade", b"trailer", b"x-kept", b"content-lengthx", b"x y", b"",
            b"sec-websocket-accept", b"sec-websocket-extensions", b"sec-websocket-protocol",
        ][inp.below(13)];
        s.extend_from_slice(&cases(inp, w));
        s.extend_from_slice(b": 1");
        s.extend_from_slice([&b"\r\n"[..], b"\r\n", b"\n"][inp.below(3)]);
    }
    s.extend_from_slice(b"\r\n");
    if inp.below(4) == 0 && !s.is_empty() {
        let i = inp.below(s.len());
        s[i] = inp.u8();
    }
    s
}

fn check(s: &[u8], extra: &[u8]) {
    let want = reference(s);
    let got = ours(s);
    assert_eq!(got, want, "request head {:?}", String::from_utf8_lossy(s));
    if let R::Ok { end, .. } = got {
        // The head alone, and the head with anything after it: the same.
        let mut t = s[..end].to_vec();
        assert_eq!(ours(&t), got);
        t.extend_from_slice(extra);
        assert_eq!(ours(&t), got);
        // A strict prefix is never decided.
        for k in [0, 1, end / 2, end.saturating_sub(2), end - 1] {
            if k < end {
                assert_eq!(ours(&s[..k]), R::More);
            }
        }
    }
}

fn check_resp(s: &[u8]) {
    for upgrade in [false, true] {
        let want = reference_resp(s, upgrade);
        let got = ours_resp(s, upgrade);
        assert_eq!(got, want, "response head {:?} (upgrade {upgrade})", String::from_utf8_lossy(s));
    }
}

fuzz_target!(|data: &[u8]| {
    let mut inp = Input(data);
    match inp.u8() % 4 {
        0 => {
            let s = inp.rest().to_vec();
            check(&s, b"");
            check_resp(&s);
        }
        1 => {
            let s = build(&mut inp);
            let extra = inp.rest();
            check(&s, extra);
        }
        2 => {
            let s = response(&mut inp);
            check_resp(&s);
        }
        _ => {
            // A big head: around MAX_HEAD.
            let mut s = build(&mut inp);
            let n = MAX_HEAD - 64 + inp.below(128);
            let fill = format!("X-Pad: {}\r\n", "p".repeat(n));
            let at = s.iter().position(|&b| b == b'\n').map_or(0, |i| i + 1);
            s.splice(at..at, fill.into_bytes());
            check(&s, b"");
        }
    }
});
