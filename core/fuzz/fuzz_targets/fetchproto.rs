//! The bytes of an outgoing request (`guest/linux/fetchproto`): between a
//! run and the egress task, and between the egress task and an origin.
//! Against what ASSURANCE.md claims of them, from requests, answers and
//! DNS messages built here from the input, and on any bytes:
//!
//! * any bytes: every parser answers (no panic) and takes no more than it
//!   was given;
//! * a run's request, written as the runtimes write it, parses to the same
//!   method, origin, path, fields (less those the egress task writes
//!   itself) and body; every strict prefix waits for more; what goes to
//!   the origin (`upstream`) is one well-formed request with exactly those,
//!   its Host the URL's authority and `Connection: close`;
//! * a URL with userinfo, a fragment, an IPv6 literal, a port of 0 or past
//!   65535, a leading-zero octet or a bad label is refused;
//! * the egress task's answer to a run (`down_head`, `chunk`, `LAST_CHUNK`)
//!   reads back (`parse_down`) as the same status, fields and body, in any
//!   pieces; cut anywhere before its end it is incomplete, never whole;
//! * a chunked body in any pieces decodes to its bytes, done exactly at its
//!   end;
//! * an origin's head with a Content-Length, chunked, or neither is framed
//!   as RFC 9112 section 6.3 says, and two lengths that differ are refused;
//! * a DNS answer built here gives back its addresses and least TTL, an
//!   answer to another query id is refused, NXDOMAIN is NotFound.
#![no_main]

use core_fuzz::Input;
use fetchproto::*;
use libfuzzer_sys::fuzz_target;

/// A DNS label: a letter, then letters, digits and inner hyphens.
fn label(i: &mut Input) -> String {
    let mut s = String::new();
    s.push(b"abcxyz"[i.below(6)] as char);
    for _ in 0..i.below(8) {
        s.push(b"abcxyz019-"[i.below(10)] as char);
    }
    if s.ends_with('-') {
        s.pop();
        s.push('z');
    }
    s
}

fn token(i: &mut Input, n: usize) -> String {
    (0..1 + i.below(n)).map(|_| b"abcXYZ09-_!#$%&'*+.^`|~"[i.below(23)] as char).collect()
}

fn value(i: &mut Input) -> Vec<u8> {
    let n = i.below(12);
    let mut v: Vec<u8> = (0..n).map(|_| [b'a', b' ', b'\t', b'"', b',', b';', b'=', 0x80, 0xff, b'/'][i.below(10)]).collect();
    // httparse trims the ends' white space; keep them visible.
    while v.first().is_some_and(|c| *c == b' ' || *c == b'\t') {
        v.remove(0);
    }
    while v.last().is_some_and(|c| *c == b' ' || *c == b'\t') {
        v.pop();
    }
    v
}

fn pieces<'a>(i: &mut Input, b: &'a [u8]) -> Vec<&'a [u8]> {
    let mut out = Vec::new();
    let mut at = 0;
    while at < b.len() {
        let n = 1 + i.below(b.len() - at).min(i.below(64) + 1);
        out.push(&b[at..at + n]);
        at += n;
    }
    out
}

fuzz_target!(|data: &[u8]| {
    let mut i = Input(data);
    match i.below(6) {
        0 => {
            // Any bytes.
            let b = i.rest();
            let _ = tag(b);
            match parse_request(b, 1 << 16) {
                ReqParse::Done(r) => assert!(r.len <= b.len() && r.body.len() <= 1 << 16),
                _ => {}
            }
            for head in [false, true] {
                match response_head(b, head) {
                    RespParse::Done(h) => assert!(h.len <= b.len()),
                    RespParse::Interim(n) => assert!(n <= b.len()),
                    _ => {}
                }
            }
            for eof in [false, true] {
                if let Down::Done { body, .. } = parse_down(b, eof, 1 << 16) {
                    assert!(body.len() <= b.len());
                }
            }
            let mut c = Chunked::new();
            let mut out = Vec::new();
            if let Ok(n) = c.feed(b, &mut out) {
                assert!(n <= b.len() && out.len() <= b.len());
            }
            let _ = dns_answer(u16::from_be_bytes([b.first().copied().unwrap_or(0), b.get(1).copied().unwrap_or(0)]), b);
            let _ = parse_url(&String::from_utf8_lossy(b));
        }
        1 => {
            // A run's request.
            let https = i.bool();
            let host = match i.below(3) {
                0 => (0..1 + i.below(3)).map(|_| label(&mut i)).collect::<Vec<_>>().join("."),
                1 => format!("{}.{}.{}.{}", i.u8(), i.u8(), i.u8(), i.u8()),
                _ => format!("{}.example", label(&mut i)),
            };
            let port = if i.bool() { Some(1 + i.below(65535) as u16) } else { None };
            let path = match i.below(4) {
                0 => String::new(),
                1 => format!("/{}", label(&mut i)),
                2 => format!("?q={}", label(&mut i)),
                _ => format!("/{}/{}?a=1&b={}", label(&mut i), label(&mut i), label(&mut i)),
            };
            let url = format!("{}://{}{}{}", if https { "https" } else { "http" }, host.to_ascii_uppercase(), port.map_or(String::new(), |p| format!(":{p}")), path);
            let method = ["GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS", "PROPFIND"][i.below(8)];
            let mut fields: Vec<(String, Vec<u8>)> = Vec::new();
            for _ in 0..i.below(6) {
                let name = if i.below(4) == 0 { ["Host", "connection", "TE", "Upgrade", "Expect", "keep-alive"][i.below(6)].to_string() } else { token(&mut i, 10) };
                if name.eq_ignore_ascii_case("content-length") || name.eq_ignore_ascii_case("transfer-encoding") {
                    continue;
                }
                fields.push((name, value(&mut i)));
            }
            let body = i.some(200).to_vec();
            let mut wire = format!("{method} {url} HTTP/1.1\r\n").into_bytes();
            for (k, v) in &fields {
                wire.extend_from_slice(k.as_bytes());
                wire.extend_from_slice(b": ");
                wire.extend_from_slice(v);
                wire.extend_from_slice(b"\r\n");
            }
            if !body.is_empty() {
                wire.extend_from_slice(format!("content-length: {}\r\n", body.len()).as_bytes());
            }
            wire.extend_from_slice(b"\r\n");
            wire.extend_from_slice(&body);
            for k in 0..wire.len() {
                assert!(matches!(parse_request(&wire[..k], 1 << 16), ReqParse::More | ReqParse::Bad(_)), "a prefix of {k} bytes was whole");
                if let ReqParse::Bad(c) = parse_request(&wire[..k], 1 << 16) {
                    panic!("a prefix of {k} bytes refused: {c}");
                }
            }
            let r = match parse_request(&wire, 1 << 16) {
                ReqParse::Done(r) => r,
                other => panic!("{:?}: {other:?}", String::from_utf8_lossy(&wire)),
            };
            assert_eq!(r.method, method);
            assert_eq!(r.len, wire.len());
            assert_eq!(r.body, body);
            assert_eq!(r.url.https, https);
            assert_eq!(r.url.port, port.unwrap_or(if https { 443 } else { 80 }));
            let want_path = if path.is_empty() { "/".to_string() } else if path.starts_with('?') { format!("/{path}") } else { path.clone() };
            assert_eq!(r.url.path, want_path);
            let want_auth = format!("{}{}", host.to_ascii_lowercase(), port.map_or(String::new(), |p| format!(":{p}")));
            assert_eq!(r.url.authority(), want_auth);
            let kept: Vec<(String, Vec<u8>)> = fields.iter().filter(|(k, _)| !request_field_dropped(k)).cloned().collect();
            assert_eq!(r.fields, kept);
            // What goes to the origin.
            let up = upstream(&r);
            let mut hs = [httparse::EMPTY_HEADER; 160];
            let mut q = httparse::Request::new(&mut hs);
            let n = match q.parse(&up) {
                Ok(httparse::Status::Complete(n)) => n,
                other => panic!("upstream is not one request: {other:?}"),
            };
            assert_eq!(q.method, Some(method));
            assert_eq!(q.path, Some(want_path.as_str()));
            let hosts: Vec<_> = q.headers.iter().filter(|h| h.name.eq_ignore_ascii_case("host")).collect();
            assert_eq!(hosts.len(), 1);
            assert_eq!(hosts[0].value, r.url.authority().as_bytes());
            let conn: Vec<_> = q.headers.iter().filter(|h| h.name.eq_ignore_ascii_case("connection")).map(|h| h.value).collect();
            assert_eq!(conn, vec![&b"close"[..]]);
            assert!(!q.headers.iter().any(|h| ["te", "upgrade", "expect", "keep-alive", "transfer-encoding"].iter().any(|d| h.name.eq_ignore_ascii_case(d))));
            let cl: Vec<_> = q.headers.iter().filter(|h| h.name.eq_ignore_ascii_case("content-length")).map(|h| h.value.to_vec()).collect();
            if body.is_empty() && !["POST", "PUT", "PATCH"].contains(&method) {
                assert!(cl.is_empty());
            } else {
                assert_eq!(cl, vec![body.len().to_string().into_bytes()]);
            }
            assert_eq!(&up[n..], &body[..]);
        }
        2 => {
            // URLs that must be refused.
            let h = label(&mut i);
            let bad = match i.below(8) {
                0 => format!("http://user@{h}.com/"),
                1 => format!("http://{h}.com/#{}", label(&mut i)),
                2 => "http://[::1]/".to_string(),
                3 => format!("http://{h}.com:0/"),
                4 => format!("http://{h}.com:{}/", 65536 + i.below(1000)),
                5 => format!("http://0{}.1.2.3/", 1 + i.below(9)),
                6 => format!("http://-{h}.com/"),
                _ => format!("ftp://{h}.com/"),
            };
            assert!(parse_url(&bad).is_err(), "{bad} was taken");
        }
        3 => {
            // The egress task's answer to a run, read back by a runtime.
            let status = 100 + i.below(500) as u16;
            let reason = if i.bool() { String::new() } else { token(&mut i, 8) };
            let mut fields: Vec<(String, Vec<u8>)> = Vec::new();
            for _ in 0..i.below(5) {
                let k = token(&mut i, 8);
                if k.eq_ignore_ascii_case("transfer-encoding") {
                    continue;
                }
                let mut v: Vec<u8> = value(&mut i).into_iter().filter(|c| c.is_ascii() && *c != b'"').collect();
                while v.first().is_some_and(|c| *c == b' ' || *c == b'\t') {
                    v.remove(0);
                }
                while v.last().is_some_and(|c| *c == b' ' || *c == b'\t') {
                    v.pop();
                }
                fields.push((k, v));
            }
            let h = Head { status, reason, fields: fields.clone(), framing: Framing::Chunked, len: 0 };
            let body = i.some(300).to_vec();
            let mut wire = down_head(&h);
            for p in pieces(&mut i, &body) {
                wire.extend_from_slice(&chunk(p));
            }
            wire.extend_from_slice(LAST_CHUNK);
            match parse_down(&wire, false, 1 << 16) {
                Down::Done { status: s, fields: f, body: b } => {
                    assert_eq!(s, status);
                    let want: Vec<(String, String)> = fields.iter().map(|(k, v)| (k.clone(), String::from_utf8_lossy(v).into_owned())).collect();
                    assert_eq!(f, want);
                    assert_eq!(b, body);
                }
                other => panic!("{other:?}"),
            }
            for k in 0..wire.len() {
                assert!(!matches!(parse_down(&wire[..k], true, 1 << 16), Down::Done { .. }), "cut at {k}, it read as whole");
                assert!(matches!(parse_down(&wire[..k], false, 1 << 16), Down::More), "cut at {k} without the end, it did not wait");
            }
            if !body.is_empty() {
                assert!(matches!(parse_down(&wire, false, body.len() - 1), Down::Err(_)));
            }
        }
        4 => {
            // A chunked body in pieces; and an origin's framing.
            let body = i.some(400).to_vec();
            let mut wire = Vec::new();
            for p in pieces(&mut i, &body) {
                if i.below(4) == 0 {
                    wire.extend_from_slice(format!("{:X};ext=1\r\n", p.len()).as_bytes());
                    wire.extend_from_slice(p);
                    wire.extend_from_slice(b"\r\n");
                } else {
                    wire.extend_from_slice(&chunk(p));
                }
            }
            wire.extend_from_slice(LAST_CHUNK);
            let mut c = Chunked::new();
            let mut out = Vec::new();
            let mut at = 0;
            for p in pieces(&mut i, &wire) {
                assert!(!c.done(), "done before its end");
                let mut fed = 0;
                while fed < p.len() {
                    let n = c.feed(&p[fed..], &mut out).expect("a well-formed chunked body refused");
                    assert!(n > 0 || c.done());
                    if n == 0 {
                        break;
                    }
                    fed += n;
                }
                at += fed;
            }
            assert!(c.done());
            assert_eq!(at, wire.len());
            assert_eq!(out, body);
            // Framing.
            let st = [200u16, 204, 304, 404, 500][i.below(5)];
            let mode = i.below(4);
            let n = i.below(1000);
            let mut head = format!("HTTP/1.1 {st} X\r\n");
            match mode {
                0 => head.push_str(&format!("Content-Length: {n}\r\n")),
                1 => head.push_str("Transfer-Encoding: chunked\r\n"),
                2 => head.push_str(&format!("Content-Length: {n}\r\nContent-Length: {}\r\n", n + 1)),
                _ => {}
            }
            head.push_str("\r\n");
            let head_req = i.bool();
            let r = response_head(head.as_bytes(), head_req);
            let none = head_req || st == 204 || st == 304;
            match (mode, r) {
                (2, RespParse::Done(h)) if !none => panic!("two lengths taken: {h:?}"),
                (_, RespParse::Done(h)) => {
                    let want = if none {
                        Framing::None
                    } else {
                        match mode {
                            0 => Framing::Length(n as u64),
                            1 => Framing::Chunked,
                            _ => Framing::Close,
                        }
                    };
                    assert_eq!(h.framing, want, "{head:?}");
                    assert_eq!(h.status, st);
                    assert!(!h.fields.iter().any(|(k, _)| k.eq_ignore_ascii_case("content-length") || k.eq_ignore_ascii_case("transfer-encoding")));
                }
                (2, RespParse::Bad(_)) => {}
                (_, other) => panic!("{head:?}: {other:?}"),
            }
        }
        _ => {
            // DNS: a query is well formed; an answer gives its addresses.
            let id = i.u16();
            let name = (0..1 + i.below(3)).map(|_| label(&mut i)).collect::<Vec<_>>().join(".");
            let q = dns_query(id, &name);
            assert_eq!(u16::from_be_bytes([q[0], q[1]]) as usize, q.len() - 2);
            let m = &q[2..];
            let k = i.below(5);
            let rcode = if i.below(5) == 0 { 3 } else { 0 };
            let mut a = m.to_vec();
            a[2] = 0x81;
            a[3] = 0x80 | rcode;
            a[6..8].copy_from_slice(&(k as u16).to_be_bytes());
            let mut addrs = Vec::new();
            let mut least = u32::MAX;
            for _ in 0..k {
                let ip = [i.u8(), i.u8(), i.u8(), i.u8()];
                let ttl = i.u64() as u32 & 0x7fff_ffff;
                a.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1]);
                a.extend_from_slice(&ttl.to_be_bytes());
                a.extend_from_slice(&[0, 4]);
                a.extend_from_slice(&ip);
                addrs.push(ip);
                least = least.min(ttl);
            }
            let r = dns_answer(id, &a);
            if rcode == 3 {
                assert_eq!(r, Err(DnsErr::NotFound));
            } else if k == 0 {
                assert!(r.is_err());
            } else {
                assert_eq!(r, Ok((addrs, least)));
            }
            assert!(dns_answer(id.wrapping_add(1), &a).is_err(), "an answer to another query taken");
        }
    }
});
