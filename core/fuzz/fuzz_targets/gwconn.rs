//! One gateway connection (`gateway::Conn`, verified) driven the way the
//! relay drives it, with every input chosen by the fuzzer: pipelined
//! requests for three tenants (GET, HEAD, POST with a body, `Connection:
//! close`, now and then one the parser refuses), cut into pieces at random;
//! handlers that answer with their own token, a forged framing header and
//! a forged second response in their body, early (before the request's
//! body is in), with 204 or 304, with a broken head, or not at all; links
//! that fail to open; stray bytes from the wrong link; timeouts. What the
//! client gets is read back with a parser written here (RFC 9112: heads,
//! chunked bodies, Content-Length for the gateway's own error replies):
//!
//! * each request's link is opened to the tenant its Host names, and its
//!   handler gets exactly that request's bytes (a prefix, if it answered
//!   first), never another's;
//! * the client reads one whole response per request, in order: its own
//!   handler's status, its token, and exactly its handler's body (none for
//!   HEAD, 204, 304), or an error reply only before any of it, and then
//!   the connection ends; never another request's token;
//! * bytes from a link that is not the current request's are refused
//!   (reset, nothing sent).
#![no_main]

use core_fuzz::gateway::{Conn, Step, Then};
use core_fuzz::Input;
use libfuzzer_sys::fuzz_target;

const TENANTS: [&str; 3] = ["alpha", "beta", "gamma"];

struct Req {
    bytes: Vec<u8>,
    tenant: &'static str,
    head: bool,
    close: bool,
    /// Refused by the parser (and every request after it unread).
    bad: bool,
}

/// What a handler does with its request.
#[derive(Clone, Copy, PartialEq, Debug)]
enum Ans {
    /// A whole response (status code), body sent in pieces.
    Ok(u16),
    /// Answers before the request's body is all in.
    Early,
    /// A head the gateway does not pass on.
    Broken,
    /// Closes its link without a word.
    Silent,
}

fn request(inp: &mut Input, k: usize) -> Req {
    let tenant = TENANTS[inp.below(3)];
    let head = inp.below(4) == 0;
    let close = inp.below(6) == 0;
    let body = if !head && inp.bool() { inp.below(300) } else { 0 };
    let bad = inp.below(16) == 0;
    let method = if head { "HEAD" } else if body > 0 { "POST" } else { "GET" };
    let mut s = format!("{method} /r{k} HTTP/1.1\r\nHost: {}{}.example\r\n", if inp.bool() { tenant.to_uppercase() } else { tenant.into() }, "");
    if body > 0 {
        s += &format!("Content-Length: {body}\r\n");
    }
    if close {
        s += "Connection: close\r\n";
    }
    if bad {
        s += [
            "Transfer-Encoding: chunked\r\n",
            "Host: other\r\n",
            "Expect: 100-continue\r\n",
            "Content-Length: 999999999999\r\n",
        ][inp.below(4)];
    }
    s += "\r\n";
    let mut bytes = s.into_bytes();
    for i in 0..body {
        bytes.push(b'a' + ((k + i) % 26) as u8);
    }
    Req { bytes, tenant, head, close, bad }
}

/// Handler `k`'s whole output, and the body the client must get.
fn answer(k: usize, ans: Ans) -> (Vec<u8>, Vec<u8>) {
    let body = format!("tok{k}|HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nxyz|tok{k}").into_bytes();
    let code = match ans {
        Ans::Ok(c) => c,
        Ans::Early => 200,
        _ => 0,
    };
    match ans {
        Ans::Broken => (format!("HTTP/1.0 200 OK\r\nX-Token: tok{k}\r\n\r\n").into_bytes(), Vec::new()),
        Ans::Silent => (Vec::new(), Vec::new()),
        _ => {
            let mut v = format!("HTTP/1.1 {code} Fine\r\nX-Token: tok{k}\r\nContent-Length: 999\r\nTransfer-Encoding: chunked\r\n\r\n").into_bytes();
            v.extend_from_slice(&body);
            (v, body)
        }
    }
}

/// One response as the client reads it: status, X-Token, body; or None
/// if the bytes are not a whole response.
fn read_response(s: &[u8], head_req: bool) -> Option<(u16, Option<String>, Vec<u8>, bool, usize)> {
    let end = s.windows(4).position(|w| w == b"\r\n\r\n")? + 4;
    let head = std::str::from_utf8(&s[..end]).ok()?;
    let mut lines = head.split("\r\n");
    let status = lines.next()?;
    let code: u16 = status.strip_prefix("HTTP/1.1 ")?.get(..3)?.parse().ok()?;
    let (mut token, mut chunked, mut length, mut close) = (None, false, None, false);
    for l in lines.filter(|l| !l.is_empty()) {
        let (n, v) = l.split_once(':')?;
        match n.to_ascii_lowercase().as_str() {
            "x-token" => token = Some(v.trim().to_string()),
            "transfer-encoding" => {
                assert!(!chunked && length.is_none(), "two framings: {head}");
                assert_eq!(v.trim(), "chunked");
                chunked = true;
            }
            "content-length" => {
                assert!(!chunked && length.is_none(), "two framings: {head}");
                length = Some(v.trim().parse::<usize>().ok()?);
            }
            "connection" => close = v.trim() == "close",
            _ => {}
        }
    }
    let mut at = end;
    let mut body = Vec::new();
    if head_req || code == 204 || code == 304 {
        assert!(!chunked || head_req, "a chunked {code}");
    } else if chunked {
        loop {
            let e = s[at..].windows(2).position(|w| w == b"\r\n")? + at;
            let n = usize::from_str_radix(std::str::from_utf8(&s[at..e]).ok()?, 16).ok()?;
            at = e + 2;
            if n == 0 {
                if s.get(at..at + 2)? != b"\r\n" {
                    return None;
                }
                at += 2;
                break;
            }
            body.extend_from_slice(s.get(at..at + n)?);
            at += n;
            if s.get(at..at + 2)? != b"\r\n" {
                return None;
            }
            at += 2;
        }
    } else {
        let n = length.expect("a response with no framing");
        body.extend_from_slice(s.get(at..at + n)?);
        at += n;
    }
    Some((code, token, body, close, at))
}

fuzz_target!(|data: &[u8]| {
    let mut inp = Input(data);
    let n = 1 + inp.below(6);
    let reqs: Vec<Req> = (0..n).map(|k| request(&mut inp, k)).collect();
    let anss: Vec<Ans> = (0..n)
        .map(|_| match inp.below(10) {
            0 => Ans::Early,
            1 => Ans::Broken,
            2 => Ans::Silent,
            3 => Ans::Ok(204),
            4 => Ans::Ok(304),
            5 => Ans::Ok(404),
            _ => Ans::Ok(200),
        })
        .collect();
    let stream: Vec<u8> = reqs.iter().flat_map(|r| r.bytes.iter().copied()).collect();
    let mut sent = 0usize; // of the client's stream
    let mut out: Vec<u8> = Vec::new(); // what the client got
    let mut got: Vec<Vec<u8>> = vec![Vec::new(); n]; // what each handler got
    let mut opened: Vec<&'static str> = Vec::new();
    let mut link: Option<u64> = None;
    let mut hsent = 0usize; // of the current handler's output
    let mut hout: Vec<u8> = Vec::new();
    let mut failed_at: Option<usize> = None; // request answered by the gateway itself
    let mut c = Conn::new();
    let mut step: Step = c.next();
    let mut steps = 0;
    let ended_by_reset;
    loop {
        steps += 1;
        assert!(steps < 100_000, "no progress");
        let k = opened.len().wrapping_sub(1);
        if !step.to_handler.is_empty() {
            assert!(link.is_some(), "bytes for a handler with no link");
            got[k].extend_from_slice(&step.to_handler);
        }
        out.extend_from_slice(&step.to_client);
        match step.then {
            Then::Reset => {
                assert!(step.to_client.is_empty() && step.to_handler.is_empty());
                ended_by_reset = true;
                break;
            }
            Then::Close => {
                ended_by_reset = false;
                break;
            }
            Then::Next => {
                link = None;
                step = c.next();
            }
            Then::Go => step = c.next(),
            Then::Upgrade => unreachable!("no request here asks to upgrade, and no handler's head is a 101"),
            Then::Open => {
                let k = opened.len();
                assert!(k < n, "a link for a request the client never sent");
                let t: String = c.tenant().iter().map(|&b| b as char).collect();
                assert_eq!(t, reqs[k].tenant, "request {k} linked to the wrong tenant");
                assert!(!reqs[k].bad, "a refused request reached a handler");
                opened.push(reqs[k].tenant);
                let gen = c.gen();
                if inp.below(12) == 0 {
                    failed_at = Some(k);
                    step = c.link_failed(gen, [404, 503, 502, inp.u16()][inp.below(4)]);
                } else {
                    link = Some(gen);
                    hsent = 0;
                    hout = answer(k, anss[k]).0;
                    step = c.linked(gen);
                }
            }
            Then::Wait => {
                let wc = c.wants_client() && sent < stream.len();
                let early = anss.get(k) == Some(&Ans::Early);
                let req_in = k < n && got[k].len() == reqs[k].bytes.len();
                let wh = c.wants_handler() && link.is_some() && (req_in || early);
                let pick = inp.below(40);
                if pick == 0 {
                    // A stray: bytes from a link that is not the current one.
                    let wrong = link.map_or(7, |g| g.wrapping_add(1 + inp.below(3) as u64));
                    let before = out.len();
                    step = c.handler(wrong, b"HTTP/1.1 200 OK\r\n\r\nstray");
                    assert!(matches!(step.then, Then::Reset) && step.to_client.is_empty() && out.len() == before);
                } else if pick == 1 {
                    step = c.timeout();
                    assert!(matches!(step.then, Then::Reset | Then::Close), "a timeout that did not end the connection");
                } else if wh && (!wc || inp.bool()) {
                    let g = link.unwrap();
                    if hsent < hout.len() {
                        let m = 1 + inp.below(hout.len() - hsent);
                        step = c.handler(g, &hout[hsent..hsent + m]);
                        hsent += m;
                    } else {
                        step = c.handler_eof(g);
                    }
                } else if wc {
                    let m = 1 + inp.below((stream.len() - sent).min(600));
                    step = c.client(&stream[sent..sent + m]);
                    sent += m;
                } else if sent == stream.len() && c.wants_client() {
                    step = c.client_eof();
                } else {
                    step = c.timeout();
                }
            }
        }
    }

    // Read back what the client got, response by response.
    let mut at = 0;
    for (k, r) in reqs.iter().enumerate() {
        if at == out.len() {
            break;
        }
        let Some((code, token, body, close, used)) = read_response(&out[at..], r.head) else {
            // Cut short: only by a reset, only the last.
            assert!(ended_by_reset, "a response cut short without a reset");
            at = out.len();
            break;
        };
        at += used;
        let others = (0..n).filter(|&j| j != k).any(|j| {
            let t = format!("tok{j}|");
            body.windows(t.len()).any(|w| w == t.as_bytes()) || token.as_deref() == Some(&format!("tok{j}"))
        });
        assert!(!others, "response {k} holds another request's token");
        if r.bad || failed_at == Some(k) || matches!(anss[k], Ans::Broken | Ans::Silent) || token.is_none() {
            // The gateway's own reply: nothing of a handler, and the end.
            assert!(token.is_none() && close && code >= 400, "response {k}: {code} {token:?}");
            // (To a HEAD, its text after the head is left unread: the
            // connection ends there.)
            assert!(at == out.len() || r.head, "bytes after the gateway's error reply");
            at = out.len();
            break;
        }
        assert_eq!(token.as_deref(), Some(format!("tok{k}").as_str()), "response {k} is not its own handler's");
        let (_, want) = answer(k, anss[k]);
        let bodiless = r.head || code == 204 || code == 304;
        assert_eq!(body, if bodiless { Vec::new() } else { want }, "response {k}'s body is not its handler's");
        assert_eq!(close, r.close);
        // Its handler got exactly its request (a prefix, if it answered first).
        assert!(r.bytes.starts_with(&got[k]), "handler {k} got bytes that are not its request's");
        if anss[k] != Ans::Early {
            assert_eq!(got[k], r.bytes, "handler {k} did not get all of its request");
        }
        if r.close {
            assert_eq!(at, out.len(), "bytes after a Connection: close response");
        }
    }
    assert_eq!(at, out.len(), "bytes the client cannot read as a response");
});
