//! HTTP/1.1 requests in, replies out: the parse (httparse) and the routes.
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

pub const MAX_HEAD: usize = 16 * 1024;
pub const MAX_BODY: usize = 1024 * 1024;

pub struct State {
    pub served: u64,
    pub conns: u64,
    pub started: u64,
    /// `/quit` was asked: take no more connections, exit once all are done.
    pub quit: bool,
    /// The tenant it answers for (its first argument), if any.
    pub tenant: String,
}

pub enum Next {
    /// Not a whole request yet.
    More,
    /// A request of `used` bytes, its reply, and whether the connection
    /// ends after it.
    Answer { used: usize, reply: Vec<u8>, close: bool },
    /// A WebSocket handshake taken (`101`): the connection carries the
    /// gateway's records from now on (`ws`).
    Upgrade { used: usize, reply: Vec<u8> },
}

/// The first request in `b`, if it is all there.
pub fn next(b: &[u8], st: &mut State) -> Next {
    if b.is_empty() {
        return Next::More;
    }
    let mut hs = [httparse::EMPTY_HEADER; 48];
    let mut req = httparse::Request::new(&mut hs);
    let head = match req.parse(b) {
        Ok(httparse::Status::Complete(n)) => n,
        Ok(httparse::Status::Partial) if b.len() <= MAX_HEAD => return Next::More,
        Ok(httparse::Status::Partial) => return fail(431, "Request Header Fields Too Large", "request head over 16 KiB\n"),
        Err(e) => return fail(400, "Bad Request", &format!("bad request: {e}\n")),
    };
    if head > MAX_HEAD {
        return fail(431, "Request Header Fields Too Large", "request head over 16 KiB\n");
    }
    let mut len = 0usize;
    let mut upgrade = false;
    let mut protocol = false;
    // A tenant's handler behind the gateway gets one request per
    // connection: it closes after answering.
    let mut close = req.version == Some(0) || !st.tenant.is_empty();
    for h in req.headers.iter() {
        if h.name.eq_ignore_ascii_case("content-length") {
            match core::str::from_utf8(h.value).ok().and_then(|v| v.trim().parse::<usize>().ok()) {
                Some(n) => len = n,
                None => return fail(400, "Bad Request", "bad Content-Length\n"),
            }
        } else if h.name.eq_ignore_ascii_case("upgrade") {
            upgrade = h.value.eq_ignore_ascii_case(b"websocket");
        } else if h.name.eq_ignore_ascii_case("sec-websocket-protocol") {
            protocol = h.value.split(|&c| c == b',').any(|p| p.trim_ascii() == b"echo");
        } else if h.name.eq_ignore_ascii_case("transfer-encoding") {
            return fail(501, "Not Implemented", "chunked request bodies are not supported\n");
        } else if h.name.eq_ignore_ascii_case("connection") {
            let v = h.value;
            if v.eq_ignore_ascii_case(b"close") {
                close = true;
            } else if v.eq_ignore_ascii_case(b"keep-alive") && st.tenant.is_empty() {
                close = false;
            }
        }
    }
    if len > MAX_BODY {
        return fail(413, "Content Too Large", "request body over 1 MiB\n");
    }
    let Some(body) = b.get(head..head + len) else { return Next::More };
    let method = req.method.unwrap_or("");
    let path = req.path.unwrap_or("");
    st.served += 1;
    let (code, reason, kind, out): (u16, &str, &str, Vec<u8>) = match (method, path) {
        ("GET", "/") if st.tenant.is_empty() => (200, "OK", "text/plain", b"hello from the dispatcher: Rust on wasi-libc, WASI preview 1 calls only (abi=cap)\n".to_vec()),
        ("GET", "/") => (200, "OK", "text/plain", format!("hello from tenant {}: Rust on wasi-libc, WASI preview 1 calls only (abi=cap)\n", st.tenant).into_bytes()),
        ("GET", "/health") => (200, "OK", "text/plain", b"ok\n".to_vec()),
        ("POST", "/echo") => (200, "OK", "application/octet-stream", body.to_vec()),
        ("GET", "/info") => (200, "OK", "application/json", info(st).into_bytes()),
        ("GET", "/big") => (200, "OK", "text/plain", (0..4096u32).flat_map(|i| [b'a' + (i % 26) as u8; 16]).collect()),
        ("GET", "/crash") => panic!("asked to crash by /crash"),
        // CPU work: computes until this run has used N ms more of CPU, and
        // says how long that took (`guest/cpu-registry.sh`).
        ("GET", p) if p.strip_prefix("/spin/").is_some_and(|n| n.parse::<u64>().is_ok()) => {
            let n = p.strip_prefix("/spin/").and_then(|n| n.parse::<u64>().ok()).unwrap_or(0).min(60_000);
            (200, "OK", "application/json", spin(n).into_bytes())
        }
        // A line on stdout, written in two pieces (`guest/logs-registry.sh`:
        // the core gathers a registry tenant's output into lines).
        ("GET", p) if p.starts_with("/log/") => {
            let text = p.strip_prefix("/log/").unwrap_or("");
            crate::libc::print(format!("{} says ", if st.tenant.is_empty() { "the dispatcher" } else { st.tenant.as_str() }).as_bytes());
            crate::libc::print(format!("{text}\n").as_bytes());
            (200, "OK", "text/plain", b"logged\n".to_vec())
        }
        // A hostile handler, for the gateway's tests: framing of its own
        // and a forged second response in its body (the gateway drops the
        // first and chunks the second as body), or a status line the
        // gateway does not pass on.
        ("GET", "/inject") => {
            let raw = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nTransfer-Encoding: identity\r\nConnection: keep-alive\r\nX-Kept: yes\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nforged";
            return Next::Answer { used: head + len, reply: raw.to_vec(), close: true };
        }
        ("GET", "/badstatus") => {
            return Next::Answer { used: head + len, reply: b"HTTP/1.0 200 OK\r\n\r\nold".to_vec(), close: true };
        }
        // WebSockets (`ws` below): an echo; the gateway's accept value and
        // framing are its own, so the 101 says only what the handler
        // chooses (a subprotocol). `/ws/forge` sends a 101 and then bytes
        // that are no record; `/ws/deny` refuses the handshake.
        ("GET", "/ws" | "/ws/forge") if upgrade => {
            let mut r = b"HTTP/1.1 101 Switching Protocols\r\nX-Tenant: ".to_vec();
            r.extend_from_slice(st.tenant.as_bytes());
            r.extend_from_slice(b"\r\n");
            if protocol {
                r.extend_from_slice(b"Sec-WebSocket-Protocol: echo\r\n");
            }
            // Its own accept value and an extension: the gateway drops both.
            r.extend_from_slice(b"Sec-WebSocket-Accept: forged\r\nSec-WebSocket-Extensions: permessage-deflate\r\n\r\n");
            if path == "/ws/forge" {
                r.extend_from_slice(b"\x81\x05hello");
            } else {
                // A greeting, as soon as the socket is open.
                r.extend_from_slice(&record(true, 1, format!("hello from {}", st.tenant).as_bytes()));
            }
            return Next::Upgrade { used: head + len, reply: r };
        }
        ("GET", "/ws/deny") if upgrade => (403, "Forbidden", "text/plain", b"no sockets here\n".to_vec()),
        ("GET", "/quit") => {
            st.quit = true;
            close = true;
            (200, "OK", "text/plain", b"quitting\n".to_vec())
        }
        (_, "/" | "/health" | "/echo" | "/info" | "/big" | "/crash" | "/quit" | "/inject" | "/badstatus") => (405, "Method Not Allowed", "text/plain", b"method not allowed\n".to_vec()),
        _ => (404, "Not Found", "text/plain", format!("no route for {path}\n").into_bytes()),
    };
    Next::Answer { used: head + len, reply: reply(code, reason, kind, &out, close), close }
}

fn spin(ms: u64) -> String {
    let (cpu0, wall0) = (crate::libc::cpu_ms(), crate::libc::now_ms());
    let mut x = 1u64;
    while crate::libc::cpu_ms().saturating_sub(cpu0) < ms {
        for i in 0..20_000u64 {
            x = core::hint::black_box(x.wrapping_mul(6364136223846793005).wrapping_add(i));
        }
    }
    let (cpu, wall) = (crate::libc::cpu_ms().saturating_sub(cpu0), crate::libc::now_ms().saturating_sub(wall0));
    format!("{{\"cpu_ms\":{cpu},\"wall_ms\":{wall},\"x\":{}}}\n", x & 0xff)
}

fn info(st: &State) -> String {
    let mut r = [0u8; 8];
    unsafe { crate::libc::getentropy(r.as_mut_ptr() as *mut core::ffi::c_void, r.len()) };
    let hex: String = r.iter().map(|b| format!("{b:02x}")).collect();
    let up = crate::libc::now_ms().saturating_sub(st.started);
    format!("{{\"served\":{},\"connections\":{},\"uptime_ms\":{},\"random\":\"{}\"}}\n", st.served, st.conns, up, hex)
}

fn reply(code: u16, reason: &str, kind: &str, body: &[u8], close: bool) -> Vec<u8> {
    let mut r = format!("HTTP/1.1 {code} {reason}\r\nContent-Type: {kind}\r\nContent-Length: {}\r\n", body.len()).into_bytes();
    if close {
        r.extend_from_slice(b"Connection: close\r\n");
    }
    r.extend_from_slice(b"\r\n");
    r.extend_from_slice(body);
    r
}

/// A request that cannot be served: the error, and the connection ends
/// (what follows it cannot be found).
fn fail(code: u16, reason: &str, msg: &str) -> Next {
    Next::Answer { used: 0, reply: reply(code, reason, "text/plain", msg.as_bytes(), true), close: true }
}

/// A record on the link to the gateway (`src/ws.rs`): FIN and opcode, the
/// length in 4 bytes, the payload.
pub fn record(fin: bool, op: u8, p: &[u8]) -> Vec<u8> {
    let mut r = Vec::with_capacity(5 + p.len());
    r.push(if fin { 0x80 | op } else { op });
    r.extend_from_slice(&(p.len() as u32).to_be_bytes());
    r.extend_from_slice(p);
    r
}

pub enum Ws {
    /// Not a whole record yet.
    More,
    /// A record of `used` bytes answered with `reply`; `close`: the
    /// socket is done (the link is shut once the reply is out).
    Answer { used: usize, reply: Vec<u8>, close: bool },
}

/// The first record from the gateway in `b`, and the echo's answer: each
/// text or binary record back as it came (fragments too); `who` says the
/// tenant; `big N` sends N bytes; `bye` closes with 1000; `crash` panics;
/// `bad` sends a record the gateway refuses; a close from the client ends
/// the socket.
pub fn ws(b: &[u8], st: &State) -> Ws {
    if b.len() < 5 {
        return Ws::More;
    }
    let n = u32::from_be_bytes([b[1], b[2], b[3], b[4]]) as usize;
    let Some(p) = b.get(5..5 + n) else { return Ws::More };
    let (fin, op) = (b[0] & 0x80 != 0, b[0] & 0x7f);
    let used = 5 + n;
    let reply = match (op, p) {
        (8, _) => return Ws::Answer { used, reply: Vec::new(), close: true },
        (1, b"who") => record(true, 1, format!("tenant {}", st.tenant).as_bytes()),
        (1, b"bye") => {
            let mut c = 1000u16.to_be_bytes().to_vec();
            c.extend_from_slice(b"bye");
            return Ws::Answer { used, reply: record(true, 8, &c), close: true };
        }
        (1, b"crash") => panic!("asked to crash by a WebSocket message"),
        (1, b"bad") => b"\x07\x00\x00\x00\x00".to_vec(),
        (1, t) if t.starts_with(b"big ") => {
            let k = core::str::from_utf8(&t[4..]).ok().and_then(|v| v.parse::<usize>().ok()).unwrap_or(0).min(1 << 20);
            record(true, 2, &(0..k).map(|i| (i % 251) as u8).collect::<Vec<u8>>())
        }
        _ => record(fin, op, p),
    };
    Ws::Answer { used, reply, close: false }
}
