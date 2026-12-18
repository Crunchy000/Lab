//! HTTP/1.1 on one connection: the request the gateway sends (a head and a
//! Content-Length body, already checked strictly by the gateway; checked
//! again here, since this task trusts no one either), and the response the
//! handler gives, which the gateway frames again on its side.

use alloc::string::String;
use alloc::vec::Vec;

pub const MAX_HEAD: usize = 16 * 1024;
pub const MAX_BODY: usize = 1024 * 1024;
const MAX_HEADERS: usize = 100;

pub struct Request {
    pub method: String,
    pub target: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

pub enum Parse {
    /// Not all of it yet.
    More,
    Done(Request),
    /// Answer with this status and close.
    Refuse(u16),
}

pub fn parse(b: &[u8]) -> Parse {
    let mut hs = [httparse::EMPTY_HEADER; MAX_HEADERS];
    let mut req = httparse::Request::new(&mut hs);
    let head = match req.parse(b) {
        Ok(httparse::Status::Complete(n)) => n,
        Ok(httparse::Status::Partial) => {
            return if b.len() > MAX_HEAD { Parse::Refuse(431) } else { Parse::More };
        }
        Err(httparse::Error::TooManyHeaders) => return Parse::Refuse(431),
        Err(_) => return Parse::Refuse(400),
    };
    if head > MAX_HEAD {
        return Parse::Refuse(431);
    }
    let mut len: Option<usize> = None;
    let mut headers = Vec::with_capacity(req.headers.len());
    for h in req.headers.iter() {
        if h.name.eq_ignore_ascii_case("transfer-encoding") {
            return Parse::Refuse(501);
        }
        if h.name.eq_ignore_ascii_case("content-length") {
            let v = core::str::from_utf8(h.value).ok().and_then(|s| {
                if s.is_empty() || !s.bytes().all(|c| c.is_ascii_digit()) { None } else { s.parse::<usize>().ok() }
            });
            match (v, len) {
                (None, _) => return Parse::Refuse(400),
                (Some(a), Some(b)) if a != b => return Parse::Refuse(400),
                (Some(a), _) => len = Some(a),
            }
        }
        headers.push((String::from(h.name), String::from_utf8_lossy(h.value).into_owned()));
    }
    let len = len.unwrap_or(0);
    if len > MAX_BODY {
        return Parse::Refuse(413);
    }
    if b.len() - head < len {
        return Parse::More;
    }
    Parse::Done(Request {
        method: String::from(req.method.unwrap_or("GET")),
        target: String::from(req.path.unwrap_or("/")),
        headers,
        body: b[head..head + len].to_vec(),
    })
}

fn reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        201 => "Created",
        204 => "No Content",
        301 => "Moved Permanently",
        302 => "Found",
        304 => "Not Modified",
        400 => "Bad Request",
        404 => "Not Found",
        413 => "Content Too Large",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        501 => "Not Implemented",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        _ => "",
    }
}

fn is_token(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|c| c.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&c))
}

/// Header lines the runtime writes itself (the framing), and those that
/// mean something only between hops; a handler's are dropped.
fn hop(name: &str) -> bool {
    ["content-length", "transfer-encoding", "connection", "keep-alive", "upgrade", "trailer", "proxy-connection", "te"]
        .iter()
        .any(|h| name.eq_ignore_ascii_case(h))
}

/// The response's bytes: the status line, the handler's clean header
/// lines, the framing (Content-Length, Connection: close) and the body.
/// A status outside 200..=599 becomes 500; a header line that could break
/// the framing (not a token, or CR, LF or NUL in the value) is left out.
pub fn response(status: u16, status_text: &str, headers: &[(String, String)], body: &[u8]) -> Vec<u8> {
    let status = if (200..=599).contains(&status) { status } else { 500 };
    let text = if !status_text.is_empty() && status_text.bytes().all(|c| c == b'\t' || (b' '..=b'~').contains(&c)) {
        status_text
    } else {
        reason(status)
    };
    let mut out = Vec::with_capacity(128 + body.len());
    out.extend_from_slice(alloc::format!("HTTP/1.1 {status} {text}\r\n").as_bytes());
    for (k, v) in headers {
        if !is_token(k) || hop(k) || v.bytes().any(|c| c == b'\r' || c == b'\n' || c == 0) {
            continue;
        }
        out.extend_from_slice(k.as_bytes());
        out.extend_from_slice(b": ");
        out.extend_from_slice(v.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(alloc::format!("content-length: {}\r\nconnection: close\r\n\r\n", body.len()).as_bytes());
    out.extend_from_slice(body);
    out
}

/// The 101 that takes a WebSocket handshake: the handler's clean header
/// lines (its Sec-WebSocket-Protocol, say) and no framing. The gateway
/// adds its own Upgrade, Connection and Sec-WebSocket-Accept lines, and
/// from then on each message is a record (src/ws.rs).
pub fn switching(headers: &[(String, String)]) -> Vec<u8> {
    let mut out = Vec::with_capacity(128);
    out.extend_from_slice(b"HTTP/1.1 101 Switching Protocols\r\n");
    for (k, v) in headers {
        if !is_token(k) || hop(k) || v.bytes().any(|c| c == b'\r' || c == b'\n' || c == 0) {
            continue;
        }
        out.extend_from_slice(k.as_bytes());
        out.extend_from_slice(b": ");
        out.extend_from_slice(v.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"\r\n");
    out
}

/// A response the runtime gives itself (a refused request, a handler that
/// failed or took too long).
pub fn plain(status: u16, msg: &str) -> Vec<u8> {
    let h = [(String::from("content-type"), String::from("text/plain;charset=UTF-8"))];
    response(status, "", &h, msg.as_bytes())
}
