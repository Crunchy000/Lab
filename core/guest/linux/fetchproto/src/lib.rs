//! Tenants' outgoing requests (`fetch_open`, call 88; `core/CAPABI.md`,
//! "Outgoing requests"): every byte format on the way, parsed strictly.
//!
//! A run opens a link to the egress task (`fetch_open`). The core writes
//! the tag first (`tag`), then the run writes one request:
//!
//! ```text
//! METHOD SP absolute-URI SP HTTP/1.1 CRLF   (http:// or https://, no userinfo, no fragment)
//! *( field-name ":" OWS field-value CRLF )
//! CRLF
//! body                                       (exactly Content-Length bytes; none without one)
//! ```
//!
//! (`parse_request`). The egress task answers on the same link with either
//!
//! ```text
//! LAB-ERR SP error-code CRLF                 (wasi:http 0.3's error-code names)
//! ```
//!
//! or the origin's status and fields, minus the framing and hop-by-hop
//! ones, then its body as HTTP/1.1 chunks, ended by the last chunk
//! (`down_head`, `chunk`, `LAST_CHUNK`). A body that stops before its last
//! chunk did not arrive whole (`HTTP-response-incomplete`). `parse_down`
//! reads that back, for a runtime.
//!
//! Towards the origin: `upstream` writes the request in origin form with
//! the egress task's own Host, Content-Length and `Connection: close`;
//! `response_head` reads the origin's head and how its body is framed
//! (RFC 9112 section 6.3), and `Chunked` decodes a chunked body. DNS over
//! TCP: `dns_query`, `dns_answer`.
//!
//! None of it panics, on any input (`../../../fuzz/fuzz_targets/fetchproto.rs`).

#![no_std]

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;

/// The most bytes of a request's head (its line and fields), and of an
/// origin's response head.
pub const MAX_HEAD: usize = 16 * 1024;
pub const MAX_RESPONSE_HEAD: usize = 64 * 1024;
/// The most fields in a request or a response.
pub const MAX_FIELDS: usize = 128;
/// The longest URI.
pub const MAX_URI: usize = 8 * 1024;

/// The core's tag: `TAG`, the tenant's number, a space, its name, a newline.
pub const TAG: &[u8] = b"LAB-FETCH/1 ";

/// The core's tag on a call to another function (`call_open`): `CALL_TAG`,
/// the caller's tenant number, a space, its name, a space, the function
/// called, and, if that function has a database (`db=` on its line), a
/// space and its shard; a newline.
pub const CALL_TAG: &[u8] = b"LAB-CALL/1 ";

/// What starts an error answer.
pub const ERR: &[u8] = b"LAB-ERR ";

/// wasi:http 0.3's `error-code` cases this path gives, by their WIT names.
pub mod code {
    pub const DNS_TIMEOUT: &str = "DNS-timeout";
    pub const DNS_ERROR: &str = "DNS-error";
    pub const DESTINATION_NOT_FOUND: &str = "destination-not-found";
    pub const DESTINATION_UNAVAILABLE: &str = "destination-unavailable";
    pub const DESTINATION_IP_PROHIBITED: &str = "destination-IP-prohibited";
    pub const CONNECTION_REFUSED: &str = "connection-refused";
    pub const CONNECTION_TERMINATED: &str = "connection-terminated";
    pub const CONNECTION_TIMEOUT: &str = "connection-timeout";
    pub const CONNECTION_READ_TIMEOUT: &str = "connection-read-timeout";
    pub const CONNECTION_LIMIT_REACHED: &str = "connection-limit-reached";
    pub const TLS_PROTOCOL_ERROR: &str = "TLS-protocol-error";
    pub const TLS_CERTIFICATE_ERROR: &str = "TLS-certificate-error";
    pub const TLS_ALERT_RECEIVED: &str = "TLS-alert-received";
    pub const HTTP_REQUEST_DENIED: &str = "HTTP-request-denied";
    pub const HTTP_REQUEST_LENGTH_REQUIRED: &str = "HTTP-request-length-required";
    pub const HTTP_REQUEST_BODY_SIZE: &str = "HTTP-request-body-size";
    pub const HTTP_REQUEST_METHOD_INVALID: &str = "HTTP-request-method-invalid";
    pub const HTTP_REQUEST_URI_INVALID: &str = "HTTP-request-URI-invalid";
    pub const HTTP_REQUEST_URI_TOO_LONG: &str = "HTTP-request-URI-too-long";
    pub const HTTP_REQUEST_HEADER_SECTION_SIZE: &str = "HTTP-request-header-section-size";
    pub const HTTP_RESPONSE_INCOMPLETE: &str = "HTTP-response-incomplete";
    pub const HTTP_RESPONSE_HEADER_SECTION_SIZE: &str = "HTTP-response-header-section-size";
    pub const HTTP_RESPONSE_BODY_SIZE: &str = "HTTP-response-body-size";
    pub const HTTP_RESPONSE_TRANSFER_CODING: &str = "HTTP-response-transfer-coding";
    pub const HTTP_RESPONSE_TIMEOUT: &str = "HTTP-response-timeout";
    pub const HTTP_UPGRADE_FAILED: &str = "HTTP-upgrade-failed";
    pub const HTTP_PROTOCOL_ERROR: &str = "HTTP-protocol-error";
    pub const INTERNAL_ERROR: &str = "internal-error";

    /// Every code above (what a runtime accepts after `LAB-ERR`).
    pub const ALL: &[&str] = &[
        DNS_TIMEOUT,
        DNS_ERROR,
        DESTINATION_NOT_FOUND,
        DESTINATION_UNAVAILABLE,
        DESTINATION_IP_PROHIBITED,
        CONNECTION_REFUSED,
        CONNECTION_TERMINATED,
        CONNECTION_TIMEOUT,
        CONNECTION_READ_TIMEOUT,
        CONNECTION_LIMIT_REACHED,
        TLS_PROTOCOL_ERROR,
        TLS_CERTIFICATE_ERROR,
        TLS_ALERT_RECEIVED,
        HTTP_REQUEST_DENIED,
        HTTP_REQUEST_LENGTH_REQUIRED,
        HTTP_REQUEST_BODY_SIZE,
        HTTP_REQUEST_METHOD_INVALID,
        HTTP_REQUEST_URI_INVALID,
        HTTP_REQUEST_URI_TOO_LONG,
        HTTP_REQUEST_HEADER_SECTION_SIZE,
        HTTP_RESPONSE_INCOMPLETE,
        HTTP_RESPONSE_HEADER_SECTION_SIZE,
        HTTP_RESPONSE_BODY_SIZE,
        HTTP_RESPONSE_TRANSFER_CODING,
        HTTP_RESPONSE_TIMEOUT,
        HTTP_UPGRADE_FAILED,
        HTTP_PROTOCOL_ERROR,
        INTERNAL_ERROR,
    ];
}

/// An error answer: `LAB-ERR code CRLF`.
pub fn err_line(c: &str) -> Vec<u8> {
    let mut v = Vec::with_capacity(ERR.len() + c.len() + 2);
    v.extend_from_slice(ERR);
    v.extend_from_slice(c.as_bytes());
    v.extend_from_slice(b"\r\n");
    v
}

// ------------------------------------------------------------------ tag --

/// Who the core says asks, from its tag.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tag {
    /// The caller's tenant number.
    pub tenant: u8,
    /// The caller's name (its registry line's, or its listener's).
    pub name: String,
    /// A call to another function (`CALL_TAG`): the function called, which
    /// the caller's line lets it call. `None`: an outgoing request
    /// (`TAG`).
    pub callee: Option<String>,
    /// The called function's database's shard, if it has one: where the
    /// call should run (`SQLSHARD.md`, "Calls between functions").
    pub shard: Option<u32>,
    /// The tag's length in bytes, its newline included.
    pub len: usize,
}

/// A name in a tag: 1 to 64 bytes, no space.
fn tag_name(n: &str) -> bool {
    !n.is_empty() && n.len() <= 64 && !n.contains(' ')
}

/// The tag the core wrote: an outgoing request's (`TAG`: the tenant's
/// number and name) or a call's (`CALL_TAG`: the same, then the function
/// called). `None` until the newline has come (or if it is not one: the
/// core writes only well-formed tags, so the task drops the link).
pub fn tag(b: &[u8]) -> Option<Result<Tag, ()>> {
    let nl = match b.iter().position(|&c| c == b'\n') {
        Some(i) => i,
        None => return if b.len() > CALL_TAG.len() + 4 + 64 + 1 + 64 + 1 + 4 { Some(Err(())) } else { None },
    };
    let line = &b[..nl];
    let (rest, call) = match (line.strip_prefix(TAG), line.strip_prefix(CALL_TAG)) {
        (Some(r), _) => (r, false),
        (None, Some(r)) => (r, true),
        (None, None) => return Some(Err(())),
    };
    let Ok(text) = core::str::from_utf8(rest) else { return Some(Err(())) };
    let Some((t, names)) = text.split_once(' ') else { return Some(Err(())) };
    let Ok(t) = t.parse::<u8>() else { return Some(Err(())) };
    let (name, callee, shard) = if call {
        let Some((n, c)) = names.split_once(' ') else { return Some(Err(())) };
        let (c, shard) = match c.split_once(' ') {
            Some((c, s)) => match s.parse::<u32>() {
                Ok(v) if v < 4096 && s.len() <= 4 && s.bytes().all(|b| b.is_ascii_digit()) => (c, Some(v)),
                _ => return Some(Err(())),
            },
            None => (c, None),
        };
        if !tag_name(c) {
            return Some(Err(()));
        }
        (n, Some(String::from(c)), shard)
    } else {
        (names, None, None)
    };
    if !tag_name(name) {
        return Some(Err(()));
    }
    Some(Ok(Tag { tenant: t, name: String::from(name), callee, shard, len: nl + 1 }))
}

// ------------------------------------------------------------- requests --

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Host {
    Ip([u8; 4]),
    /// A DNS name, lower case, each label 1 to 63 of `a-z 0-9 -`, not
    /// starting or ending with `-`, at most 253 bytes in all.
    Name(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Url {
    pub https: bool,
    pub host: Host,
    pub port: u16,
    /// The port was written in the URI (so it goes in Host).
    pub explicit_port: bool,
    /// Origin form: `/` and on, with its query.
    pub path: String,
}

impl Url {
    /// The Host field's value.
    pub fn authority(&self) -> String {
        let mut s = match &self.host {
            Host::Ip(a) => alloc::format!("{}.{}.{}.{}", a[0], a[1], a[2], a[3]),
            Host::Name(n) => n.clone(),
        };
        if self.explicit_port {
            s.push(':');
            s.push_str(&alloc::format!("{}", self.port));
        }
        s
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Request {
    pub method: String,
    pub url: Url,
    /// The run's fields, minus those the egress task writes itself.
    pub fields: Vec<(String, Vec<u8>)>,
    pub body: Vec<u8>,
    /// The bytes of the request (head and body).
    pub len: usize,
}

#[derive(Debug, PartialEq, Eq)]
pub enum ReqParse {
    More,
    Done(Request),
    /// Refused, with this error code.
    Bad(&'static str),
}

/// A token character (RFC 9110 section 5.6.2).
pub fn tchar(c: u8) -> bool {
    c.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&c)
}

/// The fields a run may not set: the egress task frames the request and
/// names the host itself, and hop-by-hop ones end at the egress task.
pub fn request_field_dropped(name: &str) -> bool {
    const DROP: &[&str] = &["host", "content-length", "connection", "keep-alive", "proxy-connection", "te", "trailer", "upgrade", "expect", "proxy-authorization", "proxy-authenticate"];
    DROP.iter().any(|d| d.eq_ignore_ascii_case(name))
}

fn ipv4(s: &str) -> Option<[u8; 4]> {
    let mut o = [0u8; 4];
    let mut it = s.split('.');
    for b in o.iter_mut() {
        let p = it.next()?;
        // Decimal only, no leading zeros (no octal readings).
        if p.is_empty() || p.len() > 3 || !p.bytes().all(|c| c.is_ascii_digit()) || (p.len() > 1 && p.starts_with('0')) {
            return None;
        }
        *b = p.parse().ok()?;
    }
    if it.next().is_some() {
        return None;
    }
    Some(o)
}

/// A DNS name as `Host::Name` takes it (lower case already).
pub fn dns_name_ok(n: &str) -> bool {
    if n.is_empty() || n.len() > 253 {
        return false;
    }
    let n = n.strip_suffix('.').unwrap_or(n);
    if n.is_empty() {
        return false;
    }
    // All digits and dots is an address, not a name.
    if n.bytes().all(|c| c.is_ascii_digit() || c == b'.') {
        return false;
    }
    n.split('.').all(|l| {
        !l.is_empty() && l.len() <= 63 && !l.starts_with('-') && !l.ends_with('-') && l.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
    })
}

/// An absolute `http://` or `https://` URI as the egress task takes it.
pub fn parse_url(u: &str) -> Result<Url, &'static str> {
    if u.len() > MAX_URI {
        return Err(code::HTTP_REQUEST_URI_TOO_LONG);
    }
    let bad = code::HTTP_REQUEST_URI_INVALID;
    // Visible ASCII only (so every index below is a character boundary).
    if !u.bytes().all(|c| (0x21..0x7f).contains(&c)) || u.contains('#') {
        return Err(bad);
    }
    let (https, rest) = if u.len() >= 8 && u[..8].eq_ignore_ascii_case("https://") {
        (true, &u[8..])
    } else if u.len() >= 7 && u[..7].eq_ignore_ascii_case("http://") {
        (false, &u[7..])
    } else {
        return Err(bad);
    };
    let end = rest.find(['/', '?']).unwrap_or(rest.len());
    let (auth, path) = rest.split_at(end);
    if auth.is_empty() || auth.contains('@') || auth.starts_with('[') {
        return Err(bad);
    }
    let (h, port, explicit) = match auth.rsplit_once(':') {
        Some((h, p)) => {
            if p.is_empty() || p.len() > 5 || !p.bytes().all(|c| c.is_ascii_digit()) {
                return Err(bad);
            }
            let n: u32 = p.parse().map_err(|_| bad)?;
            if n == 0 || n > 65535 {
                return Err(bad);
            }
            (h, n as u16, true)
        }
        None => (auth, if https { 443 } else { 80 }, false),
    };
    let lower = h.to_ascii_lowercase();
    let host = if let Some(a) = ipv4(&lower) {
        Host::Ip(a)
    } else if dns_name_ok(&lower) {
        Host::Name(String::from(lower.strip_suffix('.').unwrap_or(&lower)))
    } else {
        return Err(bad);
    };
    let path = if path.is_empty() {
        String::from("/")
    } else if path.starts_with('?') {
        let mut p = String::from("/");
        p.push_str(path);
        p
    } else {
        String::from(path)
    };
    Ok(Url { https, host, port, explicit_port: explicit, path })
}

/// The run's request, from the bytes after the tag. `max_body`: the most
/// body the egress task takes.
pub fn parse_request(b: &[u8], max_body: usize) -> ReqParse {
    let mut hs = [httparse::EMPTY_HEADER; MAX_FIELDS];
    let mut req = httparse::Request::new(&mut hs);
    let head = match req.parse(b) {
        Ok(httparse::Status::Complete(n)) => n,
        Ok(httparse::Status::Partial) => {
            return if b.len() > MAX_HEAD { ReqParse::Bad(code::HTTP_REQUEST_HEADER_SECTION_SIZE) } else { ReqParse::More };
        }
        Err(httparse::Error::TooManyHeaders) => return ReqParse::Bad(code::HTTP_REQUEST_HEADER_SECTION_SIZE),
        Err(httparse::Error::Token) => return ReqParse::Bad(code::HTTP_REQUEST_METHOD_INVALID),
        Err(_) => return ReqParse::Bad(code::HTTP_REQUEST_DENIED),
    };
    if head > MAX_HEAD {
        return ReqParse::Bad(code::HTTP_REQUEST_HEADER_SECTION_SIZE);
    }
    if req.version != Some(1) {
        return ReqParse::Bad(code::HTTP_REQUEST_DENIED);
    }
    let method = req.method.unwrap_or("");
    if method.is_empty() || method.len() > 32 || !method.bytes().all(tchar) || method.eq_ignore_ascii_case("CONNECT") || method.eq_ignore_ascii_case("TRACE") {
        return ReqParse::Bad(code::HTTP_REQUEST_METHOD_INVALID);
    }
    let url = match parse_url(req.path.unwrap_or("")) {
        Ok(u) => u,
        Err(c) => return ReqParse::Bad(c),
    };
    let mut len: Option<usize> = None;
    let mut fields = Vec::with_capacity(req.headers.len());
    for h in req.headers.iter() {
        if h.name.eq_ignore_ascii_case("transfer-encoding") {
            return ReqParse::Bad(code::HTTP_REQUEST_LENGTH_REQUIRED);
        }
        if h.name.eq_ignore_ascii_case("content-length") {
            let v = core::str::from_utf8(h.value).ok().filter(|s| !s.is_empty() && s.len() <= 12 && s.bytes().all(|c| c.is_ascii_digit())).and_then(|s| s.parse::<usize>().ok());
            match (v, len) {
                (None, _) => return ReqParse::Bad(code::HTTP_REQUEST_DENIED),
                (Some(a), Some(b)) if a != b => return ReqParse::Bad(code::HTTP_REQUEST_DENIED),
                (Some(a), _) => len = Some(a),
            }
            continue;
        }
        if request_field_dropped(h.name) {
            continue;
        }
        if h.value.iter().any(|&c| c == 0 || c == b'\r' || c == b'\n') {
            return ReqParse::Bad(code::HTTP_REQUEST_DENIED);
        }
        fields.push((String::from(h.name), h.value.to_vec()));
    }
    let n = len.unwrap_or(0);
    if n > max_body {
        return ReqParse::Bad(code::HTTP_REQUEST_BODY_SIZE);
    }
    let Some(total) = head.checked_add(n) else { return ReqParse::Bad(code::HTTP_REQUEST_BODY_SIZE) };
    if b.len() < total {
        return ReqParse::More;
    }
    ReqParse::Done(Request { method: String::from(method), url, fields, body: b[head..total].to_vec(), len: total })
}

/// The request the egress task sends the origin.
pub fn upstream(r: &Request) -> Vec<u8> {
    let mut v = Vec::with_capacity(256 + r.body.len());
    v.extend_from_slice(r.method.as_bytes());
    v.push(b' ');
    v.extend_from_slice(r.url.path.as_bytes());
    v.extend_from_slice(b" HTTP/1.1\r\nHost: ");
    v.extend_from_slice(r.url.authority().as_bytes());
    v.extend_from_slice(b"\r\n");
    for (k, val) in &r.fields {
        v.extend_from_slice(k.as_bytes());
        v.extend_from_slice(b": ");
        v.extend_from_slice(val);
        v.extend_from_slice(b"\r\n");
    }
    let says_body = !r.body.is_empty() || ["POST", "PUT", "PATCH"].iter().any(|m| m.eq_ignore_ascii_case(&r.method));
    if says_body {
        v.extend_from_slice(alloc::format!("Content-Length: {}\r\n", r.body.len()).as_bytes());
    }
    v.extend_from_slice(b"Connection: close\r\n\r\n");
    v.extend_from_slice(&r.body);
    v
}

// ------------------------------------------------------------ responses --

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Framing {
    /// No body (a HEAD's answer, 204, 304).
    None,
    Length(u64),
    Chunked,
    /// Until the origin closes.
    Close,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Head {
    pub status: u16,
    pub reason: String,
    /// What goes on to the run: every field but the framing and hop-by-hop
    /// ones.
    pub fields: Vec<(String, Vec<u8>)>,
    pub framing: Framing,
    /// The head's bytes.
    pub len: usize,
}

#[derive(Debug, PartialEq, Eq)]
pub enum RespParse {
    More,
    /// An interim response (1xx but 101): skip `usize` bytes and read on.
    Interim(usize),
    Done(Head),
    Bad(&'static str),
}

/// Fields that frame a message or end at the next hop: never passed on.
pub fn response_field_dropped(name: &str) -> bool {
    const DROP: &[&str] = &["connection", "keep-alive", "proxy-connection", "transfer-encoding", "content-length", "te", "trailer", "upgrade"];
    DROP.iter().any(|d| d.eq_ignore_ascii_case(name))
}

/// The origin's response head, for a request with method `head_req` HEAD
/// or not.
pub fn response_head(b: &[u8], head_req: bool) -> RespParse {
    let mut hs = [httparse::EMPTY_HEADER; MAX_FIELDS];
    let mut resp = httparse::Response::new(&mut hs);
    let n = match resp.parse(b) {
        Ok(httparse::Status::Complete(n)) => n,
        Ok(httparse::Status::Partial) => {
            return if b.len() > MAX_RESPONSE_HEAD { RespParse::Bad(code::HTTP_RESPONSE_HEADER_SECTION_SIZE) } else { RespParse::More };
        }
        Err(httparse::Error::TooManyHeaders) => return RespParse::Bad(code::HTTP_RESPONSE_HEADER_SECTION_SIZE),
        Err(_) => return RespParse::Bad(code::HTTP_PROTOCOL_ERROR),
    };
    if n > MAX_RESPONSE_HEAD {
        return RespParse::Bad(code::HTTP_RESPONSE_HEADER_SECTION_SIZE);
    }
    let status = resp.code.unwrap_or(0);
    if !(100..=599).contains(&status) {
        return RespParse::Bad(code::HTTP_PROTOCOL_ERROR);
    }
    if status == 101 {
        return RespParse::Bad(code::HTTP_UPGRADE_FAILED);
    }
    if status < 200 {
        return RespParse::Interim(n);
    }
    let reason: String = resp.reason.unwrap_or("").chars().filter(|c| (' '..='~').contains(c)).take(64).collect();
    let mut te: Option<bool> = None;
    let mut len: Option<u64> = None;
    let mut fields = Vec::with_capacity(resp.headers.len());
    for h in resp.headers.iter() {
        if h.name.eq_ignore_ascii_case("transfer-encoding") {
            // Only `chunked`, alone: any other coding the egress task does
            // not undo.
            let v = core::str::from_utf8(h.value).unwrap_or("");
            let chunked = v.trim().eq_ignore_ascii_case("chunked") && te.is_none();
            te = Some(chunked);
            continue;
        }
        if h.name.eq_ignore_ascii_case("content-length") {
            let mut one: Option<u64> = None;
            for part in core::str::from_utf8(h.value).unwrap_or("x").split(',') {
                let p = part.trim();
                let v = if !p.is_empty() && p.len() <= 18 && p.bytes().all(|c| c.is_ascii_digit()) { p.parse::<u64>().ok() } else { None };
                match (v, one) {
                    (None, _) => return RespParse::Bad(code::HTTP_PROTOCOL_ERROR),
                    (Some(a), Some(b)) if a != b => return RespParse::Bad(code::HTTP_PROTOCOL_ERROR),
                    (Some(a), _) => one = Some(a),
                }
            }
            match (one, len) {
                (Some(a), Some(b)) if a != b => return RespParse::Bad(code::HTTP_PROTOCOL_ERROR),
                (Some(a), _) => len = Some(a),
                (None, _) => return RespParse::Bad(code::HTTP_PROTOCOL_ERROR),
            }
            continue;
        }
        if response_field_dropped(h.name) {
            continue;
        }
        fields.push((String::from(h.name), h.value.to_vec()));
    }
    let framing = if head_req || status == 204 || status == 304 {
        Framing::None
    } else {
        match (te, len) {
            (Some(true), _) => Framing::Chunked,
            (Some(false), _) => return RespParse::Bad(code::HTTP_RESPONSE_TRANSFER_CODING),
            (None, Some(l)) => Framing::Length(l),
            (None, None) => Framing::Close,
        }
    };
    RespParse::Done(Head { status, reason, fields, framing, len: n })
}

/// The head the egress task sends the run: the origin's status and fields,
/// its body to follow in chunks.
pub fn down_head(h: &Head) -> Vec<u8> {
    let mut v = Vec::with_capacity(256);
    v.extend_from_slice(alloc::format!("HTTP/1.1 {} {}\r\n", h.status, h.reason).as_bytes());
    for (k, val) in &h.fields {
        v.extend_from_slice(k.as_bytes());
        v.extend_from_slice(b": ");
        v.extend_from_slice(val);
        v.extend_from_slice(b"\r\n");
    }
    v.extend_from_slice(b"Transfer-Encoding: chunked\r\n\r\n");
    v
}

/// One chunk of body (none for empty `b`: that would be the last).
pub fn chunk(b: &[u8]) -> Vec<u8> {
    if b.is_empty() {
        return Vec::new();
    }
    let mut v = Vec::with_capacity(b.len() + 12);
    v.extend_from_slice(alloc::format!("{:x}\r\n", b.len()).as_bytes());
    v.extend_from_slice(b);
    v.extend_from_slice(b"\r\n");
    v
}

pub const LAST_CHUNK: &[u8] = b"0\r\n\r\n";

// -------------------------------------------------------- chunked bodies --

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Cs {
    /// Reading a size line (`n` digits so far, the size so far; `ext`: in
    /// an extension, after `;`).
    Size { n: u8, size: u64, ext: bool },
    SizeLf { size: u64 },
    Data(u64),
    DataCr,
    DataLf,
    /// Trailer lines after the last chunk: `line` bytes into one.
    Trailer { line: usize },
    TrailerLf { empty: bool },
    Done,
}

/// A chunked body's decoder (RFC 9112 section 7.1): strict CRLF, at most
/// 15 hex digits a size, extensions and trailers skipped and bounded.
#[derive(Clone, Debug)]
pub struct Chunked {
    st: Cs,
    /// Bytes of extensions and trailers so far.
    junk: usize,
}

const MAX_JUNK: usize = 16 * 1024;

impl Default for Chunked {
    fn default() -> Self {
        Self::new()
    }
}

impl Chunked {
    pub fn new() -> Chunked {
        Chunked { st: Cs::Size { n: 0, size: 0, ext: false }, junk: 0 }
    }

    /// The last chunk and the trailers have been read.
    pub fn done(&self) -> bool {
        self.st == Cs::Done
    }

    /// Decode `inp`, the body bytes appended to `out`. How many bytes of
    /// `inp` it used (all of them, unless it is done before their end); an
    /// error if they are not a chunked body.
    pub fn feed(&mut self, inp: &[u8], out: &mut Vec<u8>) -> Result<usize, ()> {
        let mut i = 0usize;
        while i < inp.len() {
            let c = inp[i];
            match self.st {
                Cs::Done => return Ok(i),
                Cs::Size { n, size, ext } => {
                    if ext {
                        self.junk += 1;
                        if self.junk > MAX_JUNK {
                            return Err(());
                        }
                        if c == b'\r' {
                            self.st = Cs::SizeLf { size };
                        } else if c == b'\n' || c == 0 {
                            return Err(());
                        }
                    } else if let Some(d) = (c as char).to_digit(16) {
                        if n >= 15 {
                            return Err(());
                        }
                        self.st = Cs::Size { n: n + 1, size: size * 16 + d as u64, ext: false };
                    } else if n == 0 {
                        return Err(());
                    } else if c == b';' || c == b' ' || c == b'\t' {
                        self.st = Cs::Size { n, size, ext: true };
                    } else if c == b'\r' {
                        self.st = Cs::SizeLf { size };
                    } else {
                        return Err(());
                    }
                    i += 1;
                }
                Cs::SizeLf { size } => {
                    if c != b'\n' {
                        return Err(());
                    }
                    self.st = if size == 0 { Cs::Trailer { line: 0 } } else { Cs::Data(size) };
                    i += 1;
                }
                Cs::Data(left) => {
                    let take = core::cmp::min(left, (inp.len() - i) as u64) as usize;
                    out.extend_from_slice(&inp[i..i + take]);
                    i += take;
                    let left = left - take as u64;
                    self.st = if left == 0 { Cs::DataCr } else { Cs::Data(left) };
                }
                Cs::DataCr => {
                    if c != b'\r' {
                        return Err(());
                    }
                    self.st = Cs::DataLf;
                    i += 1;
                }
                Cs::DataLf => {
                    if c != b'\n' {
                        return Err(());
                    }
                    self.st = Cs::Size { n: 0, size: 0, ext: false };
                    i += 1;
                }
                Cs::Trailer { line } => {
                    if c == b'\r' {
                        self.st = Cs::TrailerLf { empty: line == 0 };
                    } else if c == b'\n' || c == 0 {
                        return Err(());
                    } else {
                        self.junk += 1;
                        if self.junk > MAX_JUNK {
                            return Err(());
                        }
                        self.st = Cs::Trailer { line: line + 1 };
                    }
                    i += 1;
                }
                Cs::TrailerLf { empty } => {
                    if c != b'\n' {
                        return Err(());
                    }
                    self.st = if empty { Cs::Done } else { Cs::Trailer { line: 0 } };
                    i += 1;
                }
            }
        }
        Ok(i)
    }
}

// --------------------------------------------- the answer, for a runtime --

#[derive(Debug, PartialEq, Eq)]
pub enum Down {
    /// Not all of it yet.
    More,
    /// The egress task's error code, or the answer was not whole
    /// (`HTTP-response-incomplete`) or not well formed.
    Err(String),
    Done { status: u16, fields: Vec<(String, String)>, body: Vec<u8> },
}

/// Read the egress task's whole answer, `b`, as a runtime does: `eof`, the
/// link has ended. At most `max_body` of body.
pub fn parse_down(b: &[u8], eof: bool, max_body: usize) -> Down {
    if b.starts_with(ERR) || (ERR.starts_with(b) && !b.is_empty() && !eof) {
        let Some(end) = b.windows(2).position(|w| w == b"\r\n") else {
            return if eof || b.len() > 64 { Down::Err(String::from(code::INTERNAL_ERROR)) } else { Down::More };
        };
        let c = core::str::from_utf8(&b[ERR.len().min(end)..end]).unwrap_or("");
        return Down::Err(String::from(code::ALL.iter().find(|&&k| k == c).copied().unwrap_or(code::INTERNAL_ERROR)));
    }
    let mut hs = [httparse::EMPTY_HEADER; MAX_FIELDS];
    let mut resp = httparse::Response::new(&mut hs);
    let n = match resp.parse(b) {
        Ok(httparse::Status::Complete(n)) => n,
        Ok(httparse::Status::Partial) if !eof && b.len() <= MAX_RESPONSE_HEAD + 1024 => return Down::More,
        _ => return Down::Err(String::from(if eof { code::HTTP_RESPONSE_INCOMPLETE } else { code::HTTP_PROTOCOL_ERROR })),
    };
    let status = resp.code.unwrap_or(0);
    let mut fields = Vec::new();
    for h in resp.headers.iter() {
        if h.name.eq_ignore_ascii_case("transfer-encoding") {
            continue;
        }
        fields.push((String::from(h.name), String::from_utf8_lossy(h.value).into_owned()));
    }
    let mut ch = Chunked::new();
    let mut body = Vec::new();
    match ch.feed(&b[n..], &mut body) {
        Ok(_) if ch.done() => {}
        Ok(_) if !eof => return if body.len() > max_body { Down::Err(String::from(code::HTTP_RESPONSE_BODY_SIZE)) } else { Down::More },
        _ => return Down::Err(String::from(code::HTTP_RESPONSE_INCOMPLETE)),
    }
    if body.len() > max_body {
        return Down::Err(String::from(code::HTTP_RESPONSE_BODY_SIZE));
    }
    Down::Done { status, fields, body }
}

// ------------------------------------------------------------------ DNS --

/// A DNS query over TCP for name `n`'s IPv4 addresses (RFC 1035 sections
/// 4.2.2 and 4.1): the two-byte length first.
pub fn dns_query(id: u16, n: &str) -> Vec<u8> {
    let mut m = Vec::with_capacity(32 + n.len());
    m.extend_from_slice(&id.to_be_bytes());
    m.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
    for l in n.trim_end_matches('.').split('.') {
        m.push(l.len() as u8);
        m.extend_from_slice(l.as_bytes());
    }
    m.extend_from_slice(&[0, 0, 1, 0, 1]);
    let mut v = Vec::with_capacity(m.len() + 2);
    v.extend_from_slice(&(m.len() as u16).to_be_bytes());
    v.extend_from_slice(&m);
    v
}

#[derive(Debug, PartialEq, Eq)]
pub enum DnsErr {
    /// NXDOMAIN, or no address.
    NotFound,
    /// Any other failure (RCODE, or not a well-formed answer to our query).
    Error,
}

/// Skip a name at `at` in message `m`: where it ends.
fn skip_name(m: &[u8], mut at: usize) -> Option<usize> {
    for _ in 0..128 {
        let l = *m.get(at)?;
        if l == 0 {
            return Some(at + 1);
        }
        if l & 0xc0 == 0xc0 {
            m.get(at + 1)?;
            return Some(at + 2);
        }
        if l & 0xc0 != 0 {
            return None;
        }
        at = at.checked_add(1 + l as usize)?;
    }
    None
}

fn be16(m: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*m.get(at)?, *m.get(at + 1)?]))
}

/// The IPv4 addresses in DNS message `m` (without its TCP length) that
/// answers query `id`, and the least TTL among them (seconds).
pub fn dns_answer(id: u16, m: &[u8]) -> Result<(Vec<[u8; 4]>, u32), DnsErr> {
    if m.len() < 12 || be16(m, 0) != Some(id) {
        return Err(DnsErr::Error);
    }
    let flags = be16(m, 2).ok_or(DnsErr::Error)?;
    if flags & 0x8000 == 0 || flags & 0x7800 != 0 || flags & 0x0200 != 0 {
        return Err(DnsErr::Error);
    }
    match flags & 0xf {
        0 => {}
        3 => return Err(DnsErr::NotFound),
        _ => return Err(DnsErr::Error),
    }
    let qd = be16(m, 4).ok_or(DnsErr::Error)?;
    let an = be16(m, 6).ok_or(DnsErr::Error)?;
    let mut at = 12usize;
    for _ in 0..qd.min(4) {
        at = skip_name(m, at).ok_or(DnsErr::Error)?.checked_add(4).ok_or(DnsErr::Error)?;
    }
    if qd > 4 || at > m.len() {
        return Err(DnsErr::Error);
    }
    let mut out = Vec::new();
    let mut ttl = u32::MAX;
    for _ in 0..an.min(64) {
        at = skip_name(m, at).ok_or(DnsErr::Error)?;
        let ty = be16(m, at).ok_or(DnsErr::Error)?;
        let class = be16(m, at + 2).ok_or(DnsErr::Error)?;
        let t = u32::from_be_bytes([*m.get(at + 4).ok_or(DnsErr::Error)?, *m.get(at + 5).ok_or(DnsErr::Error)?, *m.get(at + 6).ok_or(DnsErr::Error)?, *m.get(at + 7).ok_or(DnsErr::Error)?]);
        let rdlen = be16(m, at + 8).ok_or(DnsErr::Error)? as usize;
        let rd = at.checked_add(10).ok_or(DnsErr::Error)?;
        let end = rd.checked_add(rdlen).ok_or(DnsErr::Error)?;
        if end > m.len() {
            return Err(DnsErr::Error);
        }
        if ty == 1 && class == 1 && rdlen == 4 {
            out.push([m[rd], m[rd + 1], m[rd + 2], m[rd + 3]]);
            ttl = ttl.min(t);
        }
        at = end;
    }
    if out.is_empty() {
        return Err(DnsErr::NotFound);
    }
    Ok((out, ttl))
}

#[cfg(test)]
mod tests;
