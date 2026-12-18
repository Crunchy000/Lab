//! Object calls (`obj_open`, call 91; `core/CAPABI.md`, "Object storage"):
//! every byte format between a run and the machine's objects task, and the
//! store's listing read back, parsed strictly.
//!
//! A run opens a link to the objects task (`obj_open`). The core writes
//! the tag first (`tag`: the run's tenant), then the run writes one call:
//!
//! ```text
//! GET    /KEY HTTP/1.1      the object: 200, its bytes and fields; or 404
//! HEAD   /KEY HTTP/1.1      the same fields, no bytes
//! PUT    /KEY HTTP/1.1      store the body (Content-Length), with an optional
//!                           Content-Type, and If-Match: ETAG or If-None-Match: *
//!                           (412 if the object is not as asked)
//! DELETE /KEY HTTP/1.1      204, whether it was there or not
//! GET    /?prefix=P&after=K&limit=N&delimiter=/ HTTP/1.1
//!                           a listing, JSON (`list_json`)
//! ```
//!
//! (`parse_call`). KEY is percent-encoded UTF-8 and must pass `key_ok`: no
//! control characters, no `\`, no empty, `.` or `..` part between slashes
//! (a trailing slash is allowed), at most `MAX_KEY` bytes. The objects task
//! puts every key beneath the run's tenant's own prefix, so a call names
//! nothing outside it, even through a store or a proxy that resolves `..`.
//!
//! The answer is in `fetchproto`'s format (`answer`): a status line, fields
//! (`etag`, `size`, `content-type`, `last-modified`), the body in chunks and
//! the last chunk, so a runtime reads it as it reads a `fetch()`'s
//! (`fetchproto::parse_down`). A call the objects task could not make is
//! answered 400 (malformed), 413 (too large), 502 (the store's answer was
//! not one it knows) or 503 (the store did not answer), the reason the body.
//!
//! `parse_listing` reads the store's `ListObjectsV2` answer, keeping only
//! the keys beneath the tenant's prefix, with that prefix taken off; the
//! cursor of a listing cut short is the name to list after.
//!
//! None of it panics, on any input (`../../../fuzz/fuzz_targets/objproto.rs`).

#![no_std]

extern crate alloc;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

/// The core's tag: `TAG`, the tenant's number, a space, its name, a newline.
pub const TAG: &[u8] = b"LAB-OBJ/1 ";

/// The most bytes of a call's head (its line and fields).
pub const MAX_HEAD: usize = 8 * 1024;
/// The most fields in a call.
pub const MAX_FIELDS: usize = 32;
/// The longest key (S3's), and prefix or cursor of a listing.
pub const MAX_KEY: usize = 1024;
/// The most a listing answers at once (S3's).
pub const MAX_LIST: u32 = 1000;
/// The longest content type and ETag a call may give.
pub const MAX_FIELD: usize = 256;

/// The tag the core wrote: (tenant number, tenant name, its length in
/// bytes). `None` until the newline has come (or if it is not one: the
/// core writes only well-formed tags, so the task drops the link).
pub fn tag(b: &[u8]) -> Option<Result<(u8, String, usize), ()>> {
    let nl = match b.iter().position(|&c| c == b'\n') {
        Some(i) => i,
        None => return if b.len() > TAG.len() + 4 + 64 { Some(Err(())) } else { None },
    };
    let line = &b[..nl];
    let Some(rest) = line.strip_prefix(TAG) else { return Some(Err(())) };
    let Ok(text) = core::str::from_utf8(rest) else { return Some(Err(())) };
    let Some((t, name)) = text.split_once(' ') else { return Some(Err(())) };
    // Written plainly: digits, no leading zero.
    if t.is_empty() || !t.bytes().all(|c| c.is_ascii_digit()) || (t.len() > 1 && t.starts_with('0')) {
        return Some(Err(()));
    }
    let Ok(t) = t.parse::<u8>() else { return Some(Err(())) };
    if name.is_empty() || name.len() > 64 || name.contains(' ') {
        return Some(Err(()));
    }
    Some(Ok((t, String::from(name), nl + 1)))
}

/// Text that may name an object or part of one: UTF-8 with no control
/// character and no `\`, at most `MAX_KEY` bytes.
pub fn text_ok(k: &str) -> bool {
    k.len() <= MAX_KEY && !k.chars().any(|c| c.is_control() || c == '\\')
}

/// A key: 1 to `MAX_KEY` bytes of `text_ok` text, none of its parts between
/// slashes empty, `.` or `..` (but the last may be empty: a trailing slash).
pub fn key_ok(k: &str) -> bool {
    if k.is_empty() || !text_ok(k) {
        return false;
    }
    let parts: Vec<&str> = k.split('/').collect();
    let n = parts.len();
    parts.iter().enumerate().all(|(i, p)| !(*p == "." || *p == ".." || (p.is_empty() && i + 1 < n)))
}

/// `%XX` decoded (a `+` is itself), as UTF-8; `None` if malformed.
pub fn pct_decode(s: &str) -> Option<String> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            let h = b.get(i + 1..i + 3)?;
            let hex = |c: u8| match c {
                b'0'..=b'9' => Some(c - b'0'),
                b'a'..=b'f' => Some(c - b'a' + 10),
                b'A'..=b'F' => Some(c - b'A' + 10),
                _ => None,
            };
            out.push(hex(h[0])? << 4 | hex(h[1])?);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

/// Percent-encode everything but A-Z a-z 0-9 - _ . ~ and `/` (for the
/// key in a call's target).
pub fn pct_encode(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"-_.~/".contains(&b) {
            o.push(b as char);
        } else {
            o.push_str(&format!("%{b:02X}"));
        }
    }
    o
}

/// What a `PUT` asks of the object already there.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Cond {
    Any,
    /// `If-Match: ETAG`: only if it is the version this ETag names.
    Match(String),
    /// `If-None-Match: *`: only if there is none.
    Absent,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Call {
    Get { key: String },
    Head { key: String },
    Put { key: String, body: Vec<u8>, content_type: Option<String>, cond: Cond },
    Delete { key: String },
    /// A listing: the keys beginning with `prefix`, after `after`, at most
    /// `limit`; with `delimiter` (`/`), those with one after the prefix are
    /// rolled up into prefixes.
    List { prefix: String, after: Option<String>, limit: u32, delimiter: bool },
}

impl Call {
    /// Its method, for the log (never its key, which may be a tenant's
    /// secret).
    pub fn what(&self) -> &'static str {
        match self {
            Call::Get { .. } => "GET",
            Call::Head { .. } => "HEAD",
            Call::Put { .. } => "PUT",
            Call::Delete { .. } => "DELETE",
            Call::List { .. } => "LIST",
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Parse {
    /// Not all of it yet.
    More,
    /// Refused: the status to answer with (400, 413), and why.
    Bad(u16, &'static str),
    /// The call, and how many bytes it took.
    Done(Call, usize),
}

/// The run's call, from the bytes after the tag. `max_body`: the most a
/// `PUT` may store.
pub fn parse_call(b: &[u8], max_body: usize) -> Parse {
    let mut hs = [httparse::EMPTY_HEADER; MAX_FIELDS];
    let mut req = httparse::Request::new(&mut hs);
    let head = match req.parse(b) {
        Ok(httparse::Status::Complete(n)) => n,
        Ok(httparse::Status::Partial) => {
            return if b.len() > MAX_HEAD { Parse::Bad(400, "the call's head is too long") } else { Parse::More };
        }
        Err(_) => return Parse::Bad(400, "not a call (METHOD /KEY HTTP/1.1)"),
    };
    if head > MAX_HEAD {
        return Parse::Bad(400, "the call's head is too long");
    }
    if req.version != Some(1) {
        return Parse::Bad(400, "not HTTP/1.1");
    }
    let method = req.method.unwrap_or("");
    let target = req.path.unwrap_or("");
    let mut len: Option<usize> = None;
    let mut content_type = None;
    let mut cond = Cond::Any;
    for h in req.headers.iter() {
        let v = match core::str::from_utf8(h.value) {
            Ok(v) if v.len() <= MAX_FIELD && v.bytes().all(|c| (0x20..0x7f).contains(&c)) => v,
            _ => return Parse::Bad(400, "a field's value is not printable ASCII of at most 256 bytes"),
        };
        let name = h.name;
        if name.eq_ignore_ascii_case("content-length") {
            let n = match v.parse::<usize>() {
                Ok(n) if !v.is_empty() && v.len() <= 12 && v.bytes().all(|c| c.is_ascii_digit()) => n,
                _ => return Parse::Bad(400, "a malformed Content-Length"),
            };
            if len.is_some_and(|l| l != n) {
                return Parse::Bad(400, "two Content-Lengths");
            }
            len = Some(n);
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            return Parse::Bad(400, "a body is sent with a Content-Length");
        } else if name.eq_ignore_ascii_case("content-type") {
            if v.is_empty() || content_type.is_some() {
                return Parse::Bad(400, "an empty or second Content-Type");
            }
            content_type = Some(String::from(v));
        } else if name.eq_ignore_ascii_case("if-match") {
            if v.is_empty() || cond != Cond::Any {
                return Parse::Bad(400, "If-Match is empty, or with another condition");
            }
            cond = Cond::Match(String::from(v));
        } else if name.eq_ignore_ascii_case("if-none-match") {
            if v != "*" || cond != Cond::Any {
                return Parse::Bad(400, "If-None-Match is only *, and with no other condition");
            }
            cond = Cond::Absent;
        }
        // Any other field is ignored.
    }
    let n = len.unwrap_or(0);
    if method != "PUT" && (n > 0 || content_type.is_some() || cond != Cond::Any) {
        return Parse::Bad(400, "only a PUT has a body, a Content-Type or a condition");
    }
    if n > max_body {
        return Parse::Bad(413, "the object is larger than the objects task takes (max_mib=)");
    }
    let Some(total) = head.checked_add(n) else { return Parse::Bad(413, "too large") };
    let Some(path) = target.strip_prefix('/') else { return Parse::Bad(400, "the target is not /KEY") };
    if path.is_empty() || path.starts_with('?') {
        if method != "GET" {
            return Parse::Bad(400, "a listing is a GET");
        }
        if b.len() < total {
            return Parse::More;
        }
        return match listing(path.strip_prefix('?').unwrap_or("")) {
            Ok(c) => Parse::Done(c, total),
            Err(e) => Parse::Bad(400, e),
        };
    }
    if path.contains('?') || path.contains('#') {
        return Parse::Bad(400, "a key's ? and # are percent-encoded");
    }
    let Some(key) = pct_decode(path) else { return Parse::Bad(400, "the key is not percent-encoded UTF-8") };
    if !key_ok(&key) {
        return Parse::Bad(400, "not a key: 1 to 1024 bytes, no control character or \\, no empty, . or .. part");
    }
    if b.len() < total {
        return Parse::More;
    }
    let call = match method {
        "GET" => Call::Get { key },
        "HEAD" => Call::Head { key },
        "DELETE" => Call::Delete { key },
        "PUT" => Call::Put { key, body: b[head..total].to_vec(), content_type, cond },
        _ => return Parse::Bad(400, "the method is GET, HEAD, PUT or DELETE"),
    };
    Parse::Done(call, total)
}

/// A listing's query: `prefix=`, `after=`, `limit=`, `delimiter=/`, each at
/// most once.
fn listing(q: &str) -> Result<Call, &'static str> {
    let mut prefix = None;
    let mut after = None;
    let mut limit = None;
    let mut delimiter = None;
    for kv in q.split('&').filter(|x| !x.is_empty()) {
        let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
        let v = pct_decode(v).ok_or("a listing's value is not percent-encoded UTF-8")?;
        if !text_ok(&v) {
            return Err("a listing's value has a control character or \\, or is over 1024 bytes");
        }
        let slot = match k {
            "prefix" => &mut prefix,
            "after" => &mut after,
            "limit" => &mut limit,
            "delimiter" => &mut delimiter,
            _ => return Err("a listing takes prefix=, after=, limit= and delimiter="),
        };
        if slot.is_some() {
            return Err("a listing's word given twice");
        }
        *slot = Some(v);
    }
    let limit = match limit {
        None => MAX_LIST,
        Some(l) => match l.parse::<u32>() {
            Ok(n) if (1..=MAX_LIST).contains(&n) && l.bytes().all(|c| c.is_ascii_digit()) => n,
            _ => return Err("limit= is 1 to 1000"),
        },
    };
    let delimiter = match delimiter.as_deref() {
        None => false,
        Some("/") => true,
        Some(_) => return Err("the only delimiter is /"),
    };
    Ok(Call::List { prefix: prefix.unwrap_or_default(), after: after.filter(|a| !a.is_empty()), limit, delimiter })
}

/// The bytes of a call (what a runtime writes, after the core's tag).
pub fn call_bytes(c: &Call) -> Vec<u8> {
    let mut v = Vec::new();
    match c {
        Call::Get { key } | Call::Head { key } | Call::Delete { key } => {
            v.extend_from_slice(format!("{} /{} HTTP/1.1\r\n\r\n", c.what(), pct_encode(key)).as_bytes());
        }
        Call::Put { key, body, content_type, cond } => {
            v.extend_from_slice(format!("PUT /{} HTTP/1.1\r\ncontent-length: {}\r\n", pct_encode(key), body.len()).as_bytes());
            if let Some(t) = content_type {
                v.extend_from_slice(format!("content-type: {t}\r\n").as_bytes());
            }
            match cond {
                Cond::Any => {}
                Cond::Match(e) => v.extend_from_slice(format!("if-match: {e}\r\n").as_bytes()),
                Cond::Absent => v.extend_from_slice(b"if-none-match: *\r\n"),
            }
            v.extend_from_slice(b"\r\n");
            v.extend_from_slice(body);
        }
        Call::List { prefix, after, limit, delimiter } => {
            let mut q = format!("prefix={}&limit={limit}", query_enc(prefix));
            if let Some(a) = after {
                q.push_str(&format!("&after={}", query_enc(a)));
            }
            if *delimiter {
                q.push_str("&delimiter=%2F");
            }
            v.extend_from_slice(format!("GET /?{q} HTTP/1.1\r\n\r\n").as_bytes());
        }
    }
    v
}

fn query_enc(s: &str) -> String {
    pct_encode(s).replace('/', "%2F")
}

// ---------------------------------------------------------------- answers --

/// A whole answer: `status`, its `fields` (names in lower case), `body` in
/// one chunk, the last chunk.
pub fn answer(status: u16, fields: &[(&str, &str)], body: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(body.len() + 256);
    v.extend_from_slice(format!("HTTP/1.1 {status} {}\r\n", reason(status)).as_bytes());
    for (k, val) in fields {
        // Only what a field may hold: the objects task's own fields, and
        // the store's values with anything else taken out.
        let clean: String = val.chars().filter(|c| (' '..='~').contains(c)).collect();
        v.extend_from_slice(format!("{k}: {}\r\n", clean.trim()).as_bytes());
    }
    v.extend_from_slice(b"Transfer-Encoding: chunked\r\n\r\n");
    v.extend_from_slice(&fetchproto::chunk(body));
    v.extend_from_slice(fetchproto::LAST_CHUNK);
    v
}

/// A refusal: `status` with its reason as the body.
pub fn refusal(status: u16, why: &str) -> Vec<u8> {
    answer(status, &[("content-type", "text/plain; charset=utf-8")], why.as_bytes())
}

fn reason(s: u16) -> &'static str {
    match s {
        200 => "OK",
        204 => "No Content",
        400 => "Bad Request",
        404 => "Not Found",
        412 => "Precondition Failed",
        413 => "Content Too Large",
        429 => "Too Many Requests",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        _ => "Status",
    }
}

// --------------------------------------------------------------- listings --

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Item {
    /// Beneath the tenant's prefix, that prefix taken off.
    pub key: String,
    pub size: u64,
    pub etag: String,
    /// As the store gave it (ISO 8601).
    pub uploaded: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Listing {
    pub objects: Vec<Item>,
    /// With a delimiter: the prefixes the other keys were rolled up into.
    pub prefixes: Vec<String>,
    /// More follow: list again after `cursor`.
    pub truncated: bool,
    pub cursor: Option<String>,
}

/// The text of every `<t>...</t>` in `x`, unescaped.
fn tags<'a>(x: &'a str, t: &str) -> Vec<&'a str> {
    let (open, close) = (format!("<{t}>"), format!("</{t}>"));
    let mut v = Vec::new();
    let mut rest = x;
    while let Some(i) = rest.find(&open) {
        let after = &rest[i + open.len()..];
        let Some(j) = after.find(&close) else { break };
        v.push(&after[..j]);
        rest = &after[j + close.len()..];
    }
    v
}

/// XML's escapes undone: the five named ones and `&#N;`, `&#xN;`. `None`
/// for any other `&`.
pub fn xml_text(s: &str) -> Option<String> {
    let mut o = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(i) = rest.find('&') {
        o.push_str(&rest[..i]);
        let after = &rest[i + 1..];
        let end = after.find(';').filter(|&e| e <= 10)?;
        let ent = &after[..end];
        let c = match ent {
            "amp" => '&',
            "lt" => '<',
            "gt" => '>',
            "quot" => '"',
            "apos" => '\'',
            _ => {
                let n = if let Some(h) = ent.strip_prefix("#x").or_else(|| ent.strip_prefix("#X")) {
                    u32::from_str_radix(h, 16).ok()?
                } else {
                    ent.strip_prefix('#')?.parse::<u32>().ok()?
                };
                char::from_u32(n)?
            }
        };
        o.push(c);
        rest = &after[end + 1..];
    }
    o.push_str(rest);
    Some(o)
}

/// The store's `ListObjectsV2` answer `x`, for the tenant whose keys are
/// beneath `mine`: every key and rolled-up prefix not beneath it is left
/// out (a store answers only what was asked; this does not trust that).
/// `Err` if it is not such an answer.
pub fn parse_listing(x: &str, mine: &str) -> Result<Listing, ()> {
    if !x.contains("<ListBucketResult") {
        return Err(());
    }
    let mut l = Listing::default();
    for c in tags(x, "Contents") {
        let one = |t: &str| tags(c, t).first().and_then(|v| xml_text(v));
        let key = one("Key").ok_or(())?;
        let Some(key) = key.strip_prefix(mine) else { continue };
        if key.is_empty() {
            continue;
        }
        let size = one("Size").and_then(|s| s.parse::<u64>().ok()).ok_or(())?;
        l.objects.push(Item { key: String::from(key), size, etag: one("ETag").unwrap_or_default(), uploaded: one("LastModified").unwrap_or_default() });
    }
    for c in tags(x, "CommonPrefixes") {
        let p = tags(c, "Prefix").first().and_then(|v| xml_text(v)).ok_or(())?;
        if let Some(p) = p.strip_prefix(mine) {
            if !p.is_empty() {
                l.prefixes.push(String::from(p));
            }
        }
    }
    l.truncated = tags(x, "IsTruncated").first() == Some(&"true");
    if l.truncated {
        // The last name of the page, in the store's order (bytes; the
        // greatest, whatever order it came in): list again after it. After
        // a rolled-up prefix, after everything that begins with it.
        let last_key = l.objects.iter().map(|o| o.key.as_str()).max();
        let last_pre = l.prefixes.iter().max().map(|p| p.as_str());
        l.cursor = match (last_key, last_pre) {
            (Some(k), Some(p)) if k.as_bytes() > p.as_bytes() => Some(String::from(k)),
            (_, Some(p)) => Some(format!("{p}\u{10FFFF}")),
            (Some(k), None) => Some(String::from(k)),
            (None, None) => None,
        };
        if l.cursor.is_none() {
            l.truncated = false;
        }
    }
    Ok(l)
}

/// A JSON string.
pub fn json_str(s: &str) -> String {
    let mut o = String::with_capacity(s.len() + 2);
    o.push('"');
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            c if (c as u32) < 0x20 || c == '\u{2028}' || c == '\u{2029}' => o.push_str(&format!("\\u{:04x}", c as u32)),
            c => o.push(c),
        }
    }
    o.push('"');
    o
}

/// A listing as the run gets it: `{"objects": [{"key", "size", "etag",
/// "uploaded"}...], "prefixes": [...], "truncated": bool, "cursor": ...}`.
pub fn list_json(l: &Listing) -> String {
    let mut o = String::from("{\"objects\":[");
    for (i, it) in l.objects.iter().enumerate() {
        if i > 0 {
            o.push(',');
        }
        o.push_str(&format!("{{\"key\":{},\"size\":{},\"etag\":{},\"uploaded\":{}}}", json_str(&it.key), it.size, json_str(&it.etag), json_str(&it.uploaded)));
    }
    o.push_str("],\"prefixes\":[");
    for (i, p) in l.prefixes.iter().enumerate() {
        if i > 0 {
            o.push(',');
        }
        o.push_str(&json_str(p));
    }
    o.push_str(&format!("],\"truncated\":{}", l.truncated));
    if let Some(c) = &l.cursor {
        o.push_str(&format!(",\"cursor\":{}", json_str(c)));
    }
    o.push('}');
    o
}

#[cfg(test)]
mod tests;
