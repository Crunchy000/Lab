//! An object store client for capability tasks: S3's `PUT` of an object
//! (plain, or only if the object is as last read: `If-Match`, or absent:
//! `If-None-Match: *`), its `GET` and its `ListObjectsV2` (from a key on:
//! `start-after`), and any call on one object or on the bucket for a task
//! that passes calls on (`object`, `bucket_get`: the objects task), path-style,
//! signed with AWS Signature Version 4, over the task's own TCP
//! (`caprt::net`), plain HTTP, on connections kept open between calls.
//! Any S3-compatible store answers these (our own `linux/objstore`,
//! MinIO, S3). For AWS S3 itself: `host=s3.REGION.amazonaws.com` and
//! `region=REGION` on the URL (S3 routes and signs by name), and temporary
//! keys' `AWS_SESSION_TOKEN` beside the key. A directory bucket (S3 Express
//! One Zone, `--x-s3`) lists without `start-after`, which it does not take;
//! its HTTPS and session keys are still to do.
//!
//! A capability task has no name lookup: the endpoint is an address,
//! `A.B.C.D:PORT`, and the task's command line must allow it (`out=`), or
//! the core drops what it sends there. The hashes are the verified
//! SHA-256 (`src/sha256.rs`).

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::cell::RefCell;

use caprt::exec;
use caprt::net;
use caprt::rt::{now_us, wall_us};



/// How long a request may take, connection and answer.
const REQUEST_US: u64 = 30_000_000;
/// The largest answer taken unless a call says otherwise (a listing is
/// 1000 keys at most).
const MAX_ANSWER: usize = 4 << 20;

pub struct S3 {
    /// As in the Host header: `A.B.C.D:PORT`.
    host: String,
    ip: [u8; 4],
    port: u16,
    bucket: String,
    /// Under the bucket: "" or ending in `/`.
    prefix: String,
    region: String,
    key_id: String,
    secret: String,
    /// `AWS_SESSION_TOKEN`, for temporary keys (a role's, or `aws login`'s):
    /// sent and signed as `x-amz-security-token`.
    token: Option<String>,
    /// The Host header, if not the address: `host=NAME` (AWS S3 routes
    /// and signs by name, `s3.REGION.amazonaws.com`, whatever address the
    /// connection went to).
    host_header: Option<String>,
    /// A directory bucket (S3 Express One Zone, its name ending
    /// `--x-s3`): its listings take no `start-after` and come unsorted.
    directory: bool,
    /// Connections a call left open (keep-alive), for the next calls.
    idle: RefCell<Vec<net::Tcp>>,
}

/// The most idle connections kept for later calls.
const IDLE_MAX: usize = 8;

pub struct Response {
    pub status: u16,
    pub body: Vec<u8>,
    /// The `ETag` header, if any, as sent (quotes included).
    pub etag: Option<String>,
    /// Every header, its name in lower case, its value trimmed.
    pub headers: Vec<(String, String)>,
}

impl Response {
    /// Header `name` (lower case), if it came.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str())
    }
}

/// What a `put_if` asks of the object already there.
pub enum Cond<'a> {
    /// Nothing: stored whatever is there.
    Any,
    /// Only if it is the version this `ETag` names (`If-Match`).
    Match(&'a str),
    /// Only if there is none (`If-None-Match: *`).
    Absent,
}

/// Why a `put_if` did not store.
pub enum PutErr {
    /// The object was not as asked (412 or 409): someone else wrote first.
    Conflict,
    Other(String),
}

/// `A.B.C.D:PORT` (the port 80 if not given).
fn addr(s: &str) -> Option<([u8; 4], u16)> {
    let (h, p) = match s.split_once(':') {
        Some((h, p)) => (h, p.parse::<u16>().ok().filter(|&p| p > 0)?),
        None => (s, 80),
    };
    let mut ip = [0u8; 4];
    let mut parts = h.split('.');
    for b in ip.iter_mut() {
        *b = parts.next()?.parse().ok()?;
    }
    if parts.next().is_some() {
        return None;
    }
    Some((ip, p))
}

impl S3 {
    /// `s3://BUCKET[/PREFIX]?endpoint=A.B.C.D:PORT[&region=R]`, the keys
    /// from `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY`.
    pub fn parse(s: &str, env: impl Fn(&str) -> Option<String>) -> Result<S3, String> {
        let rest = s.strip_prefix("s3://").ok_or_else(|| format!("{s}: s3://BUCKET[/PREFIX]?endpoint=A.B.C.D:PORT"))?;
        let (path, q) = rest.split_once('?').unwrap_or((rest, ""));
        let (bucket, prefix) = path.split_once('/').unwrap_or((path, ""));
        if bucket.is_empty() {
            return Err(format!("{s}: no bucket"));
        }
        let mut endpoint = None;
        let mut region = String::from("us-east-1");
        let mut host_header = None;
        for kv in q.split('&').filter(|x| !x.is_empty()) {
            match kv.split_once('=') {
                Some(("endpoint", v)) => endpoint = Some(v.trim_start_matches("http://").trim_end_matches('/').to_string()),
                Some(("region", v)) => region = v.to_string(),
                Some(("host", v)) if !v.is_empty() && v.bytes().all(|b| b.is_ascii_alphanumeric() || b"-.:".contains(&b)) => host_header = Some(v.to_string()),
                _ => return Err(format!("{s}: unknown option {kv}")),
            }
        }
        let host = endpoint.ok_or_else(|| format!("{s}: no endpoint= (a capability task looks up no names: an address, A.B.C.D:PORT)"))?;
        let (ip, port) = addr(&host).ok_or_else(|| format!("{host}: not an address A.B.C.D:PORT (a capability task looks up no names)"))?;
        let need = |k: &str| env(k).ok_or_else(|| format!("{k} is not set"));
        let prefix = prefix.trim_matches('/');
        Ok(S3 {
            host,
            ip,
            port,
            bucket: bucket.to_string(),
            prefix: if prefix.is_empty() { String::new() } else { format!("{prefix}/") },
            region,
            key_id: need("AWS_ACCESS_KEY_ID")?,
            secret: need("AWS_SECRET_ACCESS_KEY")?,
            token: env("AWS_SESSION_TOKEN").filter(|t| !t.is_empty()),
            host_header,
            directory: bucket.ends_with("--x-s3"),
            idle: RefCell::new(Vec::new()),
        })
    }

    /// The store's address, as in the Host header.
    pub fn host(&self) -> &str {
        &self.host
    }

    /// Store `body` as `key`.
    pub async fn put(&self, key: &str, body: &[u8]) -> Result<(), String> {
        self.put_if(key, body, Cond::Any).await.map(|_| ()).map_err(|e| match e {
            PutErr::Conflict => format!("PUT {key}: a conflict"),
            PutErr::Other(e) => e,
        })
    }

    /// Store `body` as `key`, only if the object there is as `cond` says:
    /// the new object's `ETag` as the store sent it (quotes included; ""
    /// if it sent none).
    pub async fn put_if(&self, key: &str, body: &[u8], cond: Cond<'_>) -> Result<String, PutErr> {
        let path = format!("/{}/{}{}", self.bucket, self.prefix, key);
        let extra: Vec<(String, String)> = match cond {
            Cond::Any => Vec::new(),
            Cond::Match(e) => alloc::vec![(String::from("if-match"), String::from(e))],
            Cond::Absent => alloc::vec![(String::from("if-none-match"), String::from("*"))],
        };
        let r = self.call(&self.request("PUT", &path, &[], &extra, body), MAX_ANSWER, false).await.map_err(PutErr::Other)?;
        match r.status {
            200 | 201 | 204 => Ok(r.etag.unwrap_or_default()),
            409 | 412 => Err(PutErr::Conflict),
            st => Err(PutErr::Other(format!("PUT {key}: HTTP {st}"))),
        }
    }

    /// The object `key` and its `ETag` (`None`: there is none), if it is
    /// at most `max` bytes.
    pub async fn get(&self, key: &str, max: usize) -> Result<Option<(Vec<u8>, Option<String>)>, String> {
        let path = format!("/{}/{}{}", self.bucket, self.prefix, key);
        let r = self.call(&self.request("GET", &path, &[], &[], b""), max.saturating_add(64 << 10), false).await?;
        match r.status {
            200 if r.body.len() <= max => Ok(Some((r.body, r.etag))),
            200 => Err(format!("GET {key}: over {max} bytes")),
            404 => Ok(None),
            st => Err(format!("GET {key}: HTTP {st}")),
        }
    }

    /// Every object name under `prefix`, sorted.
    pub async fn list(&self, prefix: &str) -> Result<Vec<String>, String> {
        self.list_after(prefix, None).await
    }

    /// Every object name under `prefix` that sorts after `after` (a whole
    /// name, as `list` gives them), sorted.
    pub async fn list_after(&self, prefix: &str, after: Option<&str>) -> Result<Vec<String>, String> {
        let mut out = Vec::new();
        let mut token: Option<String> = None;
        loop {
            let mut q = alloc::vec![(String::from("list-type"), String::from("2")), (String::from("prefix"), format!("{}{prefix}", self.prefix))];
            if let Some(t) = &token {
                q.push((String::from("continuation-token"), t.clone()));
            } else if let Some(a) = after.filter(|_| !self.directory) {
                q.push((String::from("start-after"), format!("{}{a}", self.prefix)));
            }
            let r = self.call(&self.request("GET", &format!("/{}", self.bucket), &q, &[], b""), MAX_ANSWER, false).await?;
            if r.status != 200 {
                return Err(format!("LIST {prefix}: HTTP {}", r.status));
            }
            let x = String::from_utf8_lossy(&r.body).into_owned();
            for k in tags(&x, "Key") {
                out.push(k.strip_prefix(self.prefix.as_str()).unwrap_or(&k).to_string());
            }
            if tags(&x, "IsTruncated").first().map(|v| v == "true") != Some(true) {
                break;
            }
            token = tags(&x, "NextContinuationToken").into_iter().next();
            if token.is_none() {
                break;
            }
        }
        // A directory bucket answers start-after with 501 NotSupported, so
        // the whole prefix was listed: what sorts after `after`, here.
        if let (true, Some(a)) = (self.directory, after) {
            out.retain(|k| k.as_str() > a);
        }
        out.sort();
        Ok(out)
    }

    /// Any call on object `key` (beneath the prefix): `method` with the
    /// lower-case headers `extra` (signed) and `body`; the answer, at most
    /// `max` bytes of it (a `HEAD`'s has no body, whatever it says).
    pub async fn object(&self, method: &str, key: &str, extra: &[(String, String)], body: &[u8], max: usize) -> Result<Response, String> {
        let path = format!("/{}/{}{}", self.bucket, self.prefix, key);
        self.call(&self.request(method, &path, &[], extra, body), max.saturating_add(64 << 10), method == "HEAD").await
    }

    /// A `GET` on the bucket with `query` (a listing: `list-type=2`, its
    /// `prefix`, which the caller puts beneath `prefix()`), its answer.
    pub async fn bucket_get(&self, query: &[(String, String)]) -> Result<Response, String> {
        self.call(&self.request("GET", &format!("/{}", self.bucket), query, &[], b""), MAX_ANSWER, false).await
    }

    /// What every key is beneath ("" or ending in `/`).
    pub fn prefix(&self) -> &str {
        &self.prefix
    }

    /// A whole HTTP/1.1 request, signed (with `extra`, lower-case header
    /// names and their values, signed too).
    fn request(&self, method: &str, path: &str, query: &[(String, String)], extra: &[(String, String)], body: &[u8]) -> Vec<u8> {
        let date = amz_date(wall_us() / 1_000_000);
        let ph = hex(&sha256(&[body]));
        let host = self.host_header.as_deref().unwrap_or(&self.host);
        let mut headers = alloc::vec![(String::from("host"), String::from(host)), (String::from("x-amz-content-sha256"), ph.clone()), (String::from("x-amz-date"), date.clone())];
        let mut extra = extra.to_vec();
        if let Some(t) = &self.token {
            extra.push((String::from("x-amz-security-token"), t.clone()));
        }
        let more: String = extra.iter().map(|(k, v)| format!("{k}: {v}\r\n")).collect();
        headers.extend(extra.iter().cloned());
        let auth = sign(method, path, query, &headers, &ph, &date, &self.region, &self.key_id, &self.secret);
        let mut q: Vec<String> = query.iter().map(|(k, v)| format!("{}={}", enc(k, false), enc(v, false))).collect();
        q.sort();
        let target = if q.is_empty() { enc(path, true) } else { format!("{}?{}", enc(path, true), q.join("&")) };
        let mut r = format!(
            "{method} {target} HTTP/1.1\r\nHost: {host}\r\nx-amz-content-sha256: {ph}\r\nx-amz-date: {date}\r\n{more}Authorization: {auth}\r\nContent-Length: {}\r\n\r\n",
            body.len()
        )
        .into_bytes();
        r.extend_from_slice(body);
        r
    }

    /// One request on a connection of its own, and its answer (at most
    /// `max` bytes of it; `head`: to a `HEAD`, so with no body).
    async fn call(&self, req: &[u8], max: usize, head: bool) -> Result<Response, String> {
        let at = now_us().saturating_add(REQUEST_US);
        // A connection an earlier call left open first (a new connection
        // per call cost a round trip each: a TCP handshake, more with TLS).
        // One the store has closed meanwhile fails before any answer comes:
        // then once more on a new one. (A put sent twice that way is safe:
        // dbshard reads back a conflict to see whether it was its own.)
        let kept = self.idle.borrow_mut().pop();
        if let Some(tcp) = kept {
            match exec::deadline(at, self.exchange(&tcp, req, max, head)).await {
                Some(Ok((r, keep))) => {
                    self.keep(tcp, keep);
                    return Ok(r);
                }
                Some(Err((e, true))) => return Err(format!("{}: {e}", self.host)),
                Some(Err((_, false))) => {}
                None => return Err(format!("{}: no answer within {} s", self.host, REQUEST_US / 1_000_000)),
            }
        }
        let tcp = net::with(|st| st.connect(self.ip, self.port)).map_err(|e| format!("{}: {}", self.host, caprt::rt::errno_name(e)))?;
        let go = async {
            core::future::poll_fn(|cx| tcp.poll_connected(cx)).await.map_err(|e| (e, false))?;
            self.exchange(&tcp, req, max, head).await
        };
        match exec::deadline(at, go).await {
            Some(Ok((r, keep))) => {
                self.keep(tcp, keep);
                Ok(r)
            }
            Some(Err((e, _))) => Err(format!("{}: {e}", self.host)),
            None => Err(format!("{}: no answer within {} s", self.host, REQUEST_US / 1_000_000)),
        }
    }

    /// One request and its answer on `tcp`; whether the connection may be
    /// used again. An error says whether any of an answer had come.
    async fn exchange(&self, tcp: &net::Tcp, req: &[u8], max: usize, head: bool) -> Result<(Response, bool), (&'static str, bool)> {
        tcp.write_all(req).await.map_err(|e| (e, false))?;
        let mut buf = Vec::new();
        let mut b = alloc::vec![0u8; 16 * 1024];
        // Once the head is in, the whole answer's length (with a
        // Content-Length): no parse until it has all arrived.
        let mut want: Option<usize> = None;
        loop {
            if want.is_none_or(|w| buf.len() >= w) {
                if let Some(r) = parse_answer(&buf, head).map_err(|_| ("a malformed answer", true))? {
                    // Again only if the store will keep it open, and the
                    // answer said where it ends.
                    let close = r.header("connection").is_some_and(|v| v.eq_ignore_ascii_case("close"));
                    let framed = head || r.status == 204 || r.status == 304 || r.header("content-length").is_some() || r.header("transfer-encoding").is_some();
                    return Ok((r, !close && framed));
                }
                want = if head { None } else { whole_len(&buf) };
            }
            if buf.len() > max {
                return Err(("an answer too large", true));
            }
            match tcp.read(&mut b).await {
                Ok(0) => return Err(("the connection closed before a whole answer", !buf.is_empty())),
                Ok(n) => buf.extend_from_slice(&b[..n]),
                Err(e) => return Err((e, !buf.is_empty())),
            }
        }
    }

    /// Keep `tcp` for a later call, if it may be used again and is still open.
    fn keep(&self, tcp: net::Tcp, ok: bool) {
        let mut idle = self.idle.borrow_mut();
        if ok && idle.len() < IDLE_MAX && tcp.reusable() {
            idle.push(tcp);
        }
    }
}

/// The text of every `<t>...</t>` in `x`, unescaped.
fn tags(x: &str, t: &str) -> Vec<String> {
    let (open, close) = (format!("<{t}>"), format!("</{t}>"));
    let mut v = Vec::new();
    let mut rest = x;
    while let Some(i) = rest.find(&open) {
        let after = &rest[i + open.len()..];
        let Some(j) = after.find(&close) else { break };
        v.push(after[..j].replace("&amp;", "&").replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", "\"").replace("&apos;", "'"));
        rest = &after[j + close.len()..];
    }
    v
}

/// A whole response at the front of `buf` (Content-Length or chunked), if
/// it has all arrived. An answer with no length ends at the connection's
/// end, which this client never waits for (S3 gives a length; a call
/// does not use such a connection again).
pub fn parse_response(buf: &[u8]) -> Result<Option<Response>, ()> {
    parse_answer(buf, false)
}

/// As `parse_response`; `head`: the answer to a `HEAD`, whose head is all
/// of it (its Content-Length is the object's).
pub fn parse_answer(buf: &[u8], head_req: bool) -> Result<Option<Response>, ()> {
    let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") else { return Ok(None) };
    let head = String::from_utf8_lossy(&buf[..end]);
    let mut lines = head.split("\r\n");
    let status: u16 = lines.next().and_then(|l| l.split(' ').nth(1)).and_then(|s| s.parse().ok()).ok_or(())?;
    let mut len = None;
    let mut chunked = false;
    let mut etag = None;
    let mut headers = Vec::new();
    for l in lines {
        if let Some((k, v)) = l.split_once(':') {
            let k = k.trim().to_ascii_lowercase();
            headers.push((k.clone(), v.trim().to_string()));
            if k == "etag" {
                etag = Some(v.trim().to_string());
            } else if k == "content-length" {
                len = Some(v.trim().parse::<usize>().map_err(|_| ())?);
            } else if k == "transfer-encoding" && v.to_ascii_lowercase().contains("chunked") {
                chunked = true;
            }
        }
    }
    let at = end + 4;
    if head_req || status == 204 || status == 304 {
        return Ok(Some(Response { status, body: Vec::new(), etag, headers }));
    }
    if chunked {
        let mut body = Vec::new();
        let mut i = at;
        loop {
            let Some(e) = buf.get(i..).and_then(|r| r.windows(2).position(|w| w == b"\r\n")) else { return Ok(None) };
            let size = String::from_utf8_lossy(&buf[i..i + e]);
            let n = usize::from_str_radix(size.split(';').next().unwrap_or("").trim(), 16).map_err(|_| ())?;
            i += e + 2;
            if n == 0 {
                let Some(e2) = buf.get(i..).and_then(|r| r.windows(2).position(|w| w == b"\r\n")) else { return Ok(None) };
                let _ = e2;
                return Ok(Some(Response { status, body, etag, headers }));
            }
            let Some(chunk) = i.checked_add(n).and_then(|j| buf.get(i..j)) else { return Ok(None) };
            if buf.len() < i + n + 2 {
                return Ok(None);
            }
            body.extend_from_slice(chunk);
            i += n + 2;
        }
    }
    let n = len.unwrap_or(0);
    let Some(body) = at.checked_add(n).and_then(|j| buf.get(at..j)) else { return Ok(None) };
    Ok(Some(Response { status, body: body.to_vec(), etag, headers }))
}

/// The length of the whole answer at the front of `buf`, once its head has
/// arrived and says it with a Content-Length (not chunked).
fn whole_len(buf: &[u8]) -> Option<usize> {
    let end = buf.windows(4).position(|w| w == b"\r\n\r\n")?;
    let head = String::from_utf8_lossy(&buf[..end]);
    let mut len = None;
    for l in head.split("\r\n").skip(1) {
        let (k, v) = l.split_once(':')?;
        let k = k.trim().to_ascii_lowercase();
        if k == "transfer-encoding" {
            return None;
        }
        if k == "content-length" {
            len = v.trim().parse::<usize>().ok();
        }
    }
    end.checked_add(4)?.checked_add(len?)
}

/// Percent-encode as SigV4 wants: everything but A-Z a-z 0-9 - _ . ~ (and
/// `/` in a path).
fn enc(s: &str, path: bool) -> String {
    let mut o = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) || (path && b == b'/') {
            o.push(b as char);
        } else {
            o.push_str(&format!("%{b:02X}"));
        }
    }
    o
}

fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    crate::sha256(parts)
}

pub fn hmac(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut k = [0u8; 64];
    if key.len() > 64 {
        k[..32].copy_from_slice(&sha256(&[key]));
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let ipad: Vec<u8> = k.iter().map(|b| b ^ 0x36).collect();
    let opad: Vec<u8> = k.iter().map(|b| b ^ 0x5c).collect();
    let inner = sha256(&[&ipad, msg]);
    sha256(&[&opad, &inner])
}

pub fn hex(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len() * 2);
    for x in b {
        s.push_str(&format!("{x:02x}"));
    }
    s
}

/// UTC "YYYYMMDDTHHMMSSZ" for a Unix time.
pub fn amz_date(unix: u64) -> String {
    let days = (unix / 86400) as i64;
    let secs = unix % 86400;
    // Howard Hinnant's civil_from_days.
    let z = days + 719468;
    let era = z.div_euclid(146097);
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{y:04}{m:02}{d:02}T{:02}{:02}{:02}Z", secs / 3600, secs / 60 % 60, secs % 60)
}

/// The Authorization header for a request (SigV4). `headers` are signed
/// (lower-case names) and include host, x-amz-content-sha256, x-amz-date.
#[allow(clippy::too_many_arguments)]
pub fn sign(method: &str, path: &str, query: &[(String, String)], headers: &[(String, String)], payload_hash: &str, date: &str, region: &str, key_id: &str, secret: &str) -> String {
    let mut q: Vec<(String, String)> = query.iter().map(|(k, v)| (enc(k, false), enc(v, false))).collect();
    q.sort();
    let cq: Vec<String> = q.iter().map(|(k, v)| format!("{k}={v}")).collect();
    let mut h: Vec<(String, String)> = headers.iter().map(|(k, v)| (k.to_ascii_lowercase(), v.trim().to_string())).collect();
    h.sort();
    let ch: String = h.iter().map(|(k, v)| format!("{k}:{v}\n")).collect();
    let signed: Vec<&str> = h.iter().map(|(k, _)| k.as_str()).collect();
    let signed = signed.join(";");
    let creq = format!("{method}\n{}\n{}\n{ch}\n{signed}\n{payload_hash}", enc(path, true), cq.join("&"));
    let day = date.get(..8).unwrap_or("");
    let scope = format!("{day}/{region}/s3/aws4_request");
    let sts = format!("AWS4-HMAC-SHA256\n{date}\n{scope}\n{}", hex(&sha256(&[creq.as_bytes()])));
    let k = hmac(format!("AWS4{secret}").as_bytes(), day.as_bytes());
    let k = hmac(&k, region.as_bytes());
    let k = hmac(&k, b"s3");
    let k = hmac(&k, b"aws4_request");
    let sig = hex(&hmac(&k, sts.as_bytes()));
    format!("AWS4-HMAC-SHA256 Credential={key_id}/{scope}, SignedHeaders={signed}, Signature={sig}")
}
