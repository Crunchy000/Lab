//! Object storage behind a small interface: `put` (write once: each name
//! holds one content, never replaced), `get`, `list`. Backed by an S3 bucket
//! (path-style requests, AWS Signature Version 4, plain HTTP for now) or a
//! directory; our own object store can take S3's place behind the same
//! calls. `logship.rs` is written against this and nothing else.

use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::time::Duration;

#[derive(Clone)]
pub enum Store {
    Dir(String),
    S3(S3),
}

#[derive(Clone)]
pub struct S3 {
    pub host: String, // as in the Host header: name[:port]
    pub addr: SocketAddr,
    pub bucket: String,
    pub prefix: String,
    pub region: String,
    pub key_id: String,
    pub secret: String,
}

impl Store {
    /// `dir:/path` or `s3://bucket/prefix?endpoint=host:port&region=R`
    /// (keys from AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY).
    pub fn parse(s: &str) -> Result<Store, String> {
        if let Some(p) = s.strip_prefix("dir:") {
            std::fs::create_dir_all(p).map_err(|e| format!("{p}: {e}"))?;
            return Ok(Store::Dir(p.trim_end_matches('/').to_string()));
        }
        let rest = s.strip_prefix("s3://").ok_or_else(|| format!("{s}: dir:/path or s3://bucket/prefix?endpoint=host:port"))?;
        let (path, q) = rest.split_once('?').unwrap_or((rest, ""));
        let (bucket, prefix) = path.split_once('/').unwrap_or((path, ""));
        let mut endpoint = None;
        let mut region = "us-east-1".to_string();
        for kv in q.split('&').filter(|x| !x.is_empty()) {
            match kv.split_once('=') {
                Some(("endpoint", v)) => endpoint = Some(v.trim_start_matches("http://").trim_end_matches('/').to_string()),
                Some(("region", v)) => region = v.to_string(),
                _ => return Err(format!("{s}: unknown option {kv}")),
            }
        }
        let host = endpoint.unwrap_or_else(|| format!("s3.{region}.amazonaws.com"));
        let with_port = if host.contains(':') { host.clone() } else { format!("{host}:80") };
        let addr = with_port.to_socket_addrs().map_err(|e| format!("{host}: {e}"))?.next().ok_or_else(|| format!("{host}: no address"))?;
        let env = |k: &str| std::env::var(k).map_err(|_| format!("{k} is not set"));
        let prefix = prefix.trim_matches('/');
        Ok(Store::S3(S3 {
            host,
            addr,
            bucket: bucket.to_string(),
            prefix: if prefix.is_empty() { String::new() } else { format!("{prefix}/") },
            region,
            key_id: env("AWS_ACCESS_KEY_ID")?,
            secret: env("AWS_SECRET_ACCESS_KEY")?,
        }))
    }

    /// Blocking calls, for a restore and a takeover (the primary uploads
    /// without blocking: `logship.rs`).
    ///
    /// Store `key`, once. With `fence`, as a writer in that epoch: refused
    /// (an error that starts with [`FENCED`] and names the store's epoch,
    /// `fenced_epoch`) once the store has seen a higher epoch for this
    /// stream, so a writer that has been replaced can store nothing more.
    /// A store raises its epoch to the highest it is shown.
    ///
    /// S3: the header `x-objstore-fence: <prefix>=<epoch>`, answered 409
    /// with `FencedOut` and `epoch=<the store's>` in the body (our own
    /// object store; other S3 servers ignore the header). A
    /// directory: the epoch is in its `fence` file (for tests on one
    /// machine: the check and the write are not one step).
    pub fn put_fenced(&self, key: &str, body: &[u8], fence: Option<u64>) -> Result<(), String> {
        match self {
            Store::Dir(d) => {
                if let Some(e) = fence {
                    dir_fence(d, e)?;
                }
                let path = format!("{d}/{key}");
                if let Some(p) = std::path::Path::new(&path).parent() {
                    std::fs::create_dir_all(p).map_err(|e| e.to_string())?;
                }
                if std::path::Path::new(&path).exists() {
                    return Err(format!("{key} exists (objects are written once)"));
                }
                let tmp = format!("{path}.part");
                let mut f = std::fs::File::create(&tmp).map_err(|e| e.to_string())?;
                f.write_all(body).map_err(|e| e.to_string())?;
                f.sync_all().map_err(|e| e.to_string())?;
                std::fs::rename(&tmp, &path).map_err(|e| e.to_string())
            }
            Store::S3(s) => {
                let r = s.call(&s.request_fenced("PUT", key, &[], body, fence))?;
                if is_fenced(r.status, &r.body) {
                    return Err(format!("{FENCED}: PUT {key}: {}", String::from_utf8_lossy(&r.body)));
                }
                if r.status / 100 != 2 {
                    return Err(format!("PUT {key}: HTTP {} {}", r.status, String::from_utf8_lossy(&r.body)));
                }
                Ok(())
            }
        }
    }

    /// The highest epoch the store has seen for this stream (0: none). On
    /// S3 the store says it when it refuses a put in epoch 0, which this
    /// sends (a server without fences stores the empty `fence/probe`
    /// instead, and the answer is 0).
    pub fn fence_now(&self) -> Result<u64, String> {
        match self {
            Store::Dir(d) => Ok(std::fs::read_to_string(format!("{d}/fence")).ok().and_then(|s| s.trim().parse().ok()).unwrap_or(0)),
            Store::S3(s) => {
                let r = s.call(&s.request_fenced("PUT", "fence/probe", &[], b"", Some(0)))?;
                if is_fenced(r.status, &r.body) {
                    return fenced_epoch(&String::from_utf8_lossy(&r.body)).ok_or_else(|| "the store refused the probe without naming its epoch (epoch=N)".to_string());
                }
                if r.status / 100 != 2 {
                    return Err(format!("PUT fence/probe: HTTP {} {}", r.status, String::from_utf8_lossy(&r.body)));
                }
                Ok(0)
            }
        }
    }

    /// Raise the stream's epoch to `epoch` and return once the store holds
    /// it: from then on a writer in a lower epoch is refused. A new writer
    /// does this before it reads where the stream ends.
    pub fn raise_fence(&self, epoch: u64) -> Result<(), String> {
        match self {
            Store::Dir(d) => {
                std::fs::create_dir_all(d).map_err(|e| e.to_string())?;
                dir_fence(d, epoch)
            }
            Store::S3(s) => {
                let key = format!("fence/{epoch:020}");
                let r = s.call(&s.request_fenced("PUT", &key, &[], b"", Some(epoch)))?;
                if is_fenced(r.status, &r.body) {
                    return Err(format!("{FENCED}: PUT {key}: {}", String::from_utf8_lossy(&r.body)));
                }
                if r.status / 100 != 2 {
                    return Err(format!("PUT {key}: HTTP {} {}", r.status, String::from_utf8_lossy(&r.body)));
                }
                Ok(())
            }
        }
    }

    pub fn get(&self, key: &str) -> Result<Option<Vec<u8>>, String> {
        match self {
            Store::Dir(d) => match std::fs::read(format!("{d}/{key}")) {
                Ok(b) => Ok(Some(b)),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
                Err(e) => Err(e.to_string()),
            },
            Store::S3(s) => {
                let r = s.call(&s.request("GET", key, &[], b""))?;
                match r.status {
                    200 => Ok(Some(r.body)),
                    404 => Ok(None),
                    st => Err(format!("GET {key}: HTTP {st}")),
                }
            }
        }
    }

    /// Every object name under `prefix` (`log/`, `snap/`), sorted.
    pub fn list(&self, prefix: &str) -> Result<Vec<String>, String> {
        let mut out = Vec::new();
        match self {
            Store::Dir(d) => {
                if let Ok(rd) = std::fs::read_dir(format!("{d}/{prefix}")) {
                    for e in rd.flatten() {
                        let n = e.file_name().to_string_lossy().into_owned();
                        if !n.ends_with(".part") {
                            out.push(format!("{prefix}{n}"));
                        }
                    }
                }
            }
            Store::S3(s) => {
                let mut token: Option<String> = None;
                loop {
                    let mut q = vec![("list-type".to_string(), "2".to_string()), ("prefix".to_string(), format!("{}{prefix}", s.prefix))];
                    if let Some(t) = &token {
                        q.push(("continuation-token".to_string(), t.clone()));
                    }
                    let r = s.call(&s.request_at("GET", &format!("/{}", s.bucket), &q, b""))?;
                    if r.status != 200 {
                        return Err(format!("LIST {prefix}: HTTP {}", r.status));
                    }
                    let x = String::from_utf8_lossy(&r.body).into_owned();
                    for k in tags(&x, "Key") {
                        out.push(k.strip_prefix(&s.prefix).unwrap_or(&k).to_string());
                    }
                    if tags(&x, "IsTruncated").first().map(|v| v == "true") != Some(true) {
                        break;
                    }
                    token = tags(&x, "NextContinuationToken").into_iter().next();
                    if token.is_none() {
                        break;
                    }
                }
            }
        }
        out.sort();
        Ok(out)
    }
}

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

pub struct Response {
    pub status: u16,
    pub body: Vec<u8>,
    /// The connection cannot take another request: the server said
    /// `Connection: close`, or gave the body no length.
    pub close: bool,
}

/// Percent-encode as SigV4 wants: everything but A-Z a-z 0-9 - _ . ~
/// (and `/` in a path).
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

pub fn hmac(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut k = [0u8; 64];
    if key.len() > 64 {
        k[..32].copy_from_slice(&Sha256::digest(key));
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let mut i = Sha256::new();
    i.update(k.iter().map(|b| b ^ 0x36).collect::<Vec<u8>>());
    i.update(msg);
    let mut o = Sha256::new();
    o.update(k.iter().map(|b| b ^ 0x5c).collect::<Vec<u8>>());
    o.update(i.finalize());
    o.finalize().into()
}

fn hexs(b: &[u8]) -> String {
    crate::node::hex(b)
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

/// How a refused put's error starts when the writer has been fenced out.
pub const FENCED: &str = "FencedOut";

/// The answer of a store that refuses a writer in an old epoch.
pub fn is_fenced(status: u16, body: &[u8]) -> bool {
    status == 409 && body.windows(FENCED.len()).any(|w| w == FENCED.as_bytes())
}

/// The store's own epoch, from a refusal's error (`epoch=N`).
pub fn fenced_epoch(err: &str) -> Option<u64> {
    let at = err.find("epoch=")? + 6;
    let digits: String = err[at..].chars().take_while(|c| c.is_ascii_digit()).collect();
    digits.parse().ok()
}

/// A writer's epoch: its term, then its node id, so that no two writers
/// ever hold the same one.
pub fn epoch(term: u64, id: u8) -> u64 {
    (term << 8) | id as u64
}

/// A directory store's epoch: refuse `epoch` below it, raise it to `epoch`.
fn dir_fence(d: &str, epoch: u64) -> Result<(), String> {
    let path = format!("{d}/fence");
    let have: u64 = std::fs::read_to_string(&path).ok().and_then(|s| s.trim().parse().ok()).unwrap_or(0);
    if epoch < have {
        return Err(format!("{FENCED}: a later writer has taken this stream (epoch={have}, this writer's {epoch})"));
    }
    if epoch > have {
        let tmp = format!("{path}.{}.part", std::process::id());
        let mut f = std::fs::File::create(&tmp).map_err(|e| e.to_string())?;
        f.write_all(format!("{epoch}\n").as_bytes()).map_err(|e| e.to_string())?;
        f.sync_all().map_err(|e| e.to_string())?;
        std::fs::rename(&tmp, &path).map_err(|e| e.to_string())?;
    }
    Ok(())
}

/// The Authorization header for a request (SigV4). `headers` are signed
/// (lower-case names) and must include host, x-amz-content-sha256 and
/// x-amz-date.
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
    let day = &date[..8];
    let scope = format!("{day}/{region}/s3/aws4_request");
    let sts = format!("AWS4-HMAC-SHA256\n{date}\n{scope}\n{}", hexs(&Sha256::digest(creq.as_bytes())));
    let k = hmac(format!("AWS4{secret}").as_bytes(), day.as_bytes());
    let k = hmac(&k, region.as_bytes());
    let k = hmac(&k, b"s3");
    let k = hmac(&k, b"aws4_request");
    let sig = hexs(&hmac(&k, sts.as_bytes()));
    format!("AWS4-HMAC-SHA256 Credential={key_id}/{scope}, SignedHeaders={signed}, Signature={sig}")
}

impl S3 {
    /// A whole HTTP/1.1 request for object `key`.
    pub fn request(&self, method: &str, key: &str, query: &[(String, String)], body: &[u8]) -> Vec<u8> {
        self.request_fenced(method, key, query, body, None)
    }

    /// The same, by a writer in epoch `fence` (`Store::put_fenced`).
    pub fn request_fenced(&self, method: &str, key: &str, query: &[(String, String)], body: &[u8], fence: Option<u64>) -> Vec<u8> {
        let f = fence.map(|e| format!("{}={e}", self.prefix));
        self.request_with(method, &format!("/{}/{}{}", self.bucket, self.prefix, key), query, body, f.as_deref())
    }

    pub fn request_at(&self, method: &str, path: &str, query: &[(String, String)], body: &[u8]) -> Vec<u8> {
        self.request_with(method, path, query, body, None)
    }

    fn request_with(&self, method: &str, path: &str, query: &[(String, String)], body: &[u8], fence: Option<&str>) -> Vec<u8> {
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
        let date = amz_date(now);
        let ph = hexs(&Sha256::digest(body));
        let mut headers = vec![("host".to_string(), self.host.clone()), ("x-amz-content-sha256".to_string(), ph.clone()), ("x-amz-date".to_string(), date.clone())];
        // Signed like the rest, so that it cannot be taken off on the way.
        let mut extra = String::new();
        if let Some(f) = fence {
            headers.push(("x-objstore-fence".to_string(), f.to_string()));
            extra = format!("x-objstore-fence: {f}\r\n");
        }
        let auth = sign(method, path, query, &headers, &ph, &date, &self.region, &self.key_id, &self.secret);
        let mut q: Vec<String> = query.iter().map(|(k, v)| format!("{}={}", enc(k, false), enc(v, false))).collect();
        q.sort();
        let target = if q.is_empty() { enc(path, true) } else { format!("{}?{}", enc(path, true), q.join("&")) };
        let mut r = format!(
            "{method} {target} HTTP/1.1\r\nHost: {}\r\nx-amz-content-sha256: {ph}\r\nx-amz-date: {date}\r\n{extra}Authorization: {auth}\r\nContent-Length: {}\r\n\r\n",
            self.host,
            body.len()
        )
        .into_bytes();
        r.extend_from_slice(body);
        r
    }

    fn call(&self, req: &[u8]) -> Result<Response, String> {
        let mut s = TcpStream::connect_timeout(&self.addr, Duration::from_secs(10)).map_err(|e| format!("{}: {e}", self.host))?;
        s.set_read_timeout(Some(Duration::from_secs(60))).ok();
        s.write_all(req).map_err(|e| e.to_string())?;
        let mut buf = Vec::new();
        let mut b = [0u8; 65536];
        loop {
            if let Some(r) = parse_response(&buf)? {
                return Ok(r.0);
            }
            let n = s.read(&mut b).map_err(|e| e.to_string())?;
            if n == 0 {
                return parse_response_eof(&buf);
            }
            buf.extend_from_slice(&b[..n]);
        }
    }
}

fn parse_response_eof(buf: &[u8]) -> Result<Response, String> {
    match parse_response(buf)? {
        Some(r) => Ok(r.0),
        None => Err("connection closed before a whole answer".into()),
    }
}

/// A whole response at the front of `buf` (Content-Length or chunked) and
/// its length, if it has all arrived.
pub fn parse_response(buf: &[u8]) -> Result<Option<(Response, usize)>, String> {
    let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") else { return Ok(None) };
    let head = String::from_utf8_lossy(&buf[..end]);
    let mut lines = head.split("\r\n");
    let status: u16 = lines.next().and_then(|l| l.split(' ').nth(1)).and_then(|s| s.parse().ok()).ok_or("bad status line")?;
    let mut len = None;
    let mut chunked = false;
    let mut close = false;
    for l in lines {
        if let Some((k, v)) = l.split_once(':') {
            let k = k.trim().to_ascii_lowercase();
            if k == "content-length" {
                len = v.trim().parse::<usize>().ok();
            } else if k == "transfer-encoding" && v.to_ascii_lowercase().contains("chunked") {
                chunked = true;
            } else if k == "connection" && v.to_ascii_lowercase().contains("close") {
                close = true;
            }
        }
    }
    let at = end + 4;
    if chunked {
        let mut body = Vec::new();
        let mut i = at;
        loop {
            let Some(e) = buf[i..].windows(2).position(|w| w == b"\r\n") else { return Ok(None) };
            let n = usize::from_str_radix(String::from_utf8_lossy(&buf[i..i + e]).split(';').next().unwrap_or("").trim(), 16).map_err(|_| "bad chunk")?;
            i += e + 2;
            if n == 0 {
                // Trailers, then a blank line.
                let Some(e2) = buf[i..].windows(2).position(|w| w == b"\r\n") else { return Ok(None) };
                return Ok(Some((Response { status, body, close }, i + e2 + 2)));
            }
            if buf.len() < i + n + 2 {
                return Ok(None);
            }
            body.extend_from_slice(&buf[i..i + n]);
            i += n + 2;
        }
    }
    let n = len.unwrap_or(0);
    if buf.len() < at + n {
        return Ok(None);
    }
    Ok(Some((Response { status, body: buf[at..at + n].to_vec(), close: close || len.is_none() }, at + n)))
}

#[cfg(test)]
mod tests {
    use super::*;

    // AWS's worked example for S3 (Signature Version 4, "GET Object"):
    // https://docs.aws.amazon.com/AmazonS3/latest/API/sig-v4-header-based-auth.html
    #[test]
    fn sigv4_get_object_example() {
        let e3b = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        let h = vec![
            ("host".to_string(), "examplebucket.s3.amazonaws.com".to_string()),
            ("range".to_string(), "bytes=0-9".to_string()),
            ("x-amz-content-sha256".to_string(), e3b.to_string()),
            ("x-amz-date".to_string(), "20130524T000000Z".to_string()),
        ];
        let a = sign("GET", "/test.txt", &[], &h, e3b, "20130524T000000Z", "us-east-1", "AKIAIOSFODNN7EXAMPLE", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY");
        assert_eq!(
            a,
            "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, \
             SignedHeaders=host;range;x-amz-content-sha256;x-amz-date, \
             Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41"
        );
    }

    #[test]
    fn dates() {
        assert_eq!(amz_date(0), "19700101T000000Z");
        assert_eq!(amz_date(1369353600), "20130524T000000Z");
        assert_eq!(amz_date(1796933136), "20261210T200536Z");
    }
}
