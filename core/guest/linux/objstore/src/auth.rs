//! AWS Signature Version 4 for S3, checked on every request: the
//! `Authorization` header or a presigned URL's query, and for
//! `aws-chunked` bodies each chunk's signature in the chain. The payload
//! hash a header names is checked by the caller once the body is read.

use crate::store::hex;
use sha2::{Digest, Sha256};

#[derive(Clone)]
pub struct Keys {
    pub id: String,
    pub secret: String,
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

/// URI-encode as SigV4 says: unreserved characters as they are, every
/// other byte as %XX; '/' kept in paths.
pub fn enc(s: &str, path: bool) -> String {
    let mut o = String::new();
    for &b in s.as_bytes() {
        if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) || (path && b == b'/') {
            o.push(b as char);
        } else {
            o.push_str(&format!("%{b:02X}"));
        }
    }
    o
}

pub fn pct_decode(s: &str, plus: bool) -> String {
    let b = s.as_bytes();
    let mut o = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let Ok(v) = u8::from_str_radix(&s[i + 1..i + 3], 16) {
                o.push(v);
                i += 3;
                continue;
            }
        }
        o.push(if plus && b[i] == b'+' { b' ' } else { b[i] });
        i += 1;
    }
    String::from_utf8_lossy(&o).into_owned()
}

fn signing_key(secret: &str, day: &str, region: &str) -> [u8; 32] {
    let k = hmac(format!("AWS4{secret}").as_bytes(), day.as_bytes());
    let k = hmac(&k, region.as_bytes());
    let k = hmac(&k, b"s3");
    hmac(&k, b"aws4_request")
}

/// What a checked request's signature leaves for the body: the chain's
/// seed for `aws-chunked` bodies.
pub struct Signed {
    pub key: [u8; 32],
    pub date: String,
    pub scope: String,
    pub seed: String,
}

/// Check a request's signature. `raw_path` as on the request line,
/// `query` decoded pairs, `headers` lower-case names. `Err` is the S3
/// error code.
pub fn check(keys: &Keys, method: &str, raw_path: &str, query: &[(String, String)], headers: &[(String, String)]) -> Result<Signed, &'static str> {
    let h = |n: &str| headers.iter().find(|(k, _)| k == n).map(|(_, v)| v.as_str());
    let (cred, signed, sig, date, presigned) = if let Some(a) = h("authorization") {
        let a = a.strip_prefix("AWS4-HMAC-SHA256 ").ok_or("AccessDenied")?;
        let mut cred = "";
        let mut signed = "";
        let mut sig = "";
        for part in a.split(',') {
            let (k, v) = part.trim().split_once('=').ok_or("AuthorizationHeaderMalformed")?;
            match k {
                "Credential" => cred = v,
                "SignedHeaders" => signed = v,
                "Signature" => sig = v,
                _ => {}
            }
        }
        let date = h("x-amz-date").or(h("date")).ok_or("AccessDenied")?;
        (cred.to_string(), signed.to_string(), sig.to_string(), date.to_string(), false)
    } else {
        let q = |n: &str| query.iter().find(|(k, _)| k == n).map(|(_, v)| v.clone());
        if q("X-Amz-Algorithm").as_deref() != Some("AWS4-HMAC-SHA256") {
            return Err("AccessDenied");
        }
        (
            q("X-Amz-Credential").ok_or("AccessDenied")?,
            q("X-Amz-SignedHeaders").ok_or("AccessDenied")?,
            q("X-Amz-Signature").ok_or("AccessDenied")?,
            q("X-Amz-Date").ok_or("AccessDenied")?,
            true,
        )
    };
    let mut c = cred.split('/');
    let (id, day, region) = (c.next().unwrap_or(""), c.next().unwrap_or(""), c.next().unwrap_or(""));
    if id != keys.id {
        return Err("InvalidAccessKeyId");
    }
    if date.len() < 8 || &date[..8] != day {
        return Err("AuthorizationHeaderMalformed");
    }
    let mut q: Vec<(String, String)> =
        query.iter().filter(|(k, _)| !(presigned && k == "X-Amz-Signature")).map(|(k, v)| (enc(k, false), enc(v, false))).collect();
    q.sort();
    let cq: Vec<String> = q.iter().map(|(k, v)| format!("{k}={v}")).collect();
    let mut ch = String::new();
    for name in signed.split(';') {
        let v = headers.iter().filter(|(k, _)| k == name).map(|(_, v)| v.split_whitespace().collect::<Vec<_>>().join(" ")).collect::<Vec<_>>().join(",");
        ch.push_str(&format!("{name}:{v}\n"));
    }
    let payload = if presigned { "UNSIGNED-PAYLOAD".to_string() } else { h("x-amz-content-sha256").unwrap_or("UNSIGNED-PAYLOAD").to_string() };
    // The path as the client sent it, normalised to SigV4's encoding.
    let path = enc(&pct_decode(raw_path, false), true);
    let creq = format!("{method}\n{path}\n{}\n{ch}\n{signed}\n{payload}", cq.join("&"));
    let scope = format!("{day}/{region}/s3/aws4_request");
    let sts = format!("AWS4-HMAC-SHA256\n{date}\n{scope}\n{}", hex(&Sha256::digest(creq.as_bytes())));
    let key = signing_key(&keys.secret, day, region);
    let want = hex(&hmac(&key, sts.as_bytes()));
    if !ct_eq(want.as_bytes(), sig.as_bytes()) {
        return Err("SignatureDoesNotMatch");
    }
    Ok(Signed { key, date, scope, seed: sig })
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |x, (p, q)| x | (p ^ q)) == 0
}

/// Decoder of an `aws-chunked` body: `hex-size[;chunk-signature=sig]\r\n`
/// data `\r\n` ..., a zero-size chunk, then trailer lines and an empty
/// line. Signed chunks are checked in a chain from the request's
/// signature.
pub struct AwsChunked {
    state: St,
    line: Vec<u8>,
    left: u64,
    sig: Option<String>,
    chunk_sha: Sha256,
    signer: Option<Signed>,
    pub done: bool,
    pub trailers: Vec<(String, String)>,
}

enum St {
    Size,
    Data,
    DataEnd,
    Trailer,
}

impl AwsChunked {
    pub fn new(signer: Option<Signed>) -> AwsChunked {
        AwsChunked { state: St::Size, line: Vec::new(), left: 0, sig: None, chunk_sha: Sha256::new(), signer, done: false, trailers: Vec::new() }
    }

    fn check_chunk(&mut self) -> Result<(), &'static str> {
        let Some(s) = self.signer.as_mut() else { return Ok(()) };
        let got = self.sig.take().ok_or("SignatureDoesNotMatch")?;
        let h = std::mem::replace(&mut self.chunk_sha, Sha256::new()).finalize();
        let sts = format!("AWS4-HMAC-SHA256-PAYLOAD\n{}\n{}\n{}\n{}\n{}", s.date, s.scope, s.seed, hex(&Sha256::digest(b"")), hex(&h));
        let want = hex(&hmac(&s.key, sts.as_bytes()));
        if !ct_eq(want.as_bytes(), got.as_bytes()) {
            return Err("SignatureDoesNotMatch");
        }
        s.seed = want;
        Ok(())
    }

    /// Feed raw bytes; the decoded data goes to `out`.
    pub fn feed(&mut self, mut b: &[u8], out: &mut Vec<u8>) -> Result<(), &'static str> {
        while !b.is_empty() && !self.done {
            match self.state {
                St::Size | St::Trailer | St::DataEnd => {
                    let Some(i) = b.iter().position(|&c| c == b'\n') else {
                        self.line.extend_from_slice(b);
                        if self.line.len() > 4096 {
                            return Err("IncompleteBody");
                        }
                        return Ok(());
                    };
                    self.line.extend_from_slice(&b[..i]);
                    b = &b[i + 1..];
                    let line = String::from_utf8_lossy(&self.line).trim_end_matches('\r').to_string();
                    self.line.clear();
                    match self.state {
                        St::DataEnd => {
                            if !line.is_empty() {
                                return Err("IncompleteBody");
                            }
                            self.state = St::Size;
                        }
                        St::Size => {
                            let (size, ext) = line.split_once(';').unwrap_or((&line, ""));
                            let n = u64::from_str_radix(size.trim(), 16).map_err(|_| "IncompleteBody")?;
                            self.sig = ext.strip_prefix("chunk-signature=").map(String::from);
                            if n == 0 {
                                self.check_chunk()?;
                                self.state = St::Trailer;
                            } else {
                                self.left = n;
                                self.state = St::Data;
                            }
                        }
                        St::Trailer => {
                            if line.is_empty() {
                                self.done = true;
                            } else if let Some((k, v)) = line.split_once(':') {
                                self.trailers.push((k.trim().to_ascii_lowercase(), v.trim().to_string()));
                            }
                        }
                        St::Data => unreachable!(),
                    }
                }
                St::Data => {
                    let n = (self.left as usize).min(b.len());
                    out.extend_from_slice(&b[..n]);
                    self.chunk_sha.update(&b[..n]);
                    self.left -= n as u64;
                    b = &b[n..];
                    if self.left == 0 {
                        self.check_chunk()?;
                        self.state = St::DataEnd;
                    }
                }
            }
        }
        Ok(())
    }

    /// The body ended: was the encoding whole? (A body without trailers
    /// may end right after the zero chunk's line.)
    pub fn finished(&self) -> bool {
        self.done || (matches!(self.state, St::Trailer) && self.line.is_empty())
    }
}
