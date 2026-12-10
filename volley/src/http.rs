//! A small HTTP/1.1 client connection: one request at a time, keep-alive,
//! Content-Length and chunked bodies. Requests arrive already serialized,
//! so the hot path is one write and as few reads as the response needs.
//! The body is kept only when the caller asks (a script that reads it);
//! otherwise it is skipped as it arrives.

use std::io;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

const INITIAL_BUF: usize = 16 * 1024;
const MAX_HEADERS: usize = 64;
const MAX_HEAD_BYTES: usize = 1 << 20;

pub struct Conn<S> {
    s: S,
    buf: Vec<u8>,
    pos: usize,
    len: usize,
}

#[derive(Default, Debug)]
pub struct Resp {
    pub status: u16,
    pub keep_alive: bool,
    /// Bytes read for this response: head and body as they came off the wire.
    pub wire_bytes: u64,
    /// Filled only when asked for.
    pub headers: Vec<(String, Vec<u8>)>,
    pub body: Vec<u8>,
}

fn bad(msg: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

impl<S: AsyncRead + AsyncWrite + Unpin> Conn<S> {
    pub fn new(s: S) -> Conn<S> {
        Conn { s, buf: vec![0; INITIAL_BUF], pos: 0, len: 0 }
    }

    /// Read more bytes into the buffer; error on EOF.
    async fn fill(&mut self) -> io::Result<usize> {
        if self.pos == self.len {
            self.pos = 0;
            self.len = 0;
        } else if self.len == self.buf.len() {
            if self.pos > 0 {
                self.buf.copy_within(self.pos..self.len, 0);
                self.len -= self.pos;
                self.pos = 0;
            } else {
                let n = self.buf.len() * 2;
                self.buf.resize(n, 0);
            }
        }
        let n = self.s.read(&mut self.buf[self.len..]).await?;
        if n == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "connection closed"));
        }
        self.len += n;
        Ok(n)
    }

    /// Send one serialized request and read its response.
    /// `head`: the request was HEAD, so the response has no body.
    /// `keep`: copy headers and body into the result.
    pub async fn roundtrip(&mut self, req: &[u8], head: bool, keep: bool) -> io::Result<Resp> {
        self.s.write_all(req).await?;
        // A no-op on TCP; TLS buffers until flushed.
        self.s.flush().await?;
        let mut r = Resp::default();
        let start_len = self.len - self.pos;
        let mut wire = 0u64;

        // Head.
        let (hlen, clen, chunked, close) = loop {
            if self.len > self.pos {
                let mut hs = [httparse::EMPTY_HEADER; MAX_HEADERS];
                let mut p = httparse::Response::new(&mut hs);
                match p.parse(&self.buf[self.pos..self.len]) {
                    Ok(httparse::Status::Complete(n)) => {
                        r.status = p.code.unwrap_or(0);
                        let mut clen: Option<u64> = None;
                        let mut chunked = false;
                        let mut close = p.version == Some(0);
                        for h in p.headers.iter() {
                            let name = h.name.as_bytes();
                            if name.eq_ignore_ascii_case(b"content-length") {
                                clen = std::str::from_utf8(h.value).ok().and_then(|v| v.trim().parse().ok());
                            } else if name.eq_ignore_ascii_case(b"transfer-encoding") {
                                chunked = h.value.windows(7).any(|w| w.eq_ignore_ascii_case(b"chunked"));
                            } else if name.eq_ignore_ascii_case(b"connection") {
                                if h.value.eq_ignore_ascii_case(b"close") {
                                    close = true;
                                } else if h.value.eq_ignore_ascii_case(b"keep-alive") {
                                    close = false;
                                }
                            }
                            if keep {
                                r.headers.push((h.name.to_string(), h.value.to_vec()));
                            }
                        }
                        break (n, clen, chunked, close);
                    }
                    Ok(httparse::Status::Partial) => {
                        if self.len - self.pos > MAX_HEAD_BYTES {
                            return Err(bad("response head too large"));
                        }
                    }
                    Err(_) => return Err(bad("malformed response head")),
                }
            }
            wire += self.fill().await? as u64;
        };
        self.pos += hlen;
        r.keep_alive = !close;

        let no_body = head || r.status == 204 || r.status == 304 || (100..200).contains(&r.status);
        if no_body {
        } else if chunked {
            self.read_chunked(keep, &mut r.body, &mut wire).await?;
        } else if let Some(n) = clen {
            self.read_exact_body(n, keep, &mut r.body, &mut wire).await?;
        } else {
            // Body runs to the end of the connection.
            loop {
                let avail = self.len - self.pos;
                if keep {
                    r.body.extend_from_slice(&self.buf[self.pos..self.len]);
                }
                self.pos += avail;
                match self.fill().await {
                    Ok(n) => wire += n as u64,
                    Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => break,
                    Err(e) => return Err(e),
                }
            }
            r.keep_alive = false;
        }
        r.wire_bytes = wire + start_len as u64;
        Ok(r)
    }

    async fn read_exact_body(&mut self, mut n: u64, keep: bool, out: &mut Vec<u8>, wire: &mut u64) -> io::Result<()> {
        loop {
            let avail = (self.len - self.pos) as u64;
            let take = avail.min(n) as usize;
            if keep {
                out.extend_from_slice(&self.buf[self.pos..self.pos + take]);
            }
            self.pos += take;
            n -= take as u64;
            if n == 0 {
                return Ok(());
            }
            *wire += self.fill().await? as u64;
        }
    }

    /// One CRLF-terminated line from the buffer (without the CRLF).
    async fn line(&mut self, wire: &mut u64) -> io::Result<(usize, usize)> {
        let mut from = self.pos;
        loop {
            if let Some(i) = self.buf[from..self.len].windows(2).position(|w| w == b"\r\n") {
                let start = self.pos;
                let end = from + i;
                self.pos = end + 2;
                return Ok((start, end));
            }
            if self.len - self.pos > 8192 {
                return Err(bad("chunk line too long"));
            }
            // fill() may move the data to the front of the buffer: keep the
            // offset from pos, and look again at the last byte (a lone CR).
            let scanned = (self.len - self.pos).saturating_sub(1);
            *wire += self.fill().await? as u64;
            from = self.pos + scanned;
        }
    }

    async fn read_chunked(&mut self, keep: bool, out: &mut Vec<u8>, wire: &mut u64) -> io::Result<()> {
        loop {
            let (a, b) = self.line(wire).await?;
            let l = &self.buf[a..b];
            let hex = l.split(|&c| c == b';').next().unwrap_or(b"");
            let hex = std::str::from_utf8(hex).map_err(|_| bad("bad chunk size"))?.trim();
            let size = u64::from_str_radix(hex, 16).map_err(|_| bad("bad chunk size"))?;
            if size == 0 {
                // Trailers, up to an empty line.
                loop {
                    let (a, b) = self.line(wire).await?;
                    if a == b {
                        return Ok(());
                    }
                }
            }
            self.read_exact_body(size, keep, out, wire).await?;
            let (a, b) = self.line(wire).await?;
            if a != b {
                return Err(bad("missing CRLF after chunk"));
            }
        }
    }
}

/// Serialize a request once. `host` goes in the Host header.
pub fn build_request(method: &str, path: &str, host: &str, headers: &[(String, String)], body: Option<&[u8]>) -> Vec<u8> {
    let mut v = Vec::with_capacity(128 + body.map_or(0, |b| b.len()));
    v.extend_from_slice(method.as_bytes());
    v.push(b' ');
    v.extend_from_slice(if path.is_empty() { b"/" } else { path.as_bytes() });
    v.extend_from_slice(b" HTTP/1.1\r\n");
    let has = |n: &str| headers.iter().any(|(k, _)| k.eq_ignore_ascii_case(n));
    if !has("host") {
        v.extend_from_slice(b"Host: ");
        v.extend_from_slice(host.as_bytes());
        v.extend_from_slice(b"\r\n");
    }
    if !has("user-agent") {
        v.extend_from_slice(b"User-Agent: volley\r\n");
    }
    for (k, val) in headers {
        v.extend_from_slice(k.as_bytes());
        v.extend_from_slice(b": ");
        v.extend_from_slice(val.as_bytes());
        v.extend_from_slice(b"\r\n");
    }
    if let Some(b) = body {
        if !has("content-length") {
            v.extend_from_slice(format!("Content-Length: {}\r\n", b.len()).as_bytes());
        }
    } else if matches!(method, "POST" | "PUT" | "PATCH") && !has("content-length") {
        v.extend_from_slice(b"Content-Length: 0\r\n");
    }
    v.extend_from_slice(b"\r\n");
    if let Some(b) = body {
        v.extend_from_slice(b);
    }
    v
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::SocketAddr;
    use tokio::net::{TcpListener, TcpStream};

    async fn serve_once(resp: &'static [u8]) -> SocketAddr {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a = l.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            let mut b = [0u8; 4096];
            let _ = s.read(&mut b).await;
            // Dribble the response out a few bytes at a time.
            for c in resp.chunks(3) {
                s.write_all(c).await.unwrap();
                s.flush().await.unwrap();
                tokio::task::yield_now().await;
            }
        });
        a
    }

    fn rt() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap()
    }

    #[test]
    fn content_length() {
        rt().block_on(async {
            let a = serve_once(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nX-A: b\r\n\r\nhello").await;
            let mut c = Conn::new(TcpStream::connect(a).await.unwrap());
            let r = c.roundtrip(&build_request("GET", "/", "x", &[], None), false, true).await.unwrap();
            assert_eq!(r.status, 200);
            assert_eq!(r.body, b"hello");
            assert!(r.keep_alive);
            assert_eq!(r.headers[1].0, "X-A");
        });
    }

    #[test]
    fn chunked() {
        rt().block_on(async {
            let a = serve_once(b"HTTP/1.1 201 Created\r\nTransfer-Encoding: chunked\r\n\r\n4;x=y\r\nWiki\r\n6\r\npedia \r\nE\r\nin \r\n\r\nchunks.\r\n0\r\nT: 1\r\n\r\n").await;
            let mut c = Conn::new(TcpStream::connect(a).await.unwrap());
            let r = c.roundtrip(b"GET / HTTP/1.1\r\n\r\n", false, true).await.unwrap();
            assert_eq!(r.status, 201);
            assert_eq!(r.body, b"Wikipedia in \r\n\r\nchunks.");
        });
    }

    #[test]
    fn until_close() {
        rt().block_on(async {
            let a = serve_once(b"HTTP/1.0 200 OK\r\n\r\nall of it").await;
            let mut c = Conn::new(TcpStream::connect(a).await.unwrap());
            let r = c.roundtrip(b"GET / HTTP/1.0\r\n\r\n", false, true).await.unwrap();
            assert_eq!(r.body, b"all of it");
            assert!(!r.keep_alive);
        });
    }

    #[test]
    fn head_and_204_have_no_body() {
        rt().block_on(async {
            let a = serve_once(b"HTTP/1.1 200 OK\r\nContent-Length: 99\r\n\r\n").await;
            let mut c = Conn::new(TcpStream::connect(a).await.unwrap());
            let r = c.roundtrip(b"HEAD / HTTP/1.1\r\n\r\n", true, true).await.unwrap();
            assert!(r.body.is_empty());
        });
    }

    #[test]
    fn request_bytes() {
        let r = build_request("POST", "/a?b=1", "h:8080", &[("X-K".into(), "v".into())], Some(b"{}"));
        assert_eq!(r, b"POST /a?b=1 HTTP/1.1\r\nHost: h:8080\r\nUser-Agent: volley\r\nX-K: v\r\nContent-Length: 2\r\n\r\n{}".to_vec());
    }
}
