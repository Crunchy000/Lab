//! HTTP/1.1 on one thread with `poll`: requests are read as they arrive,
//! bodies streamed to the S3 layer, object bodies streamed back a chunk at
//! a time. Commits are grouped: every request that finished in one turn of
//! the loop shares the syncs (one after the chunks, one after the version
//! records), and is answered after them.

use crate::auth::AwsChunked;
use crate::s3::S3;
use crate::store::ChunkRef;
use std::collections::VecDeque;
use std::io::{ErrorKind, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::fd::AsRawFd;
use std::time::{Duration, Instant};

pub struct Req {
    pub method: String,
    pub raw_path: String,
    pub path: String,
    pub query: Vec<(String, String)>,
    pub headers: Vec<(String, String)>,
}

impl Req {
    pub fn header(&self, n: &str) -> Option<&str> {
        self.headers.iter().find(|(k, _)| k == n).map(|(_, v)| v.as_str())
    }
    pub fn q(&self, n: &str) -> Option<&str> {
        self.query.iter().find(|(k, _)| k == n).map(|(_, v)| v.as_str())
    }
    pub fn has(&self, n: &str) -> bool {
        self.query.iter().any(|(k, _)| k == n)
    }
}

pub enum Piece {
    Inline { bucket: String, key: String, vid: u64, off: u64, len: u64 },
    Chunk { c: ChunkRef, off: u64, len: u64 },
}

pub enum Body {
    Bytes(Vec<u8>),
    /// An object's bytes, read piece by piece as the socket takes them.
    Pieces(VecDeque<Piece>, u64),
    /// HEAD: the length, no bytes.
    Head(u64),
}

pub struct Resp {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Body,
}

impl Resp {
    pub fn new(status: u16) -> Resp {
        Resp { status, headers: Vec::new(), body: Body::Bytes(Vec::new()) }
    }
    pub fn xml(status: u16, s: String) -> Resp {
        Resp { status, headers: vec![("Content-Type".into(), "application/xml".into())], body: Body::Bytes(s.into_bytes()) }
    }
    pub fn h(mut self, k: &str, v: impl Into<String>) -> Resp {
        self.headers.push((k.into(), v.into()));
        self
    }
}

/// What the S3 layer does with a request once its headers are in.
pub enum Begin {
    Respond(Resp),
    /// Read the whole body (at most this many bytes), then `S3::small`.
    Collect(usize),
    Stream(Box<dyn Sink>),
    Done(Done),
}

pub enum Done {
    Respond(Resp),
    /// Records to write once what came before is stable: `chunks` says a
    /// sync must come first (chunks were written); the closure writes the
    /// records and gives the answer, sent after the next sync.
    Commit { chunks: bool, f: Box<dyn FnOnce(&mut S3) -> Resp> },
}

pub trait Sink {
    fn feed(&mut self, s3: &mut S3, b: &[u8]) -> Result<(), Resp>;
    fn finish(self: Box<Self>, s3: &mut S3) -> Done;
    /// The request ended early: let go of what it holds.
    fn abort(self: Box<Self>, s3: &mut S3);
}

enum Framing {
    Len(u64),
    Chunked(AwsChunked),
}

enum St {
    Head,
    Body { req: Req, framing: Framing, into: Dest },
    /// A commit is pending (index into `pending`).
    Waiting,
    Writing,
    /// Answered before its body was read (a refusal): the rest of the body
    /// is read and dropped, then the connection closed (`Conn::drain`).
    Drain,
}

enum Dest {
    Collect(Vec<u8>, usize),
    Stream(Box<dyn Sink>),
}

struct Conn {
    s: TcpStream,
    inb: Vec<u8>,
    out: Vec<u8>,
    sent: usize,
    pieces: VecDeque<Piece>,
    st: St,
    close: bool,
    dead: bool,
    last: Instant,
    /// Bytes of a refused request's body still to be read and dropped once
    /// the answer is out. A client sends the whole body before it reads
    /// the answer (Python's http.client, most SDKs without 100-continue):
    /// a connection closed with that body unread kept its receive window at
    /// 0, and the client waited, still sending, until its own timeout,
    /// never seeing the 503 (AWS, nodecheck's load: 20 s hangs).
    drain: u64,
}

/// The most of a refused body that is read and dropped; past it the
/// connection is closed with the body unread.
const DRAIN_MAX: u64 = 64 << 20;

const MAX_CONNS: usize = 256;
const MAX_HEAD: usize = 64 << 10;
/// Refill an object body when less than this is waiting to go out.
const LOW: usize = 256 << 10;

fn reason(s: u16) -> &'static str {
    match s {
        100 => "Continue",
        200 => "OK",
        204 => "No Content",
        206 => "Partial Content",
        304 => "Not Modified",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        411 => "Length Required",
        412 => "Precondition Failed",
        413 => "Payload Too Large",
        416 => "Range Not Satisfiable",
        500 => "Internal Server Error",
        501 => "Not Implemented",
        503 => "Service Unavailable",
        507 => "Insufficient Storage",
        _ => "",
    }
}

fn parse_head(b: &[u8]) -> Result<Req, ()> {
    let s = std::str::from_utf8(b).map_err(|_| ())?;
    let mut lines = s.split("\r\n");
    let first = lines.next().ok_or(())?;
    let mut p = first.split(' ');
    let method = p.next().ok_or(())?.to_string();
    let target = p.next().ok_or(())?.to_string();
    let (raw_path, qs) = target.split_once('?').unwrap_or((&target, ""));
    let query = qs
        .split('&')
        .filter(|x| !x.is_empty())
        .map(|kv| {
            let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
            (crate::auth::pct_decode(k, true), crate::auth::pct_decode(v, true))
        })
        .collect();
    let mut headers = Vec::new();
    for l in lines {
        if l.is_empty() {
            continue;
        }
        let (k, v) = l.split_once(':').ok_or(())?;
        headers.push((k.trim().to_ascii_lowercase(), v.trim().to_string()));
    }
    Ok(Req { method, path: crate::auth::pct_decode(raw_path, false), raw_path: raw_path.to_string(), query, headers })
}

impl Conn {
    /// The request is answered before its body is all read: close after
    /// the answer, reading and dropping the rest of a body of known length
    /// first (`drain`).
    fn refuse_body(&mut self, framing: &Framing) {
        self.close = true;
        if let Framing::Len(n) = framing {
            let here = (*n).min(self.inb.len() as u64);
            if *n <= DRAIN_MAX {
                self.inb.drain(..here as usize);
                self.drain = *n - here;
            }
        }
    }

    fn respond(&mut self, r: Resp, s3: &S3) {
        let mut h = format!("HTTP/1.1 {} {}\r\n", r.status, reason(r.status));
        let len = match &r.body {
            Body::Bytes(b) => b.len() as u64,
            Body::Pieces(_, n) | Body::Head(n) => *n,
        };
        if r.status != 304 && !(r.status == 204 && len == 0) {
            h.push_str(&format!("Content-Length: {len}\r\n"));
        }
        for (k, v) in &r.headers {
            h.push_str(&format!("{k}: {v}\r\n"));
        }
        h.push_str(&format!("Date: {}\r\nServer: objstore\r\nx-amz-request-id: {:016X}\r\n", crate::xml::http_date(crate::store::now_ms()), s3.requests));
        if self.close {
            h.push_str("Connection: close\r\n");
        }
        h.push_str("\r\n");
        self.out.extend_from_slice(h.as_bytes());
        match r.body {
            Body::Bytes(b) => self.out.extend_from_slice(&b),
            Body::Pieces(p, _) => self.pieces = p,
            Body::Head(_) => {}
        }
        self.st = St::Writing;
    }
}

pub fn serve(mut s3: S3, port: u16) -> ! {
    let l = TcpListener::bind(("0.0.0.0", port)).unwrap_or_else(|e| {
        eprintln!("objstore: listen on {port}: {e}");
        std::process::exit(1)
    });
    l.set_nonblocking(true).ok();
    println!("objstore: listening on {port}");
    let mut conns: Vec<Conn> = Vec::new();
    let mut pending: Vec<(usize, Done)> = Vec::new();
    let mut buf = vec![0u8; 256 << 10];
    loop {
        // ------------------------------------------------------ wait --
        let mut fds = vec![libc::pollfd { fd: l.as_raw_fd(), events: libc::POLLIN, revents: 0 }];
        // A peer's request wakes the loop (the last entry, after the conns).
        let wake = s3.cluster.as_ref().map(|c| c.wake);
        for c in &conns {
            let mut ev = 0;
            if !matches!(c.st, St::Writing | St::Waiting) {
                ev |= libc::POLLIN;
            }
            if c.sent < c.out.len() || !c.pieces.is_empty() {
                ev |= libc::POLLOUT;
            }
            fds.push(libc::pollfd { fd: c.s.as_raw_fd(), events: ev, revents: 0 });
        }
        if let Some(w) = wake {
            fds.push(libc::pollfd { fd: w, events: libc::POLLIN, revents: 0 });
        }
        // Write-all: leases are asked for every 250 ms.
        let ms = match s3.cluster.as_ref() {
            // A copy from a peer under way: a step each turn, no sleep.
            Some(c) if c.busy() => 0,
            Some(c) if c.wa.is_some() => 50,
            _ => 1000,
        };
        let n = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, ms) };
        if n < 0 {
            continue;
        }
        if n == 0 {
            s3.idle();
        }
        if let Some(c) = s3.cluster.as_mut() {
            c.serve_waiting(&mut s3.store);
            c.writeall_tick(&mut s3.store);
            c.catch_up(&mut s3.store);
        }
        // ---------------------------------------------------- accept --
        if fds[0].revents & libc::POLLIN != 0 {
            while let Ok((s, _)) = l.accept() {
                if conns.len() >= MAX_CONNS {
                    continue;
                }
                s.set_nonblocking(true).ok();
                s.set_nodelay(true).ok();
                conns.push(Conn { s, inb: Vec::new(), out: Vec::new(), sent: 0, pieces: VecDeque::new(), st: St::Head, close: false, dead: false, last: Instant::now(), drain: 0 });
            }
        }
        // ------------------------------------------------------ read --
        for (i, c) in conns.iter_mut().enumerate() {
            let re = fds.get(i + 1).map_or(0, |f| f.revents);
            if re & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0 && !matches!(c.st, St::Writing | St::Waiting) {
                loop {
                    match c.s.read(&mut buf) {
                        Ok(0) => {
                            c.dead = true;
                            break;
                        }
                        Ok(k) => {
                            c.inb.extend_from_slice(&buf[..k]);
                            c.last = Instant::now();
                            if c.inb.len() > 4 << 20 {
                                break;
                            }
                        }
                        Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                        Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                        Err(_) => {
                            c.dead = true;
                            break;
                        }
                    }
                }
            }
            process(c, i, &mut s3, &mut pending);
        }
        // ---------------------------------------------- group commit --
        if !pending.is_empty() {
            let mut ok = true;
            if pending.iter().any(|(_, d)| matches!(d, Done::Commit { chunks: true, .. })) {
                if let Err(e) = s3.store.sync() {
                    eprintln!("objstore: sync: {e}");
                    ok = false;
                }
            }
            let mut answers = Vec::new();
            // In a cluster: what each change wrote, for the peers.
            let mut units: Vec<(usize, Vec<u8>)> = Vec::new();
            for (i, d) in pending.drain(..) {
                let r = match d {
                    Done::Respond(r) => r,
                    Done::Commit { f, .. } if ok => {
                        if s3.cluster.is_some() {
                            s3.store.journal = Some(Vec::new());
                        }
                        let r = f(&mut s3);
                        if let Some(j) = s3.store.journal.take().filter(|j| !j.is_empty()) {
                            if r.status < 300 {
                                units.push((answers.len(), j));
                            }
                        }
                        r
                    }
                    Done::Commit { .. } => crate::s3::err(500, "InternalError", "the disk failed"),
                };
                answers.push((i, r));
            }
            if let Err(e) = s3.store.sync() {
                eprintln!("objstore: sync: {e}");
                for (_, r) in answers.iter_mut() {
                    *r = crate::s3::err(500, "InternalError", "the disk failed");
                }
                units.clear();
            }
            // Answered once a second node holds it too.
            if let (Some(c), false) = (s3.cluster.as_mut(), units.is_empty()) {
                let js: Vec<Vec<u8>> = units.iter().map(|(_, j)| j.clone()).collect();
                for ((a, _), o) in units.iter().zip(c.replicate(&mut s3.store, &js)) {
                    match o {
                        crate::cluster::Outcome::Stored => {}
                        crate::cluster::Outcome::Fenced(e) => answers[*a].1 = crate::s3::fenced_out(e),
                        crate::cluster::Outcome::Unknown => {
                            answers[*a].1 = crate::s3::err(503, "ServiceUnavailable", "no other node stored it in time; it may still appear")
                        }
                    }
                }
            }
            for (i, r) in answers {
                if let Some(c) = conns.get_mut(i) {
                    c.respond(r, &s3);
                }
            }
        }
        // ----------------------------------------------------- write --
        for c in conns.iter_mut() {
            loop {
                while c.out.len() - c.sent < LOW {
                    let Some(p) = c.pieces.pop_front() else { break };
                    match s3.read_piece(&p) {
                        Ok(b) => c.out.extend_from_slice(&b),
                        Err(e) => {
                            eprintln!("objstore: read: {e}");
                            c.dead = true;
                            c.pieces.clear();
                            break;
                        }
                    }
                }
                if c.sent >= c.out.len() {
                    break;
                }
                match c.s.write(&c.out[c.sent..]) {
                    Ok(0) => {
                        c.dead = true;
                        break;
                    }
                    Ok(k) => {
                        c.sent += k;
                        c.last = Instant::now();
                    }
                    Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                    Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                    Err(_) => {
                        c.dead = true;
                        break;
                    }
                }
            }
            if c.sent >= c.out.len() {
                c.out.clear();
                c.sent = 0;
                if c.pieces.is_empty() && matches!(c.st, St::Writing) {
                    if c.close && c.drain > 0 {
                        c.st = St::Drain;
                        process(c, usize::MAX, &mut s3, &mut pending);
                    } else if c.close {
                        c.dead = true;
                    } else {
                        c.st = St::Head;
                    }
                }
            }
        }
        // A request that is already whole in the buffer (pipelined).
        for (i, c) in conns.iter_mut().enumerate() {
            if matches!(c.st, St::Head) && !c.inb.is_empty() && !c.dead {
                process(c, i, &mut s3, &mut pending);
            }
        }
        // ----------------------------------------------------- close --
        let idle = Duration::from_secs(120);
        let mut i = 0;
        let mut removed = false;
        while i < conns.len() {
            let c = &conns[i];
            let stale = matches!(c.st, St::Head) && c.last.elapsed() > idle || matches!(c.st, St::Drain) && c.last.elapsed() > Duration::from_secs(30);
            if (c.dead || stale) && !matches!(c.st, St::Waiting) {
                let c = conns.swap_remove(i);
                if let St::Body { into: Dest::Stream(sink), .. } = c.st {
                    sink.abort(&mut s3);
                }
                removed = true;
            } else {
                i += 1;
            }
        }
        // Indexes of waiting connections moved: none can be waiting here
        // (pending is empty after the commit step), so nothing to fix.
        let _ = removed;
    }
}

/// Move a connection on as far as its input allows.
fn process(c: &mut Conn, i: usize, s3: &mut S3, pending: &mut Vec<(usize, Done)>) {
    loop {
        match std::mem::replace(&mut c.st, St::Waiting) {
            St::Head => {
                let Some(end) = c.inb.windows(4).position(|w| w == b"\r\n\r\n") else {
                    if c.inb.len() > MAX_HEAD {
                        c.close = true;
                        c.respond(crate::s3::err(400, "RequestHeaderSectionTooLarge", "headers too large"), s3);
                        return;
                    }
                    c.st = St::Head;
                    return;
                };
                let head: Vec<u8> = c.inb.drain(..end + 4).collect();
                let req = match parse_head(&head[..end]) {
                    Ok(r) => r,
                    Err(()) => {
                        c.close = true;
                        c.respond(crate::s3::err(400, "BadRequest", "malformed request"), s3);
                        return;
                    }
                };
                s3.requests += 1;
                if req.header("connection").is_some_and(|v| v.eq_ignore_ascii_case("close")) {
                    c.close = true;
                }
                let framing = if req.header("transfer-encoding").is_some_and(|v| v.eq_ignore_ascii_case("chunked")) {
                    Framing::Chunked(AwsChunked::new(None))
                } else {
                    Framing::Len(req.header("content-length").and_then(|v| v.parse().ok()).unwrap_or(0))
                };
                let has_body = !matches!(framing, Framing::Len(0));
                match s3.begin(&req) {
                    Begin::Respond(r) => {
                        // A body it does not want is read and dropped
                        // after the answer, then the connection closed.
                        if has_body {
                            c.refuse_body(&framing);
                        }
                        c.respond(r, s3);
                        return;
                    }
                    Begin::Done(d) => {
                        c.st = St::Waiting;
                        pending.push((i, d));
                        return;
                    }
                    Begin::Collect(max) => {
                        if req.header("expect").is_some_and(|v| v.eq_ignore_ascii_case("100-continue")) {
                            c.out.extend_from_slice(b"HTTP/1.1 100 Continue\r\n\r\n");
                        }
                        c.st = St::Body { req, framing, into: Dest::Collect(Vec::new(), max) };
                    }
                    Begin::Stream(sink) => {
                        if req.header("expect").is_some_and(|v| v.eq_ignore_ascii_case("100-continue")) {
                            c.out.extend_from_slice(b"HTTP/1.1 100 Continue\r\n\r\n");
                        }
                        c.st = St::Body { req, framing, into: Dest::Stream(sink) };
                    }
                }
                flush_continue(c);
            }
            St::Body { req, mut framing, mut into } => {
                // Take what is here of the body.
                let mut data = Vec::new();
                let done;
                let mut bad = false;
                match &mut framing {
                    Framing::Len(n) => {
                        let k = (*n as usize).min(c.inb.len());
                        data.extend(c.inb.drain(..k));
                        *n -= k as u64;
                        done = *n == 0;
                    }
                    Framing::Chunked(d) => {
                        let raw: Vec<u8> = std::mem::take(&mut c.inb);
                        // The decoder stops at the end of the body: what
                        // follows is the next request. Feed byte runs up
                        // to the end only.
                        let mut used = raw.len();
                        if d.feed(&raw, &mut data).is_err() {
                            bad = true;
                        }
                        if d.done {
                            // Bytes past the end are not this body's; the
                            // decoder took them all, so pipelining after a
                            // chunked body is not supported: close after.
                            used = raw.len();
                            c.close = true;
                        }
                        c.inb = raw[used..].to_vec();
                        done = d.done;
                    }
                }
                if bad {
                    if let Dest::Stream(s) = into {
                        s.abort(s3);
                    }
                    c.close = true;
                    c.respond(crate::s3::err(400, "IncompleteBody", "bad chunked encoding"), s3);
                    return;
                }
                match &mut into {
                    Dest::Collect(buf, max) => {
                        let max = *max;
                        buf.extend_from_slice(&data);
                        if buf.len() > max {
                            c.refuse_body(&framing);
                            c.respond(crate::s3::err(400, "MaxMessageLengthExceeded", "request body too large"), s3);
                            return;
                        }
                    }
                    Dest::Stream(sink) => {
                        if !data.is_empty() {
                            if let Err(r) = sink.feed(s3, &data) {
                                if let Dest::Stream(s) = into {
                                    s.abort(s3);
                                }
                                c.refuse_body(&framing);
                                c.respond(r, s3);
                                return;
                            }
                        }
                    }
                }
                if !done {
                    c.st = St::Body { req, framing, into };
                    return;
                }
                let d = match into {
                    Dest::Collect(buf, _) => s3.small(&req, buf),
                    Dest::Stream(sink) => sink.finish(s3),
                };
                c.st = St::Waiting;
                pending.push((i, d));
                return;
            }
            St::Drain => {
                let k = (c.drain.min(c.inb.len() as u64)) as usize;
                c.inb.drain(..k);
                c.drain -= k as u64;
                if c.drain == 0 {
                    c.dead = true;
                }
                c.st = St::Drain;
                return;
            }
            other => {
                c.st = other;
                return;
            }
        }
    }
}

/// Send a `100 Continue` at once.
fn flush_continue(c: &mut Conn) {
    if c.sent < c.out.len() {
        if let Ok(k) = c.s.write(&c.out[c.sent..]) {
            c.sent += k;
        }
        if c.sent >= c.out.len() {
            c.out.clear();
            c.sent = 0;
        }
    }
}
