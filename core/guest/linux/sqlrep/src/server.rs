//! The owner's event loop: the replication sockets and the app's HTTP, on
//! one thread, with `poll`. The demo app is a key-value store plus raw SQL:
//!
//! * `PUT /kv/KEY` (body: the value), `POST /exec` (body: SQL): writes.
//!   Sent to a replica, a write is passed on to the primary over HTTP
//!   (`X-Forwarded-By`) and its answer passed back, so an app on any node
//!   writes without knowing which node leads; a forwarded write that
//!   reaches a node that is not the primary either gets 421 with
//!   `X-Leader` (never forwarded twice), as does any write with `forward=off`.
//!   Answered once committed and fsynced on the primary (write-all, durable:
//!   once every node, or the archive, holds it).
//! * `GET /kv/KEY`, `POST /query` (body: SQL): reads, on any node.
//!   Every answer carries `X-Lsn`, the position it reflects (a bookmark);
//!   `?after=N` waits (up to 5 s) until this node holds position N, so a
//!   client reads its own writes on a replica.
//! * `POST /promote`: make this replica the primary (failover by hand).
//! * `POST /remove?node=ID` (write-all, on the primary): writes stop
//!   waiting for that node (it is down); it rejoins by itself once back.
//! * `GET /status`: role, term, position, chain hash, each replica's lag (JSON).
//! * `GET /dbhash`: position and SHA-256 of every page of the database.

use crate::node::{Node, Role, Sock};
use crate::sql::{Rows, Value};
use sha2::Digest;
use std::net::TcpListener;
use std::os::fd::AsRawFd;
use std::time::{Duration, Instant};

fn is_write(q: &Req) -> bool {
    matches!(q.method.as_str(), "PUT" | "POST") && (q.path.starts_with("/kv/") || q.path == "/exec")
}

const HOLD: Duration = Duration::from_secs(5);

const SCHEMA: &str = "CREATE TABLE IF NOT EXISTS kv(k TEXT PRIMARY KEY, v TEXT NOT NULL)";

struct Req {
    method: String,
    path: String,
    /// The path and query as sent (for passing a write on).
    target: String,
    query: Vec<(String, String)>,
    body: Vec<u8>,
    close: bool,
    /// Passed on by another node (`X-Forwarded-By`): never passed on again.
    forwarded: bool,
}

/// A write passed on to the primary, for a client of this node.
struct Fwd {
    s: Sock,
    connected: bool,
    deadline: Instant,
}

/// How long a write passed on to the primary may take.
const FWD_WAIT: Duration = Duration::from_secs(10);

impl Req {
    fn param(&self, k: &str) -> Option<&str> {
        self.query.iter().find(|(a, _)| a == k).map(|(_, v)| v.as_str())
    }
}

struct Resp {
    status: u16,
    body: String,
    lsn: Option<u64>,
    leader: Option<u8>,
    /// Durable mode: shows the database at `lsn` (a write's result, a
    /// read), so it goes out only once the archive holds that position.
    gated: bool,
}

fn resp(status: u16, body: impl Into<String>) -> Resp {
    Resp { status, body: body.into(), lsn: None, leader: None, gated: false }
}

/// An answer held back until the archive holds the position it shows.
struct Held {
    r: Resp,
    lsn: u64,
    /// The node's term and epoch when it was made: after a change of
    /// either, the position may no longer mean the same commit.
    term: u64,
    epoch: u64,
    /// Made by the primary: void if it stops being the primary (the store
    /// refused it) before the archive held the position.
    primary: bool,
    deadline: Instant,
}

struct Http {
    s: Sock,
    /// A read waiting for its bookmark, and until when.
    wait: Option<(Req, Instant)>,
    /// Durable mode: the answer to the last request, waiting.
    held: Option<Held>,
    /// A write passed on to the primary, its answer awaited.
    fwd: Option<Fwd>,
    close_after: bool,
}

pub struct Server {
    pub node: Node,
    /// Each other node's HTTP address, for writes passed on to the primary;
    /// empty with `forward=off`.
    pub peer_http: Vec<(u8, std::net::SocketAddr)>,
    http: TcpListener,
    conns: Vec<Option<Http>>,
    /// The term the demo app's table was last made in.
    schema_term: Option<u64>,
}

fn status_text(s: u16) -> &'static str {
    match s {
        200 => "OK",
        400 => "Bad Request",
        404 => "Not Found",
        421 => "Misdirected Request",
        503 => "Service Unavailable",
        _ => "Status",
    }
}

fn unpercent(s: &str) -> String {
    let b = s.as_bytes();
    let mut o = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let Ok(x) = u8::from_str_radix(&s[i + 1..i + 3], 16) {
                o.push(x);
                i += 3;
                continue;
            }
        }
        o.push(if b[i] == b'+' { b' ' } else { b[i] });
        i += 1;
    }
    String::from_utf8_lossy(&o).into_owned()
}

/// One request off the front of the buffer, if it has all arrived.
fn parse(s: &mut Sock) -> Result<Option<Req>, String> {
    let buf = &s.rbuf[s.rat..];
    let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") else {
        if buf.len() > 64 << 10 {
            return Err("header too long".into());
        }
        return Ok(None);
    };
    let head = std::str::from_utf8(&buf[..end]).map_err(|_| "header not UTF-8")?;
    let mut lines = head.split("\r\n");
    let first = lines.next().unwrap_or("");
    let mut it = first.split(' ');
    let method = it.next().unwrap_or("").to_string();
    let target = it.next().unwrap_or("/").to_string();
    let version = it.next().unwrap_or("HTTP/1.1");
    let mut len = 0usize;
    let mut close = version == "HTTP/1.0";
    let mut forwarded = false;
    for l in lines {
        if let Some((k, v)) = l.split_once(':') {
            let k = k.trim().to_ascii_lowercase();
            let v = v.trim();
            if k == "content-length" {
                len = v.parse().map_err(|_| "bad Content-Length")?;
            } else if k == "connection" {
                close = v.eq_ignore_ascii_case("close");
            } else if k == "x-forwarded-by" {
                forwarded = true;
            }
        }
    }
    if len > 64 << 20 {
        return Err("body too long".into());
    }
    if buf.len() < end + 4 + len {
        return Ok(None);
    }
    let body = buf[end + 4..end + 4 + len].to_vec();
    s.rat += end + 4 + len;
    if s.rat == s.rbuf.len() {
        s.rbuf.clear();
        s.rat = 0;
    }
    let (path, q) = target.split_once('?').unwrap_or((&target, ""));
    let query = q
        .split('&')
        .filter(|x| !x.is_empty())
        .map(|kv| {
            let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
            (unpercent(k), unpercent(v))
        })
        .collect();
    Ok(Some(Req { method, path: unpercent(path), target: target.clone(), query, body, close, forwarded }))
}

fn rows_text(rows: &Rows) -> String {
    let mut s = String::new();
    for r in rows {
        let cols: Vec<String> = r.iter().map(|v| v.to_text()).collect();
        s.push_str(&cols.join("\t"));
        s.push('\n');
    }
    s
}

impl Server {
    pub fn new(node: Node, http_port: u16) -> Result<Server, String> {
        let http = TcpListener::bind(("0.0.0.0", http_port)).map_err(|e| format!("listen on {http_port}: {e}"))?;
        http.set_nonblocking(true).map_err(|e| e.to_string())?;
        Ok(Server { node, http, conns: Vec::new(), schema_term: None, peer_http: Vec::new() })
    }

    /// The answer, or the request back if it must wait for its bookmark.
    fn handle(&mut self, q: Req) -> Result<Resp, Req> {
        let n = &mut self.node;
        let path = q.path.clone();
        match (q.method.as_str(), path.as_str()) {
            ("GET", "/status") => Ok(resp(200, n.status())),
            // SHA-256 of the whole database as it stands (every page): equal
            // on two nodes at the same position when the copies are identical.
            ("GET", "/dbhash") => match n.db.snapshot() {
                Ok(d) => {
                    let mut r = resp(200, format!("{} {}\n", n.last_lsn, crate::node::hex(&sha2::Sha256::digest(&d))));
                    r.lsn = Some(n.last_lsn);
                    Ok(r)
                }
                Err(e) => Ok(resp(400, format!("{e}\n"))),
            },
            ("GET", "/") => Ok(resp(200, format!("sqlrep node {}: {:?}\n", n.cfg.id, n.role))),
            ("POST", "/remove") => match q.param("node").and_then(|v| v.parse::<u8>().ok()) {
                None => Ok(resp(400, "remove?node=ID\n")),
                Some(id) => match n.remove(id) {
                    Ok(m) => Ok(resp(200, m)),
                    Err(e) if e == "not the primary" => {
                        let mut r = resp(421, "not the primary\n");
                        r.leader = n.primary;
                        Ok(r)
                    }
                    Err(e) => Ok(resp(400, format!("{e}\n"))),
                },
            },
            ("POST", "/promote") => match n.promote() {
                Ok(t) => Ok(resp(200, format!("primary in term {t}\n"))),
                Err(e) => Ok(resp(400, format!("{e}\n"))),
            },
            ("PUT", p) | ("POST", p) if p.starts_with("/kv/") || p == "/exec" => {
                if n.role != Role::Primary {
                    let mut r = resp(421, "not the primary\n");
                    r.leader = n.primary;
                    return Ok(r);
                }
                if let Some(why) = n.write_blocked() {
                    return Ok(resp(503, format!("{why}\n")));
                }
                let res = if let Some(k) = p.strip_prefix("/kv/") {
                    n.write("INSERT OR REPLACE INTO kv(k, v) VALUES(?, ?)", &[Value::Text(k.to_string()), Value::Text(String::from_utf8_lossy(&q.body).into_owned())])
                } else {
                    n.write(&String::from_utf8_lossy(&q.body), &[])
                };
                match res {
                    Ok((lsn, rows)) => {
                        let mut r = resp(200, format!("{lsn}\n{}", rows_text(&rows)));
                        r.lsn = Some(lsn);
                        r.gated = true;
                        Ok(r)
                    }
                    Err(e) => Ok(resp(400, format!("{e}\n"))),
                }
            }
            ("GET", p) | ("POST", p) if p.starts_with("/kv/") || p == "/query" => {
                let after: u64 = q.param("after").and_then(|a| a.parse().ok()).unwrap_or(0);
                if n.last_lsn < after {
                    return Err(q);
                }
                let res = if let Some(k) = p.strip_prefix("/kv/") {
                    n.db.query_with("SELECT v FROM kv WHERE k = ?", &[Value::Text(k.to_string())]).map(|rows| match rows.first() {
                        Some(r) => (200, r[0].to_text()),
                        None => (404, String::new()),
                    })
                } else {
                    n.db.query(&String::from_utf8_lossy(&q.body)).map(|rows| (200, rows_text(&rows)))
                };
                let (status, body) = match res {
                    Ok(x) => x,
                    Err(e) if e.contains("no such table") && p.starts_with("/kv/") => (404, String::new()),
                    Err(e) => (400, format!("{e}\n")),
                };
                let mut r = resp(status, body);
                r.lsn = Some(n.last_lsn);
                r.gated = true;
                Ok(r)
            }
            _ => Ok(resp(404, "not found\n")),
        }
    }

    fn send(c: &mut Http, r: Resp, role: Role) {
        let mut h = format!(
            "HTTP/1.1 {} {}\r\nContent-Length: {}\r\nX-Role: {}\r\n",
            r.status,
            status_text(r.status),
            r.body.len(),
            match role {
                Role::Primary => "primary",
                Role::Replica => "replica",
            }
        );
        if let Some(l) = r.lsn {
            h.push_str(&format!("X-Lsn: {l}\r\n"));
        }
        if let Some(l) = r.leader {
            h.push_str(&format!("X-Leader: {l}\r\n"));
        }
        if c.close_after {
            h.push_str("Connection: close\r\n");
        }
        h.push_str("\r\n");
        c.s.wbuf.extend_from_slice(h.as_bytes());
        c.s.wbuf.extend_from_slice(r.body.as_bytes());
        c.s.flush();
    }

    /// Pass write `q` on to the primary for connection `c`, if this node is
    /// a replica that knows one; false: answer it here.
    fn forward(&self, c: &mut Http, q: &Req) -> bool {
        if self.node.role == Role::Primary || q.forwarded || !is_write(q) {
            return false;
        }
        let Some(addr) = self.node.primary.and_then(|p| self.peer_http.iter().find(|(id, _)| *id == p)).map(|(_, a)| *a) else { return false };
        let Ok(s) = crate::node::connect_nb(&addr) else { return false };
        let mut f = Fwd { s: Sock::new(s, None), connected: false, deadline: Instant::now() + FWD_WAIT };
        let head = format!(
            "{} {} HTTP/1.1\r\nHost: {addr}\r\nContent-Length: {}\r\nX-Forwarded-By: {}\r\nConnection: close\r\n\r\n",
            q.method,
            q.target,
            q.body.len(),
            self.node.cfg.id
        );
        f.s.wbuf.extend_from_slice(head.as_bytes());
        f.s.wbuf.extend_from_slice(&q.body);
        c.fwd = Some(f);
        true
    }

    /// The primary's answer to a write passed on, once whole: its status,
    /// `X-Lsn`, `X-Leader` and body, as this node's answer.
    fn fwd_answer(f: &Fwd) -> Option<Resp> {
        let buf = &f.s.rbuf;
        let end = buf.windows(4).position(|w| w == b"\r\n\r\n")?;
        let head = std::str::from_utf8(&buf[..end]).ok()?;
        let mut lines = head.split("\r\n");
        let status: u16 = lines.next()?.split(' ').nth(1)?.parse().ok()?;
        let (mut len, mut lsn, mut leader) = (0usize, None, None);
        for l in lines {
            if let Some((k, v)) = l.split_once(':') {
                match k.trim().to_ascii_lowercase().as_str() {
                    "content-length" => len = v.trim().parse().ok()?,
                    "x-lsn" => lsn = v.trim().parse().ok(),
                    "x-leader" => leader = v.trim().parse().ok(),
                    _ => {}
                }
            }
        }
        if buf.len() < end + 4 + len {
            return None;
        }
        let mut r = resp(status, String::from_utf8_lossy(&buf[end + 4..end + 4 + len]).into_owned());
        r.lsn = lsn;
        r.leader = leader;
        Some(r)
    }

    /// Answer what can be answered on connection `k`: a write passed on
    /// to the primary, a read waiting for its bookmark, then the requests
    /// in its buffer, one at a time.
    fn progress(&mut self, k: usize) {
        loop {
            let Some(mut c) = self.conns[k].take() else { return };
            if let Some(f) = c.fwd.as_mut() {
                let r = if let Some(r) = Self::fwd_answer(f) {
                    Some(r)
                } else if f.s.dead {
                    Some(resp(503, "the primary could not be reached for this write; its outcome is not known\n"))
                } else if Instant::now() > f.deadline {
                    Some(resp(503, "the primary did not answer this write in time; its outcome is not known\n"))
                } else {
                    None
                };
                match r {
                    Some(r) => {
                        c.fwd = None;
                        Self::send(&mut c, r, self.node.role);
                        self.conns[k] = Some(c);
                        continue;
                    }
                    None => {
                        self.conns[k] = Some(c);
                        return;
                    }
                }
            }
            if let Some(h) = c.held.take() {
                let n = &self.node;
                if n.term != h.term || n.epoch != h.epoch || (h.r.status == 200 && h.primary && n.role != Role::Primary) {
                    let mut r = resp(503, "this node's term or history changed before the archive held this position: the outcome is not known here\n");
                    r.leader = n.primary;
                    Self::send(&mut c, r, n.role);
                } else if n.safe() >= h.lsn {
                    Self::send(&mut c, h.r, n.role);
                } else if Instant::now() > h.deadline {
                    let r = if n.role != Role::Primary {
                        resp(503, format!("this replica cannot show position {} yet (it may show {}): it holds no lease from the primary, or has not heard that every node holds it\n", h.lsn, n.safe()))
                    } else if n.cfg.writeall && n.safe() == 0 && n.commit_pos() >= h.lsn {
                        resp(503, "this primary has no lease: no replica of the set has answered it lately\n".to_string())
                    } else if n.cfg.writeall {
                        resp(503, format!("committed here at {}, but {} only up to {}: the outcome is not known yet\n", h.lsn, if n.cfg.durable { "every node and the archive hold" } else { "every node holds" }, n.commit_pos()))
                    } else {
                        resp(503, format!("committed here at {}, but the archive holds only up to {}: the outcome is not known yet\n", h.lsn, n.commit_pos()))
                    };
                    Self::send(&mut c, r, n.role);
                } else {
                    c.held = Some(h);
                    self.conns[k] = Some(c);
                    return;
                }
                self.conns[k] = Some(c);
                continue;
            }
            let (q, deadline) = match c.wait.take() {
                Some(w) => w,
                None => {
                    if c.close_after {
                        self.conns[k] = Some(c);
                        return;
                    }
                    match parse(&mut c.s) {
                        Ok(Some(q)) => {
                            c.close_after = q.close;
                            (q, Instant::now() + HOLD)
                        }
                        Ok(None) => {
                            self.conns[k] = Some(c);
                            return;
                        }
                        Err(e) => {
                            c.close_after = true;
                            Self::send(&mut c, resp(400, format!("{e}\n")), self.node.role);
                            self.conns[k] = Some(c);
                            return;
                        }
                    }
                }
            };
            if self.forward(&mut c, &q) {
                self.conns[k] = Some(c);
                continue;
            }
            match self.handle(q) {
                Ok(r) if self.node.gated() && r.gated && r.lsn.unwrap_or(0) > self.node.safe() => {
                    let n = &self.node;
                    c.held = Some(Held { lsn: r.lsn.unwrap_or(0), r, term: n.term, epoch: n.epoch, primary: n.role == Role::Primary, deadline: Instant::now() + HOLD });
                }
                Ok(r) => Self::send(&mut c, r, self.node.role),
                Err(_) if Instant::now() > deadline => {
                    let mut r = resp(503, "this node had not reached the bookmark (?after=) in time\n");
                    r.lsn = Some(self.node.last_lsn);
                    Self::send(&mut c, r, self.node.role);
                }
                Err(q) => {
                    c.wait = Some((q, deadline));
                    self.conns[k] = Some(c);
                    return;
                }
            }
            self.conns[k] = Some(c);
        }
    }

    pub fn run(&mut self) -> ! {
        let mut fds: Vec<libc::pollfd> = Vec::new();
        let mut tags: Vec<(u8, usize)> = Vec::new();
        loop {
            self.node.tick();
            // The demo app's table, once per term as primary.
            if self.node.role == Role::Primary && self.schema_term != Some(self.node.term) && self.node.write(SCHEMA, &[]).is_ok() {
                self.schema_term = Some(self.node.term);
            }
            fds.clear();
            tags.clear();
            let pf = |fd: i32, ev: i16| libc::pollfd { fd, events: ev, revents: 0 };
            if let Some(l) = &self.node.listener {
                fds.push(pf(l.as_raw_fd(), libc::POLLIN));
                tags.push((0, 0));
            }
            if let Some(g) = &self.node.grpc {
                fds.push(pf(g.inbox.fd(), libc::POLLIN));
                tags.push((5, 0));
            }
            fds.push(pf(self.http.as_raw_fd(), libc::POLLIN));
            tags.push((1, 0));
            if self.node.role == Role::Primary {
                let n = &mut self.node;
                if let Some(a) = n.archive.as_mut() {
                    let db = &mut n.db;
                    a.tick((n.last_lsn, n.last_term, n.chain), &mut || db.snapshot());
                    if let Some((fd, ev)) = a.poll_fd() {
                        fds.push(pf(fd, ev));
                        tags.push((4, 0));
                    }
                }
                n.check_fenced();
            }
            for (i, s) in self.node.socks.iter().enumerate() {
                if let Some(s) = s {
                    let connecting = s.peer.map(|p| !self.node.peers[p].connected).unwrap_or(false);
                    let mut ev = libc::POLLIN;
                    if connecting || s.pending() > 0 {
                        ev |= libc::POLLOUT;
                    }
                    fds.push(pf(s.s.as_raw_fd(), ev));
                    tags.push((2, i));
                }
            }
            let mut soonest = self.node.next_wake();
            if self.node.archive.is_some() && self.node.role == Role::Primary {
                // Groups of batches are sealed and retries made on time.
                soonest = soonest.min(Instant::now() + Duration::from_millis(50));
            }
            for (i, c) in self.conns.iter().enumerate() {
                if let Some(c) = c {
                    let mut ev = libc::POLLIN;
                    if c.s.pending() > 0 {
                        ev |= libc::POLLOUT;
                    }
                    fds.push(pf(c.s.s.as_raw_fd(), ev));
                    tags.push((3, i));
                    if let Some(f) = &c.fwd {
                        let mut ev = libc::POLLIN;
                        if !f.connected || f.s.pending() > 0 {
                            ev |= libc::POLLOUT;
                        }
                        fds.push(pf(f.s.s.as_raw_fd(), ev));
                        tags.push((6, i));
                        soonest = soonest.min(f.deadline);
                    }
                    if c.wait.is_some() || c.held.is_some() {
                        // Reads waiting for a bookmark are looked at again soon.
                        soonest = soonest.min(Instant::now() + Duration::from_millis(5));
                    }
                }
            }
            let ms = soonest.saturating_duration_since(Instant::now()).as_millis().min(200) as i32;
            let r = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, ms) };
            if r < 0 {
                let e = std::io::Error::last_os_error();
                if e.kind() != std::io::ErrorKind::Interrupted {
                    eprintln!("sqlrep: poll: {e}");
                }
                continue;
            }
            for (f, &(kind, i)) in fds.iter().zip(tags.iter()) {
                let ev = f.revents;
                if ev == 0 {
                    continue;
                }
                match kind {
                    0 => {
                        while let Some(Ok((s, _))) = self.node.listener.as_ref().map(|l| l.accept()) {
                            self.node.add_sock(Sock::new(s, None));
                        }
                    }
                    1 => {
                        while let Ok((s, _)) = self.http.accept() {
                            let c = Http { s: Sock::new(s, None), wait: None, held: None, fwd: None, close_after: false };
                            match self.conns.iter().position(|x| x.is_none()) {
                                Some(k) => self.conns[k] = Some(c),
                                None => self.conns.push(Some(c)),
                            }
                        }
                    }
                    2 => {
                        if ev & libc::POLLOUT != 0 {
                            self.node.on_connected(i);
                            if let Some(s) = self.node.socks[i].as_mut() {
                                s.flush();
                            }
                        }
                        if ev & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0 {
                            let connecting = self.node.socks[i].as_ref().and_then(|s| s.peer).map(|p| !self.node.peers[p].connected).unwrap_or(false);
                            if connecting {
                                self.node.on_connected(i);
                            }
                            self.node.on_readable(i);
                        }
                    }
                    4 => {
                        if let Some(a) = self.node.archive.as_mut() {
                            a.on_event(ev);
                        }
                    }
                    5 => self.node.on_grpc(),
                    6 => {
                        if let Some(f) = self.conns[i].as_mut().and_then(|c| c.fwd.as_mut()) {
                            if !f.connected && ev & (libc::POLLOUT | libc::POLLERR | libc::POLLHUP) != 0 {
                                if crate::node::so_error(&f.s.s) != 0 {
                                    f.s.dead = true;
                                } else {
                                    f.connected = true;
                                }
                            }
                            if f.connected {
                                f.s.flush();
                                if ev & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0 {
                                    // The answer, then the end (Connection: close):
                                    // what was read before the end is kept.
                                    f.s.fill();
                                }
                            }
                        }
                    }
                    _ => {
                        if let Some(c) = self.conns[i].as_mut() {
                            if ev & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0 {
                                c.s.fill();
                            }
                            if ev & libc::POLLOUT != 0 {
                                c.s.flush();
                            }
                        }
                    }
                }
            }
            for i in 0..self.node.socks.len() {
                if self.node.socks[i].as_ref().map(|s| s.dead).unwrap_or(false) {
                    self.node.drop_sock(i);
                }
            }
            for k in 0..self.conns.len() {
                self.progress(k);
                if let Some(c) = &self.conns[k] {
                    let done = c.s.dead || (c.close_after && c.wait.is_none() && c.held.is_none() && c.fwd.is_none() && c.s.pending() == 0);
                    if done {
                        self.conns[k] = None;
                    }
                }
            }
        }
    }
}
