//! `egress [dns=IP:PORT] [allow=IP:PORT,...] [deny=CIDR,...] [ca=PATH]
//! [max_mib=N] [req_mib=N]` (Cargo.toml): the machine's egress task
//! (`role=egress`, `CAPABI.md`, "Outgoing requests"), a capability task.
//!
//! Each run that its tenant lets make outgoing requests (`fetch=` on its
//! line) opens a link here with `fetch_open`; the core has written its
//! tag (the tenant's number and name) before the run holds the link. The
//! run writes one request (`fetchproto`): this task resolves its host
//! (DNS over TCP to `dns=`), checks the address (the verified
//! `fetch::public_dest`, which the core checks again on every connection
//! this task opens; `allow=` names others the operator lets it reach, which
//! its `out=` must name too), connects on its own TCP, speaks TLS for
//! `https://` (rustls on ring, the Mozilla roots of webpki-roots and the
//! DER certificate `ca=` names beneath its `dir=`), and sends the origin's
//! answer back: its status and fields, then its body in chunks, or an
//! error code (`LAB-ERR`).
//!
//! The origin is the internet: everything it sends is parsed by
//! `fetchproto` (fuzzed), and every wait has a deadline.

#![no_std]
#![no_main]

extern crate alloc;

#[path = "../../../../src/fetch.rs"]
#[allow(dead_code, unused_imports, unused_variables, clippy::all)]
mod fetch;

mod tls;

extern crate caprt;

caprt::entry!("egress", main);

use alloc::format;
use alloc::rc::Rc;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::future::poll_fn;

use caprt::exec::{self, Exec};
use caprt::link::Link;
use caprt::net::{self, Tcp};
use caprt::rt::{self, now_us, Global};
use fetchproto::{code, Framing, Host, ReqParse, RespParse};

/// The listener (`listen=`), the first descriptor after stdio, and the
/// directory `ca=` is read beneath (`dir=`), the next.
const LISTENER: u32 = 3;
const DIR: u32 = 4;

/// Deadlines: the whole request; DNS; the connection (and TLS handshake);
/// the first byte of the answer and any later gap.
const TOTAL_S: u64 = 120;
const DNS_S: u64 = 5;
const CONNECT_S: u64 = 10;
const IDLE_S: u64 = 30;
/// Requests under way at once, and for one tenant.
const MAX_ACTIVE: usize = 256;
const MAX_TENANT: usize = 64;

struct Cfg {
    dns: Option<([u8; 4], u16)>,
    allow: Vec<([u8; 4], u16)>,
    deny: Vec<(u32, u8)>,
    /// Our address and prefix (`net_info`).
    own: (u32, u8),
    max_body: u64,
    max_req: usize,
    tls: Arc<rustls::ClientConfig>,
}

/// Links taken from the listener, for the main loop to start a task on.
static NEW: Global<Vec<Link>> = Global::new(Vec::new());
/// Requests under way: (tenant, count).
static ACTIVE: Global<Vec<(u8, usize)>> = Global::new(Vec::new());
/// Names looked up: (name, addresses, until µs).
static DNS_CACHE: Global<Vec<(String, Vec<[u8; 4]>, u64)>> = Global::new(Vec::new());

fn ip_port(s: &str) -> Option<([u8; 4], u16)> {
    let (ip, port) = s.split_once(':')?;
    let mut o = [0u8; 4];
    let mut it = ip.split('.');
    for b in o.iter_mut() {
        *b = it.next()?.parse().ok()?;
    }
    if it.next().is_some() {
        return None;
    }
    Some((o, port.parse().ok()?))
}

fn cidr(s: &str) -> Option<(u32, u8)> {
    let (ip, p) = s.split_once('/')?;
    let (a, _) = ip_port(&format!("{ip}:0"))?;
    Some((u32::from_be_bytes(a), p.parse::<u8>().ok().filter(|&p| p <= 32)?))
}

/// The certificate `ca=` names, DER, beneath the task's directory.
fn read_ca(path: &str) -> Result<Vec<u8>, String> {
    let fd = capabi::path_open_ro(DIR, path.trim_start_matches('/').as_bytes()).map_err(|e| format!("{path}: {}", rt::errno_name(e)))?;
    let mut out = Vec::new();
    let mut b = alloc::vec![0u8; 16 << 10];
    loop {
        match capabi::fd_read(fd, &mut b) {
            Ok(0) => break,
            Ok(n) => out.extend_from_slice(&b[..n]),
            Err(e) => {
                let _ = capabi::fd_close(fd);
                return Err(format!("{path}: {}", rt::errno_name(e)));
            }
        }
        if out.len() > 64 << 10 {
            let _ = capabi::fd_close(fd);
            return Err(format!("{path}: over 64 KiB"));
        }
    }
    let _ = capabi::fd_close(fd);
    Ok(out)
}

#[derive(Debug)]
struct Now;

impl rustls::time_provider::TimeProvider for Now {
    fn current_time(&self) -> Option<rustls::pki_types::UnixTime> {
        let us = rt::wall_us();
        (us > 0).then(|| rustls::pki_types::UnixTime::since_unix_epoch(core::time::Duration::from_micros(us)))
    }
}

fn entropy(b: &mut [u8]) -> Result<(), getrandom::Error> {
    capabi::random_get(b).map_err(|_| getrandom::Error::UNSUPPORTED)
}

getrandom::register_custom_getrandom!(entropy);

fn main() {
    let args = rt::args();
    let mut dns = None;
    let mut allow = Vec::new();
    let mut deny = Vec::new();
    let mut ca = None;
    let mut max_mib = 32u64;
    let mut req_mib = 8usize;
    for a in args.iter().skip(1) {
        let bad = || -> ! {
            rt::print(format!("egress: {a}: not a word it takes (dns=IP:PORT allow=IP:PORT,... deny=CIDR,... ca=PATH max_mib=N req_mib=N)\n").as_bytes());
            capabi::proc_exit(2)
        };
        if let Some(v) = a.strip_prefix("dns=") {
            dns = Some(ip_port(v).unwrap_or_else(|| bad()));
        } else if let Some(v) = a.strip_prefix("allow=") {
            for x in v.split(',') {
                allow.push(ip_port(x).unwrap_or_else(|| bad()));
            }
        } else if let Some(v) = a.strip_prefix("deny=") {
            for x in v.split(',') {
                deny.push(cidr(x).unwrap_or_else(|| bad()));
            }
        } else if let Some(v) = a.strip_prefix("ca=") {
            ca = Some(String::from(v));
        } else if let Some(v) = a.strip_prefix("max_mib=") {
            max_mib = v.parse().unwrap_or_else(|_| bad());
        } else if let Some(v) = a.strip_prefix("req_mib=") {
            req_mib = v.parse().unwrap_or_else(|_| bad());
        } else if a == "role=egress" {
            // The core's (links_setup), and so on its argv too.
        } else if a.contains('=') {
            bad();
        }
    }
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let mut extra = 0;
    if let Some(p) = &ca {
        match read_ca(p).and_then(|der| roots.add(rustls::pki_types::CertificateDer::from(der)).map_err(|e| format!("{p}: {e:?}"))) {
            Ok(()) => extra = 1,
            Err(e) => {
                rt::print(format!("egress: ca={e}\n").as_bytes());
                capabi::proc_exit(2);
            }
        }
    }
    // ring's suites and key exchanges (X25519, P-256, P-384); its
    // deprecation note is that it has no post-quantum key exchange.
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let tls = match rustls::ClientConfig::builder_with_details(provider, Arc::new(Now)).with_safe_default_protocol_versions() {
        Ok(b) => b.with_root_certificates(roots).with_no_client_auth(),
        Err(e) => {
            rt::print(format!("egress: TLS: {e:?}\n").as_bytes());
            capabi::proc_exit(2);
        }
    };
    let netfd = match capabi::net_open() {
        Ok(fd) => fd,
        Err(e) => {
            rt::print(format!("egress: no network descriptor (tcp=own): {}\n", rt::errno_name(e)).as_bytes());
            capabi::proc_exit(2);
        }
    };
    if let Err(e) = net::Stack::start(netfd, 0) {
        rt::print(format!("egress: network: {}\n", rt::errno_name(e)).as_bytes());
        capabi::proc_exit(2);
    }
    let (ip, prefix, _, _) = capabi::net_info(netfd).unwrap_or(([0; 4], 32, [0; 4], [0; 6]));
    let cfg = Rc::new(Cfg { dns, allow, deny, own: (u32::from_be_bytes(ip), prefix), max_body: max_mib << 20, max_req: req_mib << 20, tls: Arc::new(tls) });
    rt::print(
        format!(
            "egress: taking outgoing requests on its listener; DNS {}; public addresses and {} allowed; {} denied ranges; {} Mozilla roots and {extra} of its own; at most {max_mib} MiB an answer\n",
            cfg.dns.map_or(String::from("none (addresses only)"), |(a, p)| format!("at {}.{}.{}.{}:{p}", a[0], a[1], a[2], a[3])),
            cfg.allow.len(),
            cfg.deny.len(),
            webpki_roots::TLS_SERVER_ROOTS.len(),
        )
        .as_bytes(),
    );
    let mut ex = Exec::new();
    ex.spawn(async {
        loop {
            match Link::accept(LISTENER).await {
                Ok(l) => NEW.with(|q| q.push(l)),
                Err(e) => {
                    rt::print(format!("egress: accept: {}\n", rt::errno_name(e)).as_bytes());
                    exec::sleep_until(now_us() + 100_000).await;
                }
            }
        }
    });
    let mut take = true;
    loop {
        net::with(|st| st.drive(take));
        let ran = ex.run();
        let new: Vec<Link> = NEW.with(core::mem::take);
        let started = !new.is_empty();
        for l in new {
            ex.spawn(serve(cfg.clone(), l));
        }
        if ran || started {
            take = false;
            continue;
        }
        let until = net::with(|st| st.next_us());
        take = exec::wait(netfd, until);
        take |= until <= now_us();
    }
}

/// A request under way for tenant `t`: counted while it lives.
struct Slot(u8);

impl Slot {
    fn take(t: u8) -> Option<Slot> {
        ACTIVE.with(|a| {
            let all: usize = a.iter().map(|&(_, n)| n).sum();
            let mine = a.iter().find(|&&(x, _)| x == t).map_or(0, |&(_, n)| n);
            if all >= MAX_ACTIVE || mine >= MAX_TENANT {
                return None;
            }
            match a.iter_mut().find(|(x, _)| *x == t) {
                Some((_, n)) => *n += 1,
                None => a.push((t, 1)),
            }
            Some(Slot(t))
        })
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        ACTIVE.with(|a| {
            if let Some((_, n)) = a.iter_mut().find(|(x, _)| *x == self.0) {
                *n -= 1;
            }
            a.retain(|&(_, n)| n > 0);
        });
    }
}

/// Read some of the link into `inb`; false at its end or past `until`.
async fn more(link: &Link, inb: &mut Vec<u8>, until: u64) -> bool {
    let mut b = [0u8; 4096];
    match exec::deadline(until, link.read(&mut b)).await {
        Some(Ok(n)) if n > 0 => {
            inb.extend_from_slice(&b[..n]);
            true
        }
        _ => false,
    }
}

async fn serve(cfg: Rc<Cfg>, link: Link) {
    let t0 = now_us();
    let until = t0 + TOTAL_S * 1_000_000;
    let mut inb: Vec<u8> = Vec::new();
    // The core's tag: who asks.
    let (tenant, name, at) = loop {
        match fetchproto::tag(&inb) {
            Some(Ok(x)) => break x,
            Some(Err(())) => {
                rt::print(b"egress: a link without the core's tag: dropped\n");
                return;
            }
            None => {
                if !more(&link, &mut inb, until).await {
                    return;
                }
            }
        }
    };
    let req = loop {
        match fetchproto::parse_request(&inb[at..], cfg.max_req) {
            ReqParse::Done(r) => break r,
            ReqParse::Bad(c) => {
                rt::print(format!("egress: tenant {tenant} {name}: refused its request: {c}\n").as_bytes());
                let _ = link.write_all(&fetchproto::err_line(c)).await;
                return;
            }
            ReqParse::More => {
                if !more(&link, &mut inb, until).await {
                    return;
                }
            }
        }
    };
    drop(inb);
    let what = format!("{} {}://{}", req.method, if req.url.https { "https" } else { "http" }, req.url.authority());
    let Some(_slot) = Slot::take(tenant) else {
        rt::print(format!("egress: tenant {tenant} {name}: {what}: {}\n", code::CONNECTION_LIMIT_REACHED).as_bytes());
        let _ = link.write_all(&fetchproto::err_line(code::CONNECTION_LIMIT_REACHED)).await;
        return;
    };
    let mut sent_head = false;
    let r = fetch(&cfg, &req, &link, until, &mut sent_head).await;
    let ms = (now_us() - t0) / 1000;
    match r {
        Ok((status, n)) => {
            rt::print(format!("egress: tenant {tenant} {name}: {what} -> {status}, {n} bytes in {ms} ms\n").as_bytes());
        }
        Err(c) => {
            rt::print(format!("egress: tenant {tenant} {name}: {what} -> {c} after {ms} ms\n").as_bytes());
            if !sent_head {
                let _ = link.write_all(&fetchproto::err_line(c)).await;
            }
            // Else the body ends without its last chunk: the run sees it
            // was cut short.
        }
    }
    link.shutdown();
}

/// May this task connect to `a`:`port`? A public address (verified,
/// `fetch::public_dest`, the core's own check), or one the operator allows.
fn may_reach(cfg: &Cfg, a: [u8; 4], port: u16) -> bool {
    cfg.allow.contains(&(a, port)) || fetch::public_dest(u32::from_be_bytes(a), port, cfg.own.0, cfg.own.1, &cfg.deny)
}

async fn connect(a: [u8; 4], port: u16, until: u64) -> Result<Tcp, &'static str> {
    let tcp = net::with(|st| st.connect(a, port)).map_err(|_| code::CONNECTION_LIMIT_REACHED)?;
    match exec::deadline(until, poll_fn(|cx| tcp.poll_connected(cx))).await {
        Some(Ok(())) => Ok(tcp),
        Some(Err(_)) => Err(code::CONNECTION_REFUSED),
        None => Err(code::CONNECTION_TIMEOUT),
    }
}

/// Name `n`'s addresses, from the cache or the resolver.
async fn lookup(cfg: &Cfg, n: &str, until: u64) -> Result<Vec<[u8; 4]>, &'static str> {
    let now = now_us();
    if let Some(v) = DNS_CACHE.with(|c| c.iter().find(|(k, _, t)| k == n && *t > now).map(|(_, v, _)| v.clone())) {
        return Ok(v);
    }
    let Some((ip, port)) = cfg.dns else { return Err(code::DESTINATION_NOT_FOUND) };
    let until = until.min(now + DNS_S * 1_000_000);
    let tcp = match connect(ip, port, until).await {
        Ok(t) => t,
        Err(code::CONNECTION_TIMEOUT) => return Err(code::DNS_TIMEOUT),
        Err(_) => return Err(code::DNS_ERROR),
    };
    let mut id = [0u8; 2];
    let _ = capabi::random_get(&mut id);
    let id = u16::from_le_bytes(id);
    let q = fetchproto::dns_query(id, n);
    let ask = async {
        tcp.write_all(&q).await.map_err(|_| code::DNS_ERROR)?;
        let mut len = [0u8; 2];
        tcp.read_exact(&mut len).await.map_err(|_| code::DNS_ERROR)?;
        let mut m = alloc::vec![0u8; u16::from_be_bytes(len) as usize];
        tcp.read_exact(&mut m).await.map_err(|_| code::DNS_ERROR)?;
        Ok::<Vec<u8>, &'static str>(m)
    };
    let m = exec::deadline(until, ask).await.ok_or(code::DNS_TIMEOUT)??;
    let (v, ttl) = fetchproto::dns_answer(id, &m).map_err(|e| match e {
        fetchproto::DnsErr::NotFound => code::DESTINATION_NOT_FOUND,
        fetchproto::DnsErr::Error => code::DNS_ERROR,
    })?;
    let keep = (ttl as u64).clamp(5, 300) * 1_000_000;
    DNS_CACHE.with(|c| {
        c.retain(|(k, _, t)| k != n && *t > now);
        if c.len() >= 256 {
            c.remove(0);
        }
        c.push((String::from(n), v.clone(), now + keep));
    });
    Ok(v)
}

/// The connection to the origin: plain, or TLS over it.
enum Up {
    Plain(Tcp),
    Tls(Tcp, tls::Tls),
}

impl Up {
    async fn flush(tcp: &Tcp, t: &mut tls::Tls) -> Result<(), &'static str> {
        if !t.out.is_empty() {
            tcp.write_all(&t.out).await.map_err(|_| code::CONNECTION_TERMINATED)?;
            t.out.clear();
        }
        Ok(())
    }

    /// TLS bytes from the origin; false at its end.
    async fn fill(tcp: &Tcp, t: &mut tls::Tls) -> Result<bool, &'static str> {
        let room = t.room();
        if room.is_empty() {
            return Err(code::TLS_PROTOCOL_ERROR);
        }
        let k = tcp.read(room).await.map_err(|_| code::CONNECTION_TERMINATED)?;
        t.filled(k);
        Ok(k > 0)
    }

    async fn handshake(&mut self) -> Result<(), &'static str> {
        let Up::Tls(tcp, t) = self else { return Ok(()) };
        loop {
            let need = t.pump()?;
            Self::flush(tcp, t).await?;
            if t.ready {
                return Ok(());
            }
            match need {
                tls::Need::Done => return Err(code::TLS_PROTOCOL_ERROR),
                tls::Need::Input => {
                    if !Self::fill(tcp, t).await? {
                        return Err(code::TLS_PROTOCOL_ERROR);
                    }
                }
            }
        }
    }

    async fn write_all(&mut self, b: &[u8]) -> Result<(), &'static str> {
        match self {
            Up::Plain(tcp) => tcp.write_all(b).await.map_err(|_| code::CONNECTION_TERMINATED),
            Up::Tls(tcp, t) => {
                t.send(b);
                t.pump()?;
                Self::flush(tcp, t).await
            }
        }
    }

    /// Some of the answer into `b`: how many (0: the origin is done).
    async fn read(&mut self, b: &mut [u8]) -> Result<usize, &'static str> {
        match self {
            Up::Plain(tcp) => tcp.read(b).await.map_err(|_| code::CONNECTION_TERMINATED),
            Up::Tls(tcp, t) => loop {
                if t.has_plain() {
                    return Ok(t.take_plain(b));
                }
                if t.peer_closed {
                    return Ok(0);
                }
                let need = t.pump()?;
                Self::flush(tcp, t).await?;
                if t.has_plain() {
                    continue;
                }
                if t.peer_closed || matches!(need, tls::Need::Done) {
                    return Ok(0);
                }
                // The origin's end without close_notify: the framing says
                // whether the answer was whole.
                if !Self::fill(tcp, t).await? {
                    return Ok(0);
                }
            },
        }
    }

    /// Read with a gap of at most `IDLE_S`, and not past `until`.
    async fn read_by(&mut self, b: &mut [u8], until: u64) -> Result<usize, &'static str> {
        let by = until.min(now_us() + IDLE_S * 1_000_000);
        match exec::deadline(by, self.read(b)).await {
            Some(r) => r,
            None if by >= until => Err(code::HTTP_RESPONSE_TIMEOUT),
            None => Err(code::CONNECTION_READ_TIMEOUT),
        }
    }
}

/// Bytes down the link to the run.
async fn down(l: &Link, bytes: Vec<u8>) -> Result<(), &'static str> {
    l.write_all(&bytes).await.map_err(|_| code::CONNECTION_TERMINATED)
}

/// Make request `req` and send the answer down `link`: (status, body
/// bytes), or why not (`sent_head`: the head went already).
async fn fetch(cfg: &Cfg, req: &fetchproto::Request, link: &Link, until: u64, sent_head: &mut bool) -> Result<(u16, u64), &'static str> {
    let port = req.url.port;
    let addr = match &req.url.host {
        Host::Ip(a) => {
            if !may_reach(cfg, *a, port) {
                return Err(code::DESTINATION_IP_PROHIBITED);
            }
            *a
        }
        Host::Name(n) => {
            let all = lookup(cfg, n, until).await?;
            *all.iter().find(|a| may_reach(cfg, **a, port)).ok_or(code::DESTINATION_IP_PROHIBITED)?
        }
    };
    let by = until.min(now_us() + CONNECT_S * 1_000_000);
    let tcp = connect(addr, port, by).await?;
    let mut up = if req.url.https {
        let name = match &req.url.host {
            Host::Ip(a) => rustls::pki_types::ServerName::IpAddress(rustls::pki_types::IpAddr::V4(rustls::pki_types::Ipv4Addr::from(*a))),
            Host::Name(n) => rustls::pki_types::ServerName::try_from(n.clone()).map_err(|_| code::HTTP_REQUEST_URI_INVALID)?,
        };
        Up::Tls(tcp, tls::Tls::new(cfg.tls.clone(), name)?)
    } else {
        Up::Plain(tcp)
    };
    match exec::deadline(by, up.handshake()).await {
        Some(r) => r?,
        None => return Err(code::CONNECTION_TIMEOUT),
    }
    exec::deadline(until, up.write_all(&fetchproto::upstream(req))).await.ok_or(code::HTTP_RESPONSE_TIMEOUT)??;
    let head_req = req.method.eq_ignore_ascii_case("HEAD");
    let mut rb: Vec<u8> = Vec::new();
    let mut b = alloc::vec![0u8; 16 * 1024];
    let head = loop {
        match fetchproto::response_head(&rb, head_req) {
            RespParse::Done(h) => break h,
            RespParse::Interim(n) => {
                rb.drain(..n);
            }
            RespParse::Bad(c) => return Err(c),
            RespParse::More => {
                let k = up.read_by(&mut b, until).await?;
                if k == 0 {
                    return Err(if rb.is_empty() { code::CONNECTION_TERMINATED } else { code::HTTP_RESPONSE_INCOMPLETE });
                }
                rb.extend_from_slice(&b[..k]);
            }
        }
    };
    if matches!(head.framing, Framing::Length(len) if len > cfg.max_body) {
        return Err(code::HTTP_RESPONSE_BODY_SIZE);
    }
    down(link, fetchproto::down_head(&head)).await?;
    *sent_head = true;
    let mut rest: Vec<u8> = rb.split_off(head.len.min(rb.len()));
    drop(rb);
    let mut total: u64 = 0;
    match head.framing {
        Framing::None => {}
        Framing::Length(len) => {
            loop {
                let take = ((len - total) as usize).min(rest.len());
                if take > 0 {
                    down(link, fetchproto::chunk(&rest[..take])).await?;
                    total += take as u64;
                }
                rest.clear();
                if total >= len {
                    break;
                }
                let k = up.read_by(&mut b, until).await?;
                if k == 0 {
                    return Err(code::HTTP_RESPONSE_INCOMPLETE);
                }
                rest.extend_from_slice(&b[..k]);
            }
        }
        Framing::Chunked => {
            let mut ch = fetchproto::Chunked::new();
            loop {
                let mut out = Vec::new();
                ch.feed(&rest, &mut out).map_err(|_| code::HTTP_PROTOCOL_ERROR)?;
                rest.clear();
                total += out.len() as u64;
                if total > cfg.max_body {
                    return Err(code::HTTP_RESPONSE_BODY_SIZE);
                }
                if !out.is_empty() {
                    down(link, fetchproto::chunk(&out)).await?;
                }
                if ch.done() {
                    break;
                }
                let k = up.read_by(&mut b, until).await?;
                if k == 0 {
                    return Err(code::HTTP_RESPONSE_INCOMPLETE);
                }
                rest.extend_from_slice(&b[..k]);
            }
        }
        Framing::Close => loop {
            total += rest.len() as u64;
            if total > cfg.max_body {
                return Err(code::HTTP_RESPONSE_BODY_SIZE);
            }
            if !rest.is_empty() {
                down(link, fetchproto::chunk(&rest)).await?;
                rest.clear();
            }
            let k = up.read_by(&mut b, until).await?;
            if k == 0 {
                break;
            }
            rest.extend_from_slice(&b[..k]);
        },
    }
    down(link, fetchproto::LAST_CHUNK.to_vec()).await?;
    Ok((head.status, total))
}
