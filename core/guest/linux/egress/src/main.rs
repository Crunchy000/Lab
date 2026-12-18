//! `egress [dns=IP:PORT] [allow=IP:PORT,...] [deny=CIDR,...] [ca=PATH]
//! [max_mib=N] [req_mib=N] [call_max=N] [db_where=LINK
//! shard_url=http[s]://DOMAIN[:PORT] [shard_addr=IP:PORT]]` (Cargo.toml): the machine's egress
//! task (`role=egress`, `CAPABI.md`, "Outgoing requests" and "Calls
//! between functions"), a capability task.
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
//! A run whose line says `call=` opens a link here with `call_open` to
//! call another function of its tenant; the core's tag names the caller
//! and the function called. This task routes the call: it opens a link to
//! that function's layer on this machine (`link=@RUNTIME` on its command
//! line, as the gateway's), sends the request (`Host:` the function's
//! name), and streams the answer back as for an origin. It retries what
//! cannot have reached the function yet: while the core says the function
//! cannot take it (its layer building, its code being fetched, its backlog
//! full), for up to `CALL_WAIT_S`; and, for a method that is safe to send
//! twice (RFC 9110's idempotent ones), a run that ended before it answered
//! a byte, up to `CALL_TRIES` in all. At most `call_max=` (default
//! `CALL_MAX_TENANT`) calls of one tenant are under way at once, which also
//! bounds a chain of calls (each step holds a run while it waits).
//!
//! A call to a function with a database (the core's tag ends with its
//! shard) runs on the node that holds that shard (`SQLSHARD.md`, "Calls
//! between functions"). The egress task asks its own node's db task
//! (`db_where=`: the link to the db task's second listener) where the
//! shard is: held here or by no one, and the call runs here, as any other;
//! held by another node, and it goes through the balancer to
//! `CALLEE.sN.DOMAIN` (`shard_url=`; at `shard_addr=` instead of the
//! name's DNS address if given, which `allow=` and `out=` must name), where
//! the balancer sends it to the shard's owner. A 502 or 503 there (the
//! shard moving) is tried again, for a method safe to send twice, as a
//! connection that failed before anything was sent is for any method.
//!
//! The origin is the internet: everything it sends is parsed by
//! `fetchproto` (fuzzed), and every wait has a deadline. A function's
//! answer is parsed the same way.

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
/// Calls under way at once for one tenant, unless `call_max=` says.
const CALL_MAX_TENANT: usize = 8;
/// How long a call waits for its function to take it (the core says AGAIN
/// while its layer builds, its code is fetched or its backlog is full).
const CALL_WAIT_S: u64 = 10;
/// The most times a call is sent (an idempotent one whose run ended before
/// answering is sent again).
const CALL_TRIES: u32 = 3;

struct Cfg {
    dns: Option<([u8; 4], u16)>,
    allow: Vec<([u8; 4], u16)>,
    deny: Vec<(u32, u8)>,
    /// Our address and prefix (`net_info`).
    own: (u32, u8),
    max_body: u64,
    max_req: usize,
    /// Calls under way at once for one tenant (`call_max=`).
    call_max: usize,
    /// The link to the db task's second listener (`db_where=`), and where
    /// a call to a function whose shard another node holds goes
    /// (`shard_url=`, `shard_addr=`).
    shards: Option<Shards>,
    tls: Arc<rustls::ClientConfig>,
}

struct Shards {
    link: String,
    https: bool,
    domain: String,
    port: u16,
    explicit_port: bool,
    addr: Option<([u8; 4], u16)>,
}

/// `http[s]://DOMAIN[:PORT]`.
fn shard_url(v: &str) -> Option<(bool, String, u16, bool)> {
    let (https, rest) = match (v.strip_prefix("https://"), v.strip_prefix("http://")) {
        (Some(r), _) => (true, r),
        (None, Some(r)) => (false, r),
        _ => return None,
    };
    let rest = rest.trim_end_matches('/');
    let (d, port, explicit) = match rest.rsplit_once(':') {
        Some((d, p)) => (d, p.parse::<u16>().ok()?, true),
        None => (rest, if https { 443 } else { 80 }, false),
    };
    let ok = !d.is_empty() && d.len() <= 200 && d.split('.').all(|l| !l.is_empty() && l.len() <= 63 && l.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-') && !l.starts_with('-') && !l.ends_with('-'));
    ok.then(|| (https, String::from(d), port, explicit))
}

/// Links taken from the listener, for the main loop to start a task on.
static NEW: Global<Vec<Link>> = Global::new(Vec::new());
/// Requests under way: (tenant, count).
static ACTIVE: Global<Vec<(u8, usize)>> = Global::new(Vec::new());
/// Calls under way (a subset of `ACTIVE`): (tenant, count).
static CALLS: Global<Vec<(u8, usize)>> = Global::new(Vec::new());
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
    let mut call_max = CALL_MAX_TENANT;
    let (mut db_where, mut s_url, mut s_addr) = (None, None, None);
    for a in args.iter().skip(1) {
        let bad = || -> ! {
            rt::print(format!("egress: {a}: not a word it takes (dns=IP:PORT allow=IP:PORT,... deny=CIDR,... ca=PATH max_mib=N req_mib=N call_max=N db_where=LINK shard_url=http[s]://DOMAIN[:PORT] shard_addr=IP:PORT)\n").as_bytes());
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
        } else if let Some(v) = a.strip_prefix("call_max=") {
            call_max = v.parse().ok().filter(|&n| n > 0).unwrap_or_else(|| bad());
        } else if let Some(v) = a.strip_prefix("db_where=") {
            db_where = Some(String::from(v));
        } else if let Some(v) = a.strip_prefix("shard_url=") {
            s_url = Some(shard_url(v).unwrap_or_else(|| bad()));
        } else if let Some(v) = a.strip_prefix("shard_addr=") {
            s_addr = Some(ip_port(v).unwrap_or_else(|| bad()));
        } else if a == "role=egress" || a.starts_with("link=") {
            // The core's (links_setup), and so on its argv too.
        } else if a.contains('=') {
            bad();
        }
    }
    let shards = match (db_where, s_url) {
        (Some(link), Some((https, domain, port, explicit_port))) => Some(Shards { link, https, domain, port, explicit_port, addr: s_addr }),
        (None, None) if s_addr.is_none() => None,
        _ => {
            rt::print(b"egress: db_where= and shard_url= go together (and shard_addr= only with them)\n");
            capabi::proc_exit(2)
        }
    };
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
    let cfg = Rc::new(Cfg { dns, allow, deny, own: (u32::from_be_bytes(ip), prefix), max_body: max_mib << 20, max_req: req_mib << 20, call_max, shards, tls: Arc::new(tls) });
    rt::print(
        format!(
            "egress: taking outgoing requests and calls on its listener; DNS {}; public addresses and {} allowed; {} denied ranges; {} Mozilla roots and {extra} of its own; at most {max_mib} MiB an answer; {call_max} calls of a tenant at once\n",
            cfg.dns.map_or(String::from("none (addresses only)"), |(a, p)| format!("at {}.{}.{}.{}:{p}", a[0], a[1], a[2], a[3])),
            cfg.allow.len(),
            cfg.deny.len(),
            webpki_roots::TLS_SERVER_ROOTS.len(),
        )
        .as_bytes(),
    );
    if let Some(s) = &cfg.shards {
        rt::print(
            format!(
                "egress: a call to a function in a shard another node holds goes to {}://CALLEE.sN.{}{} (asking {} where each shard is)\n",
                if s.https { "https" } else { "http" },
                s.domain,
                s.addr.map_or(String::new(), |(a, p)| format!(" at {}.{}.{}.{}:{p}", a[0], a[1], a[2], a[3])),
                s.link
            )
            .as_bytes(),
        );
    }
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

/// A request (or a call) under way for tenant `t`: counted while it lives,
/// in `ACTIVE`, and in `CALLS` too for a call.
struct Slot(u8, bool);

/// Count one more for tenant `t` in `table`, if fewer than `mine` of its
/// own and `all` in all are counted.
fn count_in(table: &Global<Vec<(u8, usize)>>, t: u8, mine: usize, all: usize) -> bool {
    table.with(|a| {
        let total: usize = a.iter().map(|&(_, n)| n).sum();
        let own = a.iter().find(|&&(x, _)| x == t).map_or(0, |&(_, n)| n);
        if total >= all || own >= mine {
            return false;
        }
        match a.iter_mut().find(|(x, _)| *x == t) {
            Some((_, n)) => *n += 1,
            None => a.push((t, 1)),
        }
        true
    })
}

fn uncount(table: &Global<Vec<(u8, usize)>>, t: u8) {
    table.with(|a| {
        if let Some((_, n)) = a.iter_mut().find(|(x, _)| *x == t) {
            *n -= 1;
        }
        a.retain(|&(_, n)| n > 0);
    });
}

impl Slot {
    fn take(t: u8) -> Option<Slot> {
        count_in(&ACTIVE, t, MAX_TENANT, MAX_ACTIVE).then_some(Slot(t, false))
    }

    /// A call: within the tenant's calls (`call_max`) as well.
    fn take_call(t: u8, call_max: usize) -> Option<Slot> {
        if !count_in(&CALLS, t, call_max, MAX_ACTIVE) {
            return None;
        }
        if !count_in(&ACTIVE, t, MAX_TENANT, MAX_ACTIVE) {
            uncount(&CALLS, t);
            return None;
        }
        Some(Slot(t, true))
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        uncount(&ACTIVE, self.0);
        if self.1 {
            uncount(&CALLS, self.0);
        }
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
    let who = loop {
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
    let (tenant, name, at) = (who.tenant, who.name.as_str(), who.len);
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
    if let Some(callee) = &who.callee {
        serve_call(&cfg, &link, tenant, name, callee, who.shard, &req, t0, until).await;
        return;
    }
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

/// The connection to the origin: plain, or TLS over it; or the link to a
/// function called.
enum Up {
    Plain(Tcp),
    Tls(Tcp, tls::Tls),
    Link(Link),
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
            Up::Link(l) => l.write_all(b).await.map_err(|e| if e == capabi::nr::ECONNREFUSED { code::CONNECTION_REFUSED } else { code::CONNECTION_TERMINATED }),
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
            // A link the core refused (the function's layer failed to
            // build) says so; any other end is the run's.
            Up::Link(l) => l.read(b).await.map_err(|e| if e == capabi::nr::ECONNREFUSED { code::CONNECTION_REFUSED } else { code::CONNECTION_TERMINATED }),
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
    relay(cfg, &mut up, req, link, until, sent_head, false).await
}

/// Read the answer to `req` from `up` and send it down `link`: (status,
/// body bytes), or why not (`sent_head`: the head went already).
/// `moving`: a 502 or 503 is not sent down but answered `SHARD_MOVING`
/// (a call through the balancer, tried again).
async fn relay(cfg: &Cfg, up: &mut Up, req: &fetchproto::Request, link: &Link, until: u64, sent_head: &mut bool, moving: bool) -> Result<(u16, u64), &'static str> {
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
    if moving && (head.status == 502 || head.status == 503) {
        return Err(SHARD_MOVING);
    }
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

/// Not a code a run sees: the balancer answered 502 or 503 for a call to
/// a shard's owner (`relay`'s `moving`), and it is tried again.
const SHARD_MOVING: &str = "lab-shard-moving";

/// Where shard `n` is, as this node's db task says: `here EPOCH`, `other
/// NODE`, `nobody` or `none`; `None` if it could not be asked.
async fn shard_where(s: &Shards, n: u32) -> Option<String> {
    let link = Link::connect(&s.link).ok()?;
    let until = now_us() + 2_000_000;
    exec::deadline(until, link.write_all(format!("SHARD {n}\n").as_bytes())).await?.ok()?;
    let mut inb = Vec::new();
    let mut b = [0u8; 128];
    loop {
        if let Some(i) = inb.iter().position(|&c| c == b'\n') {
            return core::str::from_utf8(&inb[..i]).ok().map(String::from);
        }
        match exec::deadline(until, link.read(&mut b)).await? {
            Ok(k) if k > 0 && inb.len() < 128 => inb.extend_from_slice(&b[..k]),
            _ => return None,
        }
    }
}

/// A call to `callee` in shard `n`, which another node holds, through the
/// balancer to `CALLEE.sN.DOMAIN`: as `call`, tried again (up to
/// `CALL_TRIES` in all) while the balancer answers 502 or 503 (the shard
/// moving) for a method safe to send twice, and while the connection
/// fails before anything was sent, for any method.
#[allow(clippy::too_many_arguments)]
async fn forward(cfg: &Cfg, s: &Shards, req: &fetchproto::Request, callee: &str, n: u32, link: &Link, until: u64, sent_head: &mut bool, tries: &mut u32) -> Result<(u16, u64), &'static str> {
    let mut to = req.clone();
    to.url.host = Host::Name(format!("{callee}.s{n}.{}", s.domain));
    to.url.https = s.https;
    to.url.port = s.port;
    to.url.explicit_port = s.explicit_port;
    let port = s.addr.map_or(s.port, |(_, p)| p);
    let bytes = fetchproto::upstream(&to);
    loop {
        *tries += 1;
        let left = *tries < CALL_TRIES && now_us() < until;
        let addr = match s.addr {
            Some((a, _)) => a,
            None => {
                let Host::Name(name) = &to.url.host else { return Err(code::HTTP_REQUEST_URI_INVALID) };
                *lookup(cfg, name, until).await?.iter().find(|a| may_reach(cfg, **a, port)).ok_or(code::DESTINATION_IP_PROHIBITED)?
            }
        };
        if !may_reach(cfg, addr, port) {
            return Err(code::DESTINATION_IP_PROHIBITED);
        }
        // Not yet sent: a failure here reached no one, and is tried again
        // whatever the method.
        let by = until.min(now_us() + CONNECT_S * 1_000_000);
        let mut up = match connect(addr, port, by).await {
            Ok(tcp) if to.url.https => {
                let Host::Name(name) = &to.url.host else { return Err(code::HTTP_REQUEST_URI_INVALID) };
                let sn = rustls::pki_types::ServerName::try_from(name.clone()).map_err(|_| code::HTTP_REQUEST_URI_INVALID)?;
                Up::Tls(tcp, tls::Tls::new(cfg.tls.clone(), sn)?)
            }
            Ok(tcp) => Up::Plain(tcp),
            Err(_) if left => {
                exec::sleep_until(now_us() + 500_000).await;
                continue;
            }
            Err(c) => return Err(c),
        };
        match exec::deadline(by, up.handshake()).await {
            Some(Ok(())) => {}
            _ if left => {
                exec::sleep_until(now_us() + 500_000).await;
                continue;
            }
            Some(Err(c)) => return Err(c),
            None => return Err(code::CONNECTION_TIMEOUT),
        }
        exec::deadline(until, up.write_all(&bytes)).await.ok_or(code::HTTP_RESPONSE_TIMEOUT)??;
        // A 502 or 503 (the balancer with no owner for the shard just now,
        // or the function's own) is tried again for a method safe to send
        // twice, while tries are left; the last answer goes down as it is.
        match relay(cfg, &mut up, req, link, until, sent_head, left && idempotent(&req.method)).await {
            Err(SHARD_MOVING) => exec::sleep_until(now_us() + 500_000).await,
            r => return r,
        }
    }
}


/// RFC 9110's idempotent methods: sent twice, the same as once.
fn idempotent(method: &str) -> bool {
    ["GET", "HEAD", "OPTIONS", "PUT", "DELETE"].iter().any(|m| m.eq_ignore_ascii_case(method))
}

/// A link to function `callee`'s layer on this machine, waiting while the
/// core says it cannot take one yet (AGAIN: its layer building, its code
/// being fetched, its backlog full), at most `CALL_WAIT_S` from `t0` and
/// never past `until`.
async fn open_callee(callee: &str, t0: u64, until: u64) -> Result<Link, &'static str> {
    let by = until.min(t0 + CALL_WAIT_S * 1_000_000);
    let mut pause = 1_000u64;
    loop {
        match Link::connect(callee) {
            Ok(l) => return Ok(l),
            Err(capabi::nr::EAGAIN) if now_us() + pause < by => {
                exec::sleep_until(now_us() + pause).await;
                pause = (pause * 2).min(50_000);
            }
            Err(capabi::nr::EAGAIN) => return Err(code::DESTINATION_UNAVAILABLE),
            // No layer of that name this task may reach (no `link=@RUNTIME`
            // on its command line, or not a registry tenant).
            Err(capabi::nr::ENOTCAPABLE) => return Err(code::DESTINATION_NOT_FOUND),
            Err(_) => return Err(code::CONNECTION_LIMIT_REACHED),
        }
    }
}

/// Call `callee` with `req` and send its answer down `link`: (status, body
/// bytes), or why not (`sent_head`: the head went already). `tries`: how
/// many times it was sent.
async fn call(cfg: &Cfg, req: &fetchproto::Request, callee: &str, link: &Link, t0: u64, until: u64, sent_head: &mut bool, tries: &mut u32) -> Result<(u16, u64), &'static str> {
    // The request as the function's runtime takes it from the gateway:
    // origin form, `Host:` its name, Content-Length, nothing hop-by-hop.
    let mut to = req.clone();
    to.url.host = Host::Name(String::from(callee));
    to.url.https = false;
    to.url.port = 80;
    to.url.explicit_port = false;
    let bytes = fetchproto::upstream(&to);
    loop {
        *tries += 1;
        let mut up = Up::Link(open_callee(callee, t0, until).await?);
        let sent = match exec::deadline(until, up.write_all(&bytes)).await {
            Some(r) => r,
            None => return Err(code::HTTP_RESPONSE_TIMEOUT),
        };
        let r = match sent {
            Ok(()) => relay(cfg, &mut up, req, link, until, sent_head, false).await,
            Err(c) => Err(c),
        };
        match r {
            // The run ended (or its link was cut) before a byte of its
            // answer: nothing reached the caller, and a method safe to send
            // twice is sent again, to a fresh run.
            Err(code::CONNECTION_TERMINATED) if !*sent_head && idempotent(&req.method) && *tries < CALL_TRIES && now_us() < until => continue,
            // The function's layer failed to build: it takes no requests
            // for a while (the core's), so not again now.
            Err(code::CONNECTION_REFUSED) => return Err(code::DESTINATION_UNAVAILABLE),
            r => return r,
        }
    }
}

/// A call from tenant `tenant`'s function `name` to its function `callee`
/// (the core's tag says both, and that `name` may call `callee`).
#[allow(clippy::too_many_arguments)]
async fn serve_call(cfg: &Cfg, link: &Link, tenant: u8, name: &str, callee: &str, shard: Option<u32>, req: &fetchproto::Request, t0: u64, until: u64) {
    let what = format!("call {callee}: {}", req.method);
    let Some(_slot) = Slot::take_call(tenant, cfg.call_max) else {
        rt::print(format!("egress: tenant {tenant} {name}: {what}: {} ({} calls of the tenant under way)\n", code::CONNECTION_LIMIT_REACHED, cfg.call_max).as_bytes());
        let _ = link.write_all(&fetchproto::err_line(code::CONNECTION_LIMIT_REACHED)).await;
        return;
    };
    let mut sent_head = false;
    let mut tries = 0u32;
    // A callee with a database runs where its shard is held.
    let mut via = String::new();
    let mut away = None;
    if let (Some(n), Some(s)) = (shard, &cfg.shards) {
        match shard_where(s, n).await {
            Some(w) if w.starts_with("other ") => {
                via = format!(" (shard {n} on {}, through the balancer)", &w[6..]);
                away = Some((s, n));
            }
            Some(_) => {}
            None => via = format!(" (shard {n}: the db task did not say where; run here)"),
        }
    }
    let r = match away {
        Some((s, n)) => forward(cfg, s, req, callee, n, link, until, &mut sent_head, &mut tries).await,
        None => call(cfg, req, callee, link, t0, until, &mut sent_head, &mut tries).await,
    };
    let ms = (now_us() - t0) / 1000;
    let again = if tries > 1 { format!(", sent {tries} times") } else { String::new() };
    match r {
        Ok((status, n)) => {
            rt::print(format!("egress: tenant {tenant} {name}: {what} -> {status}, {n} bytes in {ms} ms{again}{via}\n").as_bytes());
        }
        Err(c) => {
            rt::print(format!("egress: tenant {tenant} {name}: {what} -> {c} after {ms} ms{again}{via}\n").as_bytes());
            if !sent_head {
                let _ = link.write_all(&fetchproto::err_line(c)).await;
            }
        }
    }
    link.shutdown();
}
