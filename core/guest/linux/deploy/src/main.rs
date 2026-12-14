//! deploy: the deploy service. A tenant sends its function code (Python or
//! JavaScript, as a zip) here, signed with its own key; the service checks
//! it and stores it in S3-compatible object storage, where any node's code
//! loader finds it on the tenant's first request.
//!
//! ```text
//! deploy PORT s3://BUCKET[/PREFIX]?endpoint=A.B.C.D:PORT [max_mib=16] [unpacked_mib=64] [keys=tenants]
//!        net=PORT abi=cap tcp=own out=A.B.C.D:PORT dir=/etc::/etc:ro env=/secrets/T/deploy.env
//! ```
//!
//! A capability task (`abi=cap`, `../caprt`): every system call it makes is
//! one of the capability ABI's. It listens on PORT with its own TCP
//! (`tcp=own`), and reaches the object store only at the address its
//! `out=` names (the core drops any other frame). The store's keys come
//! from `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY` (an `env=` file;
//! under `/secrets/T/` only this process's tenant sees it). Tenants never
//! hold them: this service is the only writer, and the nodes' loaders read.
//!
//! **The tenants' keys** are the `key=` words of the registry file, the
//! same file the nodes' registries read: `keys=` names it beneath the
//! first directory the task was granted (`dir=`, read-only), and it is
//! read again for each deploy, so a tenant added or a key changed counts
//! at once.
//!
//! **The request** is plain HTTP/1.1 (TLS ends at the balancer, as for
//! the gateway): `POST /deploy` with the signed message as its body
//! (`codezip::msg`: `bundle deploy` makes it). The service:
//!
//! 1. parses the message and checks the signature against the tenant's
//!    key, over its 120-byte head, which holds the zip's SHA-256;
//! 2. hashes the zip (the verified SHA-256) and compares, and checks the
//!    zip itself (`codezip::zip`: names, methods, sizes, the handler);
//! 3. reads the tenant's manifest and refuses a version not above it (so
//!    a message is taken once: no replay);
//! 4. stores the zip as `tenant/NAME/HASH.zip`, which is never written
//!    again once there (`If-None-Match: *`), or for a rollback (a message
//!    with no zip) checks that one is there;
//! 5. writes the manifest, only if it is still the one read in 3
//!    (`If-Match`, or `If-None-Match: *` for a first deploy), so two
//!    deploys at once cannot both win.
//!
//! It answers `200 ok NAME version V sha256 HASH`, or a 4xx with the
//! reason. One deploy at a time (a zip is held whole while it is checked);
//! another meanwhile is answered 503. `GET /health` answers 200.

#![no_std]
#![no_main]

extern crate alloc;

#[macro_use]
extern crate caprt;

caprt::entry!("deploy", main);

#[path = "../../../../src/sha256.rs"]
#[allow(dead_code, unused_imports, unused_variables)]
mod sha256;
#[path = "../../../../src/lms.rs"]
#[allow(dead_code, unused_imports)]
mod lms;

use alloc::format;
use alloc::rc::Rc;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::cell::Cell;

use caprt::exec;
use caprt::net::Tcp;
use caprt::rt::{self, errno_name, now_us};
use codezip::msg::{self, Manifest};
use s3cap::s3::{self, Cond, PutErr};

/// How long one connection may take, all of it.
const CONN_S: u64 = 120;
/// The most connections served at once.
const MAX_CONNS: usize = 16;
/// The largest request head taken.
const MAX_HEAD: usize = 16 << 10;
/// The largest signature taken (`hss_verify` checks the exact length).
const MAX_SIG: usize = 64 << 10;
/// The largest manifest read.
const MAX_MANIFEST: usize = 4 << 10;

struct Config {
    store: s3::S3,
    max_zip: u64,
    max_unpacked: u64,
    /// The registry file, beneath descriptor `KEYS_DIR`.
    keys: String,
}

/// The first directory granted (`dir=`): after stdio, as the task has no
/// listener.
const KEYS_DIR: u32 = 3;

/// The whole of the registry file (at most 1 MiB, as the core reads it).
fn read_keys_file(path: &str) -> Result<Vec<u8>, String> {
    let fd = capabi::path_open_ro(KEYS_DIR, path.as_bytes()).map_err(|e| format!("{path}: {}", errno_name(e)))?;
    let mut out = Vec::new();
    let mut b = alloc::vec![0u8; 64 << 10];
    loop {
        match capabi::fd_read(fd, &mut b) {
            Ok(0) => break,
            Ok(n) => out.extend_from_slice(&b[..n]),
            Err(e) => {
                let _ = capabi::fd_close(fd);
                return Err(format!("{path}: {}", errno_name(e)));
            }
        }
        if out.len() > 1 << 20 {
            let _ = capabi::fd_close(fd);
            return Err(format!("{path}: over 1 MiB"));
        }
    }
    let _ = capabi::fd_close(fd);
    Ok(out)
}

/// Tenant `name`'s public key from the registry file: the `key=` on its
/// line (`None`: no such tenant, or it has none).
fn key_of(text: &[u8], name: &str) -> Option<[u8; lms::HSS_PK]> {
    let text = core::str::from_utf8(text).ok()?;
    let line = text.lines().map(str::trim).filter(|l| !l.starts_with('#')).find(|l| l.split_whitespace().next() == Some(name))?;
    let hex = line.split_whitespace().find_map(|w| w.strip_prefix("key="))?;
    let b = hex.as_bytes();
    if b.len() != 2 * lms::HSS_PK {
        return None;
    }
    let mut k = [0u8; lms::HSS_PK];
    for (i, d) in k.iter_mut().enumerate() {
        *d = u8::from_str_radix(core::str::from_utf8(b.get(2 * i..2 * i + 2)?).ok()?, 16).ok()?;
    }
    Some(k)
}

/// An answer: its status and one line of text.
struct Answer(u16, String);

fn refuse(st: u16, why: impl Into<String>) -> Answer {
    Answer(st, why.into())
}

/// One deploy message, whole: check it, store it, say what happened.
async fn deploy(cfg: &Config, b: &[u8]) -> Answer {
    let d = match msg::parse(b, cfg.max_zip) {
        Ok(d) => d,
        Err(why) => return refuse(400, format!("refused: {why}")),
    };
    if d.sig.len() > MAX_SIG {
        return refuse(400, "refused: the signature is too long");
    }
    let keys = match read_keys_file(&cfg.keys) {
        Ok(k) => k,
        Err(e) => {
            say!("deploy: cannot read the tenants' keys: {e}");
            return refuse(503, "refused: the service cannot read the tenants' keys");
        }
    };
    let name = d.name;
    let Some(key) = key_of(&keys, name) else {
        say!("deploy: refused {name}: no such tenant, or no key= on its line");
        return refuse(403, format!("refused: {name} has no key here"));
    };
    if !lms::hss_verify(&key, d.sig, 0, d.sig.len(), d.signed, 0, d.signed.len()) {
        say!("deploy: refused {name} version {}: not signed by its key", d.version);
        return refuse(403, "refused: bad signature");
    }
    // Authentic from here on: the tenant signed this head.
    let hash = d.sha256;
    let hx = msg::hex(&hash);
    if !d.zip.is_empty() {
        if s3cap::sha256(&[d.zip]) != hash {
            return refuse(400, "refused: the zip's SHA-256 is not the one signed");
        }
        if let Err(why) = codezip::zip::check(d.zip, cfg.max_unpacked) {
            say!("deploy: refused {name} version {}: {why}", d.version);
            return refuse(400, format!("refused: {why}"));
        }
    }
    let mkey = msg::manifest_key(name);
    let (cur, etag) = match cfg.store.get(&mkey, MAX_MANIFEST).await {
        Ok(Some((body, etag))) => match Manifest::parse(&body) {
            Some(m) => (Some(m), etag),
            None => {
                say!("deploy: {name}: its manifest in the store is malformed");
                return refuse(500, "refused: the stored manifest is malformed");
            }
        },
        Ok(None) => (None, None),
        Err(e) => {
            say!("deploy: {name}: cannot read its manifest: {e}");
            return refuse(503, "refused: the object store did not answer; try again");
        }
    };
    if let Some(m) = &cur {
        if d.version <= m.version {
            say!("deploy: refused {name} version {}: not above version {}", d.version, m.version);
            return refuse(409, format!("refused: version {} is not above the current version {}", d.version, m.version));
        }
    }
    let zkey = msg::zip_key(name, &hash);
    let size = if d.zip.is_empty() {
        // A rollback: to a zip stored before.
        match cfg.store.list(&zkey).await {
            Ok(keys) if keys.iter().any(|k| *k == zkey) => {}
            Ok(_) => return refuse(404, format!("refused: no zip {hx} was stored for {name}")),
            Err(e) => {
                say!("deploy: {name}: cannot list its zips: {e}");
                return refuse(503, "refused: the object store did not answer; try again");
            }
        }
        match cfg.store.get(&zkey, cfg.max_zip as usize).await {
            Ok(Some((z, _))) if s3cap::sha256(&[&z]) == hash => z.len() as u64,
            Ok(_) => return refuse(500, format!("refused: the stored zip {hx} is not what its name says")),
            Err(e) => {
                say!("deploy: {name}: cannot read zip {hx}: {e}");
                return refuse(503, "refused: the object store did not answer; try again");
            }
        }
    } else {
        // Named by its hash, and never written again: a conflict means the
        // same bytes are there already.
        match cfg.store.put_if(&zkey, d.zip, Cond::Absent).await {
            Ok(()) | Err(PutErr::Conflict) => {}
            Err(PutErr::Other(e)) => {
                say!("deploy: {name}: cannot store zip {hx}: {e}");
                return refuse(503, "refused: the object store did not take the zip; try again");
            }
        }
        d.zip.len() as u64
    };
    let m = Manifest { version: d.version, sha256: hash, size };
    let cond = match (&cur, &etag) {
        (Some(_), Some(e)) => Cond::Match(e),
        (Some(_), None) => Cond::Any,
        (None, _) => Cond::Absent,
    };
    match cfg.store.put_if(&mkey, m.text().as_bytes(), cond).await {
        Ok(()) => {}
        Err(PutErr::Conflict) => return refuse(409, "refused: another deploy of this tenant came first; try again"),
        Err(PutErr::Other(e)) => {
            say!("deploy: {name}: cannot write its manifest: {e}");
            return refuse(503, "refused: the object store did not take the manifest; try again");
        }
    }
    let what = if d.zip.is_empty() { "rolled back to" } else { "deployed" };
    say!("deploy: {name}: {what} version {} ({size} bytes, sha256 {hx})", d.version);
    Answer(200, format!("ok {name} version {} sha256 {hx}", d.version))
}

/// The request's method, target and Content-Length, from its head.
fn parse_head(h: &[u8]) -> Option<(String, String, Option<usize>)> {
    let h = core::str::from_utf8(h).ok()?;
    let mut lines = h.split("\r\n");
    let mut rl = lines.next()?.split(' ');
    let (method, target) = (rl.next()?.to_string(), rl.next()?.to_string());
    let mut len = None;
    for l in lines {
        let (k, v) = l.split_once(':')?;
        if k.eq_ignore_ascii_case("content-length") {
            if len.is_some() {
                return None;
            }
            len = Some(v.trim().parse().ok()?);
        } else if k.eq_ignore_ascii_case("transfer-encoding") {
            return None;
        }
    }
    Some((method, target, len))
}

/// One connection: one request, one answer.
async fn serve(s: &Tcp, cfg: &Config, busy: &Cell<bool>) {
    let mut buf: Vec<u8> = Vec::new();
    let mut b = alloc::vec![0u8; 16 << 10];
    let end = loop {
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break Some(i);
        }
        if buf.len() > MAX_HEAD {
            break None;
        }
        match s.read(&mut b).await {
            Ok(0) | Err(_) => return,
            Ok(n) => buf.extend_from_slice(&b[..n]),
        }
    };
    let answer = match end.and_then(|e| parse_head(&buf[..e]).map(|h| (e, h))) {
        None => refuse(400, "a malformed request"),
        Some((_, (m, t, _))) if m == "GET" && t == "/health" => Answer(200, String::from("ok")),
        Some((_, (m, t, _))) if m != "POST" || t != "/deploy" => refuse(404, "POST /deploy"),
        Some((_, (_, _, None))) => refuse(411, "a deploy needs a Content-Length"),
        Some((e, (_, _, Some(n)))) => {
            let max = msg::HDR as u64 + cfg.max_zip + MAX_SIG as u64;
            if n as u64 > max {
                refuse(413, format!("refused: over {max} bytes"))
            } else if busy.replace(true) {
                refuse(503, "refused: busy with another deploy; try again")
            } else {
                let _held = Held(busy);
                let mut body = buf.split_off(e + 4);
                body.reserve(n.saturating_sub(body.len()));
                while body.len() < n {
                    match s.read(&mut b).await {
                        Ok(0) | Err(_) => break,
                        Ok(k) => body.extend_from_slice(&b[..k]),
                    }
                }
                if body.len() != n {
                    refuse(400, "a truncated request")
                } else {
                    drop(core::mem::take(&mut buf));
                    deploy(cfg, &body).await
                }
            }
        }
    };
    let Answer(st, text) = answer;
    let reason = match st {
        200 => "OK",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        409 => "Conflict",
        411 => "Length Required",
        413 => "Content Too Large",
        503 => "Service Unavailable",
        _ => "Error",
    };
    let out = format!("HTTP/1.1 {st} {reason}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{text}\n", text.len() + 1);
    let _ = s.write_all(out.as_bytes()).await;
    s.shutdown();
    // What the client still sends, until it is done (its FIN).
    while let Ok(k) = s.read(&mut b).await {
        if k == 0 {
            break;
        }
    }
}

struct Held<'a>(&'a Cell<bool>);

impl Drop for Held<'_> {
    fn drop(&mut self) {
        self.0.set(false);
    }
}

fn main() {
    let args = rt::args();
    let usage = "deploy: usage: deploy PORT s3://BUCKET[/PREFIX]?endpoint=A.B.C.D:PORT [max_mib=16] [unpacked_mib=64] [keys=tenants]";
    let Some(port) = args.get(1).and_then(|p| p.parse::<u16>().ok()).filter(|&p| p > 0) else {
        say!("{usage}");
        capabi::proc_exit(2);
    };
    let (mut store, mut max_mib, mut unpacked_mib, mut keys) = (None, 16u64, 64u64, String::from("tenants"));
    for a in args.iter().skip(2) {
        let num = |v: &str| v.parse::<u64>().ok().filter(|&n| n > 0 && n <= 1024);
        if let Some(v) = a.strip_prefix("max_mib=") {
            max_mib = num(v).unwrap_or(max_mib);
        } else if let Some(v) = a.strip_prefix("unpacked_mib=") {
            unpacked_mib = num(v).unwrap_or(unpacked_mib);
        } else if let Some(v) = a.strip_prefix("keys=") {
            keys = v.trim_start_matches('/').to_string();
        } else if a.starts_with("s3://") {
            store = Some(a.clone());
        }
    }
    let Some(store) = store else {
        say!("{usage}");
        capabi::proc_exit(2);
    };
    let store = match s3::S3::parse(&store, rt::env) {
        Ok(s) => s,
        Err(e) => {
            say!("deploy: {e}");
            capabi::proc_exit(2);
        }
    };
    if let Err(e) = read_keys_file(&keys) {
        say!("deploy: the tenants' keys: {e} (give dir=HOST::GUEST:ro and keys=PATH beneath it)");
        capabi::proc_exit(2);
    }
    let fd = match capabi::net_open() {
        Ok(fd) => fd,
        Err(e) => {
            say!("deploy: no network of its own (tcp=own): {}", errno_name(e));
            capabi::proc_exit(1);
        }
    };
    if let Err(e) = capabi::net_claim(fd, port).and_then(|()| caprt::net::Stack::start(fd, port)) {
        say!("deploy: cannot listen on {port}: {}", errno_name(e));
        capabi::proc_exit(1);
    }
    say!("deploy: listening on port {port}: zips of up to {max_mib} MiB ({unpacked_mib} MiB unpacked), signed by the tenant's key, stored at {}", store.host());
    let cfg = Rc::new(Config { store, max_zip: max_mib << 20, max_unpacked: unpacked_mib << 20, keys });
    let busy = Rc::new(Cell::new(false));
    let open = Rc::new(Cell::new(0usize));
    let mut ex = exec::Exec::new();
    exec::run_net(&mut ex, fd, |ex, tcp| {
        if open.get() >= MAX_CONNS {
            return; // dropped: closed at once
        }
        open.set(open.get() + 1);
        let (cfg, busy, open) = (cfg.clone(), busy.clone(), open.clone());
        ex.spawn(async move {
            let at = now_us().saturating_add(CONN_S * 1_000_000);
            if exec::deadline(at, serve(&tcp, &cfg, &busy)).await.is_none() {
                say!("deploy: a connection took over {CONN_S} s: closed");
            }
            open.set(open.get() - 1);
        });
    })
}
