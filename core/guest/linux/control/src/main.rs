//! A tenant's control task: an ordinary EL0 process that takes program
//! updates for its tenant, checks them against the tenant's own key, and
//! hands the good ones to the core's LOAD call (`core_load`).
//!
//! A capability task (`abi=cap`, `../caprt`): every system call it makes
//! is one of the capability ABI's. Its TCP is its own (`tcp=own`: smoltcp
//! on the frames of its network descriptor), on the port its first
//! argument names (7000 if none):
//!
//! ```text
//! net=7000 abi=cap control 7000 role=control tenant=T tcp=own
//! ```
//!
//! The signature check (HSS/LMS over SHA-256, RFC 8554: the same verified
//! `src/lms.rs` as the core's boot check, proven total in Verus) runs here,
//! inside the tenant's envelope, with the tenant's own key. The core never sees the key or the signature: LOAD
//! only checks that this process may load into the target (it is its
//! tenant's control task, the target is one of its tenant's workloads) and
//! that the image is a well-formed program that fits the target's window.
//! So a bug in this file, in the signature check or in the tenant's key
//! handling can at worst run a bad program in this tenant's own processes.
//!
//! The channel is deliberately small, a first step in place of gRPC: one
//! TCP connection per update, carrying a 4-byte little-endian length and
//! then a signed update; the answer is one line of text.
//!
//! ```text
//!   0   8  magic "LABUPD01"
//!   8   8  version  (u64; must be above the last one loaded into the target)
//!  16   4  target   (u32; the process to load into)
//!  20   4  payload_len (u32)
//!  24   p  payload  (the program, an ELF image)
//!   .   .  HSS/LMS signature over every byte before it (the rest of the message)
//! ```
//!
//! The signed bytes start with their own magic, so a tenant-key signature
//! over anything else (a bundle starts "LABPKG01") is never an update.
//!
//! **Logs.** A connection that starts with `LOG?` instead of a length asks
//! for a process's log. The task answers with a fresh 16-byte nonce; the
//! client sends a 4-byte length and then a request signed by the tenant's
//! key over the nonce (so it cannot be replayed):
//!
//! ```text
//!   0   8  magic "LABLOG01"
//!   8  16  nonce    (the one this connection was given)
//!  24   4  target   (u32; the process whose log to read)
//!  28   4  reserved (0)
//!  32   8  cursor   (u64; the log byte to start from, 0: the oldest kept)
//!  40   .  HSS/LMS signature over the 40 bytes before it
//! ```
//!
//! The task then reads the log with the core's LOGS call, which gives it
//! only its own tenant's processes (verified gate), and answers
//! `ok START NEXT\n` and the bytes from START up to NEXT (the cursor to ask
//! from next time), or `refused: ...`.
//!
//! **Registry tenants' logs.** A tenant of a shared runtime (a line of
//! its registry file) has no control task of its own, so any control task
//! relays for it, without its key: a connection that starts with `TLOG`
//! gets a nonce from the core (TNONCE), sends it, and takes back a 4-byte
//! length and a request signed by the tenant's key (`LABTLG01`, the nonce,
//! a cursor and the tenant's name: `bundle tlogreq`), which it hands to the
//! core as it is (TLOGS). The core checks the signature against the key on
//! the tenant's line (`key=`) and spends the nonce, so this task can read
//! no tenant's log that has not just asked for it. The answer is as for
//! `LOG?`. A control task built without a key (`TENANT_KEY` unset) does only
//! this: a shared log endpoint for the registry's tenants.
//!
//! **Metrics and health.** A connection that starts with `STAT` works the
//! same way (nonce, then a signed request under the magic `LABSTA01`) and
//! is answered with `ok\n` and one line per metric and process of this
//! tenant, in the Prometheus text format (`lab_process_up{process="1"} 1`),
//! from the core's STATS call (the same verified gate as LOGS).
//!
//! Connections are served together, each within `CONN_S`; one update at
//! a time (an update may be 16 MiB, and is read whole before it is
//! checked), so an unsigned sender holds at most one update's memory.
//!
//! The last version loaded into each target is kept in memory only: after
//! this task restarts it accepts any version again (a rollback counter that
//! survives restarts is follow-up work).

#![no_std]
#![no_main]

extern crate alloc;

#[macro_use]
extern crate caprt;

caprt::entry!("control", main);

#[path = "../../../../src/sha256.rs"]
#[allow(dead_code, unused_imports)]
mod sha256;
#[path = "../../../../src/lms.rs"]
#[allow(dead_code, unused_imports)]
mod lms;

use alloc::format;
use alloc::rc::Rc;
use alloc::string::String;
use alloc::vec::Vec;
use core::cell::{Cell, RefCell};

use capabi::nr;
use caprt::exec;
use caprt::net::Tcp;
use caprt::rt::{self, errno_name, now_us};

const TENANT_KEY: Option<[u8; KEY]> = include!(concat!(env!("OUT_DIR"), "/tenant_key.rs"));
const KEY: usize = lms::HSS_PK;
/// The largest signature taken (an 8-level HSS signature of the largest
/// types is far below this; `hss_verify` checks the exact length).
const MAX_SIG: usize = 64 << 10;
const HDR: usize = 24;
const MAGIC: &[u8; 8] = b"LABUPD01";
/// The largest update taken (the core's LOAD takes at most the target's
/// image slot, and the largest slot is 16 MiB).
const MAX_MSG: usize = HDR + (16 << 20) + MAX_SIG;
const LOG_MAGIC: &[u8; 8] = b"LABLOG01";
const LOG_REQ: usize = 40;
/// A registry tenant's request: 96 signed bytes and the signature.
const TLOG_REQ: usize = 96;
/// How long one connection may take, all of it.
const CONN_S: u64 = 60;
/// The most connections served at once.
const MAX_CONNS: usize = 16;

/// What the core says when it refuses, as the Linux control task said it
/// (`errno N`, Linux's numbers), so a client reads the same answers.
fn core_errno(e: u64) -> u64 {
    match e {
        nr::EPERM => 1,
        nr::ENOENT => 2,
        nr::E2BIG => 7,
        nr::ENOEXEC => 8,
        nr::EAGAIN => 11,
        nr::ENOMEM => 12,
        nr::EFAULT => 14,
        nr::EINVAL => 22,
        _ => 5,
    }
}

/// The relay for a registry tenant's log: a nonce from the core, the
/// tenant's signed request over it, the core's answer.
async fn handle_tlogs(s: &Tcp) -> Vec<u8> {
    let mut nonce = [0u8; 16];
    if let Err(e) = capabi::core_tnonce(&mut nonce) {
        return format!("refused by the core: errno {}", core_errno(e)).into_bytes();
    }
    if s.write_all(&nonce).await.is_err() {
        return Vec::new();
    }
    let mut len = [0u8; 4];
    if s.read_exact(&mut len).await.is_err() {
        return b"refused: no length".to_vec();
    }
    let n = u32::from_le_bytes(len) as usize;
    if n <= TLOG_REQ || n > TLOG_REQ + MAX_SIG {
        return format!("refused: a {n}-byte request is malformed").into_bytes();
    }
    let mut req = alloc::vec![0u8; n];
    if s.read_exact(&mut req).await.is_err() {
        return b"refused: truncated".to_vec();
    }
    let name: String = req[32..96].iter().take_while(|&&c| c != 0).map(|&c| c as char).collect();
    // The whole log fits in one answer (the core keeps 64 KiB a tenant).
    let mut buf = alloc::vec![0u8; (64 << 10) + 8];
    let r = match capabi::core_tlogs(&req, &mut buf) {
        Ok(r) if (8..=buf.len()).contains(&r) => r,
        Ok(r) => return format!("refused by the core: {r} bytes").into_bytes(),
        Err(e) => {
            say!("control: the core refused registry tenant {name}'s log ({})", errno_name(e));
            return format!("refused by the core: errno {}", core_errno(e)).into_bytes();
        }
    };
    let start = u64::from_le_bytes(buf[..8].try_into().unwrap_or([0; 8]));
    let next = start + (r as u64 - 8);
    say!("control: relayed registry tenant {name}'s log, bytes {start}..{next}");
    let mut out = format!("ok {start} {next}\n").into_bytes();
    out.extend_from_slice(&buf[8..r]);
    out
}

/// The words of a STATS answer this task knows, in order (`Core::stats`).
const STAT_NAMES: [(&str, &str); STAT_WORDS] = [
    ("lab_process_state", "0 running, 1 waiting to restart (crash loop), 2 waiting for heap, 3 exited, 4 lambda idle, 5 stopped"),
    ("lab_process_restarts_total", "Restarts since boot"),
    ("lab_process_quick_crashes", "Runs in a row that ended within 2 s"),
    ("lab_process_rollbacks_total", "Times the core put the previous program back"),
    ("lab_process_uptime_seconds", "Time since this run started"),
    ("lab_process_run_cpu_seconds", "CPU time of this run"),
    ("lab_process_cpu_seconds_total", "CPU time since boot"),
    ("lab_process_memory_bytes", "Memory the process has"),
    ("lab_process_heap_used_bytes", "Core heap in use for it (files, sockets, tables)"),
    ("lab_process_heap_share_bytes", "Its share of the core heap"),
    ("lab_process_log_bytes_total", "Bytes written to its log"),
    ("lab_process_lambda_served_total", "Lambda connections served"),
    ("lab_tenant_cpu_throttled_windows_total", "Windows in which the tenant used up its CPU cap"),
    ("lab_tenant_cpu_cap_ratio", "The tenant's CPU cap in cores (0: none)"),
    ("lab_process_core_cpu_seconds_total", "CPU time since boot spent in the core on its behalf (part of lab_process_cpu_seconds_total)"),
    ("lab_tenant_cpu_seconds_total", "The tenant's CPU time since boot, all its processes and registry runs"),
    ("lab_process_cpu_throttled_windows_total", "Windows in which the process used up its own CPU cap (task_cpu=)"),
    ("lab_process_cpu_cap_ratio", "The process's own CPU cap in cores (0: none)"),
];
const STAT_WORDS: usize = 18;

/// `v / div` with `places` decimals (no floating point needed).
fn fixed(v: u64, div: u64, places: u32) -> String {
    let scale = 10u64.pow(places);
    let scaled = (v as u128 * scale as u128 + div as u128 / 2) / div as u128;
    let (whole, frac) = (scaled / scale as u128, scaled % scale as u128);
    format!("{whole}.{frac:0width$}", width = places as usize)
}

/// The tenant's metrics: one line per metric and process the core lets
/// this task see.
fn metrics() -> String {
    let mut rows: Vec<(u32, [u64; STAT_WORDS], usize)> = Vec::new();
    for p in 0..16u32 {
        let mut w = [0u64; STAT_WORDS];
        if let Ok(r) = capabi::core_stats(p, &mut w) {
            if r >= 8 {
                rows.push((p, w, (r / 8).min(STAT_WORDS)));
            }
        }
    }
    let mut out = String::from("ok\n");
    for (i, (name, help)) in STAT_NAMES.iter().enumerate() {
        out.push_str(&format!("# HELP {name} {help}\n"));
        for (p, w, n) in &rows {
            if i >= *n {
                continue;
            }
            let v = w[i];
            let text = match i {
                4 | 5 | 6 | 14 | 15 => fixed(v, 1_000_000, 3),
                13 | 17 => fixed(v, 100_000, 2),
                _ => format!("{v}"),
            };
            out.push_str(&format!("{name}{{process=\"{p}\"}} {text}\n"));
        }
    }
    // Health at a glance: a process is up if it is running or a lambda
    // waiting for work.
    out.push_str("# HELP lab_process_up 1 if the process is running (or an idle lambda)\n");
    for (p, w, _) in &rows {
        out.push_str(&format!("lab_process_up{{process=\"{p}\"}} {}\n", (w[0] == 0 || w[0] == 4) as u8));
    }
    out
}

/// A signed request over a fresh nonce, under `magic`: the request's 40
/// bytes if the tenant signed it, or why not.
async fn signed_request(s: &Tcp, key: &[u8; KEY], magic: &[u8; 8]) -> Result<Vec<u8>, Vec<u8>> {
    let mut nonce = [0u8; 16];
    if capabi::random_get(&mut nonce).is_err() {
        return Err(b"refused: no randomness".to_vec());
    }
    if s.write_all(&nonce).await.is_err() {
        return Err(Vec::new());
    }
    let mut len = [0u8; 4];
    if s.read_exact(&mut len).await.is_err() {
        return Err(b"refused: no length".to_vec());
    }
    let n = u32::from_le_bytes(len) as usize;
    if n < LOG_REQ + 4 || n > LOG_REQ + MAX_SIG {
        return Err(format!("refused: a {n}-byte request is malformed").into_bytes());
    }
    let mut b = alloc::vec![0u8; n];
    if s.read_exact(&mut b).await.is_err() {
        return Err(b"refused: truncated".to_vec());
    }
    if &b[..8] != magic || b[8..24] != nonce {
        return Err(b"refused: malformed or stale".to_vec());
    }
    if !lms::hss_verify(key, &b, LOG_REQ, n - LOG_REQ, &b, 0, LOG_REQ) {
        say!("control: refused a request: not signed by this tenant's key");
        return Err(b"refused: bad signature".to_vec());
    }
    b.truncate(LOG_REQ);
    Ok(b)
}

/// A metrics request: nonce, signed request, the tenant's metrics.
async fn handle_stats(s: &Tcp, key: &[u8; KEY]) -> Vec<u8> {
    match signed_request(s, key, STAT_MAGIC).await {
        Ok(_) => metrics().into_bytes(),
        Err(why) => why,
    }
}
const STAT_MAGIC: &[u8; 8] = b"LABSTA01";

/// A log request: give a nonce, take a signed request over it, answer with
/// the log.
async fn handle_logs(s: &Tcp, key: &[u8; KEY]) -> Vec<u8> {
    let b = match signed_request(s, key, LOG_MAGIC).await {
        Ok(b) => b,
        Err(why) => return why,
    };
    let target = u32_at(&b, 24);
    let mut cursor = u64::from_le_bytes(b[32..40].try_into().unwrap_or([0; 8]));
    let mut start = None;
    let mut text = Vec::new();
    let mut buf = alloc::vec![0u8; 16 << 10];
    loop {
        let r = match capabi::core_logs(target, &mut buf, cursor) {
            Ok(r) if (8..=buf.len()).contains(&r) => r,
            res => {
                if start.is_none() {
                    let e = res.err().unwrap_or(nr::EIO);
                    say!("control: the core refused process {target}'s log ({})", errno_name(e));
                    return format!("refused by the core: errno {}", core_errno(e)).into_bytes();
                }
                break;
            }
        };
        let at = u64::from_le_bytes(buf[..8].try_into().unwrap_or([0; 8]));
        let got = &buf[8..r];
        start.get_or_insert(at);
        text.extend_from_slice(got);
        cursor = at + got.len() as u64;
        if got.is_empty() || text.len() >= 64 << 10 {
            break;
        }
    }
    let start = start.unwrap_or(cursor);
    say!("control: sent process {target}'s log, bytes {start}..{cursor}");
    let mut out = format!("ok {start} {cursor}\n").into_bytes();
    out.extend_from_slice(&text);
    out
}

fn u32_at(b: &[u8], i: usize) -> u32 {
    u32::from_le_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]])
}

/// One update: check it, load it, say what happened.
async fn handle(s: &Tcp, len: [u8; 4], key: &[u8; KEY], last: &RefCell<[u64; 16]>, busy: &Cell<bool>) -> String {
    let n = u32::from_le_bytes(len) as usize;
    if n < HDR + 4 || n > MAX_MSG {
        return format!("refused: a {n}-byte update is malformed");
    }
    // One update at a time: the next is refused, not queued.
    if busy.replace(true) {
        return String::from("refused: busy with another update; try again");
    }
    // Free again when this one ends, however it ends (a connection cut off
    // at its deadline drops this future, and the guard with it).
    let _held = Held(busy);
    update(s, n, key, last).await
}

struct Held<'a>(&'a Cell<bool>);

impl Drop for Held<'_> {
    fn drop(&mut self) {
        self.0.set(false);
    }
}

async fn update(s: &Tcp, n: usize, key: &[u8; KEY], last: &RefCell<[u64; 16]>) -> String {
    let mut b = alloc::vec![0u8; n];
    let mut got = 0;
    while got < n {
        match s.read(&mut b[got..]).await {
            Ok(0) => break,
            Ok(k) => got += k,
            Err(e) => {
                say!("control: connection failed after {got} of {n} bytes: {e}");
                break;
            }
        }
    }
    if got < n {
        return format!("refused: truncated ({got} of {n} bytes)");
    }
    let plen = u32_at(&b, 20) as usize;
    if &b[..8] != MAGIC || plen > n - HDR {
        return String::from("refused: malformed");
    }
    let signed = HDR + plen;
    if !lms::hss_verify(key, &b, signed, n - signed, &b, 0, signed) {
        say!("control: refused an update: not signed by this tenant's key");
        return String::from("refused: bad signature");
    }
    // Authentic from here on: the tenant signed it.
    let version = u64::from_le_bytes(b[8..16].try_into().unwrap_or([0; 8]));
    let target = u32_at(&b, 16);
    let mut last = last.borrow_mut();
    let Some(prev) = last.get_mut(target as usize) else { return format!("refused: no process {target}") };
    if version <= *prev {
        say!("control: refused version {version} for process {target}: not newer than {} (rollback)", *prev);
        return format!("refused: version {version} is not newer than {}", *prev);
    }
    if let Err(e) = capabi::core_load(target, &b[HDR..signed]) {
        say!("control: the core refused to load version {version} into process {target} ({})", errno_name(e));
        return format!("refused by the core: errno {}", core_errno(e));
    }
    *prev = version;
    say!("control: signature valid for the tenant's key; version {version} loaded into process {target}");
    format!("ok: version {version} loaded into process {target}")
}

/// One connection, whatever it asks.
async fn serve(s: &Tcp, key: Option<[u8; KEY]>, last: &RefCell<[u64; 16]>, busy: &Cell<bool>) {
    let mut head = [0u8; 4];
    let reply: Vec<u8> = if s.read_exact(&mut head).await.is_err() {
        b"refused: no length\n".to_vec()
    } else if &head == b"TLOG" {
        handle_tlogs(s).await
    } else if let Some(key) = &key {
        if &head == b"LOG?" {
            handle_logs(s, key).await
        } else if &head == b"STAT" {
            handle_stats(s, key).await
        } else {
            let mut r = handle(s, head, key, last, busy).await.into_bytes();
            r.push(b'\n');
            r
        }
    } else {
        b"refused: this control task has no tenant key; it relays only registry tenants' log requests (TLOG)\n".to_vec()
    };
    let _ = s.write_all(&reply).await;
    s.shutdown();
    // What the client still sends, until it is done (its FIN).
    let mut buf = [0u8; 256];
    while let Ok(k) = s.read(&mut buf).await {
        if k == 0 {
            break;
        }
    }
}

fn main() {
    let key = TENANT_KEY;
    let port: u16 = rt::args().get(1).and_then(|p| p.parse().ok()).filter(|&p| p > 0).unwrap_or(7000);
    let fd = match capabi::net_open() {
        Ok(fd) => fd,
        Err(e) => {
            say!("control: no network of its own (tcp=own): {}", errno_name(e));
            capabi::proc_exit(1);
        }
    };
    if let Err(e) = capabi::net_claim(fd, port).and_then(|()| caprt::net::Stack::start(fd, port)) {
        say!("control: cannot listen on {port}: {}", errno_name(e));
        capabi::proc_exit(1);
    }
    match key {
        Some(_) => say!("control: listening on port {port} for updates signed by this tenant's key (HSS/LMS)"),
        None => say!("control: listening on port {port}: no tenant key built in (TENANT_KEY), so only registry tenants' log requests, checked by the core"),
    }
    let last = Rc::new(RefCell::new([0u64; 16]));
    let busy = Rc::new(Cell::new(false));
    let open = Rc::new(Cell::new(0usize));
    let mut ex = exec::Exec::new();
    exec::run_net(&mut ex, fd, |ex, tcp| {
        if open.get() >= MAX_CONNS {
            // Dropped: closed at once.
            return;
        }
        open.set(open.get() + 1);
        let (last, busy, open) = (last.clone(), busy.clone(), open.clone());
        ex.spawn(async move {
            let at = now_us().saturating_add(CONN_S * 1_000_000);
            if exec::deadline(at, serve(&tcp, key, &last, &busy)).await.is_none() {
                say!("control: a connection took over {CONN_S} s: closed");
            }
            open.set(open.get() - 1);
        });
    })
}
