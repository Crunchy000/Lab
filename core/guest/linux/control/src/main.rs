//! A tenant's control task: an ordinary EL0 process that takes program
//! updates for its tenant, checks them against the tenant's own key, and
//! hands the good ones to the core's LOAD call.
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
//! The last version loaded into each target is kept in memory only: after
//! this task restarts it accepts any version again (a rollback counter that
//! survives restarts is follow-up work).

use apptcp as _;
use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};

extern crate alloc;

#[path = "../../../../src/sha256.rs"]
#[allow(dead_code, unused_imports)]
mod sha256;
#[path = "../../../../src/lms.rs"]
#[allow(dead_code, unused_imports)]
mod lms;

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
/// One system call, in the Linux ABI of whichever processor this runs on
/// (`svc #0` on aarch64; `syscall` on x86-64, where the core takes numbers
/// from 424 up, its own calls included, as they are). `n` is the number
/// aarch64 gives the call: `x86` is x86-64's, for the few Linux calls
/// that have one.
#[inline(always)]
unsafe fn sc(n: u64, x86: u64, a0: u64, a1: u64, a2: u64, a3: u64) -> i64 {
    let r: i64;
    #[cfg(target_arch = "aarch64")]
    {
        let _ = x86;
        core::arch::asm!("svc #0", in("x8") n, inlateout("x0") a0 as i64 => r, in("x1") a1, in("x2") a2, in("x3") a3, options(nostack));
    }
    #[cfg(target_arch = "x86_64")]
    {
        let n = if n >= 424 { n } else { x86 };
        core::arch::asm!("syscall", inlateout("rax") n as i64 => r, in("rdi") a0, in("rsi") a1, in("rdx") a2, in("r10") a3,
                         lateout("rcx") _, lateout("r11") _, options(nostack));
    }
    r
}

/// The core's LOAD call (Linux ABI, `svc #0`).
const SYS_LOAD: u64 = 0x1200;
/// The core's LOGS call.
const SYS_LOGS: u64 = 0x1201;
const LOG_MAGIC: &[u8; 8] = b"LABLOG01";
const LOG_REQ: usize = 40;

/// LOGS: up to `buf.len() - 8` bytes of process `target`'s log from
/// `cursor`, after an 8-byte start. The byte count, or a negative errno.
fn logs(target: u32, buf: &mut [u8], cursor: u64) -> i64 {
    unsafe { sc(SYS_LOGS, 0, target as u64, buf.as_mut_ptr() as u64, buf.len() as u64, cursor) }
}

/// The core's TNONCE and TLOGS calls (registry tenants' logs).
const SYS_TNONCE: u64 = 0x1203;
const SYS_TLOGS: u64 = 0x1204;
/// A registry tenant's request: 96 signed bytes and the signature.
const TLOG_REQ: usize = 96;

/// The relay for a registry tenant's log: a nonce from the core, the
/// tenant's signed request over it, the core's answer.
fn handle_tlogs(s: &mut TcpStream) -> Vec<u8> {
    let mut nonce = [0u8; 16];
    let r = unsafe { sc(SYS_TNONCE, 0, nonce.as_mut_ptr() as u64, 0, 0, 0) };
    if r != 16 {
        return format!("refused by the core: errno {}", -r).into_bytes();
    }
    if s.write_all(&nonce).is_err() {
        return Vec::new();
    }
    let mut len = [0u8; 4];
    if s.read_exact(&mut len).is_err() {
        return b"refused: no length".to_vec();
    }
    let n = u32::from_le_bytes(len) as usize;
    if n <= TLOG_REQ || n > TLOG_REQ + MAX_SIG {
        return format!("refused: a {n}-byte request is malformed").into_bytes();
    }
    let mut req = vec![0u8; n];
    if s.read_exact(&mut req).is_err() {
        return b"refused: truncated".to_vec();
    }
    let name: String = req[32..96].iter().take_while(|&&c| c != 0).map(|&c| c as char).collect();
    // The whole log fits in one answer (the core keeps 64 KiB a tenant).
    let mut buf = vec![0u8; (64 << 10) + 8];
    let r = unsafe { sc(SYS_TLOGS, 0, req.as_ptr() as u64, n as u64, buf.as_mut_ptr() as u64, buf.len() as u64) };
    if r < 8 {
        println!("control: the core refused registry tenant {name}'s log (errno {})", -r);
        return format!("refused by the core: errno {}", -r).into_bytes();
    }
    let start = u64::from_le_bytes(buf[..8].try_into().unwrap_or([0; 8]));
    let next = start + (r as u64 - 8);
    println!("control: relayed registry tenant {name}'s log, bytes {start}..{next}");
    let mut out = format!("ok {start} {next}\n").into_bytes();
    out.extend_from_slice(&buf[8..r as usize]);
    out
}

/// The core's STATS call.
const SYS_STATS: u64 = 0x1202;
const STAT_MAGIC: &[u8; 8] = b"LABSTA01";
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

fn stats(target: u32, buf: &mut [u64; STAT_WORDS]) -> i64 {
    unsafe { sc(SYS_STATS, 0, target as u64, buf.as_mut_ptr() as u64, STAT_WORDS as u64 * 8, 0) }
}

/// The tenant's metrics: one line per metric and process the core lets
/// this task see.
fn metrics() -> String {
    let mut rows: Vec<(u32, [u64; STAT_WORDS], usize)> = Vec::new();
    for p in 0..16u32 {
        let mut w = [0u64; STAT_WORDS];
        let r = stats(p, &mut w);
        if r >= 8 {
            rows.push((p, w, r as usize / 8));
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
                4 | 5 | 6 | 14 | 15 => format!("{:.3}", v as f64 / 1e6),
                13 | 17 => format!("{:.2}", v as f64 / 100_000.0),
                _ => v.to_string(),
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
fn signed_request(s: &mut TcpStream, key: &[u8; KEY], magic: &[u8; 8]) -> Result<Vec<u8>, Vec<u8>> {
    let mut nonce = [0u8; 16];
    if getrandom(&mut nonce).is_err() {
        return Err(b"refused: no randomness".to_vec());
    }
    if s.write_all(&nonce).is_err() {
        return Err(Vec::new());
    }
    let mut len = [0u8; 4];
    if s.read_exact(&mut len).is_err() {
        return Err(b"refused: no length".to_vec());
    }
    let n = u32::from_le_bytes(len) as usize;
    if n < LOG_REQ + 4 || n > LOG_REQ + MAX_SIG {
        return Err(format!("refused: a {n}-byte request is malformed").into_bytes());
    }
    let mut b = vec![0u8; n];
    if s.read_exact(&mut b).is_err() {
        return Err(b"refused: truncated".to_vec());
    }
    if &b[..8] != magic || b[8..24] != nonce {
        return Err(b"refused: malformed or stale".to_vec());
    }
    if !lms::hss_verify(key, &b, LOG_REQ, n - LOG_REQ, &b, 0, LOG_REQ) {
        println!("control: refused a request: not signed by this tenant's key");
        return Err(b"refused: bad signature".to_vec());
    }
    b.truncate(LOG_REQ);
    Ok(b)
}

/// A metrics request: nonce, signed request, the tenant's metrics.
fn handle_stats(s: &mut TcpStream, key: &[u8; KEY]) -> Vec<u8> {
    match signed_request(s, key, STAT_MAGIC) {
        Ok(_) => metrics().into_bytes(),
        Err(why) => why,
    }
}

/// A log request: give a nonce, take a signed request over it, answer with
/// the log.
fn handle_logs(s: &mut TcpStream, key: &[u8; KEY]) -> Vec<u8> {
    let b = match signed_request(s, key, LOG_MAGIC) {
        Ok(b) => b,
        Err(why) => return why,
    };
    let target = u32_at(&b, 24);
    let mut cursor = u64::from_le_bytes(b[32..40].try_into().unwrap_or([0; 8]));
    let mut start = None;
    let mut text = Vec::new();
    let mut buf = vec![0u8; 16 << 10];
    loop {
        let r = logs(target, &mut buf, cursor);
        if r < 8 {
            if start.is_none() {
                println!("control: the core refused process {target}'s log (errno {})", -r);
                return format!("refused by the core: errno {}", -r).into_bytes();
            }
            break;
        }
        let at = u64::from_le_bytes(buf[..8].try_into().unwrap_or([0; 8]));
        let got = &buf[8..r as usize];
        start.get_or_insert(at);
        text.extend_from_slice(got);
        cursor = at + got.len() as u64;
        if got.is_empty() || text.len() >= 64 << 10 {
            break;
        }
    }
    let start = start.unwrap_or(cursor);
    println!("control: sent process {target}'s log, bytes {start}..{cursor}");
    let mut out = format!("ok {start} {cursor}\n").into_bytes();
    out.extend_from_slice(&text);
    out
}

fn getrandom(b: &mut [u8]) -> Result<(), ()> {
    let r = unsafe { libc_getrandom(b.as_mut_ptr(), b.len()) };
    if r == b.len() as i64 { Ok(()) } else { Err(()) }
}

unsafe fn libc_getrandom(p: *mut u8, n: usize) -> i64 {
    sc(278, 318, p as u64, n as u64, 0, 0) // getrandom
}

fn load(target: u32, image: &[u8]) -> i64 {
    unsafe { sc(SYS_LOAD, 0, target as u64, image.as_ptr() as u64, image.len() as u64, 0) }
}

fn u32_at(b: &[u8], i: usize) -> u32 {
    u32::from_le_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]])
}

/// One update: check it, load it, say what happened.
fn handle(s: &mut TcpStream, len: [u8; 4], key: &[u8; KEY], last: &mut [u64; 16]) -> String {
    let n = u32::from_le_bytes(len) as usize;
    if n < HDR + 4 || n > MAX_MSG {
        return format!("refused: a {n}-byte update is malformed");
    }
    let mut b = vec![0u8; n];
    let mut got = 0;
    while got < n {
        match s.read(&mut b[got..]) {
            Ok(0) => break,
            Ok(k) => got += k,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted || e.kind() == std::io::ErrorKind::WouldBlock => continue,
            Err(e) => {
                println!("control: connection failed after {got} of {n} bytes: {e}");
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
    let ok = lms::hss_verify(key, &b, signed, n - signed, &b, 0, signed);
    if !ok {
        println!("control: refused an update: not signed by this tenant's key");
        return String::from("refused: bad signature");
    }
    // Authentic from here on: the tenant signed it.
    let version = u64::from_le_bytes(b[8..16].try_into().unwrap_or([0; 8]));
    let target = u32_at(&b, 16);
    let Some(prev) = last.get_mut(target as usize) else { return format!("refused: no process {target}") };
    if version <= *prev {
        println!("control: refused version {version} for process {target}: not newer than {} (rollback)", *prev);
        return format!("refused: version {version} is not newer than {}", *prev);
    }
    let r = load(target, &b[HDR..signed]);
    if r != 0 {
        println!("control: the core refused to load version {version} into process {target} (errno {})", -r);
        return format!("refused by the core: errno {}", -r);
    }
    *prev = version;
    println!("control: signature valid for the tenant's key; version {version} loaded into process {target}");
    format!("ok: version {version} loaded into process {target}")
}

fn main() {
    let key = TENANT_KEY;
    let port: u16 = std::env::args().nth(1).and_then(|p| p.parse().ok()).unwrap_or(7000);
    let l = match TcpListener::bind(("0.0.0.0", port)) {
        Ok(l) => l,
        Err(e) => {
            println!("control: cannot listen on {port}: {e}");
            std::process::exit(1);
        }
    };
    match key {
        Some(_) => println!("control: listening on port {port} for updates signed by this tenant's key (HSS/LMS)"),
        None => println!("control: listening on port {port}: no tenant key built in (TENANT_KEY), so only registry tenants' log requests, checked by the core"),
    }
    let mut last = [0u64; 16];
    for s in l.incoming() {
        let Ok(mut s) = s else { continue };
        let mut head = [0u8; 4];
        if s.read_exact(&mut head).is_err() {
            let _ = s.write_all(b"refused: no length\n");
        } else if &head == b"TLOG" {
            let reply = handle_tlogs(&mut s);
            let _ = s.write_all(&reply);
        } else if let Some(key) = &key {
            if &head == b"LOG?" {
                let reply = handle_logs(&mut s, key);
                let _ = s.write_all(&reply);
            } else if &head == b"STAT" {
                let reply = handle_stats(&mut s, key);
                let _ = s.write_all(&reply);
            } else {
                let reply = handle(&mut s, head, key, &mut last);
                let _ = s.write_all(reply.as_bytes());
                let _ = s.write_all(b"\n");
            }
        } else {
            let _ = s.write_all(b"refused: this control task has no tenant key; it relays only registry tenants' log requests (TLOG)\n");
        }
        let _ = s.shutdown(Shutdown::Write);
        let mut buf = [0u8; 256];
        while let Ok(k) = s.read(&mut buf) {
            if k == 0 {
                break;
            }
        }
    }
}
