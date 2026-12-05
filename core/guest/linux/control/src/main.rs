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
//! The last version loaded into each target is kept in memory only: after
//! this task restarts it accepts any version again (a rollback counter that
//! survives restarts is follow-up work).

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
/// The largest update taken (the core's LOAD takes at most a 4 MiB image).
const MAX_MSG: usize = HDR + (4 << 20) + MAX_SIG;
/// The core's LOAD call (Linux ABI, `svc #0`).
const SYS_LOAD: u64 = 0x1200;

fn load(target: u32, image: &[u8]) -> i64 {
    let r: i64;
    unsafe {
        core::arch::asm!(
            "svc #0",
            in("x8") SYS_LOAD,
            inlateout("x0") target as u64 => r,
            in("x1") image.as_ptr() as u64,
            in("x2") image.len() as u64,
            options(nostack),
        );
    }
    r
}

fn u32_at(b: &[u8], i: usize) -> u32 {
    u32::from_le_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]])
}

/// One update: check it, load it, say what happened.
fn handle(s: &mut TcpStream, key: &[u8; KEY], last: &mut [u64; 16]) -> String {
    let mut len = [0u8; 4];
    if s.read_exact(&mut len).is_err() {
        return String::from("refused: no length");
    }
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
    let Some(key) = TENANT_KEY else {
        println!("control: built without a tenant key (TENANT_KEY); taking no updates");
        return;
    };
    let port: u16 = std::env::args().nth(1).and_then(|p| p.parse().ok()).unwrap_or(7000);
    let l = match TcpListener::bind(("0.0.0.0", port)) {
        Ok(l) => l,
        Err(e) => {
            println!("control: cannot listen on {port}: {e}");
            std::process::exit(1);
        }
    };
    println!("control: listening on port {port} for updates signed by this tenant's key (HSS/LMS)");
    let mut last = [0u64; 16];
    for s in l.incoming() {
        let Ok(mut s) = s else { continue };
        let reply = handle(&mut s, &key, &mut last);
        let _ = s.write_all(reply.as_bytes());
        let _ = s.write_all(b"\n");
        let _ = s.shutdown(Shutdown::Write);
        let mut buf = [0u8; 256];
        while let Ok(k) = s.read(&mut buf) {
            if k == 0 {
                break;
            }
        }
    }
}
