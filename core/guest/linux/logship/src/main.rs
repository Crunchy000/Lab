//! logship: the machine's log shipper. It reads each registry tenant's log
//! from the core (TSHIP) and stores it in S3-compatible object storage
//! (our own `objstore`, or S3), in pieces, so a tenant's output outlives
//! the 64 KiB the core keeps and the machine's power-off.
//!
//! ```text
//! logship s3://BUCKET[/PREFIX]?endpoint=HOST:PORT [piece_kib=64] [flush_s=10] [poll_ms=500]
//!         role=logship tcp=own out=HOST:PORT env=/secrets/T/logship.env
//! ```
//!
//! The keys come from `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY` (an
//! `env=` file; under `/secrets/T/` only this process's tenant sees it).
//!
//! The core lets only a process it started with `role=logship` (or a
//! tenant's own control task) read a tenant's log this way, and the
//! verified gate lets the shipper do nothing else: it reads no process's
//! log and loads no program (`src/envelope.rs`,
//! `lemma_shipper_only_tenant_logs`). It is the operator's, as the
//! machine's console is: it sees every registry tenant's output.
//!
//! **Pieces.** A tenant's new lines are gathered until there are
//! `piece_kib` of them, or `flush_s` have passed since the first, and then
//! stored as one object, cut after a whole line where there is one:
//!
//! ```text
//! PREFIX/NAME/BOOT/START-END.log
//! ```
//!
//! BOOT is when the machine started (UTC, `20261213T153000Z`); START and
//! END are byte numbers of the tenant's log since then (16 digits, so the
//! names sort in order), so the pieces of a boot, in name order, are its
//! log, and a gap between one END and the next START is output that
//! scrolled out of the core's 64 KiB before it was shipped (said on the
//! console too). After a restart the shipper lists what it stored for this
//! boot and goes on from the highest END, so nothing is stored twice.
//! A piece the store refuses is tried again at the next poll.

#[cfg(all(target_os = "linux", target_env = "musl", any(target_arch = "aarch64", target_arch = "x86_64")))]
use apptcp as _;

#[path = "../../sqlrep/src/objstore.rs"]
#[allow(dead_code)]
mod objstore;

/// What `objstore.rs` takes from sqlrep's `node.rs`.
mod node {
    pub fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }
}

use std::time::{Duration, Instant};

/// TSHIP(line, buf, len, cursor): the log of the registry tenant on line
/// `line`, as an 8-byte start, its name in 64 bytes, then the bytes.
const SYS_TSHIP: u64 = 0x1205;
const HEAD: usize = 8 + 64;
const ENOENT: i64 = 2;
const EPERM: i64 = 1;

/// One system call in the Linux ABI (the core's own numbers are the same
/// on both processors).
#[inline(always)]
unsafe fn sc(n: u64, a0: u64, a1: u64, a2: u64, a3: u64) -> i64 {
    let r: i64;
    #[cfg(target_arch = "aarch64")]
    {
        core::arch::asm!("svc #0", in("x8") n, inlateout("x0") a0 as i64 => r, in("x1") a1, in("x2") a2, in("x3") a3, options(nostack));
    }
    #[cfg(target_arch = "x86_64")]
    {
        core::arch::asm!("syscall", inlateout("rax") n as i64 => r, in("rdi") a0, in("rsi") a1, in("rdx") a2, in("r10") a3,
                         lateout("rcx") _, lateout("r11") _, options(nostack));
    }
    r
}

fn tship(line: u64, buf: &mut [u8], cursor: u64) -> i64 {
    unsafe { sc(SYS_TSHIP, line, buf.as_mut_ptr() as u64, buf.len() as u64, cursor) }
}

/// A tenant's log on its way to the store.
struct Tenant {
    name: String,
    /// The next byte to read from the core (`None`: not yet resumed from
    /// what the store holds).
    cursor: Option<u64>,
    /// Read, not yet stored: from byte `start`.
    pending: Vec<u8>,
    start: u64,
    since: Option<Instant>,
}

struct Shipper {
    store: objstore::Store,
    boot: String,
    piece: usize,
    flush: Duration,
    tenants: Vec<Tenant>,
}

impl Shipper {
    fn dir(&self, name: &str) -> String {
        format!("{name}/{}/", self.boot)
    }

    /// Where to go on from for `name`: the highest END stored for this
    /// boot (0: none).
    fn resume(&self, name: &str) -> Result<u64, String> {
        let dir = self.dir(name);
        let keys = self.store.list(&dir)?;
        Ok(keys
            .iter()
            .filter_map(|k| k.strip_prefix(&dir)?.strip_suffix(".log")?.split_once('-')?.1.parse::<u64>().ok())
            .max()
            .unwrap_or(0))
    }

    /// Store `bytes` of `name`'s log, from byte `start`.
    fn put(&self, name: &str, start: u64, bytes: &[u8]) -> Result<(), String> {
        let end = start + bytes.len() as u64;
        let key = format!("{}{start:016}-{end:016}.log", self.dir(name));
        self.store.put_fenced(&key, bytes, None)?;
        println!("logship: {name}: stored bytes {start}..{end} as {key}");
        Ok(())
    }

    /// Read what is new for line `line`. False past the last line.
    fn read(&mut self, line: usize, buf: &mut [u8]) -> bool {
        let cursor = self.tenants.get(line).and_then(|t| t.cursor).unwrap_or(0);
        let r = tship(line as u64, buf, cursor);
        if r == -ENOENT {
            return false;
        }
        if r == -EPERM {
            println!("logship: the core refused tenant line {line}'s log: this process needs role=logship");
            std::process::exit(1);
        }
        if r < HEAD as i64 {
            println!("logship: tenant line {line}: the core said errno {}", -r);
            return true;
        }
        let at = u64::from_le_bytes(buf[..8].try_into().unwrap_or([0; 8]));
        let name: String = buf[8..HEAD].iter().take_while(|&&c| c != 0).map(|&c| c as char).collect();
        let got = &buf[HEAD..r as usize];
        if self.tenants.len() <= line {
            println!("logship: shipping registry tenant {name}'s log to {}", self.dir(&name));
            self.tenants.push(Tenant { name: name.clone(), cursor: None, pending: Vec::new(), start: 0, since: None });
        }
        let resumed = match self.tenants[line].cursor {
            Some(_) => None,
            None => match self.resume(&name) {
                Ok(c) => Some(c),
                Err(e) => {
                    println!("logship: {name}: cannot list what the store holds ({e}); trying again");
                    return true;
                }
            },
        };
        let t = &mut self.tenants[line];
        if let Some(c) = resumed {
            if c > 0 {
                println!("logship: {name}: the store holds bytes up to {c} of this boot; going on from there");
            }
            t.cursor = Some(c);
            t.start = c;
            if c != cursor {
                return true; // read again from there at the next poll
            }
        }
        let expect = t.start + t.pending.len() as u64;
        if at > expect {
            println!("logship: {name}: bytes {expect}..{at} scrolled out of the core's log before they were shipped");
            if t.pending.is_empty() {
                t.start = at;
            } else {
                // A piece holds bytes in a row only: what came before the
                // gap goes on its own.
                let (start, body) = (t.start, std::mem::take(&mut t.pending));
                let name = t.name.clone();
                if self.put(&name, start, &body).is_err() {
                    println!("logship: {name}: bytes {start}..{expect} not stored (the store refused) and dropped");
                }
                let t = &mut self.tenants[line];
                t.start = at;
                t.since = None;
            }
        }
        let t = &mut self.tenants[line];
        if !got.is_empty() {
            t.since.get_or_insert_with(Instant::now);
            t.pending.extend_from_slice(got);
        }
        t.cursor = Some(at + got.len() as u64);
        true
    }

    /// Store what is due: whole pieces, then what has waited `flush`.
    fn flush(&mut self) {
        for i in 0..self.tenants.len() {
            loop {
                let t = &self.tenants[i];
                let due = t.pending.len() >= self.piece || (!t.pending.is_empty() && t.since.is_some_and(|s| s.elapsed() >= self.flush));
                if !due {
                    break;
                }
                let cut = if t.pending.len() >= self.piece {
                    t.pending[..self.piece].iter().rposition(|&c| c == b'\n').map_or(self.piece, |p| p + 1)
                } else {
                    t.pending.len()
                };
                let (name, start) = (t.name.clone(), t.start);
                let body = t.pending[..cut].to_vec();
                if let Err(e) = self.put(&name, start, &body) {
                    println!("logship: {name}: bytes {start}..{} not stored yet: {e}", start + cut as u64);
                    break;
                }
                let t = &mut self.tenants[i];
                t.pending.drain(..cut);
                t.start += cut as u64;
                t.since = if t.pending.is_empty() { None } else { Some(Instant::now()) };
            }
        }
    }
}

/// When the machine started: wall-clock time less the time since boot.
fn boot_stamp() -> String {
    let mut rt = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    let mut mono = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    unsafe {
        libc::clock_gettime(libc::CLOCK_REALTIME, &mut rt);
        libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut mono);
    }
    let us = |t: &libc::timespec| t.tv_sec as i64 * 1_000_000 + t.tv_nsec as i64 / 1000;
    let boot = (us(&rt) - us(&mono) + 500_000).max(0) / 1_000_000;
    objstore::amz_date(boot as u64)
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut store = None;
    let (mut piece_kib, mut flush_s, mut poll_ms) = (64usize, 10u64, 500u64);
    for a in &args {
        let num = |v: &str| v.parse::<u64>().ok().filter(|&n| n > 0);
        if let Some(v) = a.strip_prefix("piece_kib=") {
            piece_kib = num(v).map_or(piece_kib, |n| n.min(1 << 20) as usize);
        } else if let Some(v) = a.strip_prefix("flush_s=") {
            flush_s = num(v).unwrap_or(flush_s);
        } else if let Some(v) = a.strip_prefix("poll_ms=") {
            poll_ms = num(v).unwrap_or(poll_ms);
        } else if a.starts_with("s3://") || a.starts_with("dir:") {
            store = Some(a.clone());
        }
    }
    let Some(store) = store else {
        println!("logship: usage: logship s3://BUCKET[/PREFIX]?endpoint=HOST:PORT [piece_kib=64] [flush_s=10] [poll_ms=500]");
        std::process::exit(2);
    };
    let store = match objstore::Store::parse(&store) {
        Ok(s) => s,
        Err(e) => {
            println!("logship: {e}");
            std::process::exit(2);
        }
    };
    let mut s = Shipper { store, boot: boot_stamp(), piece: piece_kib << 10, flush: Duration::from_secs(flush_s), tenants: Vec::new() };
    println!("logship: shipping the registry tenants' logs in pieces of {piece_kib} KiB (or after {flush_s} s), this boot as {}", s.boot);
    // Room for the whole of a tenant's log in one read.
    let mut buf = vec![0u8; HEAD + (64 << 10)];
    loop {
        let mut line = 0;
        while s.read(line, &mut buf) {
            line += 1;
        }
        s.flush();
        std::thread::sleep(Duration::from_millis(poll_ms));
    }
}
