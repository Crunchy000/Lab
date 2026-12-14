//! logship: the machine's log shipper. It reads each registry tenant's log
//! from the core (TSHIP) and stores it in S3-compatible object storage
//! (our own `objstore`, or S3), in pieces, so a tenant's output outlives
//! the 64 KiB the core keeps and the machine's power-off.
//!
//! ```text
//! logship s3://BUCKET[/PREFIX]?endpoint=A.B.C.D:PORT [piece_kib=64] [flush_s=10] [poll_ms=500]
//!         abi=cap role=logship tcp=own out=A.B.C.D:PORT env=/secrets/T/logship.env
//! ```
//!
//! A capability task (`abi=cap`, `../caprt`): every system call it makes
//! is one of the capability ABI's. The log comes from `core_tship`; the
//! store is reached over the task's own TCP (`tcp=own`), to the one
//! address its `out=` allows (the core drops any other frame), signed with
//! the verified SHA-256.
//!
//! The keys come from `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY` (an
//! `env=` file; under `/secrets/T/` only this process's tenant sees it).
//!
//! The core lets only a process it started with `role=logship` (or a
//! tenant's own control task) read a tenant's log this way (`core_tship`), and the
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

#![no_std]
#![no_main]

extern crate alloc;

#[macro_use]
extern crate caprt;

caprt::entry!("logship", main);

#[path = "../../../../src/sha256.rs"]
#[allow(dead_code, unused_imports)]
mod sha256;
mod s3;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use capabi::nr;
use caprt::exec;
use caprt::rt::{self, errno_name, now_us, wall_us};

/// What `core_tship` writes ahead of the bytes: an 8-byte start and the
/// tenant's name in 64.
const HEAD: usize = 8 + 64;

/// A tenant's log on its way to the store.
struct Tenant {
    name: String,
    /// The next byte to read from the core (`None`: not yet resumed from
    /// what the store holds).
    cursor: Option<u64>,
    /// Read, not yet stored: from byte `start`.
    pending: Vec<u8>,
    start: u64,
    /// When the first pending byte was read (µs, monotonic).
    since: Option<u64>,
}

struct Shipper {
    store: s3::S3,
    boot: String,
    piece: usize,
    flush_us: u64,
    tenants: Vec<Tenant>,
}

impl Shipper {
    fn dir(&self, name: &str) -> String {
        format!("{name}/{}/", self.boot)
    }

    /// Where to go on from for `name`: the highest END stored for this
    /// boot (0: none).
    async fn resume(&self, name: &str) -> Result<u64, String> {
        let dir = self.dir(name);
        let keys = self.store.list(&dir).await?;
        Ok(keys
            .iter()
            .filter_map(|k| k.strip_prefix(dir.as_str())?.strip_suffix(".log")?.split_once('-')?.1.parse::<u64>().ok())
            .max()
            .unwrap_or(0))
    }

    /// Store `bytes` of `name`'s log, from byte `start`.
    async fn put(&self, name: &str, start: u64, bytes: &[u8]) -> Result<(), String> {
        let end = start + bytes.len() as u64;
        let key = format!("{}{start:016}-{end:016}.log", self.dir(name));
        self.store.put(&key, bytes).await?;
        say!("logship: {name}: stored bytes {start}..{end} as {key}");
        Ok(())
    }

    /// Read what is new for line `line`. False past the last line.
    async fn read(&mut self, line: usize, buf: &mut [u8]) -> bool {
        let cursor = self.tenants.get(line).and_then(|t| t.cursor).unwrap_or(0);
        let r = match capabi::core_tship(line as u64, buf, cursor) {
            Ok(n) => n,
            Err(nr::ENOENT) => return false,
            Err(nr::EPERM) => {
                say!("logship: the core refused tenant line {line}'s log: this process needs role=logship");
                capabi::proc_exit(1);
            }
            Err(e) => {
                say!("logship: tenant line {line}: the core said {}", errno_name(e));
                return true;
            }
        };
        if r < HEAD || r > buf.len() {
            say!("logship: tenant line {line}: the core gave {r} bytes");
            return true;
        }
        let at = u64::from_le_bytes(buf[..8].try_into().unwrap_or([0; 8]));
        let name: String = buf[8..HEAD].iter().take_while(|&&c| c != 0).map(|&c| c as char).collect();
        let got = buf[HEAD..r].to_vec();
        if self.tenants.len() <= line {
            say!("logship: shipping registry tenant {name}'s log to {}", self.dir(&name));
            self.tenants.push(Tenant { name: name.clone(), cursor: None, pending: Vec::new(), start: 0, since: None });
        }
        let resumed = match self.tenants[line].cursor {
            Some(_) => None,
            None => match self.resume(&name).await {
                Ok(c) => Some(c),
                Err(e) => {
                    say!("logship: {name}: cannot list what the store holds ({e}); trying again");
                    return true;
                }
            },
        };
        let t = &mut self.tenants[line];
        if let Some(c) = resumed {
            if c > 0 {
                say!("logship: {name}: the store holds bytes up to {c} of this boot; going on from there");
            }
            t.cursor = Some(c);
            t.start = c;
            if c != cursor {
                return true; // read again from there at the next poll
            }
        }
        let expect = t.start + t.pending.len() as u64;
        if at > expect {
            say!("logship: {name}: bytes {expect}..{at} scrolled out of the core's log before they were shipped");
            if t.pending.is_empty() {
                t.start = at;
            } else {
                // A piece holds bytes in a row only: what came before the
                // gap goes on its own.
                let (start, body) = (t.start, core::mem::take(&mut t.pending));
                let name = t.name.clone();
                if self.put(&name, start, &body).await.is_err() {
                    say!("logship: {name}: bytes {start}..{expect} not stored (the store refused) and dropped");
                }
                let t = &mut self.tenants[line];
                t.start = at;
                t.since = None;
            }
        }
        let t = &mut self.tenants[line];
        if !got.is_empty() {
            t.since.get_or_insert_with(now_us);
            t.pending.extend_from_slice(&got);
        }
        t.cursor = Some(at + got.len() as u64);
        true
    }

    /// Store what is due: whole pieces, then what has waited `flush`.
    async fn flush(&mut self) {
        for i in 0..self.tenants.len() {
            loop {
                let t = &self.tenants[i];
                let waited = t.since.is_some_and(|s| now_us().saturating_sub(s) >= self.flush_us);
                let due = t.pending.len() >= self.piece || (!t.pending.is_empty() && waited);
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
                if let Err(e) = self.put(&name, start, &body).await {
                    say!("logship: {name}: bytes {start}..{} not stored yet: {e}", start + cut as u64);
                    break;
                }
                let t = &mut self.tenants[i];
                t.pending.drain(..cut);
                t.start += cut as u64;
                t.since = if t.pending.is_empty() { None } else { Some(now_us()) };
            }
        }
    }
}

/// When the machine started: wall-clock time less the time since boot.
fn boot_stamp() -> String {
    let boot = (wall_us() as i64 - now_us() as i64 + 500_000).max(0) / 1_000_000;
    s3::amz_date(boot as u64)
}

fn main() {
    let args = rt::args();
    let mut store = None;
    let (mut piece_kib, mut flush_s, mut poll_ms) = (64usize, 10u64, 500u64);
    for a in args.iter().skip(1) {
        let num = |v: &str| v.parse::<u64>().ok().filter(|&n| n > 0);
        if let Some(v) = a.strip_prefix("piece_kib=") {
            piece_kib = num(v).map_or(piece_kib, |n| n.min(1 << 20) as usize);
        } else if let Some(v) = a.strip_prefix("flush_s=") {
            flush_s = num(v).unwrap_or(flush_s);
        } else if let Some(v) = a.strip_prefix("poll_ms=") {
            poll_ms = num(v).unwrap_or(poll_ms);
        } else if a.starts_with("s3://") {
            store = Some(a.clone());
        }
    }
    let Some(store) = store else {
        say!("logship: usage: logship s3://BUCKET[/PREFIX]?endpoint=A.B.C.D:PORT [piece_kib=64] [flush_s=10] [poll_ms=500]");
        capabi::proc_exit(2);
    };
    let store = match s3::S3::parse(&store, rt::env) {
        Ok(s) => s,
        Err(e) => {
            say!("logship: {e}");
            capabi::proc_exit(2);
        }
    };
    // Its own TCP, listening on nothing: connections out only.
    let fd = match capabi::net_open().and_then(|fd| caprt::net::Stack::start(fd, 0).map(|()| fd)) {
        Ok(fd) => fd,
        Err(e) => {
            say!("logship: no network of its own (tcp=own): {}", errno_name(e));
            capabi::proc_exit(1);
        }
    };
    let mut s = Shipper { store, boot: boot_stamp(), piece: piece_kib << 10, flush_us: flush_s * 1_000_000, tenants: Vec::new() };
    say!("logship: shipping the registry tenants' logs in pieces of {piece_kib} KiB (or after {flush_s} s), this boot as {}", s.boot);
    let mut ex = exec::Exec::new();
    ex.spawn(async move {
        // Room for the whole of a tenant's log in one read.
        let mut buf = alloc::vec![0u8; HEAD + (64 << 10)];
        loop {
            let mut line = 0;
            while s.read(line, &mut buf).await {
                line += 1;
            }
            s.flush().await;
            exec::sleep_until(now_us().saturating_add(poll_ms * 1000)).await;
        }
    });
    exec::run_net(&mut ex, fd, |_, _| {})
}
