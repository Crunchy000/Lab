//! `capfuzz`: a random fuzzer of the capability ABI (`svc #2`), run at EL0
//! by guest/capfuzz.sh under `abi=cap`, on the core's fuzz build (which
//! re-checks the proven invariants after every call and stops the machine
//! on a violation).
//!
//! Every call of the ABI, with arguments made to hurt: descriptors it holds
//! and does not, pointers into the core, the devices, unmapped and guard
//! pages and off the end of its arena, wrapping lengths, paths of `..`, `.`
//! and empty components aimed at a file outside its one directory
//! (`dir=/etc::/etc:ro`), structures (iovecs, subscriptions, `path_open`'s
//! block) whose own pointers are as bad. After each call it looks for the
//! outside file's contents (`CAPFUZZ-SECRET-DATA`, in `/secret/`) anywhere
//! the call could have written: finding them is a failure.
//!
//! The fuzzer keeps itself alive: it never asks to exit or end a thread,
//! every pointer it passes is into its arena (mapped with a guard page each
//! side), into memory that is not its own, or into a region it mapped to be
//! unmapped and re-protected, and a call that could wait does so for at
//! most a millisecond.
//!
//! Arguments: `secs=N` (run time, default 30), `seed=N`.

#![no_std]
#![no_main]

use capabi::nr;
use capabi::*;
use core::fmt::Write;

#[cfg(target_arch = "aarch64")]
core::arch::global_asm!(".globl _start", "_start:", "mov x0, sp", "bl cap_main", "1: b 1b");

#[cfg(target_arch = "x86_64")]
core::arch::global_asm!(".globl _start", "_start:", "mov rdi, rsp", "and rsp, -16", "call cap_main", "ud2");

struct Line {
    b: [u8; 512],
    n: usize,
}

impl Write for Line {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        for &c in s.as_bytes() {
            if let Some(d) = self.b.get_mut(self.n) {
                *d = c;
                self.n += 1;
            }
        }
        Ok(())
    }
}

fn say(args: core::fmt::Arguments) {
    let mut l = Line { b: [0; 512], n: 0 };
    let _ = l.write_fmt(args);
    let _ = l.write_str("\n");
    let _ = fd_write(nr::STDOUT, &l.b[..l.n]);
}

macro_rules! say { ($($t:tt)*) => { say(format_args!($($t)*)) } }

#[panic_handler]
fn panic(p: &core::panic::PanicInfo) -> ! {
    say!("FAIL  capfuzz: panic: {p}");
    proc_exit(101)
}

/// xorshift64*.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }
    fn below(&mut self, n: u64) -> u64 {
        if n == 0 { 0 } else { self.next() % n }
    }
    fn chance(&mut self, one_in: u64) -> bool {
        self.below(one_in) == 0
    }
    fn pick<T: Copy>(&mut self, v: &[T]) -> T {
        v[self.below(v.len() as u64) as usize]
    }
}

const PAGE: u64 = 4096;
/// The arena: data the calls read and write, between two guard pages.
const ARENA: u64 = 64 * 1024;
/// Its first page holds the call's path and structures; the rest is data.
const PATHS: u64 = PAGE;

const SECRET: &[u8] = b"CAPFUZZ-SECRET-DATA";

/// Addresses that are not the task's own: the core, the devices, the top
/// of the address space, the null page.
const HOSTILE: [u64; 8] = [0, 8, 0x3f00_0000, 0x4000_0000, 0x4008_0000, 0xffff_ffff_ffff_f000, 0x0000_ffff_ffff_0000, 0x8000_0000_0000_0000];

struct Fuzz {
    r: Rng,
    arena: u64,
    /// Regions it mapped to be unmapped and re-protected: (addr, len).
    victims: [(u64, u64); 8],
    /// Its network descriptor (`tcp=own`), opened at its start.
    net: u64,
    calls: u64,
    ok: [u64; 96],
    tried: [u64; 96],
}

impl Fuzz {
    fn mem(&self) -> &'static mut [u8] {
        unsafe { core::slice::from_raw_parts_mut(self.arena as *mut u8, ARENA as usize) }
    }

    /// A pointer for a buffer of up to `len` bytes: mostly into the data
    /// part of the arena (sometimes running into the guard page past it),
    /// sometimes somewhere hostile.
    fn ptr(&mut self, len: u64) -> u64 {
        match self.r.below(10) {
            0 => self.r.pick(&HOSTILE),
            1 => self.arena + ARENA - self.r.below(64),           // off the end, into the guard
            2 => self.arena - 1 - self.r.below(16),               // in the guard below
            3 => self.r.next(),                                   // anything at all
            _ => {
                let room = ARENA - PATHS - len.min(ARENA - PATHS);
                self.arena + PATHS + self.r.below(room + 1)
            }
        }
    }

    /// A length: small, page-ish, at the arena's size, or wrapping.
    fn len(&mut self) -> u64 {
        match self.r.below(10) {
            0 => 0,
            1 => u64::MAX - self.r.below(8),
            2 => 1 << self.r.below(64),
            3 => ARENA + self.r.below(PAGE),
            _ => self.r.below(256),
        }
    }

    /// A descriptor: the standard ones, the granted directory (3), ones it
    /// may have opened, or not one at all.
    fn fd(&mut self) -> u64 {
        match self.r.below(12) {
            0 => self.r.next(),
            1 => u64::from(u32::MAX) - self.r.below(4),
            2 => 256 + self.r.below(4),
            _ => self.r.below(10),
        }
    }

    /// Write a path into the paths page at `at`: components meant to climb
    /// out of the directory and name the outside file. Its length.
    fn path(&mut self, at: u64) -> u64 {
        const PARTS: [&[u8]; 14] = [
            b"..", b".", b"", b"etc", b"hosts", b"motd", b"secret", b"CAPFUZZ-SECRET-NAME", b"a", b"/", b"//", b"\0", b"../../..", b"..%2f",
        ];
        let m = self.mem();
        let mut n = 0usize;
        let base = (at - self.arena) as usize;
        let cap = 512usize;
        if self.r.chance(3) {
            m[base] = b'/';
            n = 1;
        }
        for k in 0..self.r.below(7) {
            if k > 0 && n < cap {
                m[base + n] = b'/';
                n += 1;
            }
            for &c in self.r.pick(&PARTS) {
                if n < cap {
                    m[base + n] = c;
                    n += 1;
                }
            }
        }
        n as u64
    }

    fn put_u64(&self, at: u64, v: u64) {
        let o = (at - self.arena) as usize;
        self.mem()[o..o + 8].copy_from_slice(&v.to_le_bytes());
    }

    /// An iovec array of `n` entries in the paths page at `at`.
    fn iovecs(&mut self, at: u64, n: u64, tiny: bool) {
        for k in 0..n.min(32) {
            let len = if tiny { self.r.below(2) } else { self.len() };
            let p = self.ptr(len);
            self.put_u64(at + 16 * k, p);
            self.put_u64(at + 16 * k + 8, len);
        }
    }

    /// A pointer for a small result (a count, a new descriptor).
    fn out(&mut self) -> u64 {
        self.ptr(8)
    }

    /// Before a call that could wait on `fd` (a listener or link): make it
    /// not wait.
    fn no_wait(&mut self, fd: u64) {
        if fd > 2 {
            unsafe { call(nr::FD_FDSTAT_SET_FLAGS, &[fd, u64::from(nr::FDFLAGS_NONBLOCK)]) };
        }
    }

    fn now_ns(&self) -> u64 {
        clock_ns(nr::CLOCK_MONOTONIC)
    }

    /// One call, with arguments for it.
    fn one(&mut self) {
        let p = self.arena; // the paths page
        let n = match self.r.below(20) {
            0 => self.r.below(80),          // any number, the unused ones too
            1 => 45 + self.r.below(19),     // between WASI's and the machine's
            _ => self.r.pick(&CALLS),
        };
        let mut a = [0u64; 6];
        for x in a.iter_mut() {
            *x = match self.r.below(4) {
                0 => self.r.next(),
                1 => self.ptr(64),
                _ => self.r.below(16),
            };
        }
        match n {
            // Never: the fuzzer would end.
            nr::PROC_EXIT | nr::THREAD_EXIT | nr::THREAD_SPAWN => return,
            nr::ARGS_GET | nr::ENVIRON_GET => {
                a[0] = self.ptr(64);
                a[1] = self.ptr(256);
            }
            nr::ARGS_SIZES_GET | nr::ENVIRON_SIZES_GET => {
                a[0] = self.out();
                a[1] = self.out();
            }
            nr::CLOCK_RES_GET => {
                a[0] = self.r.below(6);
                a[1] = self.out();
            }
            nr::CLOCK_TIME_GET => {
                a[0] = self.r.below(6);
                a[1] = self.r.next();
                a[2] = self.out();
            }
            nr::RANDOM_GET => {
                a[1] = self.len().min(if self.r.chance(4) { u64::MAX } else { 4096 });
                a[0] = self.ptr(a[1]);
            }
            nr::POLL_ONEOFF => {
                // A relative clock of at most a millisecond first, so it never
                // waits longer; then descriptors and junk.
                let k = 1 + self.r.below(8);
                let m = self.mem();
                for s in 0..k {
                    let o = (s * nr::SUBSCRIPTION_SIZE) as usize;
                    for b in m[o..o + nr::SUBSCRIPTION_SIZE as usize].iter_mut() {
                        *b = 0;
                    }
                }
                let t = self.r.below(1_000_000);
                self.put_u64(p + 24, t); // timeout, ns
                self.mem()[16] = nr::CLOCK_MONOTONIC as u8;
                for s in 1..k {
                    let o = p + s * nr::SUBSCRIPTION_SIZE;
                    let u = self.r.next();
                    self.put_u64(o, u);
                    let tag = self.r.below(4) as u8;
                    let fd = self.fd();
                    let m = self.mem();
                    m[(o - p) as usize + 8] = tag;
                    m[(o - p) as usize + 16..(o - p) as usize + 20].copy_from_slice(&(fd as u32).to_le_bytes());
                    if tag == nr::EVENTTYPE_CLOCK {
                        // Clocks after the first may be absolute (and past), or
                        // relative, but never long.
                        let t = self.r.below(1_000_000);
                        self.put_u64(o + 24, t);
                        self.mem()[(o - p) as usize + 16] = self.r.below(5) as u8;
                    } else {
                        self.no_wait(fd);
                    }
                }
                a[0] = if self.r.chance(10) { self.ptr(64) } else { p };
                // Subscriptions read from elsewhere in its memory (often
                // misaligned) start with that same short clock too: junk there
                // can be a long clock or a descriptor that is never ready, and
                // the wait would then be as long as the junk says.
                let sz = nr::SUBSCRIPTION_SIZE;
                if a[0] != p && a[0] >= self.arena + PATHS && a[0] <= self.arena + ARENA - sz {
                    let (from, to) = (0, (a[0] - self.arena) as usize);
                    self.mem().copy_within(from..from + sz as usize, to);
                }
                a[1] = self.ptr(k * nr::EVENT_SIZE);
                a[2] = if self.r.chance(10) { self.len() } else { k };
                a[3] = self.out();
            }
            nr::FD_WRITE | nr::SOCK_SEND | nr::FD_READ | nr::SOCK_RECV | nr::FD_PREAD => {
                a[0] = self.fd();
                let write = n == nr::FD_WRITE || n == nr::SOCK_SEND;
                // The log stays readable: writes to it are of a byte or two.
                let tiny = write && a[0] < 3;
                let cnt = if self.r.chance(10) { self.len() } else { self.r.below(4) };
                self.iovecs(p, cnt, tiny);
                a[1] = if self.r.chance(10) { self.ptr(64) } else { p };
                a[2] = cnt;
                if n == nr::SOCK_SEND || n == nr::SOCK_RECV {
                    a[3] = if self.r.chance(4) { self.r.next() } else { 0 };
                    a[4] = self.out();
                    a[5] = self.out();
                } else if n == nr::FD_PREAD {
                    a[3] = self.r.next() % (1 << self.r.below(64));
                    a[4] = self.out();
                } else {
                    a[3] = self.out();
                }
                if !write {
                    self.no_wait(a[0]);
                }
            }
            nr::SOCK_ACCEPT => {
                a[0] = self.fd();
                a[1] = if self.r.chance(3) { self.r.next() } else { u64::from(nr::FDFLAGS_NONBLOCK) };
                a[2] = self.out();
                self.no_wait(a[0]);
            }
            nr::FD_CLOSE => {
                // Never its directory (3): every open beneath it needs it,
                // and a run that closed it early would reach no file (CI
                // seed 771). The standard streams rarely, and as stdin: it
                // needs its log.
                a[0] = self.fd();
                if a[0] == 3 || (a[0] < 3 && !self.r.chance(50)) {
                    return;
                }
                if a[0] < 3 {
                    a[0] = 0;
                }
            }
            nr::FD_FDSTAT_GET | nr::FD_FILESTAT_GET | nr::FD_PRESTAT_GET => {
                a[0] = self.fd();
                a[1] = self.ptr(64);
            }
            nr::FD_PRESTAT_DIR_NAME => {
                a[0] = self.fd();
                a[2] = self.len();
                a[1] = self.ptr(a[2]);
            }
            nr::FD_FDSTAT_SET_FLAGS => {
                a[0] = self.fd();
                let any = self.r.next();
                a[1] = self.r.pick(&[0, u64::from(nr::FDFLAGS_NONBLOCK), 1, any]);
                // A listener or link left blocking is set back before any wait
                // (`no_wait`).
            }
            nr::FD_SEEK => {
                a[0] = self.fd();
                a[1] = self.r.next() % (1 << self.r.below(64));
                a[2] = self.r.below(4);
                a[3] = self.out();
            }
            nr::FD_TELL => {
                a[0] = self.fd();
                a[1] = self.out();
            }
            nr::FD_READDIR => {
                a[0] = self.fd();
                a[2] = self.len().min(if self.r.chance(4) { u64::MAX } else { 2048 });
                a[1] = self.ptr(a[2]);
                a[3] = self.r.below(8);
                a[4] = self.out();
            }
            nr::PATH_FILESTAT_GET => {
                a[0] = self.fd();
                a[2] = p;
                a[3] = self.path(p);
                if self.r.chance(10) {
                    a[2] = self.ptr(a[3]);
                    a[3] = self.len();
                }
                a[4] = self.ptr(64);
            }
            nr::PATH_OPEN => {
                // The block of nine arguments at p + 512, the path at p.
                let len = self.path(p);
                let blk = p + 512;
                let fd = self.fd();
                let oflags = if self.r.chance(3) { self.r.next() & 0xf } else { self.r.pick(&[0, nr::OFLAGS_DIRECTORY]) };
                let rights = if self.r.chance(3) { self.r.next() } else { nr::RIGHTS_RO_FILE };
                let fdflags = if self.r.chance(5) { self.r.next() & 0x1f } else { 0 };
                let (pp, pl) = if self.r.chance(10) { (self.ptr(64), self.len()) } else { (p, len) };
                for (k, v) in [fd, 0, pp, pl, oflags, rights, rights, fdflags, self.out()].into_iter().enumerate() {
                    self.put_u64(blk + 8 * k as u64, v);
                }
                a[0] = if self.r.chance(10) { self.ptr(72) } else { blk };
            }
            nr::MEM_MAP => {
                a[0] = if self.r.chance(4) { self.len() } else { PAGE * (1 + self.r.below(16)) };
                a[1] = if self.r.chance(4) { self.r.next() & 0xf } else { self.r.pick(&[nr::PROT_READ, nr::PROT_READ | nr::PROT_WRITE]) };
                a[2] = self.out();
                let r = unsafe { call(n, &a) };
                self.count(n, r);
                if r == nr::SUCCESS && a[2] >= self.arena && a[2] + 8 <= self.arena + ARENA {
                    let o = (a[2] - self.arena) as usize;
                    let at = u64::from_le_bytes(self.mem()[o..o + 8].try_into().unwrap_or([0; 8]));
                    let slot = self.r.below(self.victims.len() as u64) as usize;
                    let (old, olen) = self.victims[slot];
                    if old != 0 {
                        unsafe { call(nr::MEM_UNMAP, &[old, olen]) };
                    }
                    self.victims[slot] = (at, a[0]);
                }
                return;
            }
            nr::MEM_UNMAP | nr::MEM_PROTECT => {
                // Only its victims' pages, or memory that is not its own.
                let (v, vl) = self.r.pick(&self.victims);
                if v == 0 || self.r.chance(4) {
                    a[0] = self.r.pick(&HOSTILE);
                    a[1] = self.len();
                } else {
                    let pages = vl / PAGE;
                    a[0] = v + PAGE * self.r.below(pages.max(1)) + if self.r.chance(8) { self.r.below(PAGE) } else { 0 };
                    a[1] = PAGE * (1 + self.r.below(pages.max(1)));
                }
                a[2] = self.r.next() & 0xf;
            }
            nr::FUTEX_WAIT => {
                a[0] = self.ptr(4);
                a[1] = self.r.below(3);
                // At most a millisecond from now; sometimes already past.
                a[2] = self.now_ns().saturating_add(self.r.below(1_000_000)).saturating_sub(self.r.below(2) * 2_000_000);
            }
            nr::FUTEX_WAKE => {
                a[0] = self.ptr(4);
                a[2] = self.out();
            }
            nr::THREAD_SET_TLS => {
                // Its own thread pointer is not used (no std, no TLS); any value.
            }
            // A gateway's calls: links it is not granted (no `link=`), and
            // its own TCP (`tcp=own`): the network descriptor it opened at
            // its start (3, or 4 after the directory), or any other.
            nr::LINK_CONNECT => {
                let len = if self.r.chance(4) { self.len() } else { 1 + self.r.below(70) };
                a[0] = self.ptr(len);
                a[1] = len;
                a[2] = self.out();
            }
            nr::NET_OPEN => a[0] = self.out(),
            nr::NET_CLAIM => {
                a[0] = if self.r.chance(2) { self.net } else { self.r.below(16) };
                a[1] = if self.r.chance(2) { self.r.below(65536) } else { self.r.next() };
            }
            nr::NET_TAKE | nr::NET_SEND | nr::NET_INFO => {
                a[0] = if self.r.chance(2) { self.net } else { self.r.below(16) };
                let len = self.len();
                a[1] = self.ptr(len.min(4096));
                a[2] = len;
                a[3] = self.out();
            }
            nr::NET_BLOCK => {
                a[0] = if self.r.chance(2) { self.net } else { self.r.below(16) };
                a[1] = self.out();
            }
            // A control task's, the shipper's and the code loader's calls:
            // with no role the verified envelope refuses each (the code
            // loader's always: no fuzzing role is the loader); as tenant
            // 1's control task
            // (capfuzz.sh, FUZZ_ROLE=control) the logs, stats and nonce
            // calls run, and a load into the canary meets the ELF check.
            // What is fuzzed is everything around the gate (its pointers,
            // lengths, numbers).
            nr::CORE_LOAD..=nr::CORE_CODE => {
                // Processes 0 and 1 (itself, the canary) are tenant 1's.
                a[0] = if self.r.chance(2) { self.r.below(2) } else if self.r.chance(2) { self.r.below(20) } else { self.r.next() };
                let len = self.len();
                let p = self.ptr(len.min(4096));
                match n {
                    nr::CORE_TNONCE => a[0] = self.ptr(16),
                    nr::CORE_CODEWANT => {
                        a[0] = p;
                        a[1] = len;
                        a[2] = self.out();
                    }
                    nr::CORE_CODE => {
                        let l2 = self.len();
                        a[1] = self.ptr(40);
                        a[2] = self.ptr(l2.min(4096));
                        a[3] = l2;
                    }
                    nr::CORE_TLOGS => {
                        let l2 = self.len();
                        a[0] = p;
                        a[1] = len;
                        a[2] = self.ptr(l2.min(4096));
                        a[3] = l2;
                        a[4] = self.out();
                    }
                    // core_stats(target, buf, len, *n): the count's place
                    // is the fourth.
                    nr::CORE_STATS => {
                        a[1] = p;
                        a[2] = len;
                        a[3] = self.out();
                    }
                    _ => {
                        a[1] = p;
                        a[2] = len;
                        a[3] = self.r.next();
                        a[4] = self.out();
                    }
                }
            }
            _ => {}
        }
        let r = unsafe { call6(n, a[0], a[1], a[2], a[3], a[4], a[5]) };
        self.count(n, r);
    }

    fn count(&mut self, n: u64, r: u64) {
        self.calls += 1;
        if let Some(t) = self.tried.get_mut(n as usize) {
            *t += 1;
        }
        if r == nr::SUCCESS {
            if let Some(o) = self.ok.get_mut(n as usize) {
                *o += 1;
            }
        }
    }

    /// The outside file's contents anywhere in the arena's data part.
    fn leaked(&self) -> Option<usize> {
        let m = &self.mem()[PATHS as usize..];
        m.windows(SECRET.len()).position(|w| w == SECRET)
    }
}

/// The calls it makes, as a weighted pool (repeats are weights).
const CALLS: [u64; 63] = [
    nr::ARGS_SIZES_GET, nr::ARGS_GET, nr::ENVIRON_SIZES_GET, nr::ENVIRON_GET, nr::CLOCK_RES_GET, nr::CLOCK_TIME_GET,
    nr::RANDOM_GET, nr::SCHED_YIELD, nr::POLL_ONEOFF, nr::POLL_ONEOFF, nr::FD_WRITE, nr::FD_READ, nr::FD_READ, nr::FD_READ,
    nr::FD_CLOSE, nr::FD_FDSTAT_GET, nr::FD_PRESTAT_GET, nr::FD_PRESTAT_DIR_NAME, nr::SOCK_ACCEPT, nr::SOCK_RECV, nr::SOCK_SEND,
    nr::SOCK_SHUTDOWN, nr::FD_FDSTAT_SET_FLAGS, nr::FD_ADVISE, nr::FD_FILESTAT_GET, nr::FD_PREAD, nr::FD_PREAD, nr::FD_READDIR,
    nr::FD_READDIR, nr::FD_SEEK, nr::FD_TELL, nr::PATH_FILESTAT_GET, nr::PATH_FILESTAT_GET, nr::PATH_OPEN, nr::PATH_OPEN,
    nr::PATH_OPEN, nr::PATH_OPEN, nr::PATH_OPEN, nr::MEM_MAP, nr::MEM_UNMAP, nr::MEM_PROTECT, nr::FUTEX_WAIT, nr::FUTEX_WAKE,
    nr::THREAD_SET_TLS, nr::TASK_FREEZE, nr::FD_PWRITE, nr::PATH_UNLINK_FILE, nr::FD_RENUMBER,
    nr::LINK_CONNECT, nr::NET_OPEN, nr::NET_CLAIM, nr::NET_TAKE, nr::NET_SEND, nr::NET_INFO, nr::NET_BLOCK,
    nr::CORE_LOAD, nr::CORE_LOGS, nr::CORE_STATS, nr::CORE_TNONCE, nr::CORE_TLOGS, nr::CORE_TSHIP,
    nr::CORE_CODEWANT, nr::CORE_CODE,
];

fn clock_ns(id: u64) -> u64 {
    let mut t: u64 = 0;
    unsafe { call(nr::CLOCK_TIME_GET, &[id, 1, &mut t as *mut u64 as u64]) };
    t
}

fn arg_u64(args: &[u8], key: &[u8]) -> Option<u64> {
    for w in args.split(|&c| c == 0 || c == b' ') {
        if w.len() > key.len() && w.starts_with(key) {
            let mut v: u64 = 0;
            for &c in &w[key.len()..] {
                if !c.is_ascii_digit() {
                    return None;
                }
                v = v.wrapping_mul(10).wrapping_add(u64::from(c - b'0'));
            }
            return Some(v);
        }
    }
    None
}

#[no_mangle]
extern "C" fn cap_main(_sp: *const u64) -> ! {
    let mut ptrs = [0u64; 16];
    let mut buf = [0u8; 512];
    let _ = args_get(&mut ptrs, &mut buf);
    let secs = arg_u64(&buf, b"secs=").unwrap_or(30);
    let seed = arg_u64(&buf, b"seed=").unwrap_or(1) | 1;

    // The arena, with a guard page each side.
    let mut at: u64 = 0;
    let e = unsafe { call(nr::MEM_MAP, &[ARENA + 2 * PAGE, nr::PROT_READ | nr::PROT_WRITE, &mut at as *mut u64 as u64]) };
    if e != nr::SUCCESS {
        say!("FAIL  capfuzz: no arena (errno {e})");
        proc_exit(1);
    }
    let g1 = unsafe { call(nr::MEM_PROTECT, &[at, PAGE, 0]) };
    let g2 = unsafe { call(nr::MEM_PROTECT, &[at + PAGE + ARENA, PAGE, 0]) };
    if g1 != nr::SUCCESS || g2 != nr::SUCCESS {
        say!("FAIL  capfuzz: no guard pages (errno {g1}, {g2})");
        proc_exit(1);
    }
    let mut net: u32 = u32::MAX;
    let e = unsafe { call(nr::NET_OPEN, &[&mut net as *mut u32 as u64]) };
    if e != nr::SUCCESS {
        say!("FAIL  capfuzz: no network descriptor with tcp=own (errno {e})");
        proc_exit(1);
    }
    let mut f = Fuzz { r: Rng(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1), arena: at + PAGE, victims: [(0, 0); 8], net: u64::from(net), calls: 0, ok: [0; 96], tried: [0; 96] };
    say!("capfuzz: seed {seed}, {secs} s, arena at {:#x}", f.arena);

    let start = clock_ns(nr::CLOCK_MONOTONIC);
    let end = start.saturating_add(secs.saturating_mul(1_000_000_000));
    let mut last = start;
    loop {
        for _ in 0..64 {
            f.one();
            if let Some(o) = f.leaked() {
                // On a line of its own: the bytes it wrote to its log before may not end one.
                say!("\nFAIL  capfuzz: the outside file's contents are in its memory (arena offset {}), after call {}", o + PATHS as usize, f.calls);
                proc_exit(1);
            }
        }
        let now = clock_ns(nr::CLOCK_MONOTONIC);
        if now >= end {
            break;
        }
        if now.saturating_sub(last) >= 10_000_000_000 {
            say!("capfuzz: {} calls", f.calls);
            last = now;
        }
    }
    let mut l = Line { b: [0; 512], n: 0 };
    let _ = write!(l, "capfuzz: done: {} calls; succeeded (call:times):", f.calls);
    for (k, &o) in f.ok.iter().enumerate() {
        if o > 0 {
            let _ = write!(l, " {k}:{o}");
        }
    }
    say!("{}", core::str::from_utf8(&l.b[..l.n]).unwrap_or("?"));
    proc_exit(0)
}
