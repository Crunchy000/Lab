//! Linux-style system calls (aarch64 numbering, `svc #0`) for the isolation
//! core, so that ordinary `std` programs built for
//! `aarch64-unknown-linux-musl` run at EL0 unmodified.
//!
//! Unverified dispatch over verified checks: every pointer the app passes is
//! read or written only through `sys::read_user`, `sys::write_user` and
//! `sys::clear_user`, which refuse anything outside the app region. The
//! memory calls (brk, mmap, munmap, mremap, mprotect, madvise) are verified
//! whole in `vmem.rs`: no panic or wraparound for any arguments, and memory
//! handed out only from the brk heap and the mmap area, through the
//! process's verified page map (`mmu.rs`).
//!
//! Supported (everything else returns ENOSYS, and the first use of each is
//! logged): brk, mmap/munmap/mremap/mprotect/madvise, read/write/writev on
//! stdin/stdout/stderr, clock_gettime, getrandom, signals (accepted and
//! ignored), ppoll (for std's startup check), ioctl/fcntl (answered for the
//! std fds). Threads (clone, futex, exit vs exit_group, gettid, sleeps) are
//! the core's own (`thread_syscall` in core.rs, over the verified
//! `threads.rs`).
//!
//! Sockets (TCP), epoll and eventfd live in `sock.rs`.
//!


use alloc::string::String;
use alloc::vec::Vec;

use crate::netstack::NetStack;
use crate::sock::Fds;
use crate::{abi, arch, sys};

pub const ENOENT: i64 = 2;
pub const EBADF: i64 = 9;
pub const EAGAIN: i64 = 11;
pub const ENOMEM: i64 = 12;
pub const EFAULT: i64 = 14;
pub const EINVAL: i64 = 22;
pub const ENOTTY: i64 = 25;
pub const ENOSYS: i64 = 38;
pub const ETIMEDOUT: i64 = 110;

pub use crate::vmem::{BRK_BASE_MIN, BRK_LIMIT, MMAP_LIMIT, MMAP_START, PAGE, STACK_BOTTOM, STACK_TOP};

/// The current process's address space, for the verified memory handlers
/// (`vmem.rs`). Trusted: each method forwards to the core or to the verified
/// user-copy functions, which check the range again.
struct Cur;

impl crate::vmem::Space for Cur {
    fn set_pages(&mut self, addr: u64, len: u64, perm: u8) {
        crate::set_pages(addr, len, perm)
    }

    fn page_perm(&self, addr: u64) -> u8 {
        crate::page_perm(addr)
    }

    fn clear(&mut self, addr: u64, len: u64) -> bool {
        sys::clear_user(crate::cur_pm(), addr, len)
    }

    fn copy(&mut self, dst: u64, src: u64, len: u64) -> bool {
        match sys::read_user(crate::cur_pm(), src, len) {
            Some(v) => sys::write_user(crate::cur_pm(), dst, len, &v),
            None => false,
        }
    }
}

pub enum Out {
    Ret(i64),
    Exit(u64),
    /// Nothing to do yet (an `epoll_wait` that would block): run someone
    /// else, then retry the same system call.
    Yield,
}

/// What a syscall returns internally to ask for `Out::Yield`.
pub const YIELD: i64 = i64::MIN;

/// Per-run state of the Linux process: reset on every (re)start of the app.
pub struct Proc {
    /// This process is the TCP server (`netd`): it may call the core's two netd calls.
    pub is_netd: bool,
    /// The brk heap and the mmap area (verified, `vmem.rs`).
    mm: crate::vmem::Mm,
    rng: u64,
    seen_unknown: Vec<u64>,
    fds: Fds,
    args: Vec<String>,
}

impl Proc {
    /// `args` is the program's argv; `ports`, if set, are the only TCP ports
    /// it may bind.
    pub fn new(image_end: u64, seed: u64, args: Vec<String>, ports: Option<Vec<u16>>, owner: u8) -> Proc {
        let is_netd = args.first().is_some_and(|a| a == "netd");
        Proc { is_netd, mm: crate::vmem::Mm::new(image_end), rng: seed | 1, seen_unknown: Vec::new(), fds: Fds::new(ports, owner), args }
    }

    /// What a process holds between its end and its restart: nothing of its
    /// old files, sockets or arguments.
    pub fn stopped(owner: u8) -> Proc {
        Proc { is_netd: false, mm: crate::vmem::Mm::new(0), rng: 1, seen_unknown: Vec::new(), fds: Fds::stopped(owner), args: Vec::new() }
    }

    /// The value of an argument written `name=value` (the container manager's
    /// settings travel on the command line).
    /// The TCP and UDP ports this process may bind, if it is restricted.
    pub fn allowed_ports(&self) -> Option<&[u16]> {
        self.fds.allowed_ports()
    }

    pub fn arg(&self, name: &str) -> Option<&str> {
        self.args.iter().find_map(|a| a.strip_prefix(name)?.strip_prefix('='))
    }

    fn next_rand(&mut self) -> u64 {
        // Real entropy when the machine has a virtio-rng device.
        let mut b = [0u8; 8];
        if crate::entropy::fill(&mut b) {
            return u64::from_le_bytes(b);
        }
        self.splitmix()
    }

    fn splitmix(&mut self) -> u64 {
        // splitmix64, mixed with the counter each call. NOT secure.
        self.rng = self.rng.wrapping_add(0x9e37_79b9_7f4a_7c15).wrapping_add(arch::now_us());
        let mut z = self.rng;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    /// The initial stack for a static musl program (argc, argv, envp, auxv),
    /// built through the verified `write_user`. Returns the initial SP, or
    /// `None` if it does not fit in the stack (the arguments are at most 512
    /// bytes of staged text, so it always fits).
    pub fn initial_stack(&mut self, phdr: u64, phent: u64, phnum: u64, entry: u64) -> Option<u64> {
        let mut top = STACK_TOP;
        let put = |bytes: &[u8], top: &mut u64| -> Option<u64> {
            *top = top.checked_sub(bytes.len() as u64).filter(|&t| t >= STACK_BOTTOM)?;
            sys::write_user(crate::cur_pm(), *top, bytes.len() as u64, bytes).then_some(*top)
        };
        let random = (self.next_rand() as u128 | (self.next_rand() as u128) << 64).to_le_bytes();
        let at_random = put(&random, &mut top)?;
        let mut argv: Vec<u64> = Vec::new();
        for a in self.args.iter().rev() {
            let mut b = a.clone().into_bytes();
            b.push(0);
            argv.push(put(&b, &mut top)?);
        }
        argv.reverse();
        top &= !0xf;
        let auxv: [(u64, u64); 8] = [
            (3, phdr),     // AT_PHDR
            (4, phent),    // AT_PHENT
            (5, phnum),    // AT_PHNUM
            (6, PAGE),     // AT_PAGESZ
            (9, entry),    // AT_ENTRY
            (23, 0),       // AT_SECURE
            (25, at_random), // AT_RANDOM
            (0, 0),        // AT_NULL
        ];
        let mut words: Vec<u64> = alloc::vec![argv.len() as u64];
        words.extend(&argv);
        words.push(0); // argv NULL
        words.push(0); // envp NULL
        for (k, v) in auxv {
            words.push(k);
            words.push(v);
        }
        let mut bytes: Vec<u8> = Vec::new();
        for w in &words {
            bytes.extend_from_slice(&w.to_le_bytes());
        }
        top = top.checked_sub(bytes.len() as u64)? & !0xf;
        if top < STACK_BOTTOM || !sys::write_user(crate::cur_pm(), top, bytes.len() as u64, &bytes) {
            return None;
        }
        Some(top)
    }

    fn user_str(&self, addr: u64, len: u64) -> Option<Vec<u8>> {
        sys::read_user(crate::cur_pm(), addr, len)
    }

    /// The app is gone: give its sockets back to the stack.
    pub fn teardown(&mut self, net: &mut Option<NetStack>) {
        self.fds.close_all(net);
    }

    pub fn syscall(&mut self, net: &mut Option<NetStack>, n: u64, a: [u64; 6]) -> Out {
        let r: i64 = match n {
            // ---------------------------------------------------- process --
            // exit, exit_group, clone, futex, gettid, getpid, set_tid_address,
            // nanosleep, sched_yield, getcpu: the core's thread layer
            // (`thread_syscall` in core.rs), before this.
            // kill/tkill/tgkill, always aimed at the caller's own container
            // (there is nothing else it can name). Signals whose default
            // action is to be ignored (SIGCHLD, SIGURG, SIGWINCH), and signal
            // 0 (a liveness probe), return 0: the Go runtime sends SIGURG to
            // its own threads to preempt goroutines, and that is only a hint.
            // Anything else (abort() raising SIGABRT) ends the process as
            // the signal's default action would.
            129 | 130 | 131 => {
                let sig = if n == 131 { a[2] } else { a[1] };
                match sig {
                    0 | 17 | 23 | 28 => 0,
                    1..=64 => return Out::Exit(128 + sig),
                    _ => -EINVAL,
                }
            }
            174 | 175 | 176 | 177 => 0, // getuid, geteuid, getgid, getegid
            // ----------------------------------------------------- memory --
            // Memory: verified handlers (vmem.rs), no panic or wraparound for any arguments.
            214 => self.mm.brk(&mut Cur, a[0]),
            222 => self.mm.mmap(&mut Cur, a[0], a[1], a[2], a[3], a[4]),
            215 => self.mm.munmap(&mut Cur, a[0], a[1]),
            216 => self.mm.mremap(&mut Cur, a[0], a[1], a[2], a[3]),
            226 => self.mm.mprotect(&mut Cur, a[0], a[1], a[2]),
            233 => self.mm.madvise(&mut Cur, a[0], a[1], a[2]),
            // ----------------------------------------------------- stdio ---
            64 if a[0] > 2 => self.fds.write(net, a[0] as i64, a[1], a[2], false),
            64 => self.write(a[0], a[1], a[2]),
            66 if a[0] > 2 => self.fds.vectored(net, a[0] as i64, a[1], a[2], false, true),
            66 => self.writev(a[0], a[1], a[2]),
            63 => if a[0] == 0 { 0 } else { self.fds.read(net, a[0] as i64, a[1], a[2], false) }, // stdin is at EOF
            65 => self.fds.vectored(net, a[0] as i64, a[1], a[2], false, false),
            57 => self.fds.close(net, a[0] as i64),
            25 => if a[0] < 3 { 0 } else { self.fds.fcntl(a[0] as i64, a[1], a[2]) },
            29 => if a[1] == 0x5421 { self.fds.fionbio(a[0] as i64, a[2]) } else { -ENOTTY },
            // ------------------------------------------- sockets, epoll ----
            198 => self.fds.socket(net, a[0], a[1]),
            200 => self.fds.bind(net, a[0] as i64, a[1], a[2]),
            201 => self.fds.listen(net, a[0] as i64),
            202 => self.fds.accept(net, a[0] as i64, a[1], a[2], 0),
            242 => self.fds.accept(net, a[0] as i64, a[1], a[2], a[3]),
            204 => self.fds.getsockname(net, a[0] as i64, a[1], a[2], false),
            205 => self.fds.getsockname(net, a[0] as i64, a[1], a[2], true),
            0x1000 if self.is_netd => match net.as_mut() {
                None => -ENOSYS,
                Some(n) => match n.netd_recv(self.fds.owner(), a[2]) {
                    None => YIELD,
                    Some(None) => 0,
                    Some(Some(m)) if m.len() as u64 <= a[1] => if sys::write_user(crate::cur_pm(), a[0], m.len() as u64, &m) { m.len() as i64 } else { -EFAULT },
                    Some(Some(_)) => -90, // EMSGSIZE
                },
            },
            0x1001 if self.is_netd => match (net.as_mut(), sys::read_user(crate::cur_pm(), a[0], a[1].min(20_000))) {
                (Some(n), Some(m)) => {
                    n.netd_send(self.fds.owner(), &m);
                    0
                }
                (_, None) => -EFAULT,
                _ => -ENOSYS,
            },
            // UDP rings (this core's own ABI, see `sock.rs`).
            0x1100 => self.fds.ring_setup(a[0] as i64, a[1], a[2]),
            0x1101 => self.fds.ring_enter(net, a[0] as i64, a[1]),
            203 => self.fds.connect(net, a[0] as i64, a[1], a[2]),
            206 => self.fds.sendto(net, a[0] as i64, a[1], a[2], a[3], a[4], a[5]),
            207 => self.fds.recvfrom(net, a[0] as i64, a[1], a[2], a[3], a[4], a[5]),
            208 => if self.fds.has(a[0] as i64) { 0 } else { -EBADF }, // setsockopt: accepted
            209 => self.fds.getsockopt(a[0] as i64, a[1], a[2], a[3], a[4]),
            210 => self.fds.shutdown(net, a[0] as i64, a[1]),
            211 => self.fds.msg(net, a[0] as i64, a[1], a[2], true),
            212 => self.fds.msg(net, a[0] as i64, a[1], a[2], false),
            23 => self.fds.dup(a[0] as i64),
            // --------------------------------------- the container's files --
            56 => self.fds.openat(a[1], a[2]),
            62 => self.fds.lseek(a[0] as i64, a[1] as i64, a[2]),
            67 => self.fds.pio(a[0] as i64, a[1], a[2], a[3], false),
            68 => self.fds.pio(a[0] as i64, a[1], a[2], a[3], true),
            61 => self.fds.getdents(a[0] as i64, a[1], a[2]),
            79 => self.fds.statat(a[1], a[2]),
            80 => self.fds.fstat(a[0] as i64, a[1]),
            35 => self.fds.unlinkat(a[1], a[2]),
            34 => self.fds.mkdirat(a[1]),
            46 => self.fds.ftruncate(a[0] as i64, a[1]),
            82 | 83 => 0, // fsync, fdatasync: memory is the storage
            17 => self.fds.getcwd(a[0], a[1]),
            19 => self.fds.eventfd(a[0], a[1]),
            20 => self.fds.epoll_create(),
            21 => self.fds.epoll_ctl(a[0] as i64, a[1], a[2] as i64, a[3]),
            22 => self.fds.epoll_wait(net, a[0] as i64, a[1], a[2], a[3] as i32 as i64),
            73 => self.ppoll(a[0], a[1]),
            // ------------------------------------------------------- time --
            113 => self.clock_gettime(a[0], a[1]),
            169 => self.gettimeofday(a[0]),
            160 => self.uname(a[0]),
            // ------------------------------------------------------ random --
            278 => self.getrandom(a[0], a[1]),
            // ------------------------------------------------------ misc ----
            134 | 135 | 132 => 0, // rt_sigaction, rt_sigprocmask, sigaltstack
            167 => 0,             // prctl
            261 => -ENOSYS,       // prlimit64
            _ => {
                if !self.seen_unknown.contains(&n) {
                    self.seen_unknown.push(n);
                    crate::println!("linux: unsupported syscall {n} -> ENOSYS");
                }
                -ENOSYS
            }
        };
        if r == YIELD { Out::Yield } else { Out::Ret(r) }
    }

    // ------------------------------------------------------------- stdio ---

    fn write(&mut self, fd: u64, buf: u64, len: u64) -> i64 {
        if fd != 1 && fd != 2 {
            return -EBADF;
        }
        // The whole range must be readable app memory, whatever we then copy of it.
        if !crate::user_can(buf, len, false) {
            return -EFAULT;
        }
        // A short write past 64 KiB: the copy lives on the core's heap.
        let len = len.min(64 * 1024);
        match sys::read_user(crate::cur_pm(), buf, len) {
            Some(b) => {
                b.iter().copied().for_each(arch::putc);
                b.len() as i64
            }
            None => -EFAULT,
        }
    }

    fn writev(&mut self, fd: u64, iov: u64, cnt: u64) -> i64 {
        if fd != 1 && fd != 2 {
            return -EBADF;
        }
        let v = match abi::read_iovecs(crate::cur_pm(), iov, cnt, 1024) {
            Ok(v) => v,
            Err(e) => return e.wrapping_neg(),
        };
        let mut total = 0i64;
        for (base, len) in v {
            let r = self.write(fd, base, len);
            if r < 0 {
                return if total > 0 { total } else { r };
            }
            total = abi::add_total(total, r);
        }
        total
    }

    /// std calls ppoll on fds 0-2 at startup to find closed ones.
    fn ppoll(&mut self, fds: u64, n: u64) -> i64 {
        abi::ppoll_std(crate::cur_pm(), fds, n)
    }

    // -------------------------------------------------------------- time ---

    fn clock_gettime(&mut self, clk: u64, tp: u64) -> i64 {
        // REALTIME (0), REALTIME_COARSE (5), REALTIME_ALARM (8) and TAI (11)
        // are wall-clock time from the RTC; every other clock counts from boot.
        let us = if matches!(clk, 0 | 5 | 8 | 11) { arch::wall_us() } else { arch::now_us() };
        let mut b = [0u8; 16];
        b[..8].copy_from_slice(&(us / 1_000_000).to_le_bytes());
        b[8..].copy_from_slice(&((us % 1_000_000) * 1000).to_le_bytes());
        if sys::write_user(crate::cur_pm(), tp, 16, &b) { 0 } else { -EFAULT }
    }

    /// gettimeofday(tv, tz): wall-clock seconds and microseconds; no time zone.
    fn gettimeofday(&mut self, tv: u64) -> i64 {
        if tv == 0 {
            return 0;
        }
        let us = arch::wall_us();
        let mut b = [0u8; 16];
        b[..8].copy_from_slice(&(us / 1_000_000).to_le_bytes());
        b[8..].copy_from_slice(&(us % 1_000_000).to_le_bytes());
        if sys::write_user(crate::cur_pm(), tv, 16, &b) { 0 } else { -EFAULT }
    }

    /// uname(buf): six 65-byte fields. A Linux 6.1 release string, so that
    /// runtimes that gate features on the kernel version take the modern path.
    fn uname(&mut self, buf: u64) -> i64 {
        let mut b = [0u8; 6 * 65];
        for (i, f) in [&b"Linux"[..], b"core", b"6.1.0-lab-core", b"#1 SMP", b"aarch64", b"(none)"].iter().enumerate() {
            b[i * 65..i * 65 + f.len()].copy_from_slice(f);
        }
        if sys::write_user(crate::cur_pm(), buf, b.len() as u64, &b) { 0 } else { -EFAULT }
    }

    fn getrandom(&mut self, buf: u64, len: u64) -> i64 {
        let len = len.min(256);
        if !crate::user_can(buf, len, true) {
            return -EFAULT;
        }
        let mut v = alloc::vec![0u8; len as usize];
        if !crate::entropy::fill(&mut v) {
            // No virtio-rng: a seeded generator, NOT cryptographically secure.
            for c in v.chunks_mut(8) {
                let r = self.splitmix().to_le_bytes();
                c.copy_from_slice(&r[..c.len()]);
            }
            if !self.seen_unknown.contains(&278) {
                self.seen_unknown.push(278);
                crate::println!("linux: getrandom without virtio-rng is NOT cryptographically secure");
            }
        }
        if sys::write_user(crate::cur_pm(), buf, len, &v) { len as i64 } else { -EFAULT }
    }
}
