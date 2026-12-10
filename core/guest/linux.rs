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
pub const EIO: i64 = 5;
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

/// How many distinct unsupported system call numbers one run of a process
/// has reported on the console (each once). The list they are remembered in
/// must stay small: without a cap a process could grow it one number at a
/// time until one growth step asked for more than its heap share and its
/// reserve segment hold, which stops the machine (`guest/hostile.sh`).
const UNKNOWN_LOGGED: usize = 32;

/// Per-run state of the Linux process: reset on every (re)start of the app.
pub struct Proc {
    /// This process is the TCP server (`netd`): it may call the core's two netd calls.
    pub is_netd: bool,
    /// The brk heap and the mmap area (verified, `vmem.rs`).
    mm: crate::vmem::Mm,
    rng: u64,
    /// When a `getrandom` that is waiting for the entropy device should be
    /// tried again (0: none is waiting, or the device has been silent long
    /// enough for the scheduler's usual pace to do).
    rand_retry: u64,
    seen_unknown: Vec<u64>,
    fds: Fds,
    args: Vec<String>,
    /// The environment (`KEY=VALUE` each), from its `env=` files.
    env: Vec<String>,
    /// CPU time this run has used at EL0, all threads (µs); kept by the
    /// scheduler, read by CLOCK_PROCESS_CPUTIME_ID.
    pub cpu_us: u64,
}

/// The most bytes a process's environment may take on its stack, strings
/// and pointers together (the stack is 1 MiB; Linux allows a quarter of it).
pub const ENV_MAX: usize = 256 * 1024;

impl Proc {
    /// `args` is the program's argv; `ports`, if set, are the only TCP ports
    /// it may bind; `outs` the only destinations it may connect to (none if
    /// unset); `conns` its cap on open connections, if not the default.
    pub fn new(held: crate::Held, image_end: u64, win_end: u64, seed: u64, args: Vec<String>, ports: Option<Vec<u16>>, outs: Option<Vec<u64>>, conns: Option<usize>, owner: u8, tenant: u8, disk_cap: u64) -> Proc {
        let is_netd = args.first().is_some_and(|a| a == "netd");
        crate::netstack::mark_netd(owner, is_netd);
        Proc { is_netd, mm: crate::vmem::Mm::new(image_end, win_end), rng: seed | 1, rand_retry: 0, seen_unknown: Vec::new(), fds: Fds::new(held, ports, outs.unwrap_or_default(), conns, owner, tenant, disk_cap), args, env: Vec::new(), cpu_us: 0 }
    }

    /// Add the variables of the environment file `path` (one `KEY=VALUE`
    /// per line; blank lines and lines starting with `#` are skipped; a
    /// later `KEY` replaces an earlier one), read through this process's
    /// own view of the base image, so a tenant can name only its own
    /// `/secrets/<T>/` files. `Err` says why nothing was added: the file is
    /// not there, a line has no `=`, or the whole environment would be over
    /// `ENV_MAX`.
    pub fn load_env(&mut self, path: &str) -> Result<usize, &'static str> {
        let path = crate::vfs::normalize(path);
        let st = self.fds.vfs.stat(&path).ok_or("no such file")?;
        if st.dir || st.size as usize > ENV_MAX {
            return Err("not a file, or over the environment limit");
        }
        let raw = self.fds.vfs.read(&path, 0, st.size as usize).ok_or("unreadable")?;
        let text = core::str::from_utf8(&raw).map_err(|_| "not UTF-8")?;
        let mut env = self.env.clone();
        let mut n: usize = 0;
        for line in text.lines() {
            let line = line.trim_end_matches('\r');
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let (key, _) = line.split_once('=').ok_or("a line without '='")?;
            if key.is_empty() || line.contains('\0') {
                return Err("an empty name or a NUL byte");
            }
            env.retain(|e| e.split_once('=').map(|(k, _)| k) != Some(key));
            env.push(String::from(line));
            n = n.saturating_add(1);
        }
        // Each variable is its bytes, a NUL and an 8-byte pointer.
        let size = env.iter().fold(0usize, |t, e| t.saturating_add(e.len()).saturating_add(9));
        if size > ENV_MAX {
            return Err("the environment would be over its limit (256 KiB)");
        }
        self.env = env;
        Ok(n)
    }

    /// What a process holds between its end and its restart: nothing of its
    /// old files, sockets or arguments.
    pub fn stopped(owner: u8) -> Proc {
        crate::netstack::mark_netd(owner, false);
        Proc { is_netd: false, mm: crate::vmem::Mm::new(0, 0), rng: 1, rand_retry: 0, seen_unknown: Vec::new(), fds: Fds::stopped(owner), args: Vec::new(), env: Vec::new(), cpu_us: 0 }
    }

    /// The value of an argument written `name=value` (the container manager's
    /// settings travel on the command line).
    /// The TCP and UDP ports this process may bind, if it is restricted.
    pub fn allowed_ports(&self) -> Option<&[u16]> {
        self.fds.allowed_ports()
    }

    /// Give this process the connection `h` the core accepted for it.
    pub fn adopt_stream(&mut self, h: usize) -> i64 {
        self.fds.adopt_stream(h)
    }

    pub fn arg(&self, name: &str) -> Option<&str> {
        self.args.iter().find_map(|a| a.strip_prefix(name)?.strip_prefix('='))
    }

    /// The 16 `AT_RANDOM` bytes of a start (the C library seeds its stack
    /// protector from them): from the entropy device. A start cannot be
    /// retried as a call can, so if the device does not answer within
    /// `START_WAIT_US` the bytes come from the seeded generator, and the core
    /// says so. `getrandom` never does that (below).
    fn start_random(&mut self, held: crate::Held) -> [u8; 16] {
        let mut b = [0u8; 16];
        match crate::entropy_locked(held, &mut b, crate::entropy::START_WAIT_US) {
            crate::entropy::Fill::Done => return b,
            crate::entropy::Fill::NoDevice => {} // said once, at boot
            crate::entropy::Fill::NotYet | crate::entropy::Fill::Failed => crate::println!(
                "core: process {}: the entropy device did not answer at its start; its AT_RANDOM bytes (the stack protector's seed) are NOT cryptographically secure",
                self.fds.owner()
            ),
        }
        self.weak(&mut b);
        b
    }

    /// Bytes from the seeded generator. NOT cryptographically secure.
    fn weak(&mut self, out: &mut [u8]) {
        for c in out.chunks_mut(8) {
            let r = self.splitmix().to_le_bytes();
            for (d, s) in c.iter_mut().zip(r.iter()) {
                *d = *s;
            }
        }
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
    /// `None` if it does not fit in the stack (the arguments are at most 4
    /// KiB of staged text and the environment at most `ENV_MAX`, so it
    /// always fits in the 1 MiB stack).
    pub fn initial_stack(&mut self, held: crate::Held, phdr: u64, phent: u64, phnum: u64, entry: u64, vdso: Option<u64>) -> Option<u64> {
        let mut top = STACK_TOP;
        let put = |bytes: &[u8], top: &mut u64| -> Option<u64> {
            *top = top.checked_sub(bytes.len() as u64).filter(|&t| t >= STACK_BOTTOM)?;
            sys::write_user(crate::cur_pm(), *top, bytes.len() as u64, bytes).then_some(*top)
        };
        let random = self.start_random(held);
        let at_random = put(&random, &mut top)?;
        let mut argv: Vec<u64> = Vec::new();
        for a in self.args.iter().rev() {
            let mut b = a.clone().into_bytes();
            b.push(0);
            argv.push(put(&b, &mut top)?);
        }
        argv.reverse();
        let mut envp: Vec<u64> = Vec::new();
        for e in self.env.iter().rev() {
            let mut b = e.clone().into_bytes();
            b.push(0);
            envp.push(put(&b, &mut top)?);
        }
        envp.reverse();
        top &= !0xf;
        let mut auxv: Vec<(u64, u64)> = alloc::vec![
            (3, phdr),     // AT_PHDR
            (4, phent),    // AT_PHENT
            (5, phnum),    // AT_PHNUM
            (6, PAGE),     // AT_PAGESZ
            (9, entry),    // AT_ENTRY
            (23, 0),       // AT_SECURE
            (25, at_random), // AT_RANDOM
        ];
        if let Some(a) = vdso {
            auxv.push((33, a)); // AT_SYSINFO_EHDR: the vDSO (vdso.rs)
        }
        auxv.push((0, 0)); // AT_NULL
        let mut words: Vec<u64> = alloc::vec![argv.len() as u64];
        words.extend(&argv);
        words.push(0); // argv NULL
        words.extend(&envp);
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

    /// The latest time a call that would block must be tried again, even
    /// if nothing has changed (an `epoll_wait` timeout; `u64::MAX`: none).
    pub fn wait_deadline(&self) -> u64 {
        let d = self.fds.wait_deadline();
        // A `getrandom` waiting for a request the entropy device has only
        // just been given: the answer is usually there within a millisecond.
        // (A time that has passed is no hint.)
        if self.rand_retry > arch::now_us() { d.min(self.rand_retry) } else { d }
    }

    /// Call `n` of this process, on its own core. `big` is the lock, taken
    /// only by the calls that reach the network, the logs, the entropy
    /// device or a volume; the rest touch nothing but this process.
    pub fn syscall(&mut self, big: &mut crate::Big, n: u64, a: [u64; 6]) -> Out {
        // The calls that reach the network stack (a descriptor call only
        // for a socket), and those that reach the logs (stdout, stderr), the
        // entropy device (getrandom) or the volume (the syncs).
        let on_net = match n {
            63 | 64 | 65 | 66 | 57 => self.fds.on_net(a[0] as i64),
            198 | 200 | 201 | 202 | 242 | 204 | 205 | 0x1000 | 0x1001 | 0x1101 | 203 | 206 | 207 | 209 | 210 | 211 | 212 | 22 => true,
            _ => false,
        };
        let held = match n {
            64 | 66 if a[0] <= 2 => big.held(),
            278 | 81 | 82 | 83 | 267 => big.held(),
            _ => None,
        };
        let mut none: Option<NetStack> = None;
        // A TCP server's message (0x1001) does not look at the card; the rest
        // do, and look before the lock (`Big::net_polled`).
        let net: &mut Option<NetStack> = match (on_net, n) {
            (false, _) => &mut none,
            (true, 0x1001) => big.net(),
            (true, _) => big.net_polled(),
        };
        let r: i64 = match n {
            // ---------------------------------------------------- process --
            // exit, exit_group, clone, futex, gettid, getpid, set_tid_address,
            // nanosleep, sched_yield, getcpu: the core's thread layer
            // (`thread_syscall` in core.rs), before this.
            129 | 130 | 131 => return Out::Exit(134), // kill/tkill/tgkill: abort() raising SIGABRT on itself
            174 | 175 | 176 | 177 => 0, // getuid, geteuid, getgid, getegid
            // ----------------------------------------------------- memory --
            // Memory: verified handlers (vmem.rs), no panic or wraparound for any arguments.
            214 => self.mm.brk(&mut Cur, a[0]),
            222 => self.mm.mmap(&mut Cur, a[1], a[2], a[3], a[4]),
            215 => self.mm.munmap(&mut Cur, a[0], a[1]),
            216 => self.mm.mremap(&mut Cur, a[0], a[1], a[2], a[3]),
            226 => self.mm.mprotect(&mut Cur, a[0], a[1], a[2]),
            233 => self.mm.madvise(&mut Cur, a[0], a[1], a[2]),
            // ----------------------------------------------------- stdio ---
            64 if a[0] > 2 => self.fds.write(net, a[0] as i64, a[1], a[2], false),
            64 => match held {
                Some(h) => self.write(h, a[0], a[1], a[2]),
                None => -EIO,
            },
            66 if a[0] > 2 => self.fds.vectored(net, a[0] as i64, a[1], a[2], false, true),
            66 => match held {
                Some(h) => self.writev(h, a[0], a[1], a[2]),
                None => -EIO,
            },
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
            209 => self.fds.getsockopt(net, a[0] as i64, a[1], a[2], a[3], a[4]),
            210 => self.fds.shutdown(net, a[0] as i64, a[1]),
            211 => self.fds.msg(net, a[0] as i64, a[1], a[2], true),
            212 => self.fds.msg(net, a[0] as i64, a[1], a[2], false),
            23 => self.fds.dup(a[0] as i64),
            // --------------------------------------- the container's files --
            56 => self.fds.openat(a[0] as i32 as i64, a[1], a[2]),
            62 => self.fds.lseek(a[0] as i64, a[1] as i64, a[2]),
            67 => self.fds.pio(a[0] as i64, a[1], a[2], a[3], false),
            68 => self.fds.pio(a[0] as i64, a[1], a[2], a[3], true),
            61 => self.fds.getdents(a[0] as i64, a[1], a[2]),
            79 => self.fds.statat(a[0] as i32 as i64, a[1], a[2], a[3]),
            80 => self.fds.fstat(a[0] as i64, a[1]),
            35 => self.fds.unlinkat(a[0] as i32 as i64, a[1], a[2]),
            34 => self.fds.mkdirat(a[0] as i32 as i64, a[1]),
            46 => self.fds.ftruncate(a[0] as i64, a[1]),
            // fsync, fdatasync, sync, syncfs: /data to the process's volume, if any
            81 | 82 | 83 | 267 => match held {
                Some(h) => self.fds.sync(h),
                None => -EIO,
            },
            38 => self.fds.renameat(a[0] as i32 as i64, a[1], a[2] as i32 as i64, a[3], 0),
            276 => self.fds.renameat(a[0] as i32 as i64, a[1], a[2] as i32 as i64, a[3], a[4]),
            17 => self.fds.getcwd(a[0], a[1]),
            78 => self.fds.readlinkat(a[0] as i32 as i64, a[1]),
            19 => self.fds.eventfd(a[0], a[1]),
            199 => self.fds.socketpair(a[0], a[1], a[3]),
            20 => self.fds.epoll_create(),
            21 => self.fds.epoll_ctl(a[0] as i64, a[1], a[2] as i64, a[3]),
            22 => self.fds.epoll_wait(net, a[0] as i64, a[1], a[2], a[3] as i32 as i64),
            73 => self.ppoll(a[0], a[1]),
            // ------------------------------------------------------- time --
            113 => self.clock_gettime(a[0], a[1]),
            114 => self.clock_getres(a[1]),
            169 => self.gettimeofday(a[0]),
            // ------------------------------------------------------ random --
            278 => match held {
                Some(h) => self.getrandom(h, a[0], a[1], a[2]),
                None => -EIO,
            },
            // ------------------------------------------------------ misc ----
            134 | 135 | 132 => 0, // rt_sigaction, rt_sigprocmask, sigaltstack
            167 => 0,             // prctl
            160 => self.uname(a[0]),
            261 => -ENOSYS,       // prlimit64
            _ => {
                if self.seen_unknown.len() < UNKNOWN_LOGGED && !self.seen_unknown.contains(&n) {
                    self.seen_unknown.push(n);
                    crate::println!("linux: unsupported syscall {n} -> ENOSYS");
                    if self.seen_unknown.len() == UNKNOWN_LOGGED {
                        crate::println!("linux: no more unsupported syscalls of this process are reported until it restarts");
                    }
                }
                -ENOSYS
            }
        };
        if r == YIELD { Out::Yield } else { Out::Ret(r) }
    }

    // ------------------------------------------------------------- stdio ---

    fn write(&mut self, held: crate::Held, fd: u64, buf: u64, len: u64) -> i64 {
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
                crate::rt::console(|| b.iter().copied().for_each(arch::putc));
                crate::log_locked(held, self.fds.owner() as usize, &b);
                b.len() as i64
            }
            None => -EFAULT,
        }
    }

    fn writev(&mut self, held: crate::Held, fd: u64, iov: u64, cnt: u64) -> i64 {
        if fd != 1 && fd != 2 {
            return -EBADF;
        }
        let v = match abi::read_iovecs(crate::cur_pm(), iov, cnt, 1024) {
            Ok(v) => v,
            Err(e) => return e.wrapping_neg(),
        };
        let mut total = 0i64;
        for (base, len) in v {
            let r = self.write(held, fd, base, len);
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

    fn clock_gettime(&mut self, clock: u64, tp: u64) -> i64 {
        // CLOCK_REALTIME (0) and CLOCK_REALTIME_COARSE (5) are wall-clock
        // time, from the real-time clock read at boot; every other clock
        // counts from boot.
        // CLOCK_PROCESS_CPUTIME_ID (2) and CLOCK_THREAD_CPUTIME_ID (3) are
        // the CPU time this run of the process has used at EL0 (the thread
        // clock is the process's too).
        let us = match clock {
            0 | 5 => arch::wall_us(),
            2 | 3 => self.cpu_us,
            _ => arch::now_us(),
        };
        let mut b = [0u8; 16];
        b[..8].copy_from_slice(&(us / 1_000_000).to_le_bytes());
        b[8..].copy_from_slice(&((us % 1_000_000) * 1000).to_le_bytes());
        if sys::write_user(crate::cur_pm(), tp, 16, &b) { 0 } else { -EFAULT }
    }

    /// clock_getres: every clock is kept in microseconds (`clock_gettime`).
    /// A null `res` only asks whether the clock exists.
    fn clock_getres(&mut self, res: u64) -> i64 {
        let mut b = [0u8; 16];
        b[8..].copy_from_slice(&1000u64.to_le_bytes());
        if res == 0 || sys::write_user(crate::cur_pm(), res, 16, &b) { 0 } else { -EFAULT }
    }

    /// uname(buf): what this machine is, as six 65-byte fields: the core
    /// answers to Linux system calls on aarch64, so programs that check
    /// (CPython's `platform`, `os.uname`) see that.
    fn uname(&mut self, buf: u64) -> i64 {
        let mut u = [0u8; 6 * 65];
        for (i, f) in [&b"Linux"[..], b"core", b"6.1.0-lab-core", b"#1 lab isolation core", b"aarch64", b"(none)"].iter().enumerate() {
            u[i * 65..i * 65 + f.len()].copy_from_slice(f);
        }
        if sys::write_user(crate::cur_pm(), buf, u.len() as u64, &u) { 0 } else { -EFAULT }
    }

    /// gettimeofday(tv, tz): wall-clock seconds and microseconds; the time
    /// zone (obsolete) is not written.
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

    /// `getrandom`: at most 256 bytes a call, from the entropy device, each
    /// byte given to one caller.
    ///
    /// When the device has not answered, the caller gets no bytes from
    /// anywhere else. It waits (the call is retried after the others have
    /// run, as Linux blocks until its pool is ready), or with
    /// `GRND_NONBLOCK` gets `EAGAIN`. A device that broke its protocol is
    /// `EIO`. Only a caller that passed `GRND_INSECURE`, which asks for
    /// bytes at once whether or not they are good, gets the seeded
    /// generator's instead. On a machine with no entropy device at all,
    /// every caller does, and the core says so (at boot, and once per run of
    /// each process that asks).
    fn getrandom(&mut self, held: crate::Held, buf: u64, len: u64, flags: u64) -> i64 {
        const GRND_NONBLOCK: u64 = 1;
        const GRND_INSECURE: u64 = 4;
        let len = len.min(crate::entropy::MAX_FILL as u64);
        if !crate::user_can(buf, len, true) {
            return -EFAULT;
        }
        let mut v = alloc::vec![0u8; len as usize];
        match crate::entropy_locked(held, &mut v, crate::entropy::CALL_WAIT_US) {
            crate::entropy::Fill::Done => {}
            crate::entropy::Fill::NoDevice => {
                self.weak(&mut v);
                // (The notice shares the list of reported numbers: it may take
                // the one slot past `UNKNOWN_LOGGED`.)
                if self.seen_unknown.len() <= UNKNOWN_LOGGED && !self.seen_unknown.contains(&278) {
                    self.seen_unknown.push(278);
                    crate::println!("linux: getrandom without virtio-rng is NOT cryptographically secure");
                }
            }
            crate::entropy::Fill::NotYet | crate::entropy::Fill::Failed if flags & GRND_INSECURE != 0 => self.weak(&mut v),
            crate::entropy::Fill::NotYet if flags & GRND_NONBLOCK != 0 => return -EAGAIN,
            crate::entropy::Fill::NotYet => {
                self.rand_retry = crate::entropy::retry_us().map_or(0, |us| arch::now_us().saturating_add(us));
                return YIELD;
            }
            crate::entropy::Fill::Failed => return -EIO,
        }
        if sys::write_user(crate::cur_pm(), buf, len, &v) { len as i64 } else { -EFAULT }
    }
}
