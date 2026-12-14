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

/// The capability ABI (`svc #2`): its calls use this module's per-task
/// record (`Proc`) and the memory handlers it shares with the Linux calls.
#[path = "cap.rs"]
pub mod cap;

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
    /// This process runs its own TCP (`tcp=own`): the frames for its ports
    /// come to it, and it sends its own, through the calls `0x1002..0x1008`
    /// (`own_call`).
    pub own_tcp: bool,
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
    /// Its descriptors in the capability ABI (`abi=cap`; `cap.rs`).
    cap: cap::Caps,
}

/// The most bytes a process's environment may take on its stack, strings
/// and pointers together (the stack is 1 MiB; Linux allows a quarter of it).
pub const ENV_MAX: usize = 256 * 1024;

impl Proc {
    /// `own_tcp`: the app runs its own TCP (tcp=own, or a lambda's copy).
    /// `args` is the program's argv; `ports`, if set, are the only TCP ports
    /// it may bind; `outs` the only destinations it may connect to (none if
    /// unset).
    pub fn new(held: crate::Held, image_end: u64, win_end: u64, seed: u64, own_tcp: bool, args: Vec<String>, ports: Option<Vec<u16>>, outs: Option<Vec<u64>>, owner: u8, tenant: u8, disk_cap: u64) -> Proc {
        crate::netstack::mark_own(owner, own_tcp);
        Proc { own_tcp, mm: crate::vmem::Mm::new(image_end, win_end), rng: seed | 1, rand_retry: 0, seen_unknown: Vec::new(), fds: Fds::new(held, ports, outs.unwrap_or_default(), owner, tenant, disk_cap), args, env: Vec::new(), cpu_us: 0, cap: cap::Caps::new(own_tcp) }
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
    /// A clone's record (`clone_of=`): the frozen template's memory state
    /// (its brk heap and mmap area, verified copy `vmem::Mm::copy`), its
    /// arguments and environment, and everything else fresh: its own
    /// generator seed, descriptors (the console only) and capabilities,
    /// as a new process would have, but for its capabilities: the
    /// template's table, each listener its copy for the clone (`listener`,
    /// `cap::Caps::for_clone`). Its memory is the template's, copied on
    /// write (`clones.rs`).
    #[allow(clippy::too_many_arguments)]
    pub fn for_clone(&self, held: crate::Held, seed: u64, own_tcp: bool, ports: Option<Vec<u16>>, outs: Option<Vec<u64>>, owner: u8, tenant: u8, disk_cap: u64, listener: impl Fn(usize) -> Option<usize>) -> Proc {
        crate::netstack::mark_own(owner, own_tcp);
        Proc {
            own_tcp,
            mm: self.mm.copy(),
            rng: seed | 1,
            rand_retry: 0,
            seen_unknown: Vec::new(),
            fds: Fds::new(held, ports, outs.unwrap_or_default(), owner, tenant, disk_cap),
            args: self.args.clone(),
            env: self.env.clone(),
            cpu_us: 0,
            cap: self.cap.for_clone(own_tcp, listener),
        }
    }

    /// A layer's start (`for_clone` of its template, then this): its own
    /// arguments in place of its template's, and its own listeners, as the
    /// lowest free descriptors in order (its template, a shared runtime,
    /// has none).
    /// Show a registry tenant's code at `vfs::CODE_ROOT`, read-only (its
    /// layer, and that layer's runs).
    pub fn mount_code(&mut self, tree: alloc::sync::Arc<crate::vfs::Tree>) {
        self.fds.vfs.mount_code(tree);
    }

    pub fn become_layer(&mut self, args: Vec<String>, listeners: Vec<usize>) {
        self.args = args;
        self.grant_listeners(listeners);
    }

    /// Its brk and the mmap area's reserved slots, as a saved layer keeps
    /// them (`vmem::Mm::saved_state`).
    pub fn saved_mm(&self) -> (u64, Vec<bool>) {
        self.mm.saved_state()
    }

    /// Its brk and reserved slots from a saved layer's (verified
    /// `vmem::Mm::restore_state`); false, and nothing changed, if they do
    /// not fit its memory map.
    pub fn restore_mm(&mut self, brk: u64, reserved: Vec<bool>) -> bool {
        self.mm.restore_state(brk, reserved)
    }

    /// Would `restore_mm` take these?
    pub fn mm_fits(&self, brk: u64, reserved: &[bool]) -> bool {
        self.mm.copy().restore_state(brk, reserved.to_vec())
    }

    pub fn stopped(owner: u8) -> Proc {
        crate::netstack::mark_own(owner, false);
        Proc { own_tcp: false, mm: crate::vmem::Mm::new(0, 0), rng: 1, rand_retry: 0, seen_unknown: Vec::new(), fds: Fds::stopped(owner), args: Vec::new(), env: Vec::new(), cpu_us: 0, cap: cap::Caps::none() }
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
        // A capability task holds ports only through its own TCP (the
        // gateway's network descriptor).
        self.fds.close_all(net, !crate::cap_only(self.fds.owner() as usize) || self.own_tcp);
        // Its ends of links, and the connections waiting on its listeners.
        crate::links::drop_owner(self.fds.owner());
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
        // The calls that reach the network stack: an app's own TCP and
        // UDP claiming ports, or taking frames that first need the stack
        // (the core has no sockets); and those that reach the entropy
        // device (getrandom) or the volume (the syncs).
        let on_net = match n {
            // An epoll wait needs no stack, unless frames wait in this
            // core's stash (an ARP reply for the apps, a fragment).
            22 => crate::netstack::stashed(),
            0x1002 | 0x1003 | 0x1004 | 0x1007 => self.own_tcp,
            _ => false,
        };
        // A raw region (`/dev/region`) is on the disk, under the lock too.
        let region = matches!(n, 63 | 64 | 65 | 66 | 67 | 68) && self.fds.is_region(a[0] as i64);
        let held = match n {
            278 | 81 | 82 | 83 | 267 => big.held(),
            _ if region => big.held(),
            _ => None,
        };
        let mut none: Option<NetStack> = None;
        // They look at the card before the lock (`Big::net_polled`).
        let net: &mut Option<NetStack> = if on_net { big.net_polled() } else { &mut none };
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
            // ---------------------------------------- the raw disk region --
            63 | 64 | 65 | 66 | 67 | 68 if region => match (held, n) {
                (None, _) => -EIO,
                (Some(h), 63) => self.fds.region_rw(h, a[0] as i64, a[1], a[2], None, false),
                (Some(h), 64) => self.fds.region_rw(h, a[0] as i64, a[1], a[2], None, true),
                (Some(h), 65) => self.fds.region_vectored(h, a[0] as i64, a[1], a[2], false),
                (Some(h), 66) => self.fds.region_vectored(h, a[0] as i64, a[1], a[2], true),
                (Some(h), 67) => self.fds.region_rw(h, a[0] as i64, a[1], a[2], Some(a[3]), false),
                (Some(h), _) => self.fds.region_rw(h, a[0] as i64, a[1], a[2], Some(a[3]), true),
            },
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
            // The core has no network sockets: TCP and UDP run in the app.
            198 => self.fds.socket(a[0]),
            // bind, listen, accept, connect, getsockname, getpeername, accept4
            200 | 201 | 202 | 203 | 204 | 205 | 242 => self.fds.not_socket(a[0] as i64, n, a[1], a[2]),
            0x1002..=0x1008 if self.own_tcp => self.own_call(net, n, a),
            // Not running its own TCP: ENOSYS, but known, so not reported as
            // unsupported (apptcp, linked into a program, asks with 0x1006 at
            // its first socket call whether to run TCP or pass the calls on).
            0x1002..=0x1008 => -ENOSYS,
            206 => self.fds.sendto(net, a[0] as i64, a[1], a[2], a[3]),
            207 => self.fds.recvfrom(net, a[0] as i64, a[1], a[2], a[3]),
            208 => if self.fds.has(a[0] as i64) { 0 } else { -EBADF }, // setsockopt: accepted
            209 => self.fds.getsockopt(a[0] as i64, a[1], a[2], a[3], a[4]),
            210 => self.fds.shutdown(a[0] as i64),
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
                Some(h) => self.fds.sync(h, (n != 81).then_some(a[0] as i64)),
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
                    // (Numbers are aarch64's on every architecture; a call
                    // only x86-64 has is named by its x86-64 number.)
                    match n.checked_sub(crate::abi_x86::X86_ONLY) {
                        Some(x) if cfg!(target_arch = "x86_64") => crate::println!("linux: unsupported syscall {x} (x86-64 only) -> ENOSYS"),
                        _ => crate::println!("linux: unsupported syscall {n} -> ENOSYS"),
                    }
                    if self.seen_unknown.len() == UNKNOWN_LOGGED {
                        crate::println!("linux: no more unsupported syscalls of this process are reported until it restarts");
                    }
                }
                -ENOSYS
            }
        };
        if r == YIELD { Out::Yield } else { Out::Ret(r) }
    }

    // ---------------------------------------------------------- own TCP ---

    /// The calls of an app that runs its own TCP (`tcp=own`; its library,
    /// `linux/apptcp`, makes them). Ports are claimed in the verified port
    /// table, as a bind would; the frames go in and out through the verified
    /// routing and frame check (`netstack::own_may_send`).
    ///
    /// * `0x1002 (port)`: hold TCP port `port` to listen on (its `net=` list
    ///   applies). `0x1002 (port, 17)`: hold UDP port `port` for a socket of
    ///   its own UDP (0: a free ephemeral port), with the same rules as the
    ///   core's UDP sockets had (`NetStack::claim_udp`): the port held.
    /// * `0x1003 (port)`: give TCP port `port` back; `0x1003 (port, 17)`:
    ///   UDP port `port`.
    /// * `0x1004 (buf, len)`: take the messages waiting (frames, and a hello
    ///   with our MAC after each start), each as a two-byte length and its
    ///   bytes; the bytes written, 0 if none. Never waits: wait on `0x1006`.
    /// * `0x1005 (buf, len)`: send frames, each as a two-byte length and a
    ///   message (kind 1, the frame); those the check refuses are dropped.
    ///   A message may also hold one whole UDP datagram larger than a frame
    ///   (at most `netown::MAX_BIG` bytes), which the core sends as IP
    ///   fragments. The count sent.
    /// * `0x1006`: a descriptor, readable while messages wait.
    /// * `0x1007`: a block of `policy::BLOCK_PORTS` local ports for
    ///   outgoing connections: its first port.
    /// * `0x1008 (buf)`: our address, prefix length, gateway and MAC (16
    ///   bytes: 4, 1, 1 unused, 4, 6).
    fn own_call(&mut self, net: &mut Option<NetStack>, n: u64, a: [u64; 6]) -> i64 {
        let owner = self.fds.owner();
        match n {
            0x1002 if a[1] == 17 => {
                let Some(st) = net.as_mut() else { return -ENOSYS };
                let Ok(port) = u16::try_from(a[0]) else { return -EINVAL };
                match st.claim_udp(owner, port, self.fds.allowed_ports()) {
                    Ok(p) => p as i64,
                    Err(crate::policy::Grant::InUse) => -98,     // EADDRINUSE
                    Err(crate::policy::Grant::NotAllowed) => -13, // EACCES
                    Err(_) => -24,                                // EMFILE: its UDP ports are used up
                }
            }
            0x1003 if a[1] == 17 => {
                let Some(st) = net.as_mut() else { return -ENOSYS };
                let Ok(port) = u16::try_from(a[0]) else { return -EINVAL };
                st.release_udp(owner, port);
                0
            }
            0x1002 => {
                let Some(st) = net.as_mut() else { return -ENOSYS };
                let Ok(port) = u16::try_from(a[0]) else { return -EINVAL };
                if port == 0 {
                    return -EINVAL;
                }
                match st.claim_port(port, owner, self.fds.allowed_ports()) {
                    crate::policy::Grant::Granted => 0,
                    crate::policy::Grant::InUse => -98,     // EADDRINUSE
                    crate::policy::Grant::NotAllowed => -13, // EACCES
                    crate::policy::Grant::Full => -105,     // ENOBUFS
                }
            }
            0x1003 => {
                let Some(st) = net.as_mut() else { return -ENOSYS };
                let Ok(port) = u16::try_from(a[0]) else { return -EINVAL };
                st.release_port(port, owner);
                0
            }
            0x1004 => {
                let Some(st) = net.as_mut() else { return -ENOSYS };
                crate::rt::as_core(|| st.poll());
                // Safety: this call is process `owner`'s, on its own core.
                unsafe { own_batch(owner, a[0], a[1]) }
            }
            0x1005 => {
                let len = a[1].min(256 * 1024);
                use crate::netstack::OwnOut;
                let Some(b) = sys::read_user(crate::cur_pm(), a[0], len) else { return -EFAULT };
                let out = self.fds.allowed_out();
                let mut at = 0usize;
                let mut sent = 0i64;
                // The frames that may go, handed to the card a batch at a
                // time so it is taken once a batch (`card::send_all`).
                let mut batch: [&[u8]; 32] = [&[]; 32];
                let mut n = 0usize;
                while let Some(h) = b.get(at..at.saturating_add(2)).and_then(|h| <[u8; 2]>::try_from(h).ok()) {
                    let k = u16::from_le_bytes(h) as usize;
                    let from = at.saturating_add(2);
                    let Some(m) = b.get(from..from.saturating_add(k)) else { break };
                    match if m.first() == Some(&1) { crate::netstack::own_may_send(owner, m, out) } else { OwnOut::Refuse } {
                        OwnOut::Refuse => {}
                        OwnOut::Frame => {
                            if let Some(slot) = batch.get_mut(n) {
                                *slot = m.get(1..).unwrap_or(&[]);
                                n += 1;
                            }
                            sent = sent.saturating_add(1);
                            if n == batch.len() {
                                crate::card::send_all(&batch);
                                n = 0;
                            }
                        }
                        OwnOut::Fragments { dst } => {
                            // In order: what came before it goes first.
                            crate::card::send_all(batch.get(..n).unwrap_or(&[]));
                            n = 0;
                            if crate::netstack::send_fragments(m, dst) {
                                sent = sent.saturating_add(1);
                            }
                        }
                    }
                    at = from.saturating_add(k);
                }
                crate::card::send_all(batch.get(..n).unwrap_or(&[]));
                sent
            }
            0x1006 => self.fds.own_fd(),
            0x1007 => match net.as_mut().and_then(|st| st.claim_block(owner)) {
                Some(p) => p as i64,
                None => -99, // EADDRNOTAVAIL
            },
            0x1008 => {
                let mut b = [0u8; 16];
                b[0..4].copy_from_slice(&crate::netstack::our_ip());
                b[4] = crate::netstack::prefix();
                b[6..10].copy_from_slice(&crate::netstack::gateway_ip());
                b[10..16].copy_from_slice(&crate::card::mac());
                if sys::write_user(crate::cur_pm(), a[0], 16, &b) { 0 } else { -EFAULT }
            }
            _ => -ENOSYS,
        }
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
                crate::rt::console(|| b.iter().copied().for_each(arch::putc));
                crate::log_write(self.fds.owner() as usize, &b);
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
        let us = crate::coarse(us, crate::clock_res(self.fds.owner() as usize));
        let mut b = [0u8; 16];
        b[..8].copy_from_slice(&(us / 1_000_000).to_le_bytes());
        b[8..].copy_from_slice(&((us % 1_000_000) * 1000).to_le_bytes());
        if sys::write_user(crate::cur_pm(), tp, 16, &b) { 0 } else { -EFAULT }
    }

    /// clock_getres: every clock is kept in microseconds (`clock_gettime`),
    /// or the process's `clock_us=`. A null `res` only asks whether the
    /// clock exists.
    fn clock_getres(&mut self, res: u64) -> i64 {
        let mut b = [0u8; 16];
        let us = crate::clock_res(self.fds.owner() as usize).max(1);
        b[..8].copy_from_slice(&(us / 1_000_000).to_le_bytes());
        b[8..].copy_from_slice(&((us % 1_000_000) * 1000).to_le_bytes());
        if res == 0 || sys::write_user(crate::cur_pm(), res, 16, &b) { 0 } else { -EFAULT }
    }

    /// uname(buf): what this machine is, as six 65-byte fields: the core
    /// answers to Linux system calls on this architecture, so programs that
    /// check (CPython's `platform`, `os.uname`) see that.
    fn uname(&mut self, buf: u64) -> i64 {
        let mut u = [0u8; 6 * 65];
        for (i, f) in [&b"Linux"[..], b"core", b"6.1.0-lab-core", b"#1 lab isolation core", arch::UNAME.as_bytes(), b"(none)"].iter().enumerate() {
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
        let us = crate::coarse(arch::wall_us(), crate::clock_res(self.fds.owner() as usize));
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

/// Process `owner`, which runs its own TCP, takes the messages waiting for
/// it into its buffer at `buf` (`len` bytes): each as a two-byte length and
/// its bytes, while they fit. The bytes written.
///
/// # Safety
/// Only from a call of process `owner` itself, on its own core.
pub unsafe fn own_batch(owner: u8, buf: u64, len: u64) -> i64 {
    let room = len.min(1 << 20) as usize;
    let mut at = 0u64;
    let mut fault = false;
    crate::netstack::own_take(owner, room, |m| {
        let h = (m.len() as u16).to_le_bytes();
        let ok = sys::write_user(crate::cur_pm(), buf.wrapping_add(at), 2, &h)
            && sys::write_user(crate::cur_pm(), buf.wrapping_add(at).wrapping_add(2), m.len() as u64, m);
        at = at.saturating_add(2).saturating_add(m.len() as u64);
        fault |= !ok;
        ok
    });
    if fault { -EFAULT } else { at as i64 }
}
