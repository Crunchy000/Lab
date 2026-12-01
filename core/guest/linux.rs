//! Linux-style system calls (aarch64 numbering, `svc #0`) for the isolation
//! core, so that ordinary `std` programs built for
//! `aarch64-unknown-linux-musl` run at EL0 unmodified.
//!
//! Unverified dispatch over verified checks: every pointer the app passes is
//! read or written only through `sys::read_user`, `sys::write_user` and
//! `sys::clear_user`, which refuse anything outside the app region. `mmap`
//! and `brk` hand out memory from inside that region only, through the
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
use crate::{arch, sys};

pub const ENOENT: i64 = 2;
pub const EBADF: i64 = 9;
pub const EAGAIN: i64 = 11;
pub const ENOMEM: i64 = 12;
pub const EFAULT: i64 = 14;
pub const EINVAL: i64 = 22;
pub const ENOTTY: i64 = 25;
pub const ENOSYS: i64 = 38;
pub const ETIMEDOUT: i64 = 110;

/// App memory map (everything inside mmu::APP_START..APP_END):
///
///   0x4800_0000  image (musl static ELF, loaded here by the core)
///   0x4900_0000  brk heap  .. 0x4a00_0000
///   0x4a00_0000  mmap area .. 0x4be0_0000
///   0x4bef_f000  stack     .. 0x4bff_f000 (grows down)
pub const BRK_BASE_MIN: u64 = 0x4900_0000;
pub const BRK_LIMIT: u64 = 0x4a00_0000;
pub const MMAP_START: u64 = 0x4a00_0000;
pub const MMAP_LIMIT: u64 = 0x4be0_0000;
pub const STACK_TOP: u64 = 0x4bff_f000;
/// The stack is mapped read-write from here to `STACK_TOP` (1 MiB).
pub const STACK_BOTTOM: u64 = 0x4bef_f000;
const PAGE: u64 = 4096;
const MMAP_PAGES: usize = ((MMAP_LIMIT - MMAP_START) / PAGE) as usize;
const PROT_READ: u64 = 1;
const PROT_WRITE: u64 = 2;
const PROT_EXEC: u64 = 4;
const EACCES: i64 = 13;

/// The page permission for `prot`: there is no writable-and-executable page (W^X).
fn prot_perm(prot: u64) -> Result<u8, i64> {
    Ok(match (prot & PROT_WRITE != 0, prot & PROT_EXEC != 0, prot & PROT_READ != 0) {
        (true, true, _) => return Err(-EACCES),
        (true, false, _) => crate::mmu::P_RW,
        (false, true, _) => crate::mmu::P_RX,
        (false, false, true) => crate::mmu::P_R,
        (false, false, false) => crate::mmu::P_NONE,
    })
}

/// Map `[addr, addr + len)` (page-aligned) with `perm`, reading as zeros:
/// mapped read-write and wiped first, then given its permission.
fn map_zeroed(addr: u64, len: u64, perm: u8) -> bool {
    crate::set_pages(addr, len, crate::mmu::P_RW);
    if !sys::clear_user(crate::cur_pm(), addr, len) {
        return false;
    }
    if perm != crate::mmu::P_RW {
        crate::set_pages(addr, len, perm);
    }
    true
}

fn page_up(x: u64) -> u64 {
    (x + PAGE - 1) & !(PAGE - 1)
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
    brk_start: u64,
    brk: u64,
    /// Pages of the mmap area handed out by `mmap` (whatever their
    /// permission, `PROT_NONE` included), so they are not handed out twice.
    reserved: Vec<bool>,
    rng: u64,
    seen_unknown: Vec<u64>,
    fds: Fds,
    args: Vec<String>,
}

impl Proc {
    /// `args` is the program's argv; `ports`, if set, are the only TCP ports
    /// it may bind.
    pub fn new(image_end: u64, seed: u64, args: Vec<String>, ports: Option<Vec<u16>>, owner: u8) -> Proc {
        let brk_start = page_up(image_end).max(BRK_BASE_MIN);
        let is_netd = args.first().is_some_and(|a| a == "netd");
        Proc { is_netd, brk_start, brk: brk_start, reserved: alloc::vec![false; MMAP_PAGES], rng: seed | 1, seen_unknown: Vec::new(), fds: Fds::new(ports, owner), args }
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
    /// built through the verified `write_user`. Returns the initial SP.
    pub fn initial_stack(&mut self, phdr: u64, phent: u64, phnum: u64, entry: u64) -> u64 {
        let mut top = STACK_TOP;
        let put = |bytes: &[u8], top: &mut u64| -> u64 {
            *top -= bytes.len() as u64;
            assert!(sys::write_user(crate::cur_pm(), *top, bytes.len() as u64, bytes), "initial stack outside app memory");
            *top
        };
        let mut random = [0u8; 16];
        for c in random.chunks_mut(8) {
            c.copy_from_slice(&self.next_rand().to_le_bytes());
        }
        let at_random = put(&random, &mut top);
        let mut argv: Vec<u64> = Vec::new();
        for a in self.args.iter().rev() {
            let mut b = a.clone().into_bytes();
            b.push(0);
            argv.push(put(&b, &mut top));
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
        let bytes: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
        top -= bytes.len() as u64;
        top &= !0xf;
        assert!(sys::write_user(crate::cur_pm(), top, bytes.len() as u64, &bytes), "initial stack outside app memory");
        top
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
            129 | 130 | 131 => return Out::Exit(134), // kill/tkill/tgkill: abort() raising SIGABRT on itself
            174 | 175 | 176 | 177 => 0, // getuid, geteuid, getgid, getegid
            // ----------------------------------------------------- memory --
            214 => self.brk(a[0]),
            222 => self.mmap(a[0], a[1], a[2], a[3], a[4]),
            215 => self.munmap(a[0], a[1]),
            216 => self.mremap(a[0], a[1], a[2], a[3]),
            226 => self.mprotect(a[0], a[1], a[2]),
            233 => self.madvise(a[0], a[1], a[2]),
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
            113 => self.clock_gettime(a[1]),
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

    // ------------------------------------------------------------ memory ---

    fn brk(&mut self, addr: u64) -> i64 {
        if addr < self.brk_start || addr > BRK_LIMIT {
            return self.brk as i64;
        }
        let (old_top, new_top) = (page_up(self.brk), page_up(addr));
        if new_top > old_top && !map_zeroed(old_top, new_top - old_top, crate::mmu::P_RW) {
            return self.brk as i64;
        }
        if addr > self.brk {
            // Growing inside the last page: those bytes must read as zero too.
            let end = addr.min(old_top);
            if end > self.brk && !sys::clear_user(crate::cur_pm(), self.brk, end - self.brk) {
                return self.brk as i64;
            }
        }
        if new_top < old_top {
            crate::set_pages(new_top, old_top - new_top, crate::mmu::P_NONE);
        }
        self.brk = addr;
        self.brk as i64
    }

    /// Index in `reserved` of the mmap-area page at `addr`.
    fn slot(addr: u64) -> usize {
        ((addr - MMAP_START) / PAGE) as usize
    }

    /// Is `[addr, addr + len)` page-aligned and inside the mmap area?
    fn in_mmap_area(addr: u64, len: u64) -> bool {
        // `addr <= MMAP_LIMIT` first: without it the subtraction wraps for an
        // address above the area and a huge range passes (found by fuzz.sh).
        addr % PAGE == 0 && len % PAGE == 0 && addr >= MMAP_START && addr <= MMAP_LIMIT && len <= MMAP_LIMIT - addr
    }

    /// First run of `n` free pages in the mmap area.
    fn find_free(&self, n: usize) -> Option<usize> {
        let mut run = 0;
        for (i, &r) in self.reserved.iter().enumerate() {
            run = if r { 0 } else { run + 1 };
            if run == n {
                return Some(i + 1 - n);
            }
        }
        None
    }

    fn mmap(&mut self, _hint: u64, len: u64, prot: u64, flags: u64, fd: u64) -> i64 {
        const MAP_PRIVATE: u64 = 0x02;
        const MAP_FIXED: u64 = 0x10;
        const MAP_ANONYMOUS: u64 = 0x20;
        if len == 0 || flags & MAP_ANONYMOUS == 0 || flags & MAP_PRIVATE == 0 || fd as i64 != -1 {
            return -EINVAL; // no files: anonymous private memory only
        }
        if flags & MAP_FIXED != 0 {
            return -ENOMEM;
        }
        let perm = match prot_perm(prot) {
            Ok(p) => p,
            Err(e) => return e,
        };
        if len > MMAP_LIMIT - MMAP_START {
            return -ENOMEM;
        }
        let len = page_up(len);
        let n = (len / PAGE) as usize;
        let Some(i) = self.find_free(n) else { return -ENOMEM };
        let addr = MMAP_START + i as u64 * PAGE;
        if !map_zeroed(addr, len, perm) {
            return -ENOMEM;
        }
        self.reserved[i..i + n].iter_mut().for_each(|r| *r = true);
        addr as i64
    }

    fn munmap(&mut self, addr: u64, len: u64) -> i64 {
        let len = page_up(len);
        if len == 0 || !Self::in_mmap_area(addr, len) {
            return -EINVAL;
        }
        crate::set_pages(addr, len, crate::mmu::P_NONE);
        let i = Self::slot(addr);
        self.reserved[i..i + (len / PAGE) as usize].iter_mut().for_each(|r| *r = false);
        0
    }

    /// Change the permission of pages the process has: its mmap'd pages
    /// (`PROT_NONE` ones too) or any page that is mapped. Never W and X at once.
    fn mprotect(&mut self, addr: u64, len: u64, prot: u64) -> i64 {
        let len = page_up(len);
        if addr % PAGE != 0 || addr < crate::mmu::APP_START || addr > crate::mmu::APP_END || len > crate::mmu::APP_END - addr {
            return -EINVAL;
        }
        let perm = match prot_perm(prot) {
            Ok(p) => p,
            Err(e) => return e,
        };
        let mut a = addr;
        while a < addr + len {
            let ours = Self::in_mmap_area(a, PAGE) && self.reserved[Self::slot(a)];
            if !ours && crate::page_perm(a) == crate::mmu::P_NONE {
                return -ENOMEM;
            }
            a += PAGE;
        }
        if len > 0 {
            crate::set_pages(addr, len, perm);
        }
        0
    }

    /// `MADV_DONTNEED` on private anonymous memory: the pages read as zero
    /// afterwards. Every other advice is accepted and ignored.
    fn madvise(&mut self, addr: u64, len: u64, advice: u64) -> i64 {
        const MADV_DONTNEED: u64 = 4;
        let len = page_up(len);
        if addr % PAGE != 0 || addr < crate::mmu::APP_START || addr > crate::mmu::APP_END || len > crate::mmu::APP_END - addr {
            return -EINVAL;
        }
        if advice == MADV_DONTNEED {
            let mut a = addr;
            while a < addr + len {
                if crate::page_perm(a) == crate::mmu::P_RW {
                    sys::clear_user(crate::cur_pm(), a, PAGE);
                }
                a += PAGE;
            }
        }
        0
    }

    fn mremap(&mut self, old: u64, old_len: u64, new_len: u64, flags: u64) -> i64 {
        const MREMAP_MAYMOVE: u64 = 1;
        let (old_len, new_len) = (page_up(old_len), page_up(new_len));
        if old_len == 0 || new_len == 0 || !Self::in_mmap_area(old, old_len)
            || !self.reserved[Self::slot(old)..Self::slot(old) + (old_len / PAGE) as usize].iter().all(|&r| r)
        {
            return -EINVAL;
        }
        let perm = crate::page_perm(old);
        if new_len <= old_len {
            if new_len < old_len {
                self.munmap(old + new_len, old_len - new_len);
            }
            return old as i64;
        }
        // Grow in place if the pages after it are free.
        let extra = new_len - old_len;
        if Self::in_mmap_area(old + old_len, extra) {
            let (i, n) = (Self::slot(old + old_len), (extra / PAGE) as usize);
            if !self.reserved[i..i + n].iter().any(|&r| r) && map_zeroed(old + old_len, extra, perm) {
                self.reserved[i..i + n].iter_mut().for_each(|r| *r = true);
                return old as i64;
            }
        }
        if flags & MREMAP_MAYMOVE == 0 || perm == crate::mmu::P_NONE {
            return -ENOMEM;
        }
        // Move: a new mapping, the old contents copied over, the old one unmapped.
        let n = (new_len / PAGE) as usize;
        let Some(i) = self.find_free(n) else { return -ENOMEM };
        let new = MMAP_START + i as u64 * PAGE;
        if !map_zeroed(new, new_len, crate::mmu::P_RW) {
            return -ENOMEM;
        }
        self.reserved[i..i + n].iter_mut().for_each(|r| *r = true);
        let mut off = 0;
        while off < old_len {
            let c = (old_len - off).min(64 * 1024);
            let Some(v) = sys::read_user(crate::cur_pm(), old + off, c) else { break };
            sys::write_user(crate::cur_pm(), new + off, c, &v);
            off += c;
        }
        if perm != crate::mmu::P_RW {
            crate::set_pages(new, new_len, perm);
        }
        self.munmap(old, old_len);
        new as i64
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
        let len = len.min(1 << 20);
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
        if cnt > 1024 {
            return -EINVAL;
        }
        let Some(v) = sys::read_user(crate::cur_pm(), iov, cnt * 16) else { return -EFAULT };
        let mut total = 0i64;
        for e in v.chunks(16) {
            let base = u64::from_le_bytes(e[..8].try_into().unwrap());
            let len = u64::from_le_bytes(e[8..].try_into().unwrap());
            let r = self.write(fd, base, len);
            if r < 0 {
                return if total > 0 { total } else { r };
            }
            total += r;
        }
        total
    }

    /// std calls ppoll on fds 0-2 at startup to find closed ones.
    fn ppoll(&mut self, fds: u64, n: u64) -> i64 {
        if n > 64 {
            return -EINVAL;
        }
        let Some(mut v) = sys::read_user(crate::cur_pm(), fds, n * 8) else { return -EFAULT };
        let mut ready = 0;
        for e in v.chunks_mut(8) {
            let fd = i32::from_le_bytes(e[..4].try_into().unwrap());
            let revents: u16 = if (0..=2).contains(&fd) { 0 } else { 0x20 }; // POLLNVAL
            e[6..8].copy_from_slice(&revents.to_le_bytes());
            ready += (revents != 0) as i64;
        }
        if sys::write_user(crate::cur_pm(), fds, n * 8, &v) { ready } else { -EFAULT }
    }

    // -------------------------------------------------------------- time ---

    fn clock_gettime(&mut self, tp: u64) -> i64 {
        // No RTC: REALTIME and MONOTONIC both count from boot.
        let us = arch::now_us();
        let mut b = [0u8; 16];
        b[..8].copy_from_slice(&(us / 1_000_000).to_le_bytes());
        b[8..].copy_from_slice(&((us % 1_000_000) * 1000).to_le_bytes());
        if sys::write_user(crate::cur_pm(), tp, 16, &b) { 0 } else { -EFAULT }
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
