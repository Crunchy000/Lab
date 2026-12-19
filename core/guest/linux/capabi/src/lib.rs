//! The task side of the capability ABI: WASI preview 1's calls (and the few
//! a machine needs that Wasm has as instructions) as system calls, for Rust
//! what wasi-libc is for C. No std, no allocation. See `CAPABI.md` in the
//! core for what each call does.
//!
//! **Every `unsafe` a Rust capability task needs is here**, so that the
//! crates on top (`caprt`, the gateway, smoltcp) `forbid(unsafe_code)`:
//! the raw call (`svc #2` / `syscall`: inline assembly is `unsafe` in Rust
//! by definition) and the one-line wrappers that pass it a slice's pointer
//! and length; the program's entry point (`entry!`); a `static` for a
//! one-thread task (`Global`); and the heap (`heap::Alloc`). Nothing else.
//! The core checks every pointer and length it is given against the task's
//! page map (verified `sys::read_user`, `write_user`), so a wrong one here
//! can reach only the task's own memory.

#![no_std]

pub mod nr;
pub mod heap;

pub use heap::Global;

/// Call `n` with six arguments: the raw system call. Its result is a WASI
/// errno (0: success).
///
/// # Safety
/// The pointers among the arguments must be what the call expects; the core
/// checks they are the task's own memory, not that they are the right
/// memory.
#[inline(always)]
pub unsafe fn call6(n: u64, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> u64 {
    let r: u64;
    #[cfg(target_arch = "aarch64")]
    core::arch::asm!("svc #2", inlateout("x0") a0 => r, in("x1") a1, in("x2") a2, in("x3") a3,
                     in("x4") a4, in("x5") a5, in("x8") n, options(nostack));
    #[cfg(target_arch = "x86_64")]
    core::arch::asm!("syscall", inlateout("rax") n | (1u64 << 62) => r, in("rdi") a0, in("rsi") a1,
                     in("rdx") a2, in("r10") a3, in("r8") a4, in("r9") a5,
                     lateout("rcx") _, lateout("r11") _, options(nostack));
    r
}

/// A call with fewer arguments (the rest are 0).
#[inline(always)]
pub unsafe fn call(n: u64, a: &[u64]) -> u64 {
    let g = |i: usize| a.get(i).copied().unwrap_or(0);
    call6(n, g(0), g(1), g(2), g(3), g(4), g(5))
}

/// A WASI errno (never 0).
pub type Errno = u64;

fn ok(e: u64) -> Result<(), Errno> {
    if e == nr::SUCCESS { Ok(()) } else { Err(e) }
}

pub fn proc_exit(code: u64) -> ! {
    unsafe { call(nr::PROC_EXIT, &[code]) };
    loop {}
}

/// Write `b` to `fd` (one iovec); the bytes written.
pub fn fd_write(fd: u32, b: &[u8]) -> Result<usize, Errno> {
    let iov = [b.as_ptr() as u64, b.len() as u64];
    let mut n: u64 = 0;
    ok(unsafe { call(nr::FD_WRITE, &[fd as u64, iov.as_ptr() as u64, 1, &mut n as *mut u64 as u64]) })?;
    Ok(n as usize)
}

/// Read into `b` from `fd`; the bytes read (0: the end).
pub fn fd_read(fd: u32, b: &mut [u8]) -> Result<usize, Errno> {
    let iov = [b.as_mut_ptr() as u64, b.len() as u64];
    let mut n: u64 = 0;
    ok(unsafe { call(nr::FD_READ, &[fd as u64, iov.as_ptr() as u64, 1, &mut n as *mut u64 as u64]) })?;
    Ok(n as usize)
}

pub fn fd_close(fd: u32) -> Result<(), Errno> {
    ok(unsafe { call(nr::FD_CLOSE, &[fd as u64]) })
}

/// The file type and base rights of `fd`.
pub fn fd_fdstat_get(fd: u32) -> Result<(u8, u64), Errno> {
    let mut b = [0u64; 3];
    ok(unsafe { call(nr::FD_FDSTAT_GET, &[fd as u64, b.as_mut_ptr() as u64]) })?;
    Ok((b[0] as u8, b[1]))
}

pub fn clock_time_get(id: u64) -> Result<u64, Errno> {
    let mut t: u64 = 0;
    ok(unsafe { call(nr::CLOCK_TIME_GET, &[id, 1, &mut t as *mut u64 as u64]) })?;
    Ok(t)
}

pub fn clock_res_get(id: u64) -> Result<u64, Errno> {
    let mut t: u64 = 0;
    ok(unsafe { call(nr::CLOCK_RES_GET, &[id, &mut t as *mut u64 as u64]) })?;
    Ok(t)
}

pub fn random_get(b: &mut [u8]) -> Result<(), Errno> {
    ok(unsafe { call(nr::RANDOM_GET, &[b.as_mut_ptr() as u64, b.len() as u64]) })
}

pub fn sched_yield() {
    unsafe { call(nr::SCHED_YIELD, &[]) };
}

/// A `subscription` for `poll_oneoff`.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct Subscription {
    pub userdata: u64,
    pub tag: u8,
    _pad: [u8; 7],
    /// A clock's id, or an fd.
    pub id_or_fd: u32,
    _pad2: u32,
    pub timeout: u64,
    pub precision: u64,
    pub flags: u16,
    _pad3: [u8; 6],
}

impl Subscription {
    /// Wake after `ns` on the monotonic clock (`abs`: at that time).
    pub fn clock(userdata: u64, ns: u64, abs: bool) -> Subscription {
        Subscription { userdata, tag: nr::EVENTTYPE_CLOCK, id_or_fd: nr::CLOCK_MONOTONIC as u32, timeout: ns, flags: if abs { nr::SUBSCRIPTION_CLOCK_ABSTIME } else { 0 }, ..Default::default() }
    }

    /// `fd` ready to read (`write`: to write).
    pub fn fd(userdata: u64, fd: u32, write: bool) -> Subscription {
        Subscription { userdata, tag: if write { nr::EVENTTYPE_FD_WRITE } else { nr::EVENTTYPE_FD_READ }, id_or_fd: fd, ..Default::default() }
    }
}

/// An `event` from `poll_oneoff`.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct Event {
    pub userdata: u64,
    pub error: u16,
    pub kind: u8,
    _pad: [u8; 5],
    pub nbytes: u64,
    pub flags: u16,
    _pad2: [u8; 6],
}

const _: () = assert!(core::mem::size_of::<Subscription>() == nr::SUBSCRIPTION_SIZE as usize);
const _: () = assert!(core::mem::size_of::<Event>() == nr::EVENT_SIZE as usize);

/// Wait for any of `subs`; the events, in `out`, and how many.
pub fn poll_oneoff(subs: &[Subscription], out: &mut [Event]) -> Result<usize, Errno> {
    if out.len() < subs.len() {
        return Err(nr::EINVAL);
    }
    let mut n: u64 = 0;
    ok(unsafe { call(nr::POLL_ONEOFF, &[subs.as_ptr() as u64, out.as_mut_ptr() as u64, subs.len() as u64, &mut n as *mut u64 as u64]) })?;
    Ok(n as usize)
}

/// Fresh zeroed memory.
pub fn mem_map(len: u64, prot: u64) -> Result<*mut u8, Errno> {
    let mut a: u64 = 0;
    ok(unsafe { call(nr::MEM_MAP, &[len, prot, &mut a as *mut u64 as u64]) })?;
    Ok(a as *mut u8)
}

pub unsafe fn mem_unmap(addr: *mut u8, len: u64) -> Result<(), Errno> {
    ok(call(nr::MEM_UNMAP, &[addr as u64, len]))
}

pub unsafe fn mem_protect(addr: *mut u8, len: u64, prot: u64) -> Result<(), Errno> {
    ok(call(nr::MEM_PROTECT, &[addr as u64, len, prot]))
}

/// A new thread at `entry(arg)` on the stack whose top is `sp`; `done` is
/// set to 0 and woken when it exits. Its thread id.
///
/// # Safety
/// The stack must be the thread's alone, and `entry` must end with
/// `thread_exit` (it has nothing to return to).
pub unsafe fn thread_spawn(entry: extern "C" fn(u64) -> !, sp: u64, tls: u64, arg: u64, done: *mut u32) -> Result<u32, Errno> {
    let mut tid: u32 = 0;
    ok(call(nr::THREAD_SPAWN, &[entry as usize as u64, sp, tls, arg, done as u64, &mut tid as *mut u32 as u64]))?;
    Ok(tid)
}

pub fn thread_exit() -> ! {
    unsafe { call(nr::THREAD_EXIT, &[]) };
    loop {}
}

/// Set this thread's thread pointer (`thread_set_tls`).
pub fn thread_set_tls(tp: u64) -> Result<(), Errno> {
    ok(unsafe { call(nr::THREAD_SET_TLS, &[tp]) })
}

/// Wait while `*addr == expected`, until a wake or the monotonic `deadline`.
pub fn futex_wait(addr: *const u32, expected: u32, deadline: u64) -> Result<(), Errno> {
    ok(unsafe { call(nr::FUTEX_WAIT, &[addr as u64, expected as u64, deadline]) })
}

/// Wake up to `n` waiters on `addr`; how many woke.
pub fn futex_wake(addr: *const u32, n: u32) -> Result<u32, Errno> {
    let mut w: u32 = 0;
    ok(unsafe { call(nr::FUTEX_WAKE, &[addr as u64, n as u64, &mut w as *mut u32 as u64]) })?;
    Ok(w)
}

/// `argc` and the bytes of the arguments (`args_sizes_get`).
pub fn args_sizes() -> Result<(usize, usize), Errno> {
    let (mut n, mut b) = (0u64, 0u64);
    ok(unsafe { call(nr::ARGS_SIZES_GET, &[&mut n as *mut u64 as u64, &mut b as *mut u64 as u64]) })?;
    Ok((n as usize, b as usize))
}

/// The arguments, into `ptrs` and `buf` (`args_get`); sized by `args_sizes`.
pub fn args_get(ptrs: &mut [u64], buf: &mut [u8]) -> Result<(), Errno> {
    let (n, b) = args_sizes()?;
    if ptrs.len() < n || buf.len() < b {
        return Err(nr::E2BIG);
    }
    ok(unsafe { call(nr::ARGS_GET, &[ptrs.as_mut_ptr() as u64, buf.as_mut_ptr() as u64]) })
}

pub fn environ_sizes() -> Result<(usize, usize), Errno> {
    let (mut n, mut b) = (0u64, 0u64);
    ok(unsafe { call(nr::ENVIRON_SIZES_GET, &[&mut n as *mut u64 as u64, &mut b as *mut u64 as u64]) })?;
    Ok((n as usize, b as usize))
}

/// The environment, into `ptrs` and `buf` (`environ_get`); sized by
/// `environ_sizes`.
pub fn environ_get(ptrs: &mut [u64], buf: &mut [u8]) -> Result<(), Errno> {
    let (n, b) = environ_sizes()?;
    if ptrs.len() < n || buf.len() < b {
        return Err(nr::E2BIG);
    }
    ok(unsafe { call(nr::ENVIRON_GET, &[ptrs.as_mut_ptr() as u64, buf.as_mut_ptr() as u64]) })
}

// ------------------------------------------------- a gateway's own calls --

/// Shut down what this end sends (`SDFLAGS_WR`) on a link.
pub fn sock_shutdown(fd: u32, how: u64) -> Result<(), Errno> {
    ok(unsafe { call(nr::SOCK_SHUTDOWN, &[fd as u64, how]) })
}

/// Open a link to the listener `name` (`link=NAME` on this task's command
/// line): the connecting end, non-blocking.
pub fn link_connect(name: &[u8]) -> Result<u32, Errno> {
    let mut fd: u32 = 0;
    ok(unsafe { call(nr::LINK_CONNECT, &[name.as_ptr() as u64, name.len() as u64, &mut fd as *mut u32 as u64]) })?;
    Ok(fd)
}

/// The next connection waiting on listener `fd` (`sock_accept`), the new
/// descriptor non-blocking with `nonblock`. Whether it waits for one is
/// the listener's own flag (`fd_set_nonblock`): non-blocking, `EAGAIN`.
pub fn sock_accept(fd: u32, nonblock: bool) -> Result<u32, Errno> {
    let mut nfd: u32 = 0;
    let flags = if nonblock { nr::FDFLAGS_NONBLOCK as u64 } else { 0 };
    ok(unsafe { call(nr::SOCK_ACCEPT, &[fd as u64, flags, &mut nfd as *mut u32 as u64]) })?;
    Ok(nfd)
}

/// Make descriptor `fd` non-blocking (`fd_fdstat_set_flags`).
pub fn fd_set_nonblock(fd: u32) -> Result<(), Errno> {
    ok(unsafe { call(nr::FD_FDSTAT_SET_FLAGS, &[fd as u64, nr::FDFLAGS_NONBLOCK as u64]) })
}

/// An outgoing request: the connecting end of a link to the egress task
/// (`fetch_open`), its tag already written by the core.
pub fn fetch_open() -> Result<u32, Errno> {
    let mut fd: u32 = 0;
    ok(unsafe { call(nr::FETCH_OPEN, &[&mut fd as *mut u32 as u64]) })?;
    Ok(fd)
}

/// A call to function `name` (`call_open`): the connecting end of a link
/// to the egress task, which routes it there, its tag already written by
/// the core.
pub fn call_open(name: &[u8]) -> Result<u32, Errno> {
    let mut fd: u32 = 0;
    ok(unsafe { call(nr::CALL_OPEN, &[name.as_ptr() as u64, name.len() as u64, &mut fd as *mut u32 as u64]) })?;
    Ok(fd)
}

/// An object call: the connecting end of a link to the objects task
/// (`obj_open`), its tag already written by the core.
pub fn obj_open() -> Result<u32, Errno> {
    let mut fd: u32 = 0;
    ok(unsafe { call(nr::OBJ_OPEN, &[&mut fd as *mut u32 as u64]) })?;
    Ok(fd)
}

/// A database call: the connecting end of a link to the db task
/// (`db_open`), its tag already written by the core.
pub fn db_open() -> Result<u32, Errno> {
    let mut fd: u32 = 0;
    ok(unsafe { call(nr::DB_OPEN, &[&mut fd as *mut u32 as u64]) })?;
    Ok(fd)
}

/// The size of this task's raw disk region (`region=`), if it has one.
pub fn region_size() -> Result<u64, Errno> {
    let mut n: u64 = 0;
    ok(unsafe { call(nr::REGION_SIZE, &[&mut n as *mut u64 as u64]) })?;
    Ok(n)
}

/// Read `buf.len()` bytes (at most `nr::REGION_IO_MAX`) at `offset` of
/// this task's raw disk region: the bytes read.
pub fn region_read(offset: u64, buf: &mut [u8]) -> Result<usize, Errno> {
    let mut n: u64 = 0;
    ok(unsafe { call(nr::REGION_READ, &[offset, buf.as_mut_ptr() as u64, buf.len() as u64, &mut n as *mut u64 as u64]) })?;
    Ok(n as usize)
}

/// Write `buf` (at most `nr::REGION_IO_MAX` bytes) at `offset` of this
/// task's raw disk region: the bytes written.
pub fn region_write(offset: u64, buf: &[u8]) -> Result<usize, Errno> {
    let mut n: u64 = 0;
    ok(unsafe { call(nr::REGION_WRITE, &[offset, buf.as_ptr() as u64, buf.len() as u64, &mut n as *mut u64 as u64]) })?;
    Ok(n as usize)
}

/// The descriptor of this task's own TCP frames (`tcp=own`).
pub fn net_open() -> Result<u32, Errno> {
    let mut fd: u32 = 0;
    ok(unsafe { call(nr::NET_OPEN, &[&mut fd as *mut u32 as u64]) })?;
    Ok(fd)
}

/// Hold TCP port `port` to listen on.
pub fn net_claim(fd: u32, port: u16) -> Result<(), Errno> {
    ok(unsafe { call(nr::NET_CLAIM, &[fd as u64, port as u64]) })
}

/// The messages waiting, into `buf`: the bytes written (0: none).
pub fn net_take(fd: u32, buf: &mut [u8]) -> Result<usize, Errno> {
    let mut n: u64 = 0;
    ok(unsafe { call(nr::NET_TAKE, &[fd as u64, buf.as_mut_ptr() as u64, buf.len() as u64, &mut n as *mut u64 as u64]) })?;
    Ok(n as usize)
}

/// Send the frames in `buf`: how many the core's check passed.
pub fn net_send(fd: u32, buf: &[u8]) -> Result<usize, Errno> {
    let mut n: u64 = 0;
    ok(unsafe { call(nr::NET_SEND, &[fd as u64, buf.as_ptr() as u64, buf.len() as u64, &mut n as *mut u64 as u64]) })?;
    Ok(n as usize)
}

/// This task's address, prefix length, gateway and MAC.
pub fn net_info(fd: u32) -> Result<([u8; 4], u8, [u8; 4], [u8; 6]), Errno> {
    let mut b = [0u8; 16];
    ok(unsafe { call(nr::NET_INFO, &[fd as u64, b.as_mut_ptr() as u64]) })?;
    Ok(([b[0], b[1], b[2], b[3]], b[4], [b[6], b[7], b[8], b[9]], [b[10], b[11], b[12], b[13], b[14], b[15]]))
}

/// A block of local ports for outgoing connections: its first port.
pub fn net_block(fd: u32) -> Result<u16, Errno> {
    let mut p: u64 = 0;
    ok(unsafe { call(nr::NET_BLOCK, &[fd as u64, &mut p as *mut u64 as u64]) })?;
    Ok(p as u16)
}

/// Put `image` into process `target` and restart it (a control task).
pub fn core_load(target: u32, image: &[u8]) -> Result<(), Errno> {
    ok(unsafe { call(nr::CORE_LOAD, &[target as u64, image.as_ptr() as u64, image.len() as u64]) })
}

/// Process `target`'s log from `cursor`: the bytes written to `buf`.
pub fn core_logs(target: u32, buf: &mut [u8], cursor: u64) -> Result<usize, Errno> {
    let mut n: u64 = 0;
    ok(unsafe { call(nr::CORE_LOGS, &[target as u64, buf.as_mut_ptr() as u64, buf.len() as u64, cursor, &mut n as *mut u64 as u64]) })?;
    Ok(n as usize)
}

/// Process `target`'s state and counters: the bytes written to `buf`.
pub fn core_stats(target: u32, buf: &mut [u64]) -> Result<usize, Errno> {
    let mut n: u64 = 0;
    ok(unsafe { call(nr::CORE_STATS, &[target as u64, buf.as_mut_ptr() as u64, (buf.len() * 8) as u64, &mut n as *mut u64 as u64]) })?;
    Ok(n as usize)
}

/// A fresh nonce for a registry tenant's signed log request.
pub fn core_tnonce(buf: &mut [u8; 16]) -> Result<(), Errno> {
    ok(unsafe { call(nr::CORE_TNONCE, &[buf.as_mut_ptr() as u64]) })
}

/// A registry tenant's log, for its signed request: the bytes written.
pub fn core_tlogs(req: &[u8], buf: &mut [u8]) -> Result<usize, Errno> {
    let mut n: u64 = 0;
    ok(unsafe { call(nr::CORE_TLOGS, &[req.as_ptr() as u64, req.len() as u64, buf.as_mut_ptr() as u64, buf.len() as u64, &mut n as *mut u64 as u64]) })?;
    Ok(n as usize)
}

/// Registry tenant `line`'s log from `cursor` (the log shipper): the bytes
/// written.
pub fn core_tship(line: u64, buf: &mut [u8], cursor: u64) -> Result<usize, Errno> {
    let mut n: u64 = 0;
    ok(unsafe { call(nr::CORE_TSHIP, &[line, buf.as_mut_ptr() as u64, buf.len() as u64, cursor, &mut n as *mut u64 as u64]) })?;
    Ok(n as usize)
}

/// Open `path` beneath directory descriptor `dir` for reading (a file:
/// `path_open` is read-only on this ABI): the new descriptor.
pub fn path_open_ro(dir: u32, path: &[u8]) -> Result<u32, Errno> {
    let mut fd: u32 = 0;
    let blk: [u64; 9] = [dir as u64, 0, path.as_ptr() as u64, path.len() as u64, 0, nr::RIGHTS_RO_FILE, 0, 0, &mut fd as *mut u32 as u64];
    ok(unsafe { call(nr::PATH_OPEN, &[blk.as_ptr() as u64]) })?;
    Ok(fd)
}

/// The registry tenants whose code comes from object storage: records of
/// `nr::CODE_REC` bytes into `buf` (the code loader); the bytes written.
pub fn core_codewant(buf: &mut [u8]) -> Result<usize, Errno> {
    let mut n: u64 = 0;
    ok(unsafe { call(nr::CORE_CODEWANT, &[buf.as_mut_ptr() as u64, buf.len() as u64, &mut n as *mut u64 as u64]) })?;
    Ok(n as usize)
}

/// Hand registry tenant `line` its code (the code loader): `files` as
/// `core_code` takes them.
pub fn core_code(line: u32, version: u64, sha256: &[u8; 32], files: &[u8]) -> Result<(), Errno> {
    let mut head = [0u8; 40];
    head[..8].copy_from_slice(&version.to_le_bytes());
    head[8..].copy_from_slice(sha256);
    ok(unsafe { call(nr::CORE_CODE, &[line as u64, head.as_ptr() as u64, files.as_ptr() as u64, files.len() as u64]) })
}

// ------------------------------------------------------ start and panic --

/// The console, for `core::fmt` (a panic's message needs no heap).
pub struct Console;

impl core::fmt::Write for Console {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        let mut b = s.as_bytes();
        while !b.is_empty() {
            match fd_write(nr::STDOUT, b) {
                Ok(n) if n > 0 => b = &b[n.min(b.len())..],
                _ => return Err(core::fmt::Error),
            }
        }
        Ok(())
    }
}

/// A panic: say why on the console, then end the task with 101.
pub fn panic_exit(name: &str, info: &core::panic::PanicInfo) -> ! {
    let _ = core::fmt::Write::write_fmt(&mut Console, format_args!("{}: panic: {}\n", name, info.message()));
    proc_exit(101)
}

/// The program's start and its panic: `capabi::entry!("name", main);`
/// (or `caprt::entry!`, the same). The core enters at `_start` with the
/// stack set up and nothing else (no constructors, no thread-local
/// storage); `main` returning ends the task with 0, a panic with 101 after
/// saying why on the console. The one exported symbol and the entry
/// instructions live here, beside the raw calls, so that a program and
/// the crates it uses can `forbid(unsafe_code)`.
#[macro_export]
macro_rules! entry {
    ($name:literal, $main:path) => {
        #[cfg(target_arch = "aarch64")]
        core::arch::global_asm!(".globl _start", "_start:", "bl cap_start", "1: b 1b");
        #[cfg(target_arch = "x86_64")]
        core::arch::global_asm!(".globl _start", "_start:", "and rsp, -16", "call cap_start", "ud2");

        #[no_mangle]
        extern "C" fn cap_start() -> ! {
            $main();
            $crate::proc_exit(0)
        }

        #[panic_handler]
        fn panic(info: &core::panic::PanicInfo) -> ! {
            $crate::panic_exit($name, info)
        }
    };
}
