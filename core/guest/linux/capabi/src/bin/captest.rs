//! `captest`: a task that uses only the capability ABI, run by guest/cap.sh
//! under `abi=cap`. No std and no libc, so nothing in it makes any other
//! system call unless told to.
//!
//! * `captest all [res=NS] [own] [linked]`: every call, its errors included; one
//!   `ok    cap: ...` line each, `cap: all checks passed` at the end, then
//!   exit 0. With `res=NS`, the task's clocks must have that resolution
//!   (`clock_us=` on its command line). With `own`, it must have been
//!   granted its own TCP (`tcp=own`): `net_open` must succeed. With
//!   `linked`, a link to `api` (`link=api`): `link_connect` must succeed.
//! * `captest linux`: makes a Linux system call (`svc #0`, getpid). The
//!   core must stop it there.
//! * `captest native`: makes one of the core's native calls (`svc #1`).

#![no_std]
#![no_main]

use capabi::nr;
use capabi::*;
use core::fmt::Write;
use core::sync::atomic::{AtomicU32, Ordering};

#[cfg(target_arch = "aarch64")]
core::arch::global_asm!(".globl _start", "_start:", "mov x0, sp", "bl cap_main", "1: b 1b");

#[cfg(target_arch = "x86_64")]
core::arch::global_asm!(".globl _start", "_start:", "mov rdi, rsp", "and rsp, -16", "call cap_main", "ud2");

/// A line at a time to stdout, through `fd_write`.
struct Line {
    b: [u8; 256],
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
    let mut l = Line { b: [0; 256], n: 0 };
    let _ = l.write_fmt(args);
    let _ = l.write_str("\n");
    let _ = fd_write(nr::STDOUT, &l.b[..l.n]);
}

macro_rules! say { ($($t:tt)*) => { say(format_args!($($t)*)) } }

static mut FAILED: u32 = 0;

fn check(what: &str, good: bool, detail: core::fmt::Arguments) {
    if good {
        say!("ok    cap: {what}");
    } else {
        say!("FAIL  cap: {what}: {detail}");
        unsafe { FAILED += 1 };
    }
}

macro_rules! check { ($what:expr, $good:expr, $($t:tt)*) => { check($what, $good, format_args!($($t)*)) } }

#[panic_handler]
fn panic(p: &core::panic::PanicInfo) -> ! {
    say!("FAIL  cap: panic: {p}");
    proc_exit(101)
}

const MS: u64 = 1_000_000;

#[no_mangle]
extern "C" fn cap_main(_sp: *const u64) -> ! {
    // The arguments, through args_sizes_get and args_get.
    let mut ptrs = [0u64; 8];
    let mut buf = [0u8; 256];
    let (argc, bytes) = args_sizes().unwrap_or((0, 0));
    let got = args_get(&mut ptrs, &mut buf);
    let arg = |i: usize| -> &str {
        let Some(&p) = ptrs.get(i) else { return "" };
        if i >= argc || p < buf.as_ptr() as u64 {
            return "";
        }
        let from = (p - buf.as_ptr() as u64) as usize;
        let rest = buf.get(from..bytes.min(buf.len())).unwrap_or(&[]);
        let end = rest.iter().position(|&b| b == 0).unwrap_or(rest.len());
        core::str::from_utf8(&rest[..end]).unwrap_or("")
    };
    match arg(1) {
        "linux" => {
            say!("cap: making a Linux system call (svc #0, getpid)");
            #[cfg(target_arch = "aarch64")]
            unsafe { core::arch::asm!("svc #0", in("x8") 172u64, lateout("x0") _) };
            #[cfg(target_arch = "x86_64")]
            unsafe { core::arch::asm!("syscall", inlateout("rax") 39u64 => _, lateout("rcx") _, lateout("r11") _) };
            say!("FAIL  cap: the Linux call returned");
            proc_exit(1)
        }
        "native" => {
            say!("cap: making a native call (svc #1, WRITE)");
            let b = b"FAIL  cap: the native call wrote this\n";
            #[cfg(target_arch = "aarch64")]
            unsafe { core::arch::asm!("svc #1", inlateout("x0") b.as_ptr() as u64 => _, in("x1") b.len() as u64, in("x8") 1u64) };
            #[cfg(target_arch = "x86_64")]
            unsafe { core::arch::asm!("syscall", inlateout("rax") 1u64 | 1 << 63 => _, in("rdi") b.as_ptr() as u64, in("rsi") b.len() as u64, lateout("rcx") _, lateout("r11") _) };
            say!("FAIL  cap: the native call returned");
            proc_exit(1)
        }
        _ => {}
    }

    check!("args_sizes_get and args_get give the task's arguments", got.is_ok() && arg(0) == "captest" && argc >= 2, "{got:?} argc {argc} argv0 {:?}", arg(0));
    let env = environ_sizes();
    check!("environ_sizes_get answers", env.is_ok(), "{env:?}");

    // ------------------------------------------------------------ fds --
    let r = fd_write(nr::STDOUT, b"cap: hello from a capability task\n");
    check!("fd_write to stdout", r == Ok(34), "{r:?}");
    let parts: [&[u8]; 2] = [b"cap: two iovecs, ", b"one call\n"];
    let iov = [parts[0].as_ptr() as u64, parts[0].len() as u64, parts[1].as_ptr() as u64, parts[1].len() as u64];
    let mut n = 0u64;
    let e = unsafe { call(nr::FD_WRITE, &[1, iov.as_ptr() as u64, 2, &mut n as *mut u64 as u64]) };
    check!("fd_write gathers two iovecs", e == 0 && n == 26, "errno {e} n {n}");
    check!("fd_write to a descriptor it does not hold is BADF", fd_write(7, b"x") == Err(nr::EBADF), "");
    check!("fd_write to stdin is BADF", fd_write(nr::STDIN, b"x") == Err(nr::EBADF), "");
    let bad = [0x1000u64, 8];
    let e = unsafe { call(nr::FD_WRITE, &[1, bad.as_ptr() as u64, 1, &mut n as *mut u64 as u64]) };
    check!("fd_write from memory that is not the task's is FAULT", e == nr::EFAULT, "errno {e}");
    let e = unsafe { call(nr::FD_WRITE, &[1, iov.as_ptr() as u64, 1, 0x10]) };
    check!("fd_write with its count pointer outside the task is FAULT", e == nr::EFAULT, "errno {e}");
    let mut b = [0u8; 16];
    let r = fd_read(nr::STDIN, &mut b);
    check!("fd_read from stdin is at its end", r == Ok(0), "{r:?}");
    let r = fd_read(nr::STDOUT, &mut b);
    check!("fd_read from stdout is BADF", r == Err(nr::EBADF), "{r:?}");
    let r = fd_fdstat_get(nr::STDOUT);
    check!("fd_fdstat_get: stdout is a character device that may be written", matches!(r, Ok((nr::FILETYPE_CHARACTER_DEVICE, rights)) if rights & nr::RIGHT_FD_WRITE != 0 && rights & nr::RIGHT_FD_READ == 0), "{r:?}");
    // No directory is granted: NOTSUP on each open descriptor from 3 (a
    // listener, when it has one), then EBADF past the last.
    let mut pre = [0u64; 2];
    let mut fd = 3u32;
    while fd < 16 && fd_fdstat_get(fd).is_ok() {
        let e = unsafe { call(nr::FD_PRESTAT_GET, &[u64::from(fd), pre.as_mut_ptr() as u64]) };
        check!("fd_prestat_get: an open descriptor that is no preopened directory is NOTSUP", e == nr::ENOTSUP, "fd {fd} errno {e}");
        fd += 1;
    }
    let e = unsafe { call(nr::FD_PRESTAT_GET, &[u64::from(fd), pre.as_mut_ptr() as u64]) };
    check!("fd_prestat_get: no preopened directory was granted (BADF past the last descriptor)", e == nr::EBADF, "errno {e}");
    let e = unsafe { call(50, &[]) };
    check!("a call number that is not one is NOSYS", e == nr::ENOSYS, "errno {e}");

    // ------------------------------------------- a gateway's own calls --
    // Granted only by the command line: `link=NAME` for a link, `tcp=own`
    // for its own TCP (`captest all own`, run with `tcp=own`).
    let own = (2..argc).any(|i| arg(i) == "own");
    check!("link_connect to a listener the command line does not grant is NOTCAPABLE", link_connect(b"other") == Err(nr::ENOTCAPABLE), "");
    if (2..argc).any(|i| arg(i) == "linked") {
        // `link=api` on its command line: the connecting end, non-blocking.
        match link_connect(b"api") {
            Ok(lfd) => {
                let st = fd_fdstat_get(lfd);
                check!("link_connect: a stream that may be read, written and shut down", st.is_ok_and(|(t, r)| t == nr::FILETYPE_SOCKET_STREAM && r & nr::RIGHT_SOCK_SHUTDOWN != 0), "{st:?}");
                check!("fd_write on a link it opened", fd_write(lfd, b"GET").is_ok_and(|n| n == 3), "");
                check!("fd_read on a link nobody answered yet is AGAIN (always non-blocking)", fd_read(lfd, &mut b) == Err(nr::EAGAIN), "");
                check!("sock_shutdown on a link it opened", sock_shutdown(lfd, nr::SDFLAGS_WR).is_ok(), "");
                check!("fd_close of a link it opened", fd_close(lfd).is_ok(), "");
            }
            Err(e) => check!("link_connect to a listener the command line grants (link=api)", false, "errno {e}"),
        }
    }
    check!("link_connect with no name is INVAL", link_connect(b"") == Err(nr::EINVAL), "");
    check!("net_info on a descriptor that is not the network is NOTCAPABLE", net_info(nr::STDOUT).is_err_and(|e| e == nr::ENOTCAPABLE), "");
    check!("net_take on a descriptor it does not hold is BADF", net_take(99, &mut b) == Err(nr::EBADF), "");
    check!("net_claim on stdout is NOTCAPABLE", net_claim(nr::STDOUT, 8080) == Err(nr::ENOTCAPABLE), "");
    check!("net_send on stdout is NOTCAPABLE", net_send(nr::STDOUT, &[]) == Err(nr::ENOTCAPABLE), "");
    check!("net_block on stdout is NOTCAPABLE", net_block(nr::STDOUT) == Err(nr::ENOTCAPABLE), "");
    match net_open() {
        Ok(nfd) => {
            check!("net_open: its own TCP was granted (tcp=own)", own, "fd {nfd}");
            let st = fd_fdstat_get(nfd);
            check!("fd_fdstat_get: the network descriptor may be polled, and nothing else", st == Ok((nr::FILETYPE_UNKNOWN, nr::RIGHT_POLL_FD_READWRITE)), "{st:?}");
            let info = net_info(nfd);
            check!("net_info gives an address and a MAC", info.is_ok_and(|(ip, _, _, mac)| ip != [0; 4] && mac != [0; 6]), "");
            check!("net_claim of port 0 is INVAL", net_claim(nfd, 0) == Err(nr::EINVAL), "");
            let mut frames = [0u8; 2048];
            check!("net_take answers at once, waiting or not", net_take(nfd, &mut frames).is_ok(), "");
            check!("net_send of nothing sends nothing", net_send(nfd, &[]) == Ok(0), "");
            let blk = net_block(nfd);
            check!("net_block: a block of local ports for connections out", blk.is_ok_and(|p| p >= 32768 && (p - 32768) % 1024 == 0), "{blk:?}");
            let bad = unsafe { call(nr::NET_BLOCK, &[nfd as u64, 0]) };
            check!("net_block with nowhere to put the port is FAULT", bad == nr::EFAULT, "errno {bad}");
            check!("fd_read on the network descriptor is BADF", fd_read(nfd, &mut b) == Err(nr::EBADF), "");
            check!("fd_close of the network descriptor", fd_close(nfd).is_ok(), "");
        }
        Err(e) => check!("net_open without tcp=own is NOTCAPABLE", !own && e == nr::ENOTCAPABLE, "errno {e}"),
    }

    // ------------------------- a control task's and a shipper's calls --
    // The verified envelope decides who may make them (`role=control`,
    // `role=logship`); this task has no role, so the core refuses each.
    check!("core_load without role=control is PERM", core_load(1, &[0u8; 64]) == Err(nr::EPERM), "");
    check!("core_logs without role=control is PERM", core_logs(0, &mut b, 0) == Err(nr::EPERM), "");
    let mut w = [0u64; 4];
    check!("core_stats without role=control is PERM", core_stats(0, &mut w) == Err(nr::EPERM), "");
    let mut nonce = [0u8; 16];
    check!("core_tnonce without role=control is PERM", core_tnonce(&mut nonce) == Err(nr::EPERM), "");
    check!("core_tlogs of a malformed request is INVAL", core_tlogs(&[0u8; 8], &mut b) == Err(nr::EINVAL), "");
    let t = core_tship(0, &mut b, 0);
    check!("core_tship without role=logship is PERM (NOENT with no registry)", t == Err(nr::EPERM) || t == Err(nr::ENOENT), "{t:?}");
    let w = core_codewant(&mut b);
    check!("core_codewant without role=loader is PERM", w == Err(nr::EPERM), "{w:?}");
    let c = core_code(0, 1, &[0; 32], b"");
    check!("core_code without role=loader is PERM", c == Err(nr::EPERM), "{c:?}");
    let bad = unsafe { call(nr::CORE_LOGS, &[0, b.as_mut_ptr() as u64, b.len() as u64, 0, 8]) };
    check!("core_logs with nowhere to put the count is FAULT, before anything else", bad == nr::EFAULT, "errno {bad}");

    // --------------------------------------------------------- clocks --
    let t0 = clock_time_get(nr::CLOCK_MONOTONIC).unwrap_or(0);
    let t1 = clock_time_get(nr::CLOCK_MONOTONIC).unwrap_or(0);
    check!("the monotonic clock never goes back", t0 > 0 && t1 >= t0, "{t0} {t1}");
    let wall = clock_time_get(nr::CLOCK_REALTIME).unwrap_or(0);
    check!("the wall clock is after 2024", wall > 1_704_067_200 * 1_000_000_000, "{wall}");
    check!("an unknown clock is INVAL", clock_time_get(9) == Err(nr::EINVAL), "");
    let res = clock_res_get(nr::CLOCK_MONOTONIC).unwrap_or(0);
    say!("cap: clock resolution {res} ns");
    if let Some(want) = (2..argc).find_map(|i| arg(i).strip_prefix("res=")).and_then(|v| v.parse::<u64>().ok()) {
        let ts = [clock_time_get(nr::CLOCK_MONOTONIC).unwrap_or(1), clock_time_get(nr::CLOCK_REALTIME).unwrap_or(1)];
        check!("clock_res_get is the task's resolution, and every clock is rounded to it", res == want && ts.iter().all(|t| t % want == 0), "res {res} want {want} times {ts:?}");
    }

    // --------------------------------------------------------- random --
    let (mut r1, mut r2) = ([0u8; 64], [0u8; 64]);
    let ok1 = random_get(&mut r1).is_ok() && random_get(&mut r2).is_ok();
    check!("random_get gives fresh bytes each call", ok1 && r1 != r2 && r1.iter().any(|&b| b != 0), "");
    let mut big = [0u8; 1000];
    let ok2 = random_get(&mut big).is_ok();
    check!("random_get fills a buffer larger than the device's piece", ok2 && big[900..].iter().any(|&b| b != 0), "");

    // --------------------------------------------------------- memory --
    let m = mem_map(64 * 1024, nr::PROT_READ | nr::PROT_WRITE);
    let good = match m {
        Ok(p) => unsafe {
            let s = core::slice::from_raw_parts_mut(p, 64 * 1024);
            let zero = s.iter().all(|&b| b == 0);
            s.iter_mut().enumerate().for_each(|(i, b)| *b = i as u8);
            let kept = s.iter().enumerate().all(|(i, &b)| b == i as u8);
            zero && kept && mem_protect(p, 64 * 1024, nr::PROT_READ).is_ok() && mem_unmap(p, 64 * 1024).is_ok()
        },
        Err(_) => false,
    };
    check!("mem_map gives zeroed memory; mem_protect and mem_unmap", good, "{:?}", m.map(|p| p as u64));
    let wx = mem_map(4096, nr::PROT_WRITE | nr::PROT_EXEC);
    check!("mem_map refuses memory both writable and executable", wx.map(|p| p as u64) == Err(nr::EINVAL), "{:?}", wx.map(|p| p as u64));

    // ----------------------------------------------------------- poll --
    let mut ev = [Event::default(); 4];
    let before = clock_time_get(nr::CLOCK_MONOTONIC).unwrap_or(0);
    let r = poll_oneoff(&[Subscription::clock(7, 30 * MS, false)], &mut ev);
    let after = clock_time_get(nr::CLOCK_MONOTONIC).unwrap_or(0);
    check!("poll_oneoff on a 30 ms clock sleeps 30 ms and reports it", r == Ok(1) && ev[0].userdata == 7 && ev[0].kind == nr::EVENTTYPE_CLOCK && after - before >= 30 * MS, "{r:?} slept {} ns", after - before);
    let r = poll_oneoff(&[Subscription::fd(1, nr::STDOUT, true), Subscription::fd(2, nr::STDIN, false), Subscription::clock(3, 1000 * MS, false)], &mut ev);
    check!("poll_oneoff: stdout writable and stdin at its end, at once", r == Ok(2) && ev[0].userdata == 1 && ev[1].userdata == 2 && ev[1].flags == nr::EVENT_FD_READWRITE_HANGUP, "{r:?}");
    let r = poll_oneoff(&[Subscription::fd(9, 9, false)], &mut ev);
    check!("poll_oneoff on a descriptor it does not hold reports BADF", r == Ok(1) && ev[0].error as u64 == nr::EBADF, "{r:?} {}", ev[0].error);
    let r = poll_oneoff(&[], &mut ev);
    check!("poll_oneoff with nothing to wait for is INVAL", r == Err(nr::EINVAL), "{r:?}");

    // -------------------------------------------------------- threads --
    static COUNT: AtomicU32 = AtomicU32::new(0);
    static DONE: AtomicU32 = AtomicU32::new(1);
    #[repr(align(16))]
    #[allow(dead_code)]
    struct Stack([u8; 16 * 1024]);
    static mut STACK: Stack = Stack([0; 16 * 1024]);
    extern "C" fn worker(arg: u64) -> ! {
        COUNT.fetch_add(arg as u32, Ordering::SeqCst);
        thread_exit()
    }
    let sp = (&raw mut STACK) as u64 + 16 * 1024;
    let t = unsafe { thread_spawn(worker, sp, 0, 42, DONE.as_ptr()) };
    let mut waits = 0;
    while DONE.load(Ordering::SeqCst) != 0 && waits < 100 {
        let _ = futex_wait(DONE.as_ptr(), 1, clock_time_get(nr::CLOCK_MONOTONIC).unwrap_or(0) + 100 * MS);
        waits += 1;
    }
    check!("thread_spawn runs entry(arg) on its own stack; its exit clears and wakes `done`", t.is_ok() && COUNT.load(Ordering::SeqCst) == 42 && DONE.load(Ordering::SeqCst) == 0, "{t:?} count {} done {}", COUNT.load(Ordering::SeqCst), DONE.load(Ordering::SeqCst));
    let r = unsafe { thread_spawn(worker, sp + 8, 0, 1, core::ptr::null_mut()) };
    check!("thread_spawn refuses a stack that is not 16-byte aligned", r == Err(nr::EINVAL), "{r:?}");
    let word = AtomicU32::new(5);
    check!("futex_wait on a word that changed is AGAIN", futex_wait(word.as_ptr(), 4, nr::NEVER) == Err(nr::EAGAIN), "");
    let r = futex_wait(word.as_ptr(), 5, clock_time_get(nr::CLOCK_MONOTONIC).unwrap_or(0) + 20 * MS);
    check!("futex_wait times out at its deadline with TIMEDOUT", r == Err(nr::ETIMEDOUT), "{r:?}");
    check!("futex_wake with no waiter wakes none", futex_wake(word.as_ptr(), 1) == Ok(0), "");
    sched_yield();

    // ---------------------------------------------------------- close --
    check!("fd_close(stdin), then it is gone", fd_close(nr::STDIN).is_ok() && fd_read(nr::STDIN, &mut b) == Err(nr::EBADF), "");
    check!("fd_close of a descriptor it does not hold is BADF", fd_close(nr::STDIN) == Err(nr::EBADF), "");

    let failed = unsafe { FAILED };
    if failed == 0 {
        say!("cap: all checks passed");
        proc_exit(0)
    }
    say!("FAIL  cap: {failed} checks failed");
    proc_exit(1)
}
