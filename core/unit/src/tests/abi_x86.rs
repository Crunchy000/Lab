//! `abi_x86.rs`: Linux on x86-64 where it differs from Linux on aarch64:
//! the system call numbers, the calls only x86-64 has, `struct stat` and
//! `struct epoll_event`.
//!
//! Proven (ASSURANCE.md): nothing there panics or wraps, whatever number
//! and arguments a program passes; a number from 424 on is left alone; a
//! number below is turned into an aarch64 number or set apart; the two
//! epoll functions touch a program's memory only through `sys.rs`.
//!
//! Not proven: that any of the numbers, argument orders, offsets or sizes
//! is Linux's. A wrong one would serve a program some other call, or hand
//! it a structure it reads wrongly.
//!
//! Added here: each call the core answers, by name, with its number on
//! both architectures as Linux's tables give them; each older call as the
//! newer call that does the same; the calls set apart; and the two
//! structures compared with what Linux itself writes, where these tests
//! run on an x86-64 Linux machine.

use crate::abi_x86::*;
use crate::machine;
use crate::mmu::*;
use crate::support::{cases, Rng};

/// The calls the core answers (`guest/linux.rs`, `thread_syscall` in
/// `guest/core.rs`) that both architectures have: name, number on x86-64
/// (arch/x86/entry/syscalls/syscall_64.tbl), number on aarch64
/// (include/uapi/asm-generic/unistd.h).
const BOTH: &[(&str, u64, u64)] = &[
    ("read", 0, 63), ("write", 1, 64), ("close", 3, 57), ("fstat", 5, 80), ("lseek", 8, 62), ("mmap", 9, 222),
    ("mprotect", 10, 226), ("munmap", 11, 215), ("brk", 12, 214), ("rt_sigaction", 13, 134),
    ("rt_sigprocmask", 14, 135), ("ioctl", 16, 29), ("pread64", 17, 67), ("pwrite64", 18, 68), ("readv", 19, 65),
    ("writev", 20, 66), ("sched_yield", 24, 124), ("mremap", 25, 216), ("madvise", 28, 233), ("dup", 32, 23),
    ("nanosleep", 35, 101), ("getpid", 39, 172), ("socket", 41, 198), ("connect", 42, 203), ("accept", 43, 202),
    ("sendto", 44, 206), ("recvfrom", 45, 207), ("sendmsg", 46, 211), ("recvmsg", 47, 212), ("shutdown", 48, 210),
    ("bind", 49, 200), ("listen", 50, 201), ("getsockname", 51, 204), ("getpeername", 52, 205),
    ("socketpair", 53, 199), ("setsockopt", 54, 208), ("getsockopt", 55, 209), ("exit", 60, 93), ("kill", 62, 129),
    ("uname", 63, 160), ("fcntl", 72, 25), ("fsync", 74, 82), ("fdatasync", 75, 83), ("ftruncate", 77, 46),
    ("getcwd", 79, 17), ("gettimeofday", 96, 169), ("getuid", 102, 174), ("getgid", 104, 176), ("geteuid", 107, 175),
    ("getegid", 108, 177), ("sigaltstack", 131, 132), ("prctl", 157, 167), ("sync", 162, 81), ("gettid", 186, 178),
    ("tkill", 200, 130), ("futex", 202, 98), ("set_tid_address", 218, 96), ("getdents64", 217, 61),
    ("clock_gettime", 228, 113), ("clock_getres", 229, 114), ("clock_nanosleep", 230, 115), ("exit_group", 231, 94),
    ("epoll_ctl", 233, 21), ("tgkill", 234, 131), ("openat", 257, 56), ("mkdirat", 258, 34), ("newfstatat", 262, 79),
    ("unlinkat", 263, 35), ("renameat", 264, 38), ("readlinkat", 267, 78), ("faccessat", 269, 48), ("ppoll", 271, 73),
    ("epoll_pwait", 281, 22), ("accept4", 288, 242), ("eventfd2", 290, 19), ("epoll_create1", 291, 20),
    ("dup3", 292, 24), ("pipe2", 293, 59), ("prlimit64", 302, 261), ("syncfs", 306, 267), ("getcpu", 309, 168),
    ("renameat2", 316, 276), ("getrandom", 318, 278),
];

const AT_FDCWD: u64 = -100i64 as u64;

fn args(r: &mut Rng) -> [u64; 6] {
    core::array::from_fn(|_| r.near(&[0, 1, u32::MAX as u64, 0x4800_0000, u64::MAX]))
}

#[test]
fn a_call_both_have_is_served_as_the_same_call_with_the_same_arguments() {
    cases(50, |r: &mut Rng| {
        let a = args(r);
        for &(name, x86, arm) in BOTH {
            assert_eq!(translate(x86, a), (arm, a), "{name}");
            assert_eq!(same_call(x86), Some(arm), "{name}");
        }
    });
}

/// aarch64's `clone` takes the new thread's pointer before the address of
/// the child's id; x86-64's takes them the other way round. Served
/// unchanged, a new thread would get the address of its id as its thread
/// pointer.
#[test]
fn clone_gives_the_thread_pointer_and_the_childs_id_address_in_aarch64s_order() {
    let (flags, stack, ptid, ctid, tls) = (0x7d0f00, 0x4a00_0ff8, 0x4a00_1000, 0x4a00_1008, 0x4a00_2000);
    assert_eq!(translate(56, [flags, stack, ptid, ctid, tls, 9]), (220, [flags, stack, ptid, tls, ctid, 9]));
}

/// The calls from before the `...at` calls and the calls with no flags
/// argument, which aarch64 never had: each is the newer call that does the
/// same.
#[test]
fn an_older_call_is_the_newer_call_that_does_the_same() {
    let (p, q, b, n) = (0x4800_1000u64, 0x4800_2000u64, 0x4900_0000u64, 77u64);
    let x = 0xdead_beef_u64; // an argument register the old call does not use
    let cases: &[(&str, u64, [u64; 6], u64, [u64; 6])] = &[
        ("open(path, flags, mode) is openat(AT_FDCWD, ...)", 2, [p, 0x241, 0o644, x, x, x], 56, [AT_FDCWD, p, 0x241, 0o644, 0, 0]),
        ("stat(path, buf) is newfstatat(AT_FDCWD, path, buf, 0)", 4, [p, b, x, x, x, x], 79, [AT_FDCWD, p, b, 0, 0, 0]),
        ("lstat is newfstatat with AT_SYMLINK_NOFOLLOW", 6, [p, b, x, x, x, x], 79, [AT_FDCWD, p, b, 0x100, 0, 0]),
        ("poll(fds, n, ms) is ppoll(fds, n, no timeout, no mask)", 7, [b, n, 500, x, x, x], 73, [b, n, 0, 0, 0, 0]),
        ("access(path, mode) is faccessat(AT_FDCWD, ...)", 21, [p, 4, x, x, x, x], 48, [AT_FDCWD, p, 4, 0, 0, 0]),
        ("pipe(fds) is pipe2(fds, 0)", 22, [b, x, x, x, x, x], 59, [b, 0, 0, 0, 0, 0]),
        ("dup2(old, new) is dup3(old, new, 0)", 33, [3, 4, x, x, x, x], 24, [3, 4, 0, 0, 0, 0]),
        ("rename(old, new) is renameat(AT_FDCWD, old, AT_FDCWD, new)", 82, [p, q, x, x, x, x], 38, [AT_FDCWD, p, AT_FDCWD, q, 0, 0]),
        ("mkdir(path, mode) is mkdirat(AT_FDCWD, ...)", 83, [p, 0o755, x, x, x, x], 34, [AT_FDCWD, p, 0o755, 0, 0, 0]),
        ("rmdir(path) is unlinkat(AT_FDCWD, path, AT_REMOVEDIR)", 84, [p, x, x, x, x, x], 35, [AT_FDCWD, p, 0x200, 0, 0, 0]),
        ("creat(path, mode) is openat(..., O_CREAT|O_WRONLY|O_TRUNC, mode)", 85, [p, 0o600, x, x, x, x], 56, [AT_FDCWD, p, 0o1101, 0o600, 0, 0]),
        ("link(old, new) is linkat(AT_FDCWD, old, AT_FDCWD, new, 0)", 86, [p, q, x, x, x, x], 37, [AT_FDCWD, p, AT_FDCWD, q, 0, 0]),
        ("unlink(path) is unlinkat(AT_FDCWD, path, 0)", 87, [p, x, x, x, x, x], 35, [AT_FDCWD, p, 0, 0, 0, 0]),
        ("symlink(target, path) is symlinkat(target, AT_FDCWD, path)", 88, [p, q, x, x, x, x], 36, [p, AT_FDCWD, q, 0, 0, 0]),
        ("readlink(path, buf, n) is readlinkat(AT_FDCWD, ...)", 89, [p, b, n, x, x, x], 78, [AT_FDCWD, p, b, n, 0, 0]),
        ("chmod(path, mode) is fchmodat(AT_FDCWD, ...)", 90, [p, 0o600, x, x, x, x], 53, [AT_FDCWD, p, 0o600, 0, 0, 0]),
        ("chown(path, uid, gid) is fchownat(AT_FDCWD, ..., 0)", 92, [p, 1, 2, x, x, x], 54, [AT_FDCWD, p, 1, 2, 0, 0]),
        ("lchown is fchownat with AT_SYMLINK_NOFOLLOW", 94, [p, 1, 2, x, x, x], 54, [AT_FDCWD, p, 1, 2, 0x100, 0]),
        ("getpgrp() is getpgid(0)", 111, [x, x, x, x, x, x], 155, [0; 6]),
        ("epoll_create(size) is epoll_create1(0)", 213, [n, x, x, x, x, x], 20, [0; 6]),
        ("epoll_wait is epoll_pwait with no mask", 232, [5, b, n, 500, x, x], 22, [5, b, n, 500, 0, 0]),
        ("inotify_init() is inotify_init1(0)", 253, [x, x, x, x, x, x], 26, [0; 6]),
        ("signalfd(fd, mask, size) is signalfd4(..., 0)", 282, [5, b, 8, x, x, x], 74, [5, b, 8, 0, 0, 0]),
        ("eventfd(count) is eventfd2(count, 0)", 284, [n, x, x, x, x, x], 19, [n, 0, 0, 0, 0, 0]),
    ];
    for &(what, x86, a, arm, want) in cases {
        assert_eq!(translate(x86, a), (arm, want), "{what}");
    }
}

/// Linux numbers its newer calls the same everywhere, from 424, and the
/// core's own calls are numbered from 0x1000: neither is touched, nor are
/// its arguments.
#[test]
fn a_number_that_is_the_same_everywhere_and_the_cores_own_calls_are_left_alone() {
    cases(200, |r: &mut Rng| {
        let a = args(r);
        let n = r.near(&[424, 425, 435, 441, 462, 0x1000, 0x1002, 0x1008, 0x1100, 0x1101, 0x1200, 0x1202, 1 << 30, u64::MAX]).max(424);
        assert_eq!(translate(n, a), (n, a), "call {n}");
    });
}

/// A call only x86-64 has, or a number that is no call at all, is set
/// apart, with its number kept for the log: never served as the aarch64
/// call that happens to have the same number (x86-64's `time` is 201,
/// aarch64's `listen`).
#[test]
fn a_call_only_x86_64_has_is_set_apart_not_served_as_another() {
    assert_eq!(translate(158, [ARCH_SET_FS, 0x4a00_0000, 0, 0, 0, 0]), (ARCH_PRCTL, [ARCH_SET_FS, 0x4a00_0000, 0, 0, 0, 0]));
    assert_eq!((ARCH_SET_FS, ARCH_GET_FS), (0x1002, 0x1003), "arch_prctl's codes (asm/prctl.h)");
    for (name, n) in [("select", 23), ("pause", 34), ("alarm", 37), ("fork", 57), ("vfork", 58), ("getdents", 78), ("time", 201), ("utimes", 235)] {
        assert_eq!(translate(n, [1, 2, 3, 4, 5, 6]), (X86_ONLY + n, [1, 2, 3, 4, 5, 6]), "{name}");
    }
    // Numbers Linux has not given out on x86-64 (335 to 423).
    for n in 335..424 {
        assert_eq!(translate(n, [0; 6]).0, X86_ONLY + n);
        assert_eq!(same_call(n), None);
    }
    // No number below 424 means the same call on both: none passes through.
    let mut seen = std::collections::BTreeMap::new();
    for n in 0..424u64 {
        let (g, _) = translate(n, [0; 6]);
        assert_ne!(g, n, "x86-64's call {n} served as aarch64's call {n}");
        assert!(g < 424 || g == X86_ONLY + n, "call {n} became {g}");
        // Two x86-64 calls become one aarch64 call only where an older
        // call is served as a newer one.
        if let Some(g) = same_call(n) {
            assert_eq!(seen.insert(g, n), None, "aarch64's call {g} for two x86-64 calls");
        }
    }
    assert!(X86_ONLY > 0x1_0000, "above Linux's numbers and the core's own");
}

// ------------------------------------------------------------------- stat --

fn field(b: &[u8], at: usize, n: usize) -> u64 {
    let mut v = [0u8; 8];
    v[..n].copy_from_slice(&b[at..at + n]);
    u64::from_le_bytes(v)
}

/// x86-64's `struct stat` (arch/x86/include/uapi/asm/stat.h): 144 bytes;
/// the link count is 64 bits and comes before the mode.
#[test]
fn stat_is_laid_out_as_on_x86_64() {
    cases(300, |r: &mut Rng| {
        let mode = r.pick(&[0o100644u32, 0o040755, 0o020620]);
        let size = r.near(&[0, 1, 511, 512, 513, 4096, u32::MAX as u64, u64::MAX]);
        let ino = r.near(&[1, u64::MAX]);
        let b = stat(mode, size, ino);
        assert_eq!(b.len(), 144);
        assert_eq!(STAT, 144);
        let mut want = [0u8; 144];
        want[8..16].copy_from_slice(&ino.to_le_bytes()); // st_ino
        want[16..24].copy_from_slice(&1u64.to_le_bytes()); // st_nlink
        want[24..28].copy_from_slice(&mode.to_le_bytes()); // st_mode
        want[48..56].copy_from_slice(&size.to_le_bytes()); // st_size
        want[56..64].copy_from_slice(&4096u64.to_le_bytes()); // st_blksize
        want[64..72].copy_from_slice(&size.div_ceil(512).to_le_bytes()); // st_blocks
        assert_eq!(b, want, "mode {mode:o}, size {size}, inode {ino}");
    });
}

/// A raw x86-64 system call on the machine running the tests.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
unsafe fn host_call(n: u64, a: [u64; 4]) -> i64 {
    let r: i64;
    core::arch::asm!("syscall", inlateout("rax") n => r, in("rdi") a[0], in("rsi") a[1], in("rdx") a[2], in("r10") a[3],
        lateout("rcx") _, lateout("r11") _, options(nostack));
    r
}

/// The same fields where Linux itself puts them: `fstat` (x86-64's call 5)
/// of a real file, by the kernel running these tests.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[test]
fn stat_has_its_fields_where_this_machines_linux_puts_them() {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::MetadataExt;
    let path = std::env::temp_dir().join(format!("core-unit-stat-{}", std::process::id()));
    std::fs::write(&path, vec![7u8; 5000]).unwrap();
    let f = std::fs::File::open(&path).unwrap();
    let m = f.metadata().unwrap();
    // More room than the structure, to see how much the kernel writes.
    let mut k = [0xa5u8; 200];
    let r = unsafe { host_call(5, [f.as_raw_fd() as u64, k.as_mut_ptr() as u64, 0, 0]) };
    std::fs::remove_file(&path).unwrap();
    assert_eq!(r, 0, "fstat");
    assert!(k[144..].iter().all(|&b| b == 0xa5) && k[..144].iter().any(|&b| b != 0xa5), "the kernel's struct stat is 144 bytes");
    let ours = stat(m.mode(), m.size(), m.ino());
    for (name, at, n) in [("st_ino", 8, 8), ("st_nlink", 16, 8), ("st_mode", 24, 4), ("st_size", 48, 8)] {
        assert_eq!(field(&ours, at, n), field(&k, at, n), "{name}, at {at}");
    }
    assert_eq!((field(&k, 48, 8), field(&k, 16, 8), field(&k, 24, 4)), (5000, 1, m.mode() as u64));
    // The block size and count are the file system's own on this machine:
    // only their places are checked.
    assert_eq!(field(&k, 56, 8), m.blksize(), "st_blksize at 56");
    assert_eq!(field(&k, 64, 8), m.blocks(), "st_blocks at 64");
}

// ------------------------------------------------------------------ epoll --

const RW: u64 = APP_START + 16 * 4096;
const HOLE: u64 = RW + 2 * 4096;

fn process() -> PageMap {
    machine::fresh_app_memory();
    let mut pm = PageMap::new(unit_bases(0, 1));
    pm.set(16, 18, P_RW);
    pm
}

/// `struct epoll_event` on x86-64 is packed: the events (32 bits) at 0,
/// the program's 64-bit word straight after, at 4; 12 bytes.
#[test]
fn an_epoll_event_is_twelve_bytes_on_x86_64() {
    let pm = process();
    assert_eq!(EPOLL_EVENT, 12);
    cases(300, |r: &mut Rng| {
        let (events, data) = (r.near(&[0, 1, 0x8000_0000, u32::MAX as u64]) as u32, r.near(&[0, u64::MAX]));
        let at = RW + r.pick(&[0, 4090, 2 * 4096 - 12]);
        machine::poke(at, &[&events.to_le_bytes()[..], &data.to_le_bytes()].concat());
        assert_eq!(read_epoll_event(&pm, at), Some((events, data)), "at {at:#x}");

        let already = r.below(40) as usize;
        let mut out = r.bytes(already);
        let before = out.clone();
        push_epoll_event(&mut out, events, data);
        assert_eq!(out, [&before[..], &events.to_le_bytes(), &data.to_le_bytes()].concat(), "the event is appended, nothing between its fields");
    });
    for (at, what) in [(HOLE, "an unmapped page"), (HOLE - 11, "its last byte in an unmapped page"), (RW - 1, "its first byte in one")] {
        assert_eq!(read_epoll_event(&pm, at), None, "an event with {what}");
    }
}

/// The same against Linux itself: an event registered with the kernel
/// running these tests in the bytes `push_epoll_event` makes, and the one
/// it reports read the way `read_epoll_event` reads it (epoll_create1 291,
/// eventfd2 290, epoll_ctl 233, epoll_wait 232, write 1, close 3: x86-64's
/// numbers).
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[test]
fn an_epoll_event_is_what_this_machines_linux_reads_and_writes() {
    let data = 0x1122_3344_5566_7788u64;
    let mut ev = Vec::new();
    push_epoll_event(&mut ev, 1, data); // EPOLLIN
    let mut got = [0xa5u8; 64];
    let one = 1u64;
    unsafe {
        let ep = host_call(291, [0, 0, 0, 0]);
        let fd = host_call(290, [0, 0, 0, 0]);
        assert!(ep >= 0 && fd >= 0);
        assert_eq!(host_call(233, [ep as u64, 1, fd as u64, ev.as_ptr() as u64]), 0, "epoll_ctl(ADD)");
        assert_eq!(host_call(1, [fd as u64, &one as *const u64 as u64, 8, 0]), 8, "write to the eventfd");
        assert_eq!(host_call(232, [ep as u64, got.as_mut_ptr() as u64, 4, 0]), 1, "epoll_wait");
        host_call(3, [fd as u64, 0, 0, 0]);
        host_call(3, [ep as u64, 0, 0, 0]);
    }
    assert!(got[12..].iter().all(|&b| b == 0xa5), "the kernel wrote one 12-byte event");
    assert_eq!(u32::from_le_bytes(got[..4].try_into().unwrap()) & 1, 1, "EPOLLIN at 0");
    assert_eq!(u64::from_le_bytes(got[4..12].try_into().unwrap()), data, "the program's word at 4");
}
