//! Linux on x86-64, where it differs from Linux on aarch64.
//!
//! Not built into the core since its Linux layer went (December 2026); kept,
//! with its proofs and tests, until it is retired with them (ROADMAP.md).
//!
//! Inside the core a Linux system call had aarch64's number and aarch64's
//! arguments (`guest/linux.rs`, `guest/sock.rs`, the thread calls in
//! `guest/core.rs`). A program built for x86-64 uses another numbering,
//! still has the calls aarch64 never had (`open`, `stat`, `poll`, ...), and
//! lays out a few structures differently. Everything of that kind is here,
//! so the rest of the core is the same on both:
//!
//! * `translate`: an x86-64 call as the aarch64 call that does the same.
//!   A call with no aarch64 number comes out as `X86_ONLY + n`, which only
//!   the x86-64 core's own handling of `arch_prctl` knows; the rest are
//!   refused like any unknown call.
//! * `stat`: `struct stat` as x86-64 lays it out (144 bytes).
//! * `read_epoll_event`, `push_epoll_event`: `struct epoll_event`, which
//!   x86-64 alone packs to 12 bytes.
//!
//! Proven: nothing here panics or wraps for any number or argument, and
//! the two epoll functions read and write app memory only through
//! `sys.rs`. The numbers themselves are checked by the unit tests against
//! a list written out from Linux's tables, and by the programs that run.

#![allow(unused_imports)]

use crate::abi::{le32_bytes, le64_bytes, rd32, rd64};
use crate::mmu::PageMap;
use crate::sys::read_user;

use alloc::vec::Vec;
use vstd::prelude::*;

verus! {

/// Where the calls only x86-64 has are put: `X86_ONLY + n` for its call
/// `n`. Above every number Linux or the core uses.
pub const X86_ONLY: u64 = 0x8600_0000;

/// The first number that is the same on every architecture (Linux gave new
/// calls one number everywhere from `pidfd_send_signal`, 424, on).
pub const COMMON_FROM: u64 = 424;

/// `arch_prctl`, as `translate` returns it.
pub const ARCH_PRCTL: u64 = 0x8600_0000 + 158;

/// `arch_prctl`'s codes for the FS base (the thread pointer).
pub const ARCH_SET_FS: u64 = 0x1002;
pub const ARCH_GET_FS: u64 = 0x1003;

/// `AT_FDCWD` (-100): "relative to the current directory", which is what a
/// call without a directory argument means.
pub const AT_FDCWD: u64 = 0xffff_ffff_ffff_ff9c;

pub const AT_SYMLINK_NOFOLLOW: u64 = 0x100;
pub const AT_REMOVEDIR: u64 = 0x200;

/// The aarch64 number of x86-64's call `n`, where both have the call under
/// the same name (arch/x86/entry/syscalls/syscall_64.tbl against
/// include/uapi/asm-generic/unistd.h). `None`: x86-64 alone has it, or
/// nothing has that number.
pub fn same_call(n: u64) -> (r: Option<u64>)
    ensures
        r matches Some(g) ==> g < COMMON_FROM && n < COMMON_FROM,
{
    Some(match n {
        0 => 63, // read
        1 => 64, // write
        3 => 57, // close
        5 => 80, // fstat
        8 => 62, // lseek
        9 => 222, // mmap
        10 => 226, // mprotect
        11 => 215, // munmap
        12 => 214, // brk
        13 => 134, // rt_sigaction
        14 => 135, // rt_sigprocmask
        15 => 139, // rt_sigreturn
        16 => 29, // ioctl
        17 => 67, // pread64
        18 => 68, // pwrite64
        19 => 65, // readv
        20 => 66, // writev
        24 => 124, // sched_yield
        25 => 216, // mremap
        26 => 227, // msync
        27 => 232, // mincore
        28 => 233, // madvise
        29 => 194, // shmget
        30 => 196, // shmat
        31 => 195, // shmctl
        32 => 23, // dup
        35 => 101, // nanosleep
        36 => 102, // getitimer
        38 => 103, // setitimer
        39 => 172, // getpid
        40 => 71, // sendfile
        41 => 198, // socket
        42 => 203, // connect
        43 => 202, // accept
        44 => 206, // sendto
        45 => 207, // recvfrom
        46 => 211, // sendmsg
        47 => 212, // recvmsg
        48 => 210, // shutdown
        49 => 200, // bind
        50 => 201, // listen
        51 => 204, // getsockname
        52 => 205, // getpeername
        53 => 199, // socketpair
        54 => 208, // setsockopt
        55 => 209, // getsockopt
        56 => 220, // clone
        59 => 221, // execve
        60 => 93, // exit
        61 => 260, // wait4
        62 => 129, // kill
        63 => 160, // uname
        64 => 190, // semget
        65 => 193, // semop
        66 => 191, // semctl
        67 => 197, // shmdt
        68 => 186, // msgget
        69 => 189, // msgsnd
        70 => 188, // msgrcv
        71 => 187, // msgctl
        72 => 25, // fcntl
        73 => 32, // flock
        74 => 82, // fsync
        75 => 83, // fdatasync
        76 => 45, // truncate
        77 => 46, // ftruncate
        79 => 17, // getcwd
        80 => 49, // chdir
        81 => 50, // fchdir
        91 => 52, // fchmod
        93 => 55, // fchown
        95 => 166, // umask
        96 => 169, // gettimeofday
        97 => 163, // getrlimit
        98 => 165, // getrusage
        99 => 179, // sysinfo
        100 => 153, // times
        101 => 117, // ptrace
        102 => 174, // getuid
        103 => 116, // syslog
        104 => 176, // getgid
        105 => 146, // setuid
        106 => 144, // setgid
        107 => 175, // geteuid
        108 => 177, // getegid
        109 => 154, // setpgid
        110 => 173, // getppid
        112 => 157, // setsid
        113 => 145, // setreuid
        114 => 143, // setregid
        115 => 158, // getgroups
        116 => 159, // setgroups
        117 => 147, // setresuid
        118 => 148, // getresuid
        119 => 149, // setresgid
        120 => 150, // getresgid
        121 => 155, // getpgid
        122 => 151, // setfsuid
        123 => 152, // setfsgid
        124 => 156, // getsid
        125 => 90, // capget
        126 => 91, // capset
        127 => 136, // rt_sigpending
        128 => 137, // rt_sigtimedwait
        129 => 138, // rt_sigqueueinfo
        130 => 133, // rt_sigsuspend
        131 => 132, // sigaltstack
        135 => 92, // personality
        137 => 43, // statfs
        138 => 44, // fstatfs
        140 => 141, // getpriority
        141 => 140, // setpriority
        142 => 118, // sched_setparam
        143 => 121, // sched_getparam
        144 => 119, // sched_setscheduler
        145 => 120, // sched_getscheduler
        146 => 125, // sched_get_priority_max
        147 => 126, // sched_get_priority_min
        148 => 127, // sched_rr_get_interval
        149 => 228, // mlock
        150 => 229, // munlock
        151 => 230, // mlockall
        152 => 231, // munlockall
        153 => 58, // vhangup
        155 => 41, // pivot_root
        157 => 167, // prctl
        159 => 171, // adjtimex
        160 => 164, // setrlimit
        161 => 51, // chroot
        162 => 81, // sync
        163 => 89, // acct
        164 => 170, // settimeofday
        165 => 40, // mount
        166 => 39, // umount2
        167 => 224, // swapon
        168 => 225, // swapoff
        169 => 142, // reboot
        170 => 161, // sethostname
        171 => 162, // setdomainname
        175 => 105, // init_module
        176 => 106, // delete_module
        179 => 60, // quotactl
        180 => 42, // nfsservctl
        186 => 178, // gettid
        187 => 213, // readahead
        188 => 5, // setxattr
        189 => 6, // lsetxattr
        190 => 7, // fsetxattr
        191 => 8, // getxattr
        192 => 9, // lgetxattr
        193 => 10, // fgetxattr
        194 => 11, // listxattr
        195 => 12, // llistxattr
        196 => 13, // flistxattr
        197 => 14, // removexattr
        198 => 15, // lremovexattr
        199 => 16, // fremovexattr
        200 => 130, // tkill
        202 => 98, // futex
        203 => 122, // sched_setaffinity
        204 => 123, // sched_getaffinity
        206 => 0, // io_setup
        207 => 1, // io_destroy
        208 => 4, // io_getevents
        209 => 2, // io_submit
        210 => 3, // io_cancel
        212 => 18, // lookup_dcookie
        216 => 234, // remap_file_pages
        217 => 61, // getdents64
        218 => 96, // set_tid_address
        219 => 128, // restart_syscall
        220 => 192, // semtimedop
        221 => 223, // fadvise64
        222 => 107, // timer_create
        223 => 110, // timer_settime
        224 => 108, // timer_gettime
        225 => 109, // timer_getoverrun
        226 => 111, // timer_delete
        227 => 112, // clock_settime
        228 => 113, // clock_gettime
        229 => 114, // clock_getres
        230 => 115, // clock_nanosleep
        231 => 94, // exit_group
        233 => 21, // epoll_ctl
        234 => 131, // tgkill
        237 => 235, // mbind
        238 => 237, // set_mempolicy
        239 => 236, // get_mempolicy
        240 => 180, // mq_open
        241 => 181, // mq_unlink
        242 => 182, // mq_timedsend
        243 => 183, // mq_timedreceive
        244 => 184, // mq_notify
        245 => 185, // mq_getsetattr
        246 => 104, // kexec_load
        247 => 95, // waitid
        248 => 217, // add_key
        249 => 218, // request_key
        250 => 219, // keyctl
        251 => 30, // ioprio_set
        252 => 31, // ioprio_get
        254 => 27, // inotify_add_watch
        255 => 28, // inotify_rm_watch
        256 => 238, // migrate_pages
        257 => 56, // openat
        258 => 34, // mkdirat
        259 => 33, // mknodat
        260 => 54, // fchownat
        262 => 79, // newfstatat
        263 => 35, // unlinkat
        264 => 38, // renameat
        265 => 37, // linkat
        266 => 36, // symlinkat
        267 => 78, // readlinkat
        268 => 53, // fchmodat
        269 => 48, // faccessat
        270 => 72, // pselect6
        271 => 73, // ppoll
        272 => 97, // unshare
        273 => 99, // set_robust_list
        274 => 100, // get_robust_list
        275 => 76, // splice
        276 => 77, // tee
        277 => 84, // sync_file_range
        278 => 75, // vmsplice
        279 => 239, // move_pages
        280 => 88, // utimensat
        281 => 22, // epoll_pwait
        283 => 85, // timerfd_create
        285 => 47, // fallocate
        286 => 86, // timerfd_settime
        287 => 87, // timerfd_gettime
        288 => 242, // accept4
        289 => 74, // signalfd4
        290 => 19, // eventfd2
        291 => 20, // epoll_create1
        292 => 24, // dup3
        293 => 59, // pipe2
        294 => 26, // inotify_init1
        295 => 69, // preadv
        296 => 70, // pwritev
        297 => 240, // rt_tgsigqueueinfo
        298 => 241, // perf_event_open
        299 => 243, // recvmmsg
        300 => 262, // fanotify_init
        301 => 263, // fanotify_mark
        302 => 261, // prlimit64
        303 => 264, // name_to_handle_at
        304 => 265, // open_by_handle_at
        305 => 266, // clock_adjtime
        306 => 267, // syncfs
        307 => 269, // sendmmsg
        308 => 268, // setns
        309 => 168, // getcpu
        310 => 270, // process_vm_readv
        311 => 271, // process_vm_writev
        312 => 272, // kcmp
        313 => 273, // finit_module
        314 => 274, // sched_setattr
        315 => 275, // sched_getattr
        316 => 276, // renameat2
        317 => 277, // seccomp
        318 => 278, // getrandom
        319 => 279, // memfd_create
        320 => 294, // kexec_file_load
        321 => 280, // bpf
        322 => 281, // execveat
        323 => 282, // userfaultfd
        324 => 283, // membarrier
        325 => 284, // mlock2
        326 => 285, // copy_file_range
        327 => 286, // preadv2
        328 => 287, // pwritev2
        329 => 288, // pkey_mprotect
        330 => 289, // pkey_alloc
        331 => 290, // pkey_free
        332 => 291, // statx
        333 => 292, // io_pgetevents
        334 => 293, // rseq
        _ => return None,
    })
}

/// x86-64's call `n` with arguments `a`, as the core's (aarch64's) call
/// and its arguments.
///
/// * From `COMMON_FROM` on, and so for the core's own calls (0x1000 and
///   up), nothing changes.
/// * A call both have: its aarch64 number. `clone` takes its last two
///   arguments in the other order (the thread pointer before the child's
///   id address on aarch64).
/// * A call from before the `...at` calls: the `...at` call that does the
///   same, relative to the current directory; `poll`, `epoll_wait`,
///   `epoll_create`, `eventfd`, `pipe`, `dup2`, `signalfd` and
///   `inotify_init` as the newer call with no flags, no signal mask.
///   (`poll`'s timeout in milliseconds has no place in `ppoll`'s
///   arguments: it becomes "no timeout", which is all the core's `ppoll`
///   knows.)
/// * Anything else: `X86_ONLY + n`.
pub fn translate(n: u64, a: [u64; 6]) -> (r: (u64, [u64; 6]))
    ensures
        n >= COMMON_FROM ==> r.0 == n && r.1 == a,
        n < COMMON_FROM ==> r.0 < COMMON_FROM || r.0 == X86_ONLY + n,
{
    if n >= COMMON_FROM {
        return (n, a);
    }
    match n {
        2 => (56, [AT_FDCWD, a[0], a[1], a[2], 0, 0]),                 // open -> openat
        4 => (79, [AT_FDCWD, a[0], a[1], 0, 0, 0]),                    // stat -> newfstatat
        6 => (79, [AT_FDCWD, a[0], a[1], AT_SYMLINK_NOFOLLOW, 0, 0]),  // lstat
        7 => (73, [a[0], a[1], 0, 0, 0, 0]),                           // poll -> ppoll
        21 => (48, [AT_FDCWD, a[0], a[1], 0, 0, 0]),                   // access -> faccessat
        22 => (59, [a[0], 0, 0, 0, 0, 0]),                             // pipe -> pipe2
        33 => (24, [a[0], a[1], 0, 0, 0, 0]),                          // dup2 -> dup3
        56 => (220, [a[0], a[1], a[2], a[4], a[3], a[5]]),             // clone
        82 => (38, [AT_FDCWD, a[0], AT_FDCWD, a[1], 0, 0]),            // rename -> renameat
        83 => (34, [AT_FDCWD, a[0], a[1], 0, 0, 0]),                   // mkdir -> mkdirat
        84 => (35, [AT_FDCWD, a[0], AT_REMOVEDIR, 0, 0, 0]),           // rmdir -> unlinkat
        85 => (56, [AT_FDCWD, a[0], 0x241, a[1], 0, 0]),               // creat -> openat, O_CREAT|O_WRONLY|O_TRUNC
        86 => (37, [AT_FDCWD, a[0], AT_FDCWD, a[1], 0, 0]),            // link -> linkat
        87 => (35, [AT_FDCWD, a[0], 0, 0, 0, 0]),                      // unlink -> unlinkat
        88 => (36, [a[0], AT_FDCWD, a[1], 0, 0, 0]),                   // symlink -> symlinkat
        89 => (78, [AT_FDCWD, a[0], a[1], a[2], 0, 0]),                // readlink -> readlinkat
        90 => (53, [AT_FDCWD, a[0], a[1], 0, 0, 0]),                   // chmod -> fchmodat
        92 => (54, [AT_FDCWD, a[0], a[1], a[2], 0, 0]),                // chown -> fchownat
        94 => (54, [AT_FDCWD, a[0], a[1], a[2], AT_SYMLINK_NOFOLLOW, 0]), // lchown
        111 => (155, [0, 0, 0, 0, 0, 0]),                              // getpgrp -> getpgid(0)
        213 => (20, [0, 0, 0, 0, 0, 0]),                               // epoll_create -> epoll_create1
        232 => (22, [a[0], a[1], a[2], a[3], 0, 0]),                   // epoll_wait -> epoll_pwait
        253 => (26, [0, 0, 0, 0, 0, 0]),                               // inotify_init -> inotify_init1
        282 => (74, [a[0], a[1], a[2], 0, 0, 0]),                      // signalfd -> signalfd4
        284 => (19, [a[0], 0, 0, 0, 0, 0]),                            // eventfd -> eventfd2
        _ => match same_call(n) {
            Some(g) => (g, a),
            None => (X86_ONLY + n, a),
        },
    }
}

/// The size of x86-64's `struct stat`.
pub const STAT: usize = 144;

/// Write `v`'s little-endian bytes at `b[at..at + 8]`.
fn put64(b: &mut [u8; 144], at: usize, v: u64)
    requires
        at + 8 <= 144,
{
    let w = le64_bytes(v);
    let mut i: usize = 0;
    while i < 8
        invariant
            i <= 8,
            at + 8 <= 144,
        decreases 8 - i,
    {
        b[at + i] = w[i];
        i = i + 1;
    }
}

/// x86-64's `struct stat` of a file of type and permissions `mode`, `size`
/// bytes long, with inode number `ino`: one link, 4096-byte blocks, its
/// 512-byte block count; owner, device and times zero.
///
/// The layout (arch/x86/include/uapi/asm/stat.h): `st_ino` at 8, `st_nlink`
/// at 16 (64 bits), `st_mode` at 24, `st_size` at 48, `st_blksize` at 56,
/// `st_blocks` at 64.
pub fn stat(mode: u32, size: u64, ino: u64) -> (r: [u8; 144]) {
    let mut b = [0u8; 144];
    put64(&mut b, 8, ino);
    put64(&mut b, 16, 1);
    put64(&mut b, 24, mode as u64); // st_mode, then st_uid 0
    put64(&mut b, 48, size);
    put64(&mut b, 56, 4096);
    put64(&mut b, 64, size / 512 + if size % 512 != 0 { 1u64 } else { 0u64 });
    b
}

/// The size of x86-64's `struct epoll_event`: packed, the events (32 bits)
/// at 0 and the program's 64-bit word at 4.
pub const EPOLL_EVENT: u64 = 12;

/// The `struct epoll_event` at `addr`: (events, data).
pub fn read_epoll_event(pm: &PageMap, addr: u64) -> (r: Option<(u32, u64)>)
    requires
        pm.wf(),
{
    match read_user(pm, addr, 12) {
        Some(b) => Some((rd32(b.as_slice(), 0), rd64(b.as_slice(), 4))),
        None => None,
    }
}

/// Append a `struct epoll_event` to `out`.
pub fn push_epoll_event(out: &mut Vec<u8>, events: u32, data: u64)
    ensures
        final(out)@.len() == old(out)@.len() + 12,
{
    let e = le32_bytes(events);
    let d = le64_bytes(data);
    out.push(e[0]);
    out.push(e[1]);
    out.push(e[2]);
    out.push(e[3]);
    let mut i: usize = 0;
    while i < 8
        invariant
            i <= 8,
            out@.len() == old(out)@.len() + 4 + i,
        decreases 8 - i,
    {
        out.push(d[i]);
        i = i + 1;
    }
}

} // verus!
