//! The capability ABI's numbers: calls, errors, structures, rights. One
//! file, included by the core (`guest/cap.rs`) and by the task-side library
//! (`guest/linux/capabi`), so the two cannot disagree. Plain Rust, no
//! dependencies. See `core/CAPABI.md`.
//!
//! The calls are WASI preview 1's (`wasi_snapshot_preview1`), with the same
//! arguments and results, made as system calls: `svc #2` on aarch64 (number
//! in x8, arguments in x0..x5, result in x0); `syscall` with bit 62 of rax
//! set on x86-64 (arguments in rdi, rsi, rdx, r10, r8, r9; result in rax).
//! Every call returns a WASI `errno` (0: success) and gives its values
//! through pointers, as WASI does. The structures are WASI's, laid out for a
//! 64-bit machine: a pointer and WASI's `size` are 8 bytes (iovecs are 16).
//! A few calls WebAssembly does not need, because Wasm has them as
//! instructions (memory, threads, futexes), are numbered from `EXT`.

#![allow(dead_code)]

// ------------------------------------------------- calls: WASI preview 1 --

/// `proc_exit(code) -> !`: the task ends, every thread of it.
pub const PROC_EXIT: u64 = 0;
/// `args_sizes_get(*argc: size, *argv_buf_size: size)`.
pub const ARGS_SIZES_GET: u64 = 1;
/// `args_get(argv: **u8, argv_buf: *u8)`.
pub const ARGS_GET: u64 = 2;
/// `environ_sizes_get(*count: size, *buf_size: size)`.
pub const ENVIRON_SIZES_GET: u64 = 3;
/// `environ_get(environ: **u8, environ_buf: *u8)`.
pub const ENVIRON_GET: u64 = 4;
/// `clock_res_get(id, *res: u64)`: the clock's resolution in ns, the
/// task's `clock_us=` if it has one.
pub const CLOCK_RES_GET: u64 = 5;
/// `clock_time_get(id, precision, *time: u64)`: ns, rounded down to the
/// task's resolution.
pub const CLOCK_TIME_GET: u64 = 6;
/// `random_get(buf, len)`: bytes from the entropy device; waits for it,
/// never weaker bytes.
pub const RANDOM_GET: u64 = 7;
/// `sched_yield()`.
pub const SCHED_YIELD: u64 = 8;
/// `poll_oneoff(in: *subscription, out: *event, n, *nevents: size)`.
pub const POLL_ONEOFF: u64 = 9;
/// `fd_write(fd, iovs: *ciovec, iovs_len, *nwritten: size)`.
pub const FD_WRITE: u64 = 10;
/// `fd_read(fd, iovs: *iovec, iovs_len, *nread: size)`.
pub const FD_READ: u64 = 11;
/// `fd_close(fd)`.
pub const FD_CLOSE: u64 = 12;
/// `fd_fdstat_get(fd, *fdstat)`.
pub const FD_FDSTAT_GET: u64 = 13;
/// `fd_prestat_get(fd, *prestat)`: `BADF` past the last preopen, which is
/// how a C library finds them all.
pub const FD_PRESTAT_GET: u64 = 14;
/// `fd_prestat_dir_name(fd, path: *u8, len)`.
pub const FD_PRESTAT_DIR_NAME: u64 = 15;

// ------------------------------- calls: the machine's, not WebAssembly's --

/// The first number of the calls Wasm has as instructions instead.
pub const EXT: u64 = 64;
/// `mem_map(len, prot, *addr: u64)`: fresh zeroed memory (`PROT_*`; never
/// writable and executable together).
pub const MEM_MAP: u64 = 64;
/// `mem_unmap(addr, len)`.
pub const MEM_UNMAP: u64 = 65;
/// `mem_protect(addr, len, prot)`.
pub const MEM_PROTECT: u64 = 66;
/// `thread_spawn(entry, sp, tls, arg, done, *tid: u32)`: a new thread of
/// this task starts at `entry` with `arg` as its first argument, stack
/// pointer `sp` (16-byte aligned) and thread pointer `tls`. When it exits,
/// the u32 at `done` (if not 0) is set to 0 and one waiter on it is woken:
/// how a join works. (wasi-threads' `thread-spawn`, with what a machine
/// needs that Wasm keeps for itself.)
pub const THREAD_SPAWN: u64 = 67;
/// `thread_exit() -> !`: this thread ends; the task goes on.
pub const THREAD_EXIT: u64 = 68;
/// `futex_wait(addr, expected, deadline)`: wait while the u32 at `addr`
/// is `expected`, until a wake or the monotonic clock reaches `deadline`
/// (ns; `NEVER`). `AGAIN` if it was not `expected`, `TIMEDOUT` at the
/// deadline. (Wasm's `memory.atomic.wait32`.)
pub const FUTEX_WAIT: u64 = 69;
/// `futex_wake(addr, n, *woken: u32)`. (Wasm's `memory.atomic.notify`.)
pub const FUTEX_WAKE: u64 = 70;

// ---------------------------------------------------------------- errno --
// WASI's numbers (wasi_snapshot_preview1 `errno`).

pub const SUCCESS: u64 = 0;
pub const E2BIG: u64 = 1;
pub const EACCES: u64 = 2;
pub const EAGAIN: u64 = 6;
pub const EBADF: u64 = 8;
pub const EEXIST: u64 = 20;
pub const EFAULT: u64 = 21;
pub const EINVAL: u64 = 28;
pub const EIO: u64 = 29;
pub const EISDIR: u64 = 31;
pub const ENOENT: u64 = 44;
pub const ENOMEM: u64 = 48;
pub const ENOSPC: u64 = 51;
pub const ENOSYS: u64 = 52;
pub const ENOTDIR: u64 = 54;
pub const ENOTEMPTY: u64 = 55;
pub const ENOTSUP: u64 = 58;
pub const EPERM: u64 = 63;
pub const ETIMEDOUT: u64 = 73;
pub const ENOTCAPABLE: u64 = 76;

// ------------------------------------------------------------------ fds --

/// What every task holds at its start: its standard streams. Nothing else
/// is reachable until its command line grants it.
pub const STDIN: u32 = 0;
pub const STDOUT: u32 = 1;
pub const STDERR: u32 = 2;
/// The most descriptors a task holds at once.
pub const MAX_FDS: usize = 256;

/// `filetype`.
pub const FILETYPE_UNKNOWN: u8 = 0;
pub const FILETYPE_CHARACTER_DEVICE: u8 = 2;
pub const FILETYPE_DIRECTORY: u8 = 3;
pub const FILETYPE_REGULAR_FILE: u8 = 4;

/// `rights` bits.
pub const RIGHT_FD_READ: u64 = 1 << 1;
pub const RIGHT_FD_WRITE: u64 = 1 << 6;
pub const RIGHT_POLL_FD_READWRITE: u64 = 1 << 27;

/// `fdstat`: filetype u8 @0, flags u16 @2, rights_base u64 @8,
/// rights_inheriting u64 @16.
pub const FDSTAT_SIZE: u64 = 24;

// ---------------------------------------------------------- poll_oneoff --

/// `subscription` (48 bytes): userdata u64 @0, tag u8 @8 (`EVENTTYPE_*`);
/// a clock: id u32 @16, timeout u64 @24, precision u64 @32, flags u16 @40;
/// an fd: fd u32 @16.
pub const SUBSCRIPTION_SIZE: u64 = 48;
/// `event` (32 bytes): userdata u64 @0, error u16 @8, type u8 @10,
/// nbytes u64 @16, flags u16 @24.
pub const EVENT_SIZE: u64 = 32;
pub const EVENTTYPE_CLOCK: u8 = 0;
pub const EVENTTYPE_FD_READ: u8 = 1;
pub const EVENTTYPE_FD_WRITE: u8 = 2;
/// `subclockflags`: the timeout is an absolute time on the clock.
pub const SUBSCRIPTION_CLOCK_ABSTIME: u16 = 1;
/// `eventrwflags`: the other end is closed.
pub const EVENT_FD_READWRITE_HANGUP: u16 = 1;
/// The most subscriptions one poll looks at.
pub const MAX_POLL: u64 = 64;

/// No deadline (`futex_wait`).
pub const NEVER: u64 = u64::MAX;

// ------------------------------------------------------------------ map --

pub const PROT_READ: u64 = 1;
pub const PROT_WRITE: u64 = 2;
pub const PROT_EXEC: u64 = 4;

// --------------------------------------------------------------- clocks --

pub const CLOCK_REALTIME: u64 = 0;
pub const CLOCK_MONOTONIC: u64 = 1;
pub const CLOCK_PROCESS_CPUTIME: u64 = 2;
pub const CLOCK_THREAD_CPUTIME: u64 = 3;
