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
/// `fd_prestat_get(fd, *prestat)`: `NOTSUP` on an open descriptor that is
/// no preopened directory (a listener), `BADF` past the last descriptor,
/// which is how a C library finds them all.
pub const FD_PRESTAT_GET: u64 = 14;
/// `fd_prestat_dir_name(fd, path: *u8, len)`.
pub const FD_PRESTAT_DIR_NAME: u64 = 15;

/// `sock_accept(fd, flags, *newfd: u32)`: the next connection waiting on a
/// preopened listener (`listen=NAME`). `flags`: `FDFLAGS_NONBLOCK` for the
/// new descriptor. Waits, unless the listener is non-blocking (`AGAIN`).
pub const SOCK_ACCEPT: u64 = 16;
/// `sock_recv(fd, ri_data: *iovec, ri_data_len, ri_flags, *ro_datalen: size, *ro_flags: u16)`.
pub const SOCK_RECV: u64 = 17;
/// `sock_send(fd, si_data: *ciovec, si_data_len, si_flags, *so_datalen: size)`.
pub const SOCK_SEND: u64 = 18;
/// `sock_shutdown(fd, how)`: `SDFLAGS_WR` ends what this side sends.
pub const SOCK_SHUTDOWN: u64 = 19;
/// `fd_fdstat_set_flags(fd, flags)`: only `FDFLAGS_NONBLOCK`, on sockets.
pub const FD_FDSTAT_SET_FLAGS: u64 = 20;

// The rest of preview 1, numbered so that a C library can name every call
// now; the core answers each `NOSYS` until it has it. A call with more than
// six arguments (`path_open`, `path_link`, `path_filestat_set_times`) takes
// a pointer to them, eight bytes each, as its one argument.
pub const FD_ADVISE: u64 = 21;
pub const FD_ALLOCATE: u64 = 22;
pub const FD_DATASYNC: u64 = 23;
pub const FD_FDSTAT_SET_RIGHTS: u64 = 24;
pub const FD_FILESTAT_GET: u64 = 25;
pub const FD_FILESTAT_SET_SIZE: u64 = 26;
pub const FD_FILESTAT_SET_TIMES: u64 = 27;
pub const FD_PREAD: u64 = 28;
pub const FD_PWRITE: u64 = 29;
pub const FD_READDIR: u64 = 30;
pub const FD_RENUMBER: u64 = 31;
pub const FD_SEEK: u64 = 32;
pub const FD_SYNC: u64 = 33;
pub const FD_TELL: u64 = 34;
pub const PATH_CREATE_DIRECTORY: u64 = 35;
pub const PATH_FILESTAT_GET: u64 = 36;
pub const PATH_FILESTAT_SET_TIMES: u64 = 37;
pub const PATH_LINK: u64 = 38;
pub const PATH_OPEN: u64 = 39;
pub const PATH_READLINK: u64 = 40;
pub const PATH_REMOVE_DIRECTORY: u64 = 41;
pub const PATH_RENAME: u64 = 42;
pub const PATH_SYMLINK: u64 = 43;
pub const PATH_UNLINK_FILE: u64 = 44;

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
/// `thread_set_tls(tp)`: this thread's thread pointer becomes `tp` (the
/// main thread's, which a libc sets up from the program's TLS segment; a
/// spawned thread gets its own from `thread_spawn`). On x86-64 user code
/// cannot set the FS base itself. (Wasm's `__tls_base` global.)
pub const THREAD_SET_TLS: u64 = 71;
/// `task_freeze()`: a template (`template=NAME`) stops here, its only
/// thread, and becomes the image its clones start from: each clone starts
/// as if this call had just returned `SUCCESS`, with the template's memory
/// copied on write. `INVAL` for a task that is not a template, `BUSY` if
/// it has other threads. (WASI preview 1's `proc_raise` is gone from
/// wasi-libc; a snapshot is the machine's, as the calls above are.)
pub const TASK_FREEZE: u64 = 72;

// ------------------------- calls: a gateway's, for links and its own TCP --
//
// What the shared HTTP gateway needs and WASI preview 1 has no call for
// (wasi:sockets is only in 0.2's component model): opening a link to a
// tenant's listener, and the frames of the TCP it runs itself. Each is
// granted by the task's command line, as the Linux calls they replace were:
// `link=NAME` (or `link=@RUNTIME`) for a link, `tcp=own` or `lambda=PORT`
// for its own TCP, with the ports its `net=` list allows. Any other task is
// answered `NOTCAPABLE`.

/// `link_connect(name: *u8, len: size, *fd: u32)`: a new descriptor, the
/// connecting end of a link to the listener `name` (1 to 64 bytes), always
/// non-blocking. `NOTCAPABLE` if the command line grants no such link,
/// `AGAIN` while its backlog is full, `MFILE` with the table full. A read
/// on a link the core refused (its tenant could take no request) says
/// `CONNREFUSED`.
pub const LINK_CONNECT: u64 = 73;
/// `net_open(*fd: u32)`: a new descriptor for the frames of the task's own
/// TCP, readable (`poll_oneoff`) while frames wait for it.
pub const NET_OPEN: u64 = 74;
/// `net_claim(fd, port)`: hold TCP port `port` (1 to 65535) to listen on,
/// within the task's `net=` list. `ADDRINUSE`, `ACCES`, `NOBUFS`.
pub const NET_CLAIM: u64 = 75;
/// `net_take(fd, buf, len, *n: size)`: the messages waiting (frames, and a
/// hello with the MAC after each start), each as a two-byte length and its
/// bytes; `n` 0 if none. Never waits: poll the descriptor.
pub const NET_TAKE: u64 = 76;
/// `net_send(fd, buf, len, *n: size)`: send frames, each as a two-byte
/// length and a message (kind 1, the frame), at most 256 KiB; those the
/// core's check refuses (`netown::own_may_send`) are dropped. `n`: the
/// count sent.
pub const NET_SEND: u64 = 77;
/// `net_info(fd, buf)`: the task's address, prefix length, gateway and MAC
/// (16 bytes: 4, 1, 1 unused, 4, 6).
pub const NET_INFO: u64 = 78;
/// `net_block(fd, *port: u64)`: a block of local ports for the task's
/// outgoing connections (`policy::BLOCK_PORTS` of them from `port`), to
/// the addresses its `out=` list names; the frames of those connections
/// come in on `fd` too. `ADDRNOTAVAIL` when every block is taken.
pub const NET_BLOCK: u64 = 79;

// ----------------------------------- calls: a control task's, a shipper's --
//
// The core's calls for a tenant's control task (`role=control`) and the
// machine's log shipper (`role=logship`), as the Linux ABI had them at
// 0x1200..0x1205: who may make each is the verified envelope's to say
// (`src/envelope.rs`), never the caller's; any other task gets `PERM`.

/// `core_load(target, image, len)`: put the program `image` into process
/// `target` (one of the control task's own tenant's workloads) and restart
/// it with it. `PERM`, `FAULT`, `2BIG`, `NOEXEC`.
pub const CORE_LOAD: u64 = 80;
/// `core_logs(target, buf, len, cursor, *n: size)`: process `target`'s log
/// from byte `cursor`, as an 8-byte start and then the bytes; `n` the bytes
/// written (8 when nothing is new).
pub const CORE_LOGS: u64 = 81;
/// `core_stats(target, buf, len, *n: size)`: process `target`'s state and
/// counters, 8 bytes each (the core's `STATS_FIELDS`, a prefix if `len` is
/// short).
pub const CORE_STATS: u64 = 82;
/// `core_tnonce(buf)`: a fresh 16-byte nonce for a registry tenant to sign
/// a log request over (`core_tlogs`). Only a control task.
pub const CORE_TNONCE: u64 = 83;
/// `core_tlogs(req, req_len, buf, len, *n: size)`: a registry tenant's log,
/// for its signed request (`LABTLG01`, the nonce, a cursor, its name, its
/// signature); written as `core_logs` writes. `NOENT`: no such tenant.
pub const CORE_TLOGS: u64 = 84;
/// `core_tship(line, buf, len, cursor, *n: size)`: the log of the registry
/// tenant on line `line`, as an 8-byte start, its name in 64 bytes, then
/// the bytes. `NOENT` past the last line. Only the log shipper (or that
/// tenant's own control task).
pub const CORE_TSHIP: u64 = 85;
/// `core_codewant(buf, len, *n: size)`: the registry tenants whose code
/// comes from object storage (`code=` on their line), one `CODE_REC` record
/// each: its line (u32), flags (u32: `CODE_WANTED`, `CODE_HELD`), the
/// version and SHA-256 of the code the core holds for it (0 and zeros:
/// none), its name in 64 bytes. As many whole records as fit. Only the code
/// loader (`role=loader`).
pub const CORE_CODEWANT: u64 = 86;
/// `core_code(line, head, files, len)`: the code for registry tenant `line`:
/// `head` is its version (u64) and its zip's SHA-256 (32 bytes); `files`
/// is `len` bytes of records, each a name's length (u16), the name (a
/// relative path), the file's length (u32) and its bytes. The tenant's
/// next layer is built from it; a layer built from other code is dropped
/// once no run uses it. `NOMEM`: over the code the core holds for all
/// tenants (the loader's `heap=` share); `INVAL`: malformed; `NOENT`: no
/// such line, or one without `code=`. Only the code loader.
pub const CORE_CODE: u64 = 87;
/// `fetch_open(*fd: u32)`: an outgoing request (`CAPABI.md`, "Outgoing
/// requests"): the connecting end of a link to the machine's egress task
/// (`role=egress`), always non-blocking, as `link_connect` gives. The core
/// has written its first bytes, `FETCH_TAG` and the caller's tenant, before
/// the caller holds it; the caller then writes one request (`GET
/// https://host/path HTTP/1.1`, its fields, a Content-Length body) and
/// reads one response, which ends when the link does. Counted against the
/// run: at most its tenant's `fetch=` for each request it serves, at most
/// `FETCH_MAX_OPEN` open at once. `NOTCAPABLE`: the task may make none
/// (no `fetch=`, or not serving a request); `DQUOT`: it has made all its
/// tenant allows for this request; `BUSY`: `FETCH_MAX_OPEN` are open;
/// `AGAIN`: the egress task's backlog is full.
pub const FETCH_OPEN: u64 = 88;
/// The most of a run's requests open at once (`src/fetch.rs`).
pub const FETCH_MAX_OPEN: u32 = 6;
/// What the core's tag on a request's link starts with: `FETCH_TAG`, the
/// tenant's number, a space, its name, a newline.
pub const FETCH_TAG: &[u8] = b"LAB-FETCH/1 ";
/// `call_open(name: *u8, len, *fd: u32)`: a call to another function
/// (`CAPABI.md`, "Calls between functions"): the connecting end of a link
/// to the egress task, as `fetch_open` gives, whose first bytes the core
/// wrote: `CALL_TAG`, the caller's tenant number and name, and the
/// function called, NAME (1 to 64 bytes), which the caller's registry line
/// names in its `call=`. The caller then writes one request (`GET
/// http://NAME/path HTTP/1.1`, its fields, a Content-Length body) and reads
/// one response, as for `fetch_open`; the egress task routes it to NAME and
/// retries it while NAME cannot take it yet. Counted against the run: at
/// most `CALL_MAX` for each request it serves, and open at once with its
/// outgoing requests, at most `FETCH_MAX_OPEN` in all. `NOTCAPABLE`: NAME
/// is not on its `call=` (or it is not serving a request); `DQUOT`: it has
/// made `CALL_MAX` for this request; `BUSY`: `FETCH_MAX_OPEN` are open;
/// `AGAIN`: the egress task's backlog is full; `INVAL`: NAME is empty or
/// over 64 bytes.
pub const CALL_OPEN: u64 = 90;
/// The most calls a run may make for each request it serves (Cloudflare's
/// 32 Worker invocations a request).
pub const CALL_MAX: u32 = 32;
/// What the core's tag on a call's link starts with: `CALL_TAG`, the
/// caller's tenant number, a space, its name, a space, the function
/// called, and if that function's line says `db`, a space and `db`
/// (where the egress task runs the call, `SQLSHARD.md`); a newline.
pub const CALL_TAG: &[u8] = b"LAB-CALL/1 ";
/// `obj_open(*fd: u32)`: an object call (`CAPABI.md`, "Object storage"):
/// the connecting end of a link to the machine's objects task
/// (`role=objects`), which holds the object store's keys and reaches only
/// the run's own tenant's objects, always non-blocking. The core has
/// written `OBJ_TAG` and the caller's tenant first; the caller then writes
/// one call (`GET /KEY HTTP/1.1`, `PUT`, `HEAD`, `DELETE`, or a listing,
/// `GET /?prefix=...`: `linux/objproto`) and reads one answer, which ends
/// when the link does. Counted as `fetch_open` is, against its tenant's
/// `obj=`, at most `FETCH_MAX_OPEN` open at once. `NOTCAPABLE`: no `obj=`,
/// not serving a request, or no objects task; `DQUOT`, `BUSY`, `AGAIN` as
/// for `fetch_open`.
pub const OBJ_OPEN: u64 = 91;
/// What the core's tag on an object call's link starts with: `OBJ_TAG`,
/// the tenant's number, a space, its name, a newline.
pub const OBJ_TAG: &[u8] = b"LAB-OBJ/1 ";
/// `db_open(*fd: u32)`: a database call (`SQLSHARD.md`): the connecting
/// end of a link to the machine's db task (`role=db`), which runs the
/// batch on the run's own function's database, always non-blocking. The
/// core has written `DB_TAG`, the caller's tenant and its name
/// first; the caller then writes one batch (`POST /`,
/// a JSON body: `linux/db/src/wire.rs`) and reads one answer, which ends
/// when the link does. At most `DB_MAX` for each request it serves, open
/// at once at most `FETCH_MAX_OPEN`. `NOTCAPABLE`: no `db` on its
/// registry line, not serving a request, or no db task; `DQUOT`, `BUSY`,
/// `AGAIN` as for `fetch_open`.
pub const DB_OPEN: u64 = 89;
/// The most database calls a run makes for each request it serves.
pub const DB_MAX: u32 = 32;
/// What the core's tag on a database call's link starts with: `DB_TAG`,
/// the tenant's number, a space, the function's name, a newline.
pub const DB_TAG: &[u8] = b"LAB-DB/1 ";

/// `region_size(*bytes: u64)`: the size of this task's raw region of the
/// node's disk (`region=MiB` on its line; only the db task, `role=db`, may
/// have one, for its chunk cache: `SQLSHARD.md`, "The local disk cache").
/// `NOTCAPABLE`: it has none.
pub const REGION_SIZE: u64 = 92;
/// `region_read(offset: u64, buf, len, *n: u64)`: up to `len` bytes (at
/// most `REGION_IO_MAX`) at byte `offset` of its region into `buf`; `*n`,
/// the bytes read (fewer at the region's end, none past it). Bounds
/// checked by the verified region layout and `volume::at` for every
/// sector. `NOTCAPABLE`: no region; `FAULT`: `buf` or `n` not its own
/// writable memory; `IO`: the device failed.
pub const REGION_READ: u64 = 93;
/// `region_write(offset: u64, buf, len, *n: u64)`: up to `len` bytes of
/// `buf` at byte `offset` of its region, done once the device has them;
/// `*n`, the bytes written (cut short at the region's end). `NOSPC`: at or
/// past the end. As `region_read` otherwise.
pub const REGION_WRITE: u64 = 94;
/// The most bytes one region call moves.
pub const REGION_IO_MAX: u64 = 1 << 20;

/// A `core_codewant` record's size, and its flags.
pub const CODE_REC: usize = 4 + 4 + 8 + 32 + 64;
/// A request waits for this tenant and the core holds no code for it.
pub const CODE_WANTED: u32 = 1;
/// The core holds code for it (the version and hash in the record).
pub const CODE_HELD: u32 = 2;

// ---------------------------------------------------------------- errno --
// WASI's numbers (wasi_snapshot_preview1 `errno`).

pub const SUCCESS: u64 = 0;
pub const E2BIG: u64 = 1;
pub const EACCES: u64 = 2;
pub const EAGAIN: u64 = 6;
pub const EBADF: u64 = 8;
pub const EBUSY: u64 = 10;
pub const EDQUOT: u64 = 19;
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
pub const ENAMETOOLONG: u64 = 37;
pub const ESPIPE: u64 = 70;
pub const EMFILE: u64 = 33;
pub const ENOTSOCK: u64 = 57;
pub const EPIPE: u64 = 64;
pub const EADDRINUSE: u64 = 3;
pub const ECONNREFUSED: u64 = 14;
pub const ENOBUFS: u64 = 42;
pub const EADDRNOTAVAIL: u64 = 4;
pub const ENOEXEC: u64 = 45;
pub const EFBIG: u64 = 22;
pub const EXDEV: u64 = 75;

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
pub const FILETYPE_SOCKET_STREAM: u8 = 6;

/// `fdflags`.
pub const FDFLAGS_NONBLOCK: u16 = 1 << 2;
/// `sdflags`.
pub const SDFLAGS_RD: u64 = 1;
pub const SDFLAGS_WR: u64 = 2;

/// `rights` bits.
pub const RIGHT_FD_READ: u64 = 1 << 1;
pub const RIGHT_FD_SEEK: u64 = 1 << 2;
pub const RIGHT_FD_TELL: u64 = 1 << 5;
pub const RIGHT_FD_ADVISE: u64 = 1 << 7;
pub const RIGHT_PATH_OPEN: u64 = 1 << 13;
pub const RIGHT_FD_READDIR: u64 = 1 << 14;
pub const RIGHT_PATH_FILESTAT_GET: u64 = 1 << 18;
pub const RIGHT_FD_FILESTAT_GET: u64 = 1 << 21;
/// A read-only file's rights, and a read-only directory's (whose
/// inheriting rights are a file's: what `path_open` beneath it may ask).
pub const RIGHTS_RO_FILE: u64 = RIGHT_FD_READ | RIGHT_FD_SEEK | RIGHT_FD_TELL | RIGHT_FD_ADVISE | RIGHT_FD_FILESTAT_GET | RIGHT_POLL_FD_READWRITE;
pub const RIGHTS_RO_DIR: u64 = RIGHT_PATH_OPEN | RIGHT_FD_READDIR | RIGHT_PATH_FILESTAT_GET | RIGHT_FD_FILESTAT_GET;
pub const RIGHT_FD_DATASYNC: u64 = 1 << 0;
pub const RIGHT_FD_SYNC: u64 = 1 << 4;
pub const RIGHT_FD_ALLOCATE: u64 = 1 << 8;
pub const RIGHT_PATH_CREATE_DIRECTORY: u64 = 1 << 9;
pub const RIGHT_PATH_CREATE_FILE: u64 = 1 << 10;
pub const RIGHT_PATH_RENAME_SOURCE: u64 = 1 << 16;
pub const RIGHT_PATH_RENAME_TARGET: u64 = 1 << 17;
pub const RIGHT_PATH_FILESTAT_SET_SIZE: u64 = 1 << 19;
pub const RIGHT_PATH_FILESTAT_SET_TIMES: u64 = 1 << 20;
pub const RIGHT_FD_FILESTAT_SET_SIZE: u64 = 1 << 22;
pub const RIGHT_FD_FILESTAT_SET_TIMES: u64 = 1 << 23;
pub const RIGHT_PATH_REMOVE_DIRECTORY: u64 = 1 << 25;
pub const RIGHT_PATH_UNLINK_FILE: u64 = 1 << 26;
/// What writing a file takes: any of these asked in `path_open` opens it
/// for writing, which only beneath a writable directory (`tmp=`) is
/// granted. (wasi-libc asks for exactly these for `O_WRONLY` and leaves
/// them out for `O_RDONLY`.)
pub const RIGHTS_FILE_WRITE: u64 = RIGHT_FD_WRITE | RIGHT_FD_DATASYNC | RIGHT_FD_ALLOCATE | RIGHT_FD_FILESTAT_SET_SIZE;
/// A writable file's rights (`tmp=`).
pub const RIGHTS_RW_FILE: u64 = RIGHTS_RO_FILE | RIGHTS_FILE_WRITE | RIGHT_FD_SYNC | RIGHT_FD_FILESTAT_SET_TIMES;
/// What changing a directory's entries takes.
pub const RIGHTS_DIR_WRITE: u64 = RIGHT_PATH_CREATE_DIRECTORY
    | RIGHT_PATH_CREATE_FILE
    | RIGHT_PATH_RENAME_SOURCE
    | RIGHT_PATH_RENAME_TARGET
    | RIGHT_PATH_FILESTAT_SET_SIZE
    | RIGHT_PATH_FILESTAT_SET_TIMES
    | RIGHT_PATH_REMOVE_DIRECTORY
    | RIGHT_PATH_UNLINK_FILE;
/// A writable directory's rights: `/tmp` (`tmp=`) and what is opened
/// beneath it with any of `RIGHTS_DIR_WRITE`.
pub const RIGHTS_RW_DIR: u64 = RIGHTS_RO_DIR | RIGHTS_DIR_WRITE | RIGHT_FD_SYNC | RIGHT_FD_DATASYNC;
/// `path_open`'s `oflags`: create, directory, exclusive, truncate.
pub const OFLAGS_CREAT: u64 = 1;
pub const OFLAGS_DIRECTORY: u64 = 2;
pub const OFLAGS_EXCL: u64 = 4;
pub const OFLAGS_TRUNC: u64 = 8;
pub const FDFLAGS_APPEND: u64 = 1;
pub const WHENCE_SET: u64 = 0;
pub const WHENCE_CUR: u64 = 1;
pub const WHENCE_END: u64 = 2;
/// `filestat`, a `dirent` header, a `prestat` (natively: its name length
/// is a 64-bit `size_t` at 8).
pub const FILESTAT_SIZE: u64 = 64;
pub const DIRENT_SIZE: u64 = 24;
pub const PRESTAT_SIZE: u64 = 16;
/// The longest path a call takes.
pub const PATH_MAX: u64 = 4096;
pub const RIGHT_FD_WRITE: u64 = 1 << 6;
pub const RIGHT_POLL_FD_READWRITE: u64 = 1 << 27;
pub const RIGHT_SOCK_SHUTDOWN: u64 = 1 << 28;
pub const RIGHT_SOCK_ACCEPT: u64 = 1 << 29;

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
/// The most subscriptions one poll looks at (a read and a write for each
/// of 128 descriptors; 12 KiB the core reads).
pub const MAX_POLL: u64 = 256;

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
