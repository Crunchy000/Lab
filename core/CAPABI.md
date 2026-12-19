# The capability ABI

A third system-call layer for tasks that run code the operator does not
trust: a customer's Python or JavaScript posted to a function service, say.
It is WASI's interface and capability model, for native code. There is no
WebAssembly and no interpreter in between, so the code runs at native speed.

* **Small.** WASI preview 1's calls, the machine calls Wasm has as
  instructions, and six for the shared gateway (the links it opens, and the
  frames of its own TCP). There is no fork or exec, no signals, no sockets,
  no ioctl, no file mappings, and no path a task can name outside a
  directory it was given.
* **Capabilities, not ambient authority.** A task reaches only the
  descriptors in its own table, the verified `slots.rs`, and its command line
  grants them. At its start it holds stdin, stdout and stderr, and nothing
  else.
* **The only ABI.** Every task is on it (`abi=cap` on a command line says
  so and changes nothing; a signed bundle has no command line). Any other
  system call (what was Linux's `svc #0`, the native `svc #1`) stops the
  task before a single argument is read. The decision is the verified
  `src/capgate.rs`. The core has had no Linux layer since December 2026.

`guest/cap.sh` runs every call and every refusal at EL0 on aarch64, and
`guest/x86.sh cap` does the same on x86-64.

## Calls

A call is `svc #2` on aarch64: the number in x8, arguments in x0..x5, result
in x0. On x86-64 it is `syscall` with bit 62 of rax set (bit 63 is the
native calls), with arguments in rdi, rsi, rdx, r10, r8 and r9, and the
result in rax. Every call returns a WASI `errno` (0 is success) and gives its
values through pointers, as WASI does. The structures are WASI's, laid out
for a 64-bit machine, with pointers and `size` 8 bytes. The numbers are in
one file, `guest/linux/capabi/src/nr.rs`, which the core and the task-side
library both include.

| # | call | notes |
|--:|---|---|
| 0 | `proc_exit(code)` | every thread |
| 1, 2 | `args_sizes_get`, `args_get` | its command line, minus the core's words |
| 3, 4 | `environ_sizes_get`, `environ_get` | its `env=` files |
| 5, 6 | `clock_res_get`, `clock_time_get` | realtime, monotonic, CPU; rounded to `clock_us=` |
| 7 | `random_get(buf, len)` | the entropy device; waits for it, never weaker bytes |
| 8 | `sched_yield()` | |
| 9 | `poll_oneoff(in, out, n, *nevents)` | clocks (relative or absolute) and descriptors |
| 10, 11 | `fd_write`, `fd_read` | iovecs; a file opened beneath a granted directory reads at most 1 MiB a call; a file is written only if it was opened for writing, beneath `/tmp` (below, "Ephemeral files") |
| 12 | `fd_close(fd)` | |
| 13 | `fd_fdstat_get(fd, *fdstat)` | type and rights |
| 14, 15 | `fd_prestat_get`, `fd_prestat_dir_name` | the preopened directories (`dir=HOST::GUEST:ro`), named GUEST, numbered after the task's listeners; NOTSUP for any other open descriptor and EBADF past the last, so wasi-libc's scan skips a listener (its `__wasilibc_rescan_preopens` reads them again after a layer's start) |
| 16 | `sock_accept(fd, flags, *fd)` | a connection on a listener the task was granted (`listen=`) |
| 17, 18, 19 | `sock_recv`, `sock_send`, `sock_shutdown` | on a link (below) |
| 20 | `fd_fdstat_set_flags(fd, flags)` | `NONBLOCK` |
| 21 | `fd_advise` | files: accepted, ignored |
| 22, 26 | `fd_allocate`, `fd_filestat_set_size` | a file opened for writing: grow or cut it, within the run's `tmp=` |
| 23, 33 | `fd_datasync`, `fd_sync` | success: nothing is kept past the run |
| 27, 37 | `fd_filestat_set_times`, `path_filestat_set_times` | accepted, ignored, beneath `/tmp`; NOTCAPABLE elsewhere |
| 25 | `fd_filestat_get(fd, *filestat)` | any descriptor: type, size, an inode from the path |
| 28, 29 | `fd_pread(fd, iovs, n, offset, *nread)`, `fd_pwrite` | files; `fd_pwrite` only to one opened for writing |
| 30 | `fd_readdir(fd, buf, len, cookie, *used)` | `.`, `..`, then the entries in name order |
| 32, 34 | `fd_seek`, `fd_tell` | files |
| 35 | `path_create_directory(fd, path, len)` | beneath a writable directory (`/tmp`) only |
| 36 | `path_filestat_get(fd, flags, path, len, *filestat)` | beneath a directory held |
| 39 | `path_open(block)` | its nine arguments as a block; create, truncate, append or a write right only beneath a writable directory (`/tmp`), ENOTCAPABLE beneath a read-only one |
| 41, 44 | `path_remove_directory`, `path_unlink_file` | beneath a writable directory only; `/tmp` itself is BUSY |
| 42 | `path_rename(fd, path, len, fd2, path2, len2)` | both beneath writable directories; POSIX's rules (a directory onto an empty one, never into itself) |
| 64 | `mem_map(len, prot, *addr)` | the verified `vmem.rs`; never writable and executable |
| 65, 66 | `mem_unmap`, `mem_protect` | |
| 67 | `thread_spawn(entry, sp, tls, arg, done, *tid)` | wasi-threads' `thread-spawn` with what a machine needs; the verified `threads.rs` |
| 68 | `thread_exit()` | `done` is cleared and woken: a join |
| 69, 70 | `futex_wait(addr, expected, deadline)`, `futex_wake(addr, n, *woken)` | Wasm's `memory.atomic.wait32` and `notify` |
| 71 | `thread_set_tls(tp)` | the main thread's thread pointer, set by the libc from the TLS segment |
| 72 | `task_freeze()` | a template (`template=NAME`) stops here, set up; each clone resumes here with SUCCESS. INVAL for any other task, BUSY while it has other threads |
| 73 | `link_connect(name, len, *fd)` | the connecting end of a link to listener NAME, which `link=NAME` (or `link=@RUNTIME`) on the task's command line grants; always non-blocking. NOTCAPABLE otherwise, AGAIN while its backlog is full; a link the core refused reads CONNREFUSED |
| 74 | `net_open(*fd)` | the network descriptor of the task's own TCP (`tcp=own` or `lambda=PORT`), readable to `poll_oneoff` while frames wait. NOTCAPABLE for any other task |
| 75 | `net_claim(fd, port)` | hold TCP port PORT to listen on, within its `net=` list (the verified port table) |
| 76, 77 | `net_take(fd, buf, len, *n)`, `net_send(fd, buf, len, *n)` | the frames for its ports in; frames out, each through the verified check (`netown::own_may_send`) |
| 78 | `net_info(fd, buf)` | its address, prefix, gateway and MAC |
| 79 | `net_block(fd, *port)` | a block of 1024 local ports for its connections out (the verified block table), to the addresses its `out=` list names; ADDRNOTAVAIL when every block is taken |
| 80 | `core_load(target, image, len)` | a control task (`role=control`) puts a program into one of its own tenant's workloads and restarts it (the verified envelope, `elf.rs`); PERM, 2BIG, NOEXEC |
| 81, 82 | `core_logs(target, buf, len, cursor, *n)`, `core_stats(target, buf, len, *n)` | a control task reads one of its own tenant's processes' log, or its state and counters |
| 83, 84 | `core_tnonce(buf)`, `core_tlogs(req, req_len, buf, len, *n)` | a control task relays a registry tenant's request for its log, signed by the tenant's key over a nonce the core gave |
| 85 | `core_tship(line, buf, len, cursor, *n)` | the log shipper (`role=logship`) reads registry tenant LINE's log; NOENT past the last |
| 86 | `core_codewant(buf, len, *n)` | the code loader (`role=loader`) learns which registry tenants with `code=` want code (a request waits) and what code the core holds for each |
| 87 | `core_code(line, head, files, len)` | the code loader hands registry tenant LINE its code (a version, the zip's SHA-256, its files); NOMEM over the loader's `heap=` share, INVAL for malformed files |
| 88 | `fetch_open(*fd)` | a registry run's outgoing request: the connecting end of a link to the egress task (`role=egress`), the core's tag for the run's tenant already in it. NOTCAPABLE without `fetch=` on its tenant's line, DQUOT once this request has made its `fetch=`, BUSY with six open, AGAIN while the egress task's backlog is full (below, "Outgoing requests") |
| 89 | `db_open(*fd)` | a registry run's database call: the connecting end of a link to the db task (`role=db`), the core's tag (the run's tenant and its function) already in it. NOTCAPABLE without `db` on its line, DQUOT past 32 for this request, BUSY with six open, AGAIN while the db task's backlog is full (below, "Databases") |
| 90 | `call_open(name, len, *fd)` | a run's call to another function, NAME, of its own tenant: the connecting end of a link to the egress task, which routes it to NAME; the core's tag (caller and NAME) already in it. NOTCAPABLE unless its tenant's line names NAME in `call=`, DQUOT past 32 for this request, BUSY with six open (calls and outgoing requests together), AGAIN while the egress task's backlog is full (below, "Calls between functions") |
| 91 | `obj_open(*fd)` | a registry run's object call: the connecting end of a link to the objects task (`role=objects`), the core's tag for the run's tenant already in it; counted as `fetch_open` is, against its tenant's `obj=` (below, "Object storage") |
| 92, 93, 94 | `region_size(*bytes)`, `region_read(off, buf, len, *n)`, `region_write(off, buf, len, *n)` | the db task's (`role=db`) raw disk region (`region=MiB`), its chunk cache: its size, and up to 1 MiB read or written at a byte offset in it (sector-aligned or not), through `vol::region_io` under the kernel lock; a read stops at its end, a write is cut short there, and one starting at it is NOSPC. NOTCAPABLE for a task with no region (below, "The db task") |

Calls 64 to 72 are the ones WebAssembly has as instructions (memory.grow,
atomics) or keeps for itself (a thread's stack). A native task needs them as
calls. Calls 73 to 79 are the shared gateway's and the log shipper's
(below): WASI preview 1 has no call to open a connection, and wasi:sockets
exists only in the component model. Each is granted by the command line,
as the Linux calls they replace were, and answers NOTCAPABLE to any other
task. Calls 80 to 85 are the core's own calls for a tenant's control task
and the machine's log shipper (numbered `0x1200` to `0x1205` inside the
core, where the Linux layer once took them): the same code (`Shared::control_call`), behind the
same verified gate (`src/envelope.rs`: only a control task, only for its
own tenant; a registry tenant's log only with its signature, or for the
shipper), so they grant nothing new; any other task is answered PERM.
Calls 86 and 87 are the code loader's (below): only a process the
operator's command line names `role=loader` may make them (the verified
gate `envelope::may_install_code_exec`), and that role may make no other
core call (`lemma_loader_only_code`).
Call 88 is a run's outgoing request (below): any task may make it, and
only a run of a registry tenant whose line says `fetch=N` gets anything
but NOTCAPABLE. Call 90 is a run's call to another function (below), the
same way: only a run of a registry tenant whose line says `call=` gets
anything but NOTCAPABLE, and only for a name there. Call 91, an object call, is the same
with `obj=N`, and call 89, a database call, with `db`.

## Ephemeral files

A function gets scratch space the same way it gets everything else: as a
descriptor. `tmp=KiB` on a capability task's command line, a template's
or a registry tenant's line gives each run its own empty `/tmp`, up to
KiB, preopened as a directory descriptor named `/tmp` after its other
directories. It is the only writable directory a task can hold:

* **Write rights are in the verified table.** Each directory and file in a
  task's descriptors (`src/captab.rs`) carries whether it may be written,
  and the table's invariant is that a writable one lies beneath a
  directory granted writable (`wconfined`), as every one lies beneath a
  directory granted at all. `dir=` grants only read-only directories;
  `tmp=` grants `/tmp`, writable. `path_open` for writing (a write right,
  create, truncate or append) beneath anything else is NOTCAPABLE, and so
  are `path_create_directory`, `path_unlink_file`,
  `path_remove_directory` and `path_rename`. A layer's restored table is
  checked the same way: a writable directory in it must lie beneath a
  writable grant of the task's own. A file opened for writing is never
  saved in a layer (it would be a run's), so a layer with one is not
  stored.
* **Each run's own, and gone with it.** A template's clone, a registry
  run and a run kept for `reuse=N` requests each start with an empty
  `/tmp`, wherever the layer they were cloned from left its own: the
  bytes live in the run's heap arena and are dropped with it. Requests a
  run keeps for `reuse=N` share its `/tmp`, as they share its memory.
  The size is capped at 3/4 of the run's heap share; a write past
  `tmp=` is NOSPC and a file past the store's file limit (8 MiB in a
  `/tmp` of up to 16 MiB) is FBIG.
* **POSIX's rules, on a small store.** Files and directories, `O_CREAT`,
  `O_EXCL`, `O_TRUNC`, `O_APPEND`, seek, `pread` and `pwrite` (a hole reads
  zeros), `ftruncate`, `mkdir`, `unlink` (an open file stays readable
  until closed), `rmdir` (NOTEMPTY, BUSY for `/tmp`), `rename` (onto a
  file, a directory onto an empty one, never into itself), `readdir` and
  `stat`. At most 128 files and directories. The store is `guest/tmp.rs`, over the
  verified `files::Store`; `unit/src/tests/tmp.rs` checks it against a
  model of POSIX's rules with random calls.

`guest/tmpfiles.sh` runs a C program on wasi-libc (`wasilibc/test/tmpfiles.c`)
that checks each call and refusal from two tasks at once (each sees only its
own files), a task without `tmp=` (no `/tmp`), and bad `tmp=` values, which
stop the boot. `guest/pyhttp.sh` writes `/tmp` from Python: a template's fresh
clones, a registry run kept for three requests, and a layer read back from the
store.

## Listeners and links

A capability task has no sockets. It is given connections:

* `listen=NAME` on a capability task's command line makes a listener named
  NAME. The task holds it as descriptor 3 (the first after stdio) and takes
  connections from it with `sock_accept`.
* `link=NAME` on one other capability task's command line (the gateway)
  lets that task open connections to the listener: `link_connect` gives a
  non-blocking descriptor that works with `fd_read`, `fd_write`,
  `sock_recv`, `sock_send`, `sock_shutdown`, `fd_close` and `poll_oneoff`.
  Every listener is linked to by one task, or by the copies of
  one gateway (a port group: `lambda=PORT` and one `tenant=`, typically one
  copy per core). A task does not link to its own listener, and a
  template, clone, builder or runner links to none (a link end is never in
  a template's or a clone's table). The boot stops otherwise, with the
  reason.
* A link is a pair of byte queues (64 KiB each way) in the core
  (`guest/links.rs`), behind one leaf lock. Each end records the process
  that holds it, and every operation checks that holder, so a descriptor
  works only in its own task. A task that ends or restarts gives back every
  end it holds. A link is freed once neither end holds it.

`guest/linux/relay` is that task for TCP: the shared HTTP gateway (below),
itself a capability task. `guest/linux/dispatch` is the capability task
behind it: an HTTP/1.1 server in Rust, no std, over wasi-libc (below), one
per tenant. `guest/dispatch.sh` drives them from the host.

## The gateway's own TCP

The gateway runs its own TCP, as every app on the core does (the core has
no sockets): smoltcp in the task, on the Ethernet frames for its ports.
`tcp=own` (or `lambda=PORT`, a port group's copy) on a capability task's
command line grants it, with the ports of its `net=` list (`net=` the
first word). `net_open` gives the network descriptor;
`net_claim` holds a port to listen on, in the verified port table;
`net_take` takes the frames waiting for its ports (never waiting:
`poll_oneoff` on the descriptor waits); `net_send` sends frames, each one
checked by the verified `netown::own_may_send` (from its own address and
ports, to where its `out=` list allows), the rest dropped. These are the
same checks and the same code (`linux.rs`, `own_call`) the Linux layer's
calls `0x1002` to `0x1008` used for `apptcp` until December 2026.
`net_block` gives a block of local ports for connections out (the log
shipper's to object storage); the frames of those connections come in on
the same descriptor, and go out only to an address its `out=` list names.
UDP is left out. A raw disk region (`region=`) is refused to every capability
task but the db task (`role=db`), which caches its databases' chunks on it
(calls 92 to 94). `guest/cap.sh` checks each call and refusal, and `guest/capfuzz.sh`
fuzzes them on a real network descriptor.

## The shared gateway

A load balancer's connection is long-lived and carries many tenants'
requests one after another, so one gateway sees them all. It is the one
task that parses what the internet sends, so it is a capability task
(`abi=cap`): Rust without std or libc, with smoltcp for its TCP and an
executor of its own (a task per connection, woken by its socket, its link
or a timer through `poll_oneoff`). Every system call it can make is one of
the capability ABI's; the Linux gateway it replaced (tokio over `apptcp`)
made 20 different Linux calls and six of the core's. It is kept small and
strict, and its parsing is proved (`src/h1.rs`, `src/gateway.rs`):

* **TLS stays at the balancer** (an ALB, or Hetzner's), which sends plain
  HTTP/1.1. The gateway takes only the plain RFC 9112 a balancer sends, and
  on anything else answers with a status and closes the connection: a head
  over 16 KiB (431), a bare CR or LF, a folded line, a control byte or
  obs-text, a request line other than `METHOD /target HTTP/1.1`, a header
  name other than letters, digits and `-`, no Host or two, two
  Content-Lengths or one that is not 1 to 12 digits (400), more than 64 MiB
  (413), any Transfer-Encoding (501), Expect (417), or an Upgrade that is
  not a WebSocket handshake (400; 426 for a WebSocket version other than
  13, below).
* **Where each request ends and whose it is.** `h1::parse_head` is proved
  to find the end of the head at its first blank line and the body's length
  from the one Content-Length, and the tenant from the one Host (its first
  label). The gateway sends exactly those bytes, and nothing after them, to
  that tenant's handler over a link; anything the balancer sends after them
  is held for the next head.
* **The gateway frames every response.** It reads the handler's status line
  (`gateway::status`: `HTTP/1.1`, 200 to 599) and passes on only its clean
  header lines that say nothing of framing (`h1::resp_field` drops
  Content-Length, Transfer-Encoding, Connection, Keep-Alive, Upgrade and
  Trailer). It adds its own `Transfer-Encoding: chunked` and sends the body
  in its own chunks until the handler closes the link. So whatever bytes a
  handler writes, including a forged second response, reach its own client
  as its own body, never as the answer to the next request.
* **Once a response has begun, nothing from the client reaches that
  handler** (`gateway::client_dest`), and the bytes held for a head never
  exceed 16 KiB (`gateway::may_hold`).
* **Each connection gets only its own requests' answers (proved).** Every
  decision about a connection is the verified `gateway::Conn`'s; the
  gateway's loop only moves the bytes its steps name. For any sequence of
  calls: the requests, one after another, are exactly the balancer's bytes
  from the start; each request's link is opened to the tenant its own head
  names, gets only that request's bytes, and is the only link whose bytes
  are taken while it is current (links are numbered per request); what the
  client gets for it is that handler's status line, its clean non-framing
  lines, the gateway's framing and exactly that handler's body, or, only
  before any of that, an error reply that depends on its status code alone,
  and then the end. `fuzz/fuzz_targets/gwconn.rs` drives it with hostile
  handlers and reads the result back with its own RFC 9112 parser.
* **Nothing hangs a connection.** A request that makes no progress for
  75 s (no byte of its body from the balancer, none of its answer from the
  handler, neither side taking what is written) is answered 408 or 504, or
  reset once its answer has begun; a failure after an answer has begun
  resets the connection (RST), so the balancer never takes a cut answer for
  a whole one. A copy serves at most 512 connections at once; past that a
  new one is reset at once.
* **No `unsafe` in the gateway, its runtime or smoltcp.** Each
  `forbid(unsafe_code)` at its root (`tools/unsafe_check.py`, in CI). What
  Rust allows only as `unsafe` (the raw call, the entry point, a one-thread
  `static`, the heap) is in `capabi`, the WASI-shaped crate every Rust
  capability task is built on, Rust's counterpart to wasi-libc.
* **One copy per core.** The gateway keeps nothing between requests, so it
  runs as a port group: copies on one port (`lambda=8080 tenant=G
  core=N`), each linked to every tenant, and the core spreads the
  balancer's connections over them (verified, `netown::Groups`).
* **Keep-alive with the balancer.** The connection stays open after each
  response unless the request said `Connection: close`; it is closed after
  75 s idle, above an ALB's 60 s, so the balancer closes first.

The proofs say, for every byte string: no panic, no read outside the input,
no overflow, and the properties above. `fuzz/fuzz_targets/h1.rs` checks the
same functions against a reference written line by line from RFC 9112, and
`guest/dispatch.sh` sends the refusals, pipelined requests split at
Content-Length, and a handler's forged response through the running
gateway.

### WebSockets

A WebSocket comes in as an HTTP request and stays as a connection, so the
gateway takes the handshake and then speaks RFC 6455 to the client itself;
a handler never sees a frame. Each side's part is proved (`src/h1.rs`,
`src/gateway.rs`, `src/ws.rs`):

* **The handshake (RFC 6455 4.1).** A head with an `Upgrade` line is taken
  only as a WebSocket handshake: a `GET` with no body, one `Upgrade:
  websocket`, `upgrade` among its Connection tokens, one
  `Sec-WebSocket-Key` of 22 base64 bytes and `==`, and
  `Sec-WebSocket-Version: 13`. Anything else is refused (400; 426 naming
  13 for another version). The request goes to its tenant's handler as
  any other does.
* **The handler says yes with `101`.** Only to a handshake: a handler's
  101 to anything else is not passed on (`h1::response_head`). The client
  gets the gateway's own `101` (`gateway::ws_head_out`): `Upgrade`,
  `Connection`, and `Sec-WebSocket-Accept` made from the request's one key
  (SHA-1 and base64), then the handler's own clean lines (its
  `Sec-WebSocket-Protocol`, say), but never an accept or extensions line of
  the handler's: no extension is taken, so no reserved bit is ever set.
  Any other answer is passed on as usual (a 403, say).
* **Then frames to the client, records to the handler** (`ws::Session`).
  Between the gateway and the handler, on the same link, each message (or
  fragment) is a record: one byte of FIN and opcode (0 continuation, 1
  text, 2 binary, 8 close), its length in 4 bytes big-endian, the payload.
  Each data or close frame from the client becomes one record, unmasked;
  each record from the handler becomes one frame. The gateway answers
  pings, drops pongs, and keeps the closing handshake: a client's close
  goes to the handler as a record and is answered at once with the same
  code; a handler's close record goes out as a close frame and the
  client's answer is awaited (10 s).
* **Limits.** A message is at most 1 MiB either way (else the client gets
  1009); a control frame is whole and at most 125 bytes; client frames are
  masked and use the fewest length bytes; fragments come in order; close
  codes are ones an endpoint may send. A broken client frame is answered
  with a close of 1002, and a handler's broken record, or a link that ends
  without a close record (a crash), with 1011. The gateway holds at most a
  frame's header and one control frame for a connection: payloads stream
  through. Text is not checked as UTF-8 by the gateway; the runtimes'
  libraries check it and close with 1007.
* **Idle balancers.** An ALB closes a connection idle for 60 s, so after
  30 s with nothing from the client the gateway pings it; another 30 s
  with nothing back and the connection is reset. A socket has no request
  deadline.
* **Proved**, for every byte string either side sends: no panic, no read
  outside the input, no overflow; a client frame header is read as RFC
  6455 5.2 lays it out and taken only under the rules above; unmasking is
  RFC 6455 5.3 across any split of the payload; every frame header and
  record header the gateway writes is exactly the spec's bytes; each
  frame's payload goes whole and in order, so neither side can make the
  gateway write bytes the other reads as a header of its choosing; and a
  session ends with a clean close only when no frame to the client is cut
  short (else a reset). 11 planted bugs (`tests/mutants.py`) are each
  rejected; `fuzz/fuzz_targets/ws.rs` drives the handshake through
  `gateway::Conn` and then a session with hostile frames and records,
  against frame and record parsers and a SHA-1 written there; and
  `guest/websocket.sh` runs a client written from the RFC against the
  running gateway.

In the runtimes: Python's `wasi_http.WebSocket` (return one from
`handle`; `on_open`, `on_message`, `on_close`, `send`, `close`) and
JavaScript's `WebSocketPair` (Workers-style: `accept()`, a `message` and
`close` event, `send`, `close`, returned in `new Response(null, {status:
101, webSocket})`), both checked on QEMU (`guest/pyhttp.sh`,
`guest/jsrt.sh`). A socket keeps its run going (a template's clone, or a
registry runner) until it closes.

What it does not do yet: outgoing WebSockets from a function (through the
egress task), `permessage-deflate`, and anything that moves a socket: a
gateway copy that restarts, a deploy or a node drained resets its sockets,
and clients reconnect (a balancer's draining sends no close frame). A function's
sockets need not move with its database's lease (`SQLSHARD.md`): its
database calls reach the owner from any node.

**A fresh clone for each request.** A tenant's handler can be a
template (`abi=cap listen=NAME template=NAME pool=MiB`) with clone slots
(`clone_of=NAME core=N`). The handler starts, opens its listener, sets up
whatever it keeps (an interpreter, imported modules) and calls
`task_freeze`. From then on each connect to that listener (the gateway
opens a link for each request) takes a
parked clone slot (`clone_take`, preferring the gateway's own core), and
the link goes to that clone's own copy of the listener, inside the
one lock of the link table. The clone resumes from the freeze with its
template's memory, copy-on-write, accepts its one link, answers the
request on it and exits; its run is discarded and the slot parks again. So a
request can affect no later request, even of its own tenant, and a crash
loses only that request. With every slot busy, the connect still
succeeds: the link waits in its template's backlog (at most 64), its
request written meanwhile, and the next slot to park takes the oldest
waiting at once (`links::drain`), with no gateway polling for it. The
registry's runners, shared by every tenant, take from the tenants'
backlogs in turn, so a tenant with many waiting does not keep another's
one waiting behind them all. A template never sees its own backlog, so it
cannot take, before it freezes, a request meant for its clones. Only with
the backlog full does the connect say EAGAIN; the gateway retries for up
to 2 s before answering 503. A request waiting for a layer that then
fails to build is refused (the gateway's read says ECONNREFUSED) and
answered 503.
`guest/dispatch.sh` checks this with a third tenant: six requests on one
connection, each the handler's first since the freeze, each with its own
random seed, and a crashed clone losing only its own request. A tenant
without `template=` keeps one long-lived handler (a crash restarts it, and
the other tenants go on).

**Or a warm clone, reused.** With `reuse=N` on the template, one clone run
takes up to N requests: a connect goes to a running clone that may take
more and has none waiting (on the gateway's core first), and starts a new
run only when every run is busy or spent. A spent run's listener polls as
hang-up, so the clone ends once its connections are done (the dispatcher
also ends one idle for a second), and its slot is free for a fresh run.
A connection still waiting on a run that ends, none of it read, moves to
another run. Tenants are kept apart by the hardware either way; `reuse=`
only decides whether a tenant's requests share a clone. `dispatch.sh`
checks `reuse=3`: seven requests served by three runs, three to a run,
each run starting from the template's state.

**Or a tenant's layer on a shared runtime.** A runtime that many tenants
use (an interpreter and its common modules) is a template marked
`shared=1`, its own tenant, with no listener: it sets up for no tenant
and calls `task_freeze`. A tenant's layer (`clone_of=` the runtime,
`template=NAME listen=NAME`, the tenant's own `tenant=`) resumes from
that freeze with its own arguments (a second `args_get` returns the
layer's command line, not the runtime's), its own environment files on top
of the runtime's environment (`env=` on the layer, read in its tenant's
view, so they may be that tenant's secrets; a second `environ_get` sees
them; 256 KiB in all) and its own listener as the lowest free descriptor, loads the tenant's code and calls `task_freeze`
again. Its clone slots then serve requests as above, from the layer's
state, which holds only the pages the layer wrote on top of the runtime.
A shared runtime that listens or names `/secrets`, and a clone slot with a
listener of its own, stop the boot. `dispatch.sh` checks a fifth tenant
this way: the `dispatch` handler freezes once as the runtime (it finds no
listener on fd 3), resumes as the layer, reads its tenant's name from
`args_get`, and its requests are each answered by a fresh clone of the
layer, as that tenant.

**Or loaded on demand, from a registry.** With many tenants, a process
slot each does not scale. A shared runtime may name a tenants file
(`template=rt shared=1 tenants=/etc/tenants idle_ms=MS`), one tenant a
line: `NAME tenant=T [reuse=N] [pool=MiB] [layer=MiB] [env=PATH]... ARG...`.
`layer=` caps what its layer may hold of the runtime's pool and `pool=`
what each of its runs may, 64 MiB each by default, so a tenant can fill
the runtime's window (128 MiB unless the runtime says `mem=`), as a
Workers isolate may use 128 MB. They are caps, not reservations: an idle
tenant holds only what its layer wrote. None has a process. The gateway links to all of them at once
(`link=@rt`, and `*` among the relay's tenants). A tenant's first
connection gives it a layer id and a listener and asks a builder slot
(`builder=rt`) to build its layer, as above, with ARG... and its `env=`
files; the connect says EAGAIN until the layer has frozen. The layer's
pages, registers and record are then the id's, apart from any slot, and
each request runs in a runner slot (`runner=rt`), any that is parked,
bound to the layer for that run. A layer no run has used for `idle_ms`
(30 s by default) is dropped and its frames go back to the runtime's pool;
with all 48 ids taken, the one unused longest is dropped for a new one.
A tenant whose layer fails as it sets up is refused (the gateway's 503)
for 10 s rather than built again for each request. `registry.sh` checks
this with 54 tenants on six slots.

**A layer store.** `store=MiB` on the runtime gives the registry a raw
region of the disk (virtio-blk or NVMe; `guest/store.rs`), split evenly
among the tenants. Once a layer has frozen, the core writes it there: a
header (the thread's registers, the brk and mmap area, the descriptor
table, every page's permission, which pages are its own), then each page of
its own. When a dropped layer is asked for again, the builder reads it back
instead of running the tenant's set-up: each page goes into a frame of its
own (verified `clones::cow`, within its `layer=` quota), the permissions
and record are restored, and the thread resumes at its freeze call, so the
layer freezes as if it had been built. The disk is not trusted: a layer is
written in 256 KiB groups and each group's SHA-256 digest stays in the
core's memory, never on the disk. A load checks each group before using
any of it; a mismatch, a short read or a header that does not fit the
runtime discards what was loaded and builds the layer again. The region is
no process's (no call reaches it), and the store lasts as long as the boot.
A layer holding a link or a pending poll is not saved. `pyhttp.sh` checks a
save, a load after an idle drop, and a disk zeroed behind the core's back.

## Tenant code from object storage

A registry tenant's code (`app.py` or `app.js` and the files it imports)
is deployed as a zip, to external S3-compatible object storage, and any
node can serve it.

**The deploy service** (`guest/linux/deploy`) is a stateless capability
task: its own TCP on one port (plain HTTP behind the balancer, as the
gateway), and the object store at the one address its `out=` names. Its
command line names the bucket, its endpoint and its limits; the store's
keys are an `env=` file under its own `/secrets/T/`:

```text
net=8090 abi=cap deploy 8090 s3://BUCKET[/PREFIX]?endpoint=A.B.C.D:PORT[&region=R] [max_mib=16] [unpacked_mib=64] [keys=tenants]
    tcp=own out=A.B.C.D:PORT dir=/etc::/etc:ro env=/secrets/T/deploy.env
```

A tenant signs a deploy with its own HSS/LMS key, the `key=` on its line
of the registry file, which the service reads beneath its `dir=` for each
deploy (`bundle deploy KEY ZIP NAME OUT`, then `POST /deploy` with that
body). The message (`guest/linux/codezip/src/msg.rs`) is a 120-byte head
(magic `LABDEP02`, a version, the zip's SHA-256, its length, the tenant's
name), the signature over the head, and the zip. The signature comes
before the zip so that the service knows who sent a message, and that its
version is above the manifest's, before the client holds anything: until
then a connection has 10 s and only a slot, which the oldest such client
gives up when all 16 are in use, and only then is the one-deploy-at-a-time
lock taken and the zip read. (With the zip first, a slow unsigned upload
held that lock for up to 120 s, and 16 idle connections took every slot.)
The service then checks the signature again, hashes the zip with the
verified SHA-256 and compares, and
checks the zip (`codezip/src/zip.rs`: one zip with nothing after it, at most
4096 entries, stored or deflated and none encrypted, relative names of
`a-z A-Z 0-9 . _ - /` with no `.` or `..` part and none twice, its local
headers where its directory says, at most `unpacked_mib` unpacked, and
`app.py` or `app.js` at its top). It then stores the zip as
`tenant/NAME/HASH.zip`, which is never written again once there, then the
message's head and signature as `tenant/NAME/V.sig` (the tenant's own word
for version V, for the loaders), and writes `tenant/NAME/manifest` (the
version, the hash, the size) only if
the manifest is still the one it read (`If-Match`), so two deploys at once
cannot both win. A version not above the manifest's is refused, so a
signed message is taken once. A message with no zip (`bundle rollback KEY
HASH NAME OUT`) points the manifest back at a zip stored before, under a
new version. Tenants never hold the store's keys: the service is its only
writer. `guest/deploy.sh` checks all of this against moto, an S3
emulator, on the host.

**The code loader** (`guest/linux/loader`, `role=loader`) puts it on a
node. A tenant's line says where its layer sees its code
(`NAME tenant=T key=HEX code=/app jsrt NAME`); none of it is in the image.
On the tenant's first request the core has no code for it: the
connection is asked to come back (the gateway retries for 2 s), and
`core_codewant` tells the loader it is wanted. The loader (polling every
20 ms) reads the tenant's manifest, fetches the zip it names (or takes it
from its own cache of recent zips), checks that the tenant signed that
version (below), checks the SHA-256 against the
manifest and the zip's name, runs the same zip check again, unpacks it
(each file exactly its header's size and CRC-32), and hands the files to
the core (`core_code`). The core parses them once more (`vfs::Tree`:
every name its own normal form), holds them in the loader's heap share,
and shows them read-only at `/.code` to the layer built for the tenant,
granted as GUEST (`code=`), and to that layer's runs. Nothing else sees
them. On QEMU a small JS tenant's first request is answered about a second
after its deploy.

```text
abi=cap loader s3://BUCKET[/PREFIX]?endpoint=A.B.C.D:PORT [check_s=5] [poll_ms=20] [cache_mib=32] [max_mib=16] [unpacked_mib=64] [keys=tenants]
    role=loader tcp=own out=A.B.C.D:PORT dir=/etc::/etc:ro env=/secrets/T/loader.env heap=KiB
```

**The store is not trusted.** Whoever can write the bucket (the deploy
service's keys are enough) could otherwise make every node run any code
as any tenant that takes its code from the store, with that tenant's
secrets, or roll it back. So the loader checks the tenant's signature
again: the manifest's version must have its signed record
(`tenant/NAME/V.sig`), which must name this tenant, this version and the
manifest's SHA-256 and verify against the `key=` on the tenant's line of
the registry file (read beneath the loader's `dir=` for each check, as the
deploy service reads it) with the same verified HSS/LMS. A tenant with no
`key=` gets no code from the store. A manifest naming a version below the
one the core holds for the tenant is refused, so a genuine old record
cannot be replayed to roll a node back. What remains: a node that holds
nothing for a tenant yet (just booted) takes any version the tenant ever
signed, so a store writer could start it on an old one until the next
deploy.

**New versions.** The loader reads each held tenant's manifest again
every `check_s` and hands over a new version when there is one. The core
marks the tenant's layer, built from the old code, stale: runs under way
finish on it, new requests keep going to it until the next sweep (100 ms)
finds no run using it, and it is then dropped, so the next request builds
the layer from the new code. A layer saved to the layer store (`store=`)
records the hash of its code and is not loaded back for other code.
`guest/codeload.sh` checks it end to end on QEMU with moto: a deploy, the
first request, a second version deployed under steady requests (every one
answered, by the old version and then only by the new), a rollback from
the loader's cache, a tenant with nothing deployed, and a zip tampered
with in the store, which the loader refuses; so are a manifest naming
code with no signed record, one whose record another key signed, and one
naming an older version's genuine record, while the tenant keeps
answering with the version it runs.

What is still to come: a push from the deploy service instead of polling
the manifest, soft routing of a tenant to two or three preferred nodes
(today any node serves any tenant, each fetching on its own first request),
a hand-over under unbroken load (a layer with runs always under way stays
until a gap of one sweep), and adding a tenant without editing the
registry file.

The store is reached by address, over plain HTTP, as for the log shipper:
a capability task looks up no names, and the loader is built without
s3cap's TLS (its `tls` feature, which the db task uses). So the store is
one on the machines' own network (MinIO, or our own object store once it
is back) or a TLS-ending proxy there in front of S3 or R2.

## Outgoing requests

A function makes outgoing HTTP requests as a Cloudflare Worker makes
subrequests: `fetch()` in JavaScript, `wasi_http.fetch` or `send` in
Python. Each is counted by the core, so code inside the run cannot make
more than its tenant was given, and goes through one task on the node,
the egress task, so no tenant holds a socket.

* **The count.** A registry tenant's line says `fetch=N` (0 to 10,000,
  Cloudflare's paid limit; none means no outgoing requests). Each request
  a run accepts starts its count again (`sock_accept`), and each
  `fetch_open` takes one, at most six open at once. The count is the
  verified `src/fetch.rs` (`Fetches`): granted exactly while fewer than
  `fetch=` were made for this request and fewer than six are open; a
  grant the egress task's backlog had no room for is given back. A
  redirect followed is a new request and counts, as in Cloudflare.
* **The link.** `fetch_open` opens a link to the egress task's listener,
  which no task reaches by name or `link=`. Before the run holds its end,
  the core writes a tag into it, `LAB-FETCH/1 TENANT NAME`, from the
  run's own tenant and registry line (verified
  `linktab::Table::connect_tagged`: only an egress listener, the tag
  first, nothing the run writes before it). The egress task trusts that
  line and nothing the run writes about itself.
* **The egress task** (`guest/linux/egress`, `role=egress`, one on a
  node, its own TCP, not a template or a clone) reads the run's request
  (`METHOD http(s)://HOST[:PORT]/PATH HTTP/1.1`, fields, a body with
  Content-Length), resolves the name over TCP (`dns=IP:PORT`, answers
  cached by their TTL within 5 to 300 s), refuses any address that is not
  public, opens the connection, does TLS with rustls (Mozilla's roots
  from `webpki-roots`, and `ca=PATH`, a DER certificate beneath its
  `dir=`), sends the request with `Connection: close`, and writes back
  the status, fields and body (chunked), or `LAB-ERR CODE` with
  wasi:http 0.3's `error-code` name (`destination-IP-prohibited`,
  `destination-not-found`, `TLS-certificate-error`,
  `HTTP-response-timeout`, `HTTP-response-body-size` and the rest). It
  logs each request as `tenant T NAME: METHOD scheme://host -> status`,
  never the path or the query, which may carry a tenant's secrets.
  Limits: 256 requests at once, 64 for one tenant, an 8 MiB request
  (`req_mib=`), a 32 MiB answer (`max_mib=`), 10 s to connect, 30 s
  idle, 120 s in all.
* **Where it may connect.** The core checks every connection the egress
  task opens (`netstack.rs`, beside `own_may_send`): to its `out=` list,
  or to a public address (verified `fetch::public_dest`) on port 80, 443,
  8080 or 8443. A public address is outside IANA's special-purpose ranges
  (private, loopback, link-local and so cloud metadata at 169.254.169.254,
  shared, documentation, benchmarking, multicast, reserved), outside the
  node's own network, and outside every `deny=CIDR,...` on its command
  line. So a name that resolves to an address of ours is refused, and a
  taken-over egress task still cannot reach one. The egress task checks
  the same function first, and its `allow=IP:PORT,...` names the
  operator's own exceptions (which `out=` must also name, for the core).

The wire between a run and the egress task, and between the egress task
and an origin, is parsed by `guest/linux/fetchproto` (no std, strict:
only `chunked` as a transfer coding, one Content-Length, no userinfo,
fragments, IPv6 literals or octal addresses in a URL), fuzzed by
`fuzz/fuzz_targets/fetchproto.rs`. `guest/fetch.sh` checks it all from
JS and from Python tenants, with an origin and a DNS server on the host.

This follows the HTTP part of wasi-cloud-core: wasi:http 0.3's
`client.send(request) -> result<response, error-code>`. Python's `send`
takes a `Request` with a scheme and authority and gives a response or
`HTTPError(code)`; `fetch` and JS's `fetch()` add redirects. Not yet: an
x86-64 egress task (ring's assembly for that target needs SSE, which the
task build turns off), HTTP/2 to origins, streaming bodies, and
wasi:config (configuration by name), which is the next part of
wasi-cloud-core to follow.

## Calls between functions

A function calls another function of its tenant as a Cloudflare Worker
calls one through a service binding: by name, with an HTTP request, and
gets its response. JavaScript has `call(name, input, init)`, Python
`wasi_http.call(name, path, method, headers, body)`:

```js
const r = await call("users", "/v1/42");                     // a Response
await call("orders", "/v1", { method: "POST", body: JSON.stringify(o) });
```

```python
r = call("users", "/v1/42")                                  # an IncomingResponse
call("orders", "/v1", "POST", body={"item": 7})
```

* **Who may call whom.** A registry tenant's line names the functions it
  may call: `call=NAME,...` (at most 16). Each must be a line of the same
  `tenant=`, or the boot stops: a function never calls another tenant's.
  `call_open` (call 90) gives a run a link to the egress task only for a
  name on its line (NOTCAPABLE otherwise), and the core writes the tag
  first, `LAB-CALL/1 TENANT CALLER CALLEE`, as for `fetch_open`
  (`linktab::connect_tagged`, the same verified path): the egress task
  trusts that line, and nothing the run writes about itself.
* **The count.** At most 32 calls for each request a run serves
  (Cloudflare's 32 Worker invocations a request), counted in the core with
  the same verified counter as outgoing requests (`fetch::Fetches`, a
  count of its own, started again at each `sock_accept`), and six open at
  once, calls and outgoing requests together.
* **Routing.** The egress task holds `link=@RUNTIME`, as the gateway
  does: the core lets the egress task, besides the gateway's copies, open
  links to the registry's tenants. It reads the run's request (the same
  strict `fetchproto` parse, `METHOD http://CALLEE/path HTTP/1.1`), opens a
  link to CALLEE's layer (loading it on its first, as for a gateway's
  request) and sends the request as the gateway would (origin form,
  `Host: CALLEE`, Content-Length, nothing hop-by-hop). The function's
  answer is parsed as an origin's (`response_head`, the body's framing)
  and comes back to the caller as a fetch's does: its status, fields and
  body in chunks, or `LAB-ERR CODE`.
* **Retries.** Only what cannot have reached the function, or what is
  safe to send twice. While the core says the function cannot take the
  link yet (AGAIN: its layer building, its code being fetched, its backlog
  full) the egress task tries again, backing off from 1 to 50 ms, for up
  to 10 s, then answers `destination-unavailable`. A run that ends before
  a byte of its answer (a crash, `run_cpu_ms=`) is sent the request again,
  to a fresh run, if its method is idempotent (GET, HEAD, OPTIONS, PUT,
  DELETE; RFC 9110), up to three times in all; a POST or PATCH gets
  `connection-terminated`. A layer that failed to build is
  `destination-unavailable` at once. A 5xx the function chose to answer
  is its answer, passed on.
* **Limits.** At most `call_max=` (8 by default, on the egress task's
  command line) calls of one tenant under way at once; past that a call
  gets `connection-limit-reached`. Each step of a chain of calls holds a
  run while it waits for the next, so this also bounds a chain (or a
  function calling itself in a loop), and the registry needs runners for
  every step of the longest chain its tenants make: a step with no runner
  free waits in the backlog, and a chain that holds every runner waits
  until its calls time out (30 s with no byte, 120 s in all). A call has
  the egress task's other limits: an 8 MiB request, a 32 MiB answer.
  The egress task logs each call as `tenant T CALLER: call CALLEE: METHOD
  -> status`, never the path.
* **What the function sees.** A request like any other, with `Host:` its
  own name. It is not told who called: the gateway passes on what a
  client sends, so a field naming the caller could be forged by anyone
  who can reach the function from the internet.

**Across nodes.** Every node serves every registry tenant, so a call goes
to the callee's layer on the caller's own node, unless the callee has a
database (`db` on its line) that another node holds: then it runs there
(`SQLSHARD.md`, "Calls between functions"). The core's tag on such a
call ends with ` db`; the egress task asks its node's db task where that
database is (`db_where=`, a link to the db task's second listener), and
sends the call to the owner's gateway as `CALLEE.DOMAIN` (`call_url=`, at
the lease's address with the gateway's port, or `call_map=`'s), or runs
it here if that node cannot be reached. The caller still names only the
function. `guest/dbcalls.sh` checks it on two nodes: a call to a function
whose database the other node holds sent there, the first one (before
this node had read that lease) run here with its batch sent to the
owner, and calls to functions without a database or whose database no
one holds run where they were made.

`guest/calls.sh` checks it all from JS and from Python tenants: calls
answered as the callee saw them, the first while the callee's layer was
built; a chain of two; names not on `call=` and tenants without it
refused; the 33rd call in a request refused; a GET whose run ended
unanswered sent again and answered, and a POST not; five at once with
`call_max=3`, two refused; and a tenants file whose `call=` names another
tenant's function, or no line, refused at boot.

## Object storage

A function reads and writes its tenant's own space in S3-compatible object
storage (our `objstore`, S3, MinIO) as a Worker uses an R2 binding:
`env.OBJECTS.get/put/head/delete/list` in JavaScript, `lab_objects` in
Python. No run holds the store's keys or a connection to it: each call is
a link to one task on the node, the objects task, which does.

* **Whose objects.** `obj=N` on a registry tenant's line (or a template's)
  lets each request a run serves make N object calls (0 to 10,000; none
  without it), at most six open at once: the same verified count as
  `fetch=` (`fetch::Fetches`, a second one per run), started again at each
  `sock_accept`. `obj_open` opens a link to the objects task's listener,
  which no task reaches by name or `link=`, and the core writes its tag
  first, `LAB-OBJ/1 TENANT NAME`, from the run's own registry line
  (verified `linktab::connect_tagged`: only a listener of the service
  asked for, `SVC_OBJECTS`, the tag first). The objects task trusts that
  tag and nothing the run writes about itself, and puts every key beneath
  that tenant's prefix, `s3://BUCKET/PREFIX/T/KEY`: every function of
  tenant T shares the space, and no other tenant reaches it.
* **The call** (`guest/linux/objproto`, no std, strict, fuzzed): one per
  link, HTTP/1.1-shaped. `GET`, `HEAD`, `DELETE /KEY`; `PUT /KEY` with a
  Content-Length body, an optional Content-Type and `If-Match: ETAG` or
  `If-None-Match: *` (412 when not met); a listing, `GET
  /?prefix=P&after=K&limit=N&delimiter=/`, answered as JSON (`objects`
  with key, size, ETag and time, `prefixes`, `truncated`, `cursor`: the
  name to list after). A key is 1 to 1024 bytes of UTF-8, no control
  character or `\`, and no empty, `.` or `..` part between slashes (a
  trailing slash is allowed), so even a store or proxy that resolves them
  keeps it beneath the prefix; anything else is 400. A listing keeps only
  the keys beneath the tenant's prefix, whatever the store answers. The
  answer is in the egress task's format (status, fields `etag`, `size`,
  `content-type`, `last-modified`, chunked body), so the runtimes read it
  as they read a `fetch()`'s.
* **The objects task** (`guest/linux/objects`, `role=objects`, one on a
  node, its own TCP, not a template or a clone, and never also the egress
  task: the task that holds the keys parses nothing from the internet):

  ```text
  abi=cap objects s3://BUCKET[/PREFIX]?endpoint=A.B.C.D:PORT[&region=R] [max_mib=8]
      role=objects tcp=own listen=NAME out=A.B.C.D:PORT env=/secrets/T/objects.env
  ```

  It signs each call with SigV4 (`s3cap`, over the verified SHA-256), with
  the keys of its `env=` file, and reaches the store only at the address
  its `out=` names (the core drops any other frame). It logs each call as
  `tenant T NAME: METHOD -> status`, never its key. Limits: `max_mib` an
  object (8 by default, at most 64; 413 past it), 32 calls at once and 8
  for one tenant (429), 30 s for the store and for a run's call.

`guest/objects.sh` checks it all from JS and from Python tenants against
moto on the host: put, get, head, delete; the object at `fn/20/KEY` in the
bucket and nowhere else; a second function of the same tenant sharing it
and another tenant not seeing it, in a get or a listing; conditional puts;
listings with a delimiter and paged with a cursor; 1.5 MiB read back and 3
MiB refused; keys with `..` and empty parts refused with nothing written;
the ninth call of a request refused under `obj=8`, and a tenant without
`obj=` refused. Not yet: ranged reads and streamed bodies (an object is
held whole, up to `max_mib`), multipart uploads, a quota of bytes per
tenant, and presigned URLs a function could hand its own clients.

## Databases

A function has its own SQL database (SQLite) as a Worker has a D1
binding: `env.DB.prepare(sql).bind(...).all()`, `run()`, `first()`,
`raw()` and `env.DB.batch([...])` in JavaScript, and the same names in
Python's `lab_db` (`db.prepare(sql).bind(...).first()`, `db.batch([...])`,
`Result.results` and `.meta`). No run holds the store's keys, a file, or a transaction
across calls: each call is one batch on a link to the db task, which runs
it on the function's database in memory and answers once its commit is in
the database's log in object storage. `SQLSHARD.md` has the design: a
lease per database, the log, failover and routing.

* **Whose database.** `db` on a registry function's line gives it a
  database of its own, and lets each request a
  run serves make 32 database calls (`nr::DB_MAX`), at most six open at
  once: the same verified count as `fetch=` (a third `fetch::Fetches` per
  run), started again at each `sock_accept`. `db_open` opens a link to the
  db task's listener (`SVC_DB`), which no task reaches by name or `link=`,
  and the core writes its tag first, `LAB-DB/1 TENANT NAME`, from the
  run's own registry line (`db_tag`; verified `connect_tagged`). The db
  task trusts that tag and nothing the run writes about itself: the
  database is `db/NAME/` in the store, so two functions of one tenant
  have two databases.
* **The call** (`guest/linux/db/src/wire.rs`): one per link,
  HTTP/1.1-shaped so the runtimes read the answer as a `fetch()`'s. `POST
  /` with a Content-Length and a JSON body, `{"batch": [{"sql", "params"},
  ...]}`, 1 to 100 statements run as one transaction; the answer is
  `{"results": [{"columns", "rows", "changes", "last_row_id"}, ...]}`
  (200), or `{"error", "kind"}`: `sql` (400, the batch's own error, nothing
  of it kept), `retry` (503, certainly not applied: no node could take the
  database within 2 s), `unknown` (504, the store did not confirm the commit). A
  value is null, a number, text, or bytes as `{"blob": BASE64}`. The JS
  binding tries a `retry` twice more, 250 ms apart, then throws a
  `DbError` whose `kind` and `retryable` say which; `lab_db` raises its
  `DbError` the same way.
* **The db task** (`guest/linux/db`, `role=db`, one on a node, its own TCP,
  not a template or a clone, nor also the egress or objects task):

  ```text
  net=8091 abi=cap db s3://BUCKET[/PREFIX]?endpoint=[https://]A.B.C.D[:PORT][&host=NAME][&region=R][&keys=imds]
      node=NAME [health=8091] [lease_ms=5000] [idle_s=300] [snap_every=1000] [max_mib=64] [max_gib=10] [steps_k=100000]
      [peers=on|off] [addr=A.B.C.D:PORT] [zone=ZONE] [standby=on|off]
      role=db tcp=own [region=MiB] listen=NAME out=A.B.C.D:PORT[,169.254.169.254:80][,subnet:8091] [env=/secrets/T/db.env]
  ```

  The store over plain HTTP, or HTTPS (`s3cap`'s TLS, `guest/linux/captls`:
  rustls on ring, the Mozilla roots), on connections kept open. On AWS S3:
  `host=s3.REGION.amazonaws.com` (the Host header and the certificate's
  name); a directory bucket (S3 Express One Zone, `NAME--ZONE--x-s3`) at
  its zone's endpoint, which s3cap names itself, with session keys from
  `CreateSession`. Its keys from `env=` (`AWS_ACCESS_KEY_ID`,
  `AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN`), or with `keys=imds` the
  EC2 instance's role's, from the instance metadata (IMDSv2, plain HTTP to
  169.254.169.254, which `out=` names), fetched again before they expire.
  The endpoint is an address: a task looks up no names.

  **A lease per database**, `db/NAME/lease` in the store, taken on the
  first request for that database and given up (lasting 0 ms, the
  database dropped from memory) once no request has come for `idle_s`; the
  next request, on any node, takes it at once and restores the database.
  It logs how long after the request it took the lease and how long the
  restore took. Its health port answers `GET /health` (200 while it runs,
  for the balancer; 503 once drained), `GET /db/NAME/health` (200 only
  while it serves NAME), `GET /status`, and `POST /drain` with a token
  under the cluster's key, which gives every database up for the next
  node to take at once (a deploy). A lease whose owner's run is provably
  gone (another run answers at its address, or it names this node's own
  address) is taken at once; of the nodes waiting out a lease, one warms
  the database up meanwhile (`SQLSHARD.md`, "Failover, end to end"). With
  `zone=` and `standby=on` (S3 Standard only), a node in another zone
  stands by for each database, following its log, and takes it over by
  itself when its owner stops (`SQLSHARD.md`, "A warm standby in another
  zone").

  **Bigger than RAM** (`SQLSHARD.md`, "Databases bigger than RAM"). A
  database is a page table in the store: chunks of 64 pages by SHA-256,
  leaves of 1024 chunks, a root in each snapshot. A restore reads the root,
  the leaves and the records since; pages are read as SQLite asks for them.
  `max_gib=` (1 to 64, 10 by default) is the largest a database may grow,
  `max_mib=` the RAM each one's chunks may take. With `region=MiB` the task
  keeps chunks on the node's disk too (`db/src/disk.rs`, slots of 256 KiB,
  CLOCK eviction, every chunk read back checked by its hash): the disk is
  never trusted and never needed, and starts empty at each boot. Its
  status page counts the slots in use and the chunks read and written.

  **From any node.** A batch for a database another node holds goes to
  that node's db task, at the address its lease names (`addr=`, else its
  own address and health port), and the run gets the owner's answer: a
  function's runs can be on any node, as a Worker's are while its D1
  calls go to its database (`SQLSHARD.md`, "Batches from any node"). The
  link is encrypted and authenticated with the cluster's key
  (`DB_PEER_KEY` in its `env=` file, else `peer/key` in the store), and
  carries the sending node's core's tag, which the owner trusts as its
  own core's. `subnet:PORT` in `out=` lets it connect to any other
  address on the node's own subnet at that port (verified
  `policy::out_allowed`), since other nodes' addresses are known only
  from their leases. `peers=off` sends nothing and takes nothing.

  It counts each database's groups of commits on its status page
  (`GET /status`: `db NAME: ..., G groups of B batches: ...`) and logs
  them every 10 s (`NAME: G groups of B batches: ... in T ms; log at
  record N`; a line a group was the limit on EC2, whose serial console
  takes about 30 such lines a second), each restore and each snapshot,
  never a statement or a value.

`guest/db.sh` checks it from JS and from Python tenants against moto on
the host, each in two boots of a node on one bucket: rows written and read back, every kind of
value, a batch that fails keeping none of its statements, twenty writes at
once from one request answered in fewer groups than writes (its status
page's count), BEGIN, a
writable PRAGMA and ATTACH refused, two functions of one tenant with
databases apart, the 33rd call of a request refused and a function without
`db` refused, each database's health check and lease object, a lease
given up idle and taken again under the next epoch; then a new node that
takes the databases over once the first's leases lapse and restores every
database from its snapshot and the records after it. `guest/dbpeer.sh`
checks batches from any node with three nodes: every kind of call through
a node that holds no database, run on the one that does; a forged link
refused; a takeover, and a third node sending its batches to the new
owner.

## wasi-libc, native

`guest/linux/wasilibc/build.sh` builds wasi-libc's C sources (musl above,
cloudlibc and wasi-libc's own below, dlmalloc) with clang for aarch64. It
changes what assumes WebAssembly (`patch.py`):

* `gen.py` turns each WASI import in `__wasilibc_real.c` into the system
  call with the number in `nr.rs`. Pointers keep all 64 bits, and a call
  with more than six arguments passes them as a block. That is the only
  place a system call is made.
* `native/crt1.c` replaces the Wasm linker's start. It sets up the main
  thread's TLS from the program's TLS segment (`thread_set_tls`), runs the
  constructors, then runs `main` through `__main_void`.
* `native/sbrk.c` maps memory with `mem_map`. dlmalloc takes it as
  non-contiguous, and there is no initial heap.
* `<wasi/api.h>` loses its wasm32-only error and layout asserts. musl's
  atomics get a pointer-sized compare-and-swap, `fmin`/`fmax` drop the Wasm
  instructions, and `uname` names the machine.
* Programs link `crt1.o`, `libc.a` and compiler-rt's builtins (taken from
  Rust's `aarch64-unknown-none` sysroot), and are compiled with `-D__wasi__`.

The source is the tarball Ubuntu 24.04 packages (upstream commit 4362b18),
pinned by hash. `guest/wasilibc.sh` runs a C program on it under `abi=cap`.
It is single-threaded for now; posix threads over `thread_spawn` and the
futexes come with CPython.

## JavaScript: jsrt

`guest/linux/jsrt` runs a tenant's JavaScript on this libc under
`abi=cap`. It is quickjs-ng through rquickjs, without Rust's std, with one
thread and its own poll loop for timers, microtasks and connections.

* **With a listener**, its module's default export is a Workers-style
  handler, `fetch(request, env, ctx)`. Each connection from the gateway
  carries one request and gets one `Response` back.
  As a template (`template=NAME`), it freezes once the module has run,
  and each request gets a fresh clone. As a shared base (`shared=1`, no
  listener), it freezes with no tenant code. Each tenant's layer loads
  its module (`/app/app.js` in a `dir=` of its own, with the files it
  imports) and freezes again, adding
  about 0.5–1.1 MiB of its own pages. It can be a registry's shared
  runtime, with a line per JS tenant (`guest/jsrt-registry.sh`).
* **Without one**, the module runs to completion and the task exits.

The Web APIs a handler expects (console, timers, `Headers`, `Request`,
`Response`, `TextEncoder`, and `fetch` for outgoing requests, above)
are in its prelude. `Buffer`, `URL`,
`crypto` (with `crypto.subtle`), `zlib`, `events` and `string_decoder`
are LLRT's native modules, vendored without std; `path`, `util`, `os` and
`process` are JS, and `fs`, `net`, `child_process` and the like are
stubs that throw. `guest/jsrt.sh`
checks both modes; see its README.

## Python: CPython on this libc

`guest/linux/python/cap/build.sh` builds CPython 3.14 with its own WASI
port (`--host=aarch64-unknown-wasip1`, CPython's WASI `config.site`, every
module built in), compiled by clang for aarch64 against this libc instead of
for Wasm. Two small edits to CPython's source let configure accept that host
and let the time module read a clock id as a 64-bit `long`. The result is a
7 MiB static ELF whose only system calls are WASI preview 1 calls, plus
`task_freeze` from a built-in `_lab` module. Its stdlib (a zip of `.pyc`
files) comes from a read-only `dir=/usr::/usr:ro`. There are no threads
(CPython's WASI build stubs them) and no subprocesses.

`lib/serve.py` serves an app's `handle(request)`. `lib/wasi_http.py`
shapes it after wasi:http 0.3's `handler.handle(request) -> response`:
`Fields`, `Request` (method, path with query, headers, body) and
`Response`, and for outgoing requests (above) wasi:http's `client.send`
as `send(request)`, with `fetch(url, ...)` and `HTTPError(code)` on top.
The friendly layer on top lets a handler be sync or async and
return a `str`, `bytes`, a `dict` or `list` (as JSON), `None` (204),
`(body, status[, headers])`, or a `Response`. The app's top-level code
runs once, before the freeze:

* **As a template** (`template=NAME listen=NAME`), every request gets a
  fresh clone of the interpreter with the app loaded. Each clone reseeds
  `random`, so no two share a sequence.
* **As a shared runtime** (`shared=1`, no listener, no app), it freezes
  warm. A registry tenant's layer resumes with the tenant's own command
  line, environment and `dir=` (read again with
  `__wasilibc_rescan_preopens`), loads `/app/app.py` and freezes as the
  tenant's template. A small app's layer holds about 450 of its own pages.

The runtime's HTTP/1.1 parser is strict, behind the gateway's verified one.
It allows Content-Length only, a 16 KiB head and a 1 MiB body. A
handler's exception is a 500 with the traceback in the log, and a response
header with CR or LF is a 500. `guest/pyhttp.sh` checks all of this, both
as a template and on the registry.

Natively, three wasi-libc bugs that Wasm hides came to light, each now
fixed in `wasilibc/patch.py` or its flags:

* `sqrt` compiled to a branch to itself;
* the UTC time-zone stub wrote through a NULL pointer;
* `accept` cleared the peer address through a NULL pointer.

## How it is built, and what comes next

Each step is one pull request, merged once CI is green:

1. **The gate and the base calls** (this one). The verified gate, the calls
   above, `captest` (no std, no libc) checking each, and the refusals.
2. **Preopened directories and files.** Read-only, done:
   `dir=HOST::GUEST:ro` on a capability task's command line (or a layer's,
   or a registry tenant's line) grants HOST, a directory of the task's
   view of the filesystem, as the next descriptor after its listeners,
   named GUEST. Beneath it: `path_open`, `fd_read`, `fd_pread`, `fd_seek`,
   `fd_tell`, `fd_readdir`, `fd_filestat_get` and `path_filestat_get`.
   Every path is relative to a directory the task holds and is resolved
   lexically with the verified `policy::normalize`, as if that directory
   were the root, so never above it. Beneath a `dir=` directory, opening for writing, creating,
   truncating or appending is ENOTCAPABLE. A boot with a writable
   `dir=`, or one the task cannot see, stops.
   `guest/wasilibc.sh` checks each from C (open, read, fstat, lseek,
   pread, stat, readdir, and the refusals, `..` included). Writable, for
   scratch space: each run's own `/tmp` (`tmp=KiB`, above, "Ephemeral
   files"). Still to come: a writable directory that outlives a run, over
   a volume.
3. **A libc for Python and JavaScript** (wasi-libc chosen and built; see
   above). CPython and QuickJS already build
   against wasi-libc for the Wasm runs (`guest/linux/python`,
   `guest/linux/quickjs`). There are two ways to give them this ABI
   natively:
   * **wasi-libc, ported to aarch64 and x86-64.** Each WASI import becomes a
     stub that makes the system call. The parts written for WebAssembly
     (startup, `sbrk` over memory.grow, thread-local storage, setjmp,
     atomics wait and notify) take musl's native code or the calls above.
     pthreads go over `thread_spawn` and the futex calls. The same CPython
     and QuickJS configuration then runs natively and in the browser. CPython's WASI
     build leaves out threads (only experimental upstream, which our pthreads
     can bring back), subprocess, signals and sockets.
   * **musl with a small shim** in the task that turns the Linux calls musl
     makes into these. That keeps today's native builds whole, but puts a
     Linux-shaped emulator inside every task. It is untrusted code either
     way: the core's surface is the same.
4. **HTTP dispatch.** Done: listeners and links, the dispatcher on
   wasi-libc, the strict shared gateway with its proofs (above), and a
   fresh clone of the tenant's handler for each request. Next: CPython
   and QuickJS as handlers.

   For the handler side, wasi:http-style dispatch is still the aim: the
   core never parses HTTP. The gateway hands each request
   to the handler task as descriptors over a channel: the request (method,
   path, headers), its body as a stream, and a response for the handler to
   fill in. A channel is a pair of descriptors between two tasks that
   carries bytes and moves descriptors (never copies them). That is the one
   new kind of object the core gains. The handler sees `handle(request) ->
   response` in Python or JavaScript. The types follow wasi:http 0.3
   (request and response resources, body streams), so code written against
   the component model's bindings (wit-bindgen) can be linked to stubs
   generated from the same WIT.
5. **Websockets** (done: "WebSockets", above). wasi:http has none, so: when
   the handler accepts an upgrade, the gateway answers 101, does the
   framing, ping and pong and the size limits, and the handler gets the
   messages as records on the same link (text, binary, close). The Python
   SDK serves them from its own poll loop over `poll_oneoff`, its callbacks
   sync or async.
6. **Outgoing HTTP, fuzzing, proofs.** Outgoing HTTP is done another way
   than first planned: not the gateway but one egress task makes the
   connections, so a task never needs a socket, and the core counts each
   run's requests against its tenant's `fetch=` and lets the egress task
   reach only public addresses (above, "Outgoing requests").
   The fuzz build learns `svc #2`. The descriptor table and the channel are
   proved: a descriptor works only in the task that holds it, and a channel
   moves it.

## WASI preview 1 and the component model

WASI 0.2 and 0.3 define their interfaces in WIT. Calls cross through the
component model's Canonical ABI, which flattens typed values (strings,
lists, records, resources) into a few integers and pointers into the
caller's memory. Imports are named, not numbered. wasi:http and wasi:sockets
exist only there, and 0.3 adds `stream<T>`, `future<T>` and async functions.
Preview 1 is frozen but supported, and it is what wasi-libc's lower half and
CPython's WASI build use today. So:

* the base of this ABI is preview 1, so that existing C libraries work;
* the newer interfaces (HTTP, websockets, outgoing connections) take 0.3's
  types on the same descriptors and streams;
* the Canonical ABI maps onto system calls mechanically. Each WIT function
  gets a number, its flattened arguments go in registers or a block, and
  resources are descriptors. A returned string or list, which the Canonical
  ABI allocates by calling into the guest (`cabi_realloc`), is fetched in
  two steps by a stub in the task: its size, then the bytes into memory the
  stub allocated.

No WASI target emits native code, so none is lost: what carries over is
source (wasi-libc, the interpreters' WASI configurations, wit-bindgen's
bindings), linked to this ABI's stubs.

## The proofs and the roadmap

Nothing proven before changes. The gate is proved (`src/capgate.rs`, with
three planted bugs in `tests/mutants.py`). The calls reuse the verified
memory handlers, thread table, user copies and slot table. A task's
descriptors are the verified `src/captab.rs`: every directory and file in
them is beneath a directory the task was granted, a writable one beneath a
directory granted writable (`/tmp`), a clone's table holds no
link end and only its own listeners, and a layer's restored table is
checked the same way. Links and listeners are the verified
`src/linktab.rs`, which answers only the task holding an end. The
remaining glue (`guest/cap.rs`) is checked panic-free on both binaries by
`tools/panic_audit.py`.

**The core without the Linux layer.** The core has no Linux layer: every
task is a capability task, with `abi=cap` on its command line or without
it, the gate is asked only whether a call is the capability ABI's, and the
code of the Linux and native layers is gone from the source (no Linux call
handler, no socket or epoll call, no clone, no vDSO, no writable file
overlay; `guest/nolinux.sh` checks the symbols, a task with no `abi=`,
captest, and a Linux system call stopped unread). The core's tests run the
capability task `probe` (`linux/probe`) as their workload. With the gateway on the capability
ABI, and the log shipper (`linux/logship`) and a tenant's control task
(`linux/control`) on it too, a node that serves only functions (the
gateway, a registry and its tenants, the shipper, control) runs no Linux
task at all. The three are Rust without std or libc on one small runtime,
`linux/caprt` (its start, a heap over `mem_map`, the console and clocks,
an executor, its own TCP listening and connecting, links). The shipper
signs its object store requests with the verified SHA-256 and reaches the
store only at the address its `out=` names (a capability task looks up no
names); control checks updates with the verified HSS/LMS, as before, and
serves its connections together, one update at a time, each within 60 s.
What was left on the Linux layer is to fix (ROADMAP.md): the stateful
services on a raw disk region (`sqlrep`, `objstore`), the edge proxy and
`grpcudp`; the containers and the Linux builds of the interpreters are
dropped.
