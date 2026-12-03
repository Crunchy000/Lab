# The core in the browser (WebAssembly)

The verified isolation core's pointer checks and file store, built for
WebAssembly and used as the system-call host of wasm containers in a web page.

```sh
./build.sh          # build rbox (wasm32-wasip1 and wasm32-wasip3), p3/plan and the core, then the headless checks
./build.sh serve    # the same, then open http://localhost:8000
```

**Live:** <https://crunchy000.github.io/Lab/>, built and deployed by
`.github/workflows/core-wasm-pages.yml` on every push to `main` that touches
`core/src` or `core/wasm`.

## How it works

```
  page (web/)                          core.wasm (src/)                          box/ (rbox.wasm)
  ──────────────────────────────────   ───────────────────────────────────────   ────────────────
  xterm.js, shell (rbox.js)  ──────▶   wasi.rs: the WASI host, 30 calls     ◀──  uutils coreutils
  IndexedDB ◀─ snapshot()/restore() ─  ├─ sys.rs   VERIFIED pointer checks         wasm32-wasip1,
  performance.now() ── now_ms ───────▶ ├─ files.rs VERIFIED disk limits            one instance
                                       └─ mmu.rs   VERIFIED page map (ranges)      per command
```

* **The container is a wasm program.** `box/` is rbox: 35 [uutils
  coreutils](https://github.com/uutils/coreutils) applets in one multicall
  binary built for `wasm32-wasip1`. The browser runs each command natively as
  its own WebAssembly instance; the core answers its WASI calls.
* **What keeps a container out of the core:** the wasm engine. Its memory is
  a separate linear memory and it cannot name the core's. This is not one of
  our proofs.
* **What our proofs add:** every pointer and length a container passes is
  checked by the verified `sys::read_user` / `write_user` against a page map
  covering exactly that memory, before the core copies (so the core cannot be
  made to copy out of range or wrap), and the verified `files::Store` enforces
  the disk limits (bytes, file size, entries).
* **The verified sources compile to wasm32 unchanged.** `mmu.rs`, `sys.rs`,
  `files.rs` and `pages.rs` are included by path, as `guest/` does, with
  ghost code erased by plain rustc. The one source change is a `cfg` branch
  in `sys.rs`'s trusted `raw` module (outside `verus!`), so copies land in
  the container's memory through the host.
* **Devices are JavaScript.** Console through xterm.js, clock from
  `performance.now()`, the file store saved to IndexedDB after every change
  and restored at boot through the verified `Store::create` (so the disk
  limits hold for restored data too).

There is no CPU interpreter and no aarch64 program in the browser build. The
aarch64 core (QEMU, Raspberry Pi) is the other target; see
[../README.md](../README.md).

Checked by `test/rbox.mjs` (22 command lines: files, directories, pipes,
redirects, cp, mv, rm, base64, factor, date, error paths; plus bad-pointer
cases that must get EFAULT from the verified check). CI runs it (`wasm` job
in `core.yml`).

## WASI 0.3 tasks (the main line)

The page now runs rbox built for **WASI 0.3** (`wasm32-wasip3`, a
component) as short, lambda-style tasks: a command starts, computes inside a
fixed memory budget, reads stdin and files, writes stdout, and exits. The
WASI 0.1 host above stays for the Go containers (Go has no p3 target).

```
  box/p3.sh            rbox -> wasm32-wasip3 component (nightly Rust; uucore and getrandom patched for p3)
  p3/plan              component -> bundle: its core modules + its own wiring as JSON (build time)
  web/p3.js            instantiates the modules in order; every `canon` function calls the core
  src/p3.rs            the canonical ABI (handles, streams, futures, waitable sets, subtasks)
                       and wasi:cli, clocks, random, filesystem, behind the verified checks
```

* **Why a bundle.** Browsers run core wasm, not components. `p3/plan`
  reads the component with `wasmparser` and writes its instantiation recipe
  flat (which core instance gets which imports; which imports are canon
  built-ins or lowered WASI functions). It decides nothing about what a task
  may do. One component level with a `wasi:cli/run` export is supported,
  which is what Rust's `wasm32-wasip3` produces.
* **Versions.** rbox imports the `@0.3.0` interfaces; the host matches any
  `0.3.x`. WASI 0.3.1 (August 2026) added component-model features
  (`map<K, V>`, annotations), not new calls in cli, clocks, random or
  filesystem.
* **Verified checks.** Every return area, string, list and stream buffer a
  task passes or receives goes through `sys::read_user` / `write_user`
  (`GuestMem`, shared with the WASI 0.1 host); file data through the
  verified `files::Store`. A bad pointer stops the task, never the core.
* **Cooperative threads.** p3 has no preemption. A task may start threads
  with the component model's thread built-ins (`thread.new-indirect`,
  `thread.yield`, `thread.suspend`, `thread.resume-later`, the
  `*-then-resume` / `*-then-promote` switches, `thread.index`,
  `context.get/set` per thread). The core keeps the thread table, capped at
  64 per task (a refused spawn is `EAGAIN` to the task); `web/p3.js`
  schedules them, one JSPI stack each, in `spawn` only (in `exec`, without
  JSPI, a task has one thread). Rust's `std::thread`, `Mutex`, channels and
  `sleep` work on wasi-libc built with `-DENABLE_COOP_THREADS=ON`:
  `p3/threads/build.sh` builds that libc (clang 23) and a test task, whose
  output matches Wasmtime's (`-W component-model-threading=y`). Rust's own
  `wasm32-wasip3` libc has no threads yet, so rbox stays single-threaded.
  The host end of every stream finishes a copy at once, so a task only ever
  waits for a clock or another thread: `waitable-set.wait` returns "not yet"
  and the page sleeps or runs another thread.
* **Per-task limits.** Memory: `p3plan --max-mib N` (64 by default) writes
  a maximum into the task's memory, so the wasm engine itself fails
  `memory.grow` past it and the task sees its own out-of-memory error
  (`sort` on more input than fits prints `sort: out of memory`). In the core:
  at most 4096 handles and 16 MiB each of stdout and stderr. Time: a
  wall-clock limit (10 s by default), checked at every call the task makes
  into the core; a pure compute loop that makes no calls needs a worker to be
  cut off (not built).
* **Not yet:** `wasi:sockets` (would map onto `net.rs`), streams or futures
  with both ends inside a task, `future.new`/`future.write`, and resources a
  task exports. These stop the task with a message.
* **Checked by** `test/p3.mjs`: 24 command lines, the limits, and bad
  pointers into p3 calls (return area past the end, wrapping, a stream
  buffer past the end, a wrong handle kind). `test/browser/threads.html`
  (in `test/browser.mjs`): four threads with a mutex, a channel, yields,
  sleeps and joins; the thread cap (63 spawned, then `WouldBlock`, all
  joined); and a clean failure without JSPI. The wasm panic audit and the
  clippy lints cover `src/p3.rs` like the rest of the glue.

## Go containers (GOOS=wasip1)

Go programs run on the same core with no runtime changes: `GOOS=wasip1
GOARCH=wasm` is Go's own WASI port, and the core already answers WASI.

```sh
go/build.sh           # web/hello-go.wasm, nettest-go.wasm, miniapi.wasm
go/build.sh kubectl   # also web/kubectl.wasm (k8s.io/kubectl v0.34.2)
node test/go.mjs web/core.wasm web/hello-go.wasm web/kubectl.wasm
```

* **kubectl** builds with four small patches (`go/kubectl/*.patch`): wasip1
  counts as `unix` in Go's build tags, but `x/sys/unix` has no termios,
  winsize, umask or exec there, so `moby/term`, kubectl's umask and
  resize-event helpers and the plugin `exec` get wasip1 stubs. It is 128 MB
  (20 MB gzipped).
* **Works:** every offline command, e.g. `create … --dry-run=client -o
  yaml`, `kustomize`, `config view`. About 150 to 300 ms a command under
  Node, mostly instantiating the module and starting the Go runtime (native
  kubectl: about 30 ms).
* **Network: yes, between containers.** See [Sockets](#sockets).
* **Core changes it needed:** `poll_oneoff` (Go sleeps and timers; fd
  never blocks: it reports what is ready, or EAGAIN and the next clock deadline), and pointer
  checks for memories over 64 MiB. kubectl's heap passes 64 MiB, the span of
  one verified page map, so the container memory is now checked in 64 MiB
  windows, each through the verified `sys::read_user` / `write_user`. A
  copy that crosses a window boundary is split, and all its pieces are
  checked before any is written.

## Sockets

Containers reach each other over sockets the core keeps in memory
(`src/net.rs`): one address space, like one machine. The IP address is
ignored (everything is 127.0.0.1) and the port names the listener. A
connection is two buffers, so there is nothing to proxy and a container
cannot reach anything outside the page. (Reaching a real cluster would be a
WebSocket bridge behind the same calls; it is not built.)

* **Go:** `go build -overlay` swaps two files of Go's own `net` package
  (`go/overlay/`, two small patches and one new file; the toolchain is not
  modified). Go's wasip1 `net` already runs the real poller on socket fds
  (it has to, for `FileListener`); only `socket()` was an in-process fake.
  Now TCP goes through the `core_net` imports (`listen`, `connect`,
  `sockname`) plus WASI's own `sock_accept`, `sock_shutdown`, `fd_read`,
  `fd_write` and `poll_oneoff`. UDP stays on Go's in-process fake. So
  `net.Listen`, `net.Dial` and `net/http` work, between containers too.
* **Waiting:** the core never blocks. `poll_oneoff` reports what is ready
  and otherwise returns EAGAIN with the next clock deadline; the JS around it
  waits. `exec()` waits synchronously (Node, one container at a time: a wait
  with nothing to wake it throws "deadlock"). `spawn()` suspends the
  container with [WebAssembly JSPI](https://github.com/WebAssembly/js-promise-integration)
  and lets others run, so a server, a client and kubectl can all be alive at
  once. That needs a browser with JSPI (Chrome 137+); Firefox and Safari
  do not ship it yet, so the multi-container demo is Chromium-only for now.
* **Containers:** the core keeps one run per container (`wasi_begin` returns
  its id, `wasi_switch` selects it), and a closed container closes its
  sockets, so its peers see the end of the stream.
* **Check:** `test/browser.mjs` (headless Chromium) runs `nettest` as one
  server and two clients at once, and real kubectl against `miniapi`, a
  200-line Kubernetes-API-shaped server (discovery and pods): `kubectl
  version`, `run`, `get pods`, `get -o jsonpath`, `delete`.

## Files

| File | Role |
|---|---|
| `src/lib.rs` | Pulls in the verified sources |
| `src/machine.rs` | **Trusted**: the disk (names), the clock, save and restore for JS |
| `src/wasi.rs` | **Trusted**: the core as WASI host for wasm containers |
| `box/src/main.rs` | rbox, the multicall container |
| `web/rbox.js` | Wires rbox's imports to the core; the shell |
| `web/index.html`, `web/wasm.js` | The page |
| `web/term.js`, `web/style.css` | Terminal, IndexedDB disk, window chrome |
| `test/rbox.mjs` | Headless check under Node |
| `go/` | Go containers: hello and kubectl for wasip1, build script, patches |
| `test/go.mjs` | Headless check of the Go containers |
| `src/net.rs` | **Trusted**: the in-memory sockets |
| `src/p3.rs` | **Trusted**: the core as WASI 0.3 host (canonical ABI, handles, streams, WASI) |
| `box/p3.sh` | rbox for `wasm32-wasip3` (pinned nightly, two dependency patches) |
| `p3/plan/` | Build-time tool: component to bundle, with the memory budget |
| `web/p3.js` | Runs a bundle: instantiation, canon functions into the core, the shell |
| `test/p3.mjs` | Headless check of the WASI 0.3 tasks |
| `p3/threads/` | Cooperative-threads test task (Rust `std::thread`) and the wasi-libc build it needs |
| `go/overlay/`, `go/nettest/`, `go/miniapi/` | Go `net` overlay for the core's sockets; socket test program; a tiny API server |
| `test/browser.mjs`, `test/browser/` | Several containers at once, in headless Chromium |
