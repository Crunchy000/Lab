# The core in the browser (WebAssembly)

The verified isolation core's pointer checks and file store, built for
WebAssembly and used as the system-call host of wasm containers in a web page.

```sh
./build.sh          # build box/ (wasm32-wasip1) and the core, then the headless check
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

## Go containers (GOOS=wasip1)

Go programs run on the same core with no runtime changes: `GOOS=wasip1
GOARCH=wasm` is Go's own WASI port, and the core already answers WASI.

```sh
go/build.sh           # web/hello-go.wasm: goroutines, timers, files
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
* **Missing: the network.** WASI preview 1 has no `connect`, so any
  command that talks to an API server fails with "connection refused".
  That needs a socket extension in the core plus a proxy the browser can
  reach (WebSocket to TCP), wired into Go's dialer.
* **Core changes it needed:** `poll_oneoff` (Go sleeps and timers; fd
  subscriptions are always ready, clock ones spin on the clock), and pointer
  checks for memories over 64 MiB. kubectl's heap passes 64 MiB, the span of
  one verified page map, so the container memory is now checked in 64 MiB
  windows, each through the verified `sys::read_user` / `write_user`. A
  copy that crosses a window boundary is split, and all its pieces are
  checked before any is written.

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
