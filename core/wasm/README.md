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

## Pod IPs, services, DNS

Every container has an IP (`opts.ip` in `rbox.js`; the node is 10.0.0.1).
Sockets are keyed by (IP, port), so three pods can all listen on :8080.
Loopback means "my own IP". A *service* (`net_service_set`) maps a virtual
IP and port to endpoints, round-robin, and a *name* (`net_dns_set`) maps a
DNS name to an IP; names resolve with the cluster search domains
(`hello`, `hello.default`, `hello.default.svc.cluster.local`, from the
`POD_NAMESPACE` environment variable). Only privileged containers (flag at
`begin`) may program services and names or start and kill containers; the rest
get EPERM. `go/images/` holds the sample images (`hello-web`, `curl`,
`netctl`); `test/browser/svc.html` shows it all.

## The control plane

`go/build-cluster.sh` builds the real kube-apiserver (v1.34.2, small wasip1
patches) and `etcdlite`, an etcd stand-in (kine's etcd gRPC server over an
in-memory log). `test/browser/apiserver.html` starts both as containers,
waits for "Serving securely", and drives them with the real kubectl:
about 7 s to serve, `kubectl create deployment` works, each command 170-300 ms.
Nothing runs the controllers yet, so deployments stay at 0/1.

Go on wasm has one thread and no preemption: a goroutine that spins without
blocking would hold every other container. Two things follow. The overlay
patches the runtime scheduler to yield to the host every 5 ms and poll the
network (`go/overlay/proc.go.patch`), and code that spins on a closed channel
must be fixed (kine's watch loop was; `go/etcdlite/kine-watch.patch`).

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
| `go/overlay/`, `go/nettest/`, `go/miniapi/` | Go `net` overlay for the core's sockets; socket test program; a tiny API server |
| `test/browser.mjs`, `test/browser/` | Several containers at once, in headless Chromium |
