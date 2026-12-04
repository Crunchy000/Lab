# The core in the browser (WebAssembly)

The verified isolation core's pointer checks and file store, built for
WebAssembly and used as the WASI host of short, lambda-style **tasks**
in a web page: WASI 0.3 natively, WASI 0.2 through a layer on the same
host, and WASI 0.1 programs wrapped with the standard adapter. The demo
runs rbox (0.3) and prebuilt, unmodified CPython 3.12 and CRuby 3.4 (0.1).

```sh
./build.sh          # build rbox (0.3, 0.2, 0.1), the 0.1/0.2 test task, python and ruby, p3/plan and the core, then the headless checks
./build.sh serve    # the same, then open http://localhost:8000
```

**Live:** <https://crunchy000.github.io/Lab/>, built and deployed by
`.github/workflows/core-wasm-pages.yml` on every push to `main` that touches
`core/src` or `core/wasm`.

## Terms

| Term | Meaning here |
|---|---|
| **Task** | One call into a component: one run of a program's `wasi:cli/run` export, from `p3_begin` to `p3_end` (the component model's own term). Each command in the demo shell is one task. It has its own wasm instances and one linear memory (capped), its own slot in the core's verified task table (handles, streams, futures, files, stdout and stderr), and a time limit. Many tasks share a core. |
| **Thread** | A cooperative thread inside a task (component-model `thread.*`). Threads share their task's memory and switch only when one yields or waits. At most 64 per task. |
| **Subtask** | A call a task makes into the host that finishes later (a clock wait). It belongs to the task that made it. |

The aarch64 core (QEMU, Raspberry Pi) uses the same model: its cores are
one pool, and many tasks share each core one after another, each a
**process** with its own page tables (proven: a thread runs only on a core
holding its own task's tables, `src/threads.rs`). A **container** owns
memory, ports and a disk overlay for one or more processes. TCP lives in a
per-container `netd`, which is just a long-lived service task in the same
pool, serving only its own container's tasks (proven in `src/netown.rs`).
See [../README.md](../README.md).

## How it works

```
  page (web/)                          core.wasm (src/)                          rbox (box/)
  ──────────────────────────────────   ───────────────────────────────────────   ────────────────
  xterm.js, shell (core.js)            p3.rs: canonical ABI + WASI 0.3      ◀──  uutils coreutils
  p3.js: runs a bundle      ───────▶   ├─ guest.rs copies through               wasm32-wasip3,
  IndexedDB ◀─ snapshot()/restore() ─  │   sys.rs   VERIFIED pointer checks     one task per
  performance.now() ── now_ms ───────▶ └─ files.rs VERIFIED disk limits         command
```

```
  box/p3.sh            rbox -> wasm32-wasip3 component (nightly Rust; uucore and getrandom patched for p3)
  p3/plan              component -> bundle: its core modules + its own wiring as JSON (build time)
  web/p3.js            instantiates the modules in order; every `canon` function calls the core
  src/p3.rs            the canonical ABI (handles, streams, futures, waitable sets, subtasks, threads)
                       and wasi:cli, clocks, random, filesystem, behind the verified checks
```

* **A task is a wasm program.** `box/` is rbox: 35 [uutils
  coreutils](https://github.com/uutils/coreutils) applets and
  [ripgrep](https://github.com/BurntSushi/ripgrep) (`rg`, vendored in
  `box/rg/`) in one multicall binary built for `wasm32-wasip3`. The browser runs each command natively
  as its own set of WebAssembly instances; the core answers its WASI calls.
* **What keeps a task out of the core:** the wasm engine. Its memory is a
  separate linear memory and it cannot name the core's. This is not one of
  our proofs.
* **What our proofs add:** every return area, string, list and stream buffer
  a task passes or receives is checked by the verified `sys::read_user` /
  `write_user` against a page map covering exactly its memory, before the
  core copies (`guest.rs`), so the core cannot be made to copy out of range
  or wrap; memories over 64 MiB are checked in 64 MiB windows. File data
  goes through the verified `files::Store`, which enforces the disk limits.
  A bad pointer stops the task, never the core.
* **The verified sources compile to wasm32 unchanged.** `mmu.rs`, `sys.rs`,
  `files.rs` and `pages.rs` are included by path, with ghost code erased by
  plain rustc. The one source change is a `cfg` branch in `sys.rs`'s trusted
  `raw` module (outside `verus!`), so copies land in the task's memory
  through the host.
* **Why a bundle.** Browsers run core wasm, not components. `p3/plan` reads
  the component with `wasmparser` and writes its instantiation recipe flat
  (which core instance gets which imports; which imports are canon built-ins
  or lowered WASI functions). It decides nothing about what a task may do.
  One component level with a `wasi:cli/run` export is supported, which is
  what Rust's `wasm32-wasip3` produces.
* **Versions.** rbox imports the `@0.3.0` interfaces; the host matches any
  `0.3.x`. WASI 0.3.1 (August 2026) added component-model features
  (`map<K, V>`, annotations), not new calls in cli, clocks, random or
  filesystem.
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
* **Waiting.** The core never blocks. The host end of every stream finishes
  a copy at once, so a task only ever waits for a clock or another of its
  threads: `waitable-set.wait` returns "not yet" and the page sleeps
  (synchronously in `exec`, suspended with [WebAssembly
  JSPI](https://github.com/WebAssembly/js-promise-integration) in `spawn`;
  JSPI needs Chrome 137+).
* **Many tasks per core, kept apart by proof.** A core hosts many tasks at
  once (up to 1024). Each has its own wasm instances and linear memory, and
  everything the core keeps for it (handles, streams, threads, files,
  budgets) is in its own slot of the verified task table
  (`core/src/tasks.rs`): a call for one task reaches only that slot, and an
  ended task's id never names anything again. Files are a disk image the
  caller holds, restored into the task's slot and taken back when it ends;
  a trapped task keeps no file changes. After a trap the page moves new
  tasks to a fresh core instance (256 MiB memory maximum). `workerTasks`
  runs a core in a Web Worker and terminates it past a task's time limit
  plus a grace period, as a backstop.
* **Fuel.** `p3plan --fuel N` (1,000,000 by default; 0 for none) adds a
  counter to the task's code, taken down at every function entry and loop
  back-edge. When it runs out the task calls the host (`p3-fuel.refuel`),
  which checks the time limit in the core and refills it. So a task that
  loops without making calls is still stopped at its time limit, alone,
  without killing the worker and the other tasks on it; and in `spawn` it
  lets the page and other tasks run every 10 ms or so. The counter is
  a global the task's own code cannot name (it is added after compiling),
  but it lives in the task's instance: a task can only make itself be
  checked more often, never less, because the host decides what to refill.
* **Two task classes.** A lambda task (the default) runs one request under a
  time limit and ends. A service task (`limits: { service: true }`) is long
  running: no time limit and nothing kills it, while fuel makes it yield so
  the tasks beside it keep running (`spawn` only). The arm core has the same
  two classes (see "Task classes" in `../README.md`).
* **WASI 0.2 (`src/p2.rs`).** A 0.2 component has the same canonical ABI
  without the async parts. Its `wasi:io` streams, pollables and errors, and
  filesystem directory iterators, are resources in the task's same verified
  handle table; its buffers go through the same verified checks and its
  files through the same `files::Store`. The 0.2 functions whose 0.3
  versions take the same arguments share their code (only the result
  layouts differ: 0.2's `error-code` and `descriptor-type` are one-byte
  enums). The core never blocks: every stream finishes at once, so a 0.2
  task only waits on a clock pollable, and `poll` / `pollable.block`
  return "not yet" and the page sleeps (or, in `spawn`, suspends the task
  with JSPI so others run). `p3.js` sends `@0.2.x` imports to `p2_*`.
* **WASI 0.1.** `p3plan --adapter wasi_snapshot_preview1.command.wasm`
  takes a 0.1 core module and wraps it, as `wasm-tools component new
  --adapt` does, in a 0.2 component (`wit-component`). The adapter
  (Wasmtime's, from the pinned `@bytecodealliance/jco` npm package,
  `p3/adapter.sh`) is one more core module inside the task, under the
  task's memory budget and fuel. One limit of the adapter: 0.2's `exit`
  takes ok or err, so a 0.1 program's nonzero exit code arrives as 1.
* **Prebuilt interpreters (`p3/prebuilt.sh`).** CPython 3.12.0 from VMware
  Wasm Labs' webassembly-language-runtimes (its stdlib is packed inside the
  binary with wasi-vfs, so `import json` works and the disk stays free),
  and CRuby 3.4 from ruby.wasm 2.10.1's minimal profile (no stdlib: run it
  with `--disable-gems`, which the page adds). Both are unmodified WASI 0.1
  binaries pinned by SHA-256, each about 25 MB; the page fetches one the
  first time it is used. They run with a 128 MiB budget, read and write the
  task's files, and stop at the time limit like any task.
* **Per-task limits.** Memory: `p3plan --max-mib N` (128 by default) writes a
  maximum into the task's memory, so the wasm engine itself fails
  `memory.grow` past it and the task sees its own out-of-memory error
  (`sort` on more input than fits prints `sort: out of memory`). In the core:
  at most 4096 handles, 64 threads and 16 MiB each of stdout and stderr.
  Time: a wall-clock limit (10 s by default), checked at every call the task
  makes into the core and at every refuel, with killing the worker as the
  backstop. The handle table
  and thread table are the verified `slots.rs`, and the output caps the
  verified `policy::Budget`.
* **Code editor.** A CodeMirror pane under the terminal. Save writes the
  file into the disk image the same way the shell's `>` does (through the
  verified store); Run (Ctrl/Cmd-Enter) saves and runs it as a task,
  `python` for `.py` and `ruby` for `.rb`. `edit FILE` in the shell opens
  a file in it. It is page JavaScript, trusted like the rest of `web/`.
* **Devices are JavaScript.** Console through xterm.js, clock from
  `performance.now()`, the file store saved to IndexedDB after every change
  and restored at boot through the verified `Store::create` (so the disk
  limits hold for restored data too). All tasks share this one filesystem
  for now.
* **Disk.** The verified store's limits: 16 MiB in all, 8 MiB per file,
  128 files and directories.
* **Not yet:** `wasi:sockets` (0.3 and 0.2), streams or futures with both ends inside a
  task, `future.new`/`future.write`, and resources a task exports. These
  stop the task with a message.

There is no CPU interpreter and no aarch64 program in the browser build.

## The Kubernetes lab (`web/kube/`)

A training environment in the demo page: `docker` / `podman` / `buildah`,
a registry, `kubectl` against a three-node cluster, and `curl` / `http`.
The sample apps, Dockerfiles and manifests are written to `k8s/` on the
disk the first time the page runs (`k8s/README.txt` walks through them).

```
  docker build -t registry.lab/hello-py:v1 k8s/hello-py    # FROM python:3.12, WORKDIR, COPY, ENV, EXPOSE, CMD
  docker push registry.lab/hello-py:v1
  yamllint k8s/manifests                                    # YAML syntax and style, and manifest mistakes
  kubectl apply -f k8s/manifests                            # Namespace, Deployments, Services, Gateway, HTTPRoute
  curl http://hello-py.demo/api                             # service DNS name -> a pod -> one task
  curl -v http://hello-rb.lab.test/                         # Gateway -> HTTPRoute -> service -> pod
  browse http://hello-py.lab.test/                          # the same, as a page in the Browser tab
```

**The page.** The tutorial sits on the left. The main pane has tabs for
the Editor, the live Cluster view and a Browser; the bottom pane has the
Terminal and the pod Logs, with a splitter between them. Below 1100 px the
panes stack. The Browser (`web/kube/browser.js`) sends its requests through
the same in-page network as `curl`, with `Accept: text/html`, so the sample
apps answer it with an HTML page and curl with plain text. A page is shown
in an `<iframe sandbox="allow-scripts allow-forms">` (no
`allow-same-origin`, so an opaque origin that cannot touch the demo page,
its storage or the core), with a Content-Security-Policy that allows no
network at all. Its stylesheets, images and scripts are fetched through the
lab and inlined; links and forms are posted back as plain URLs, and a
script that navigates the frame elsewhere is put back.

**What is real.** Every container process is a task on a core, under the
same checks as any other task. Each worker node (`lab-worker`,
`lab-worker2`, `lab-worker3`) is its own Web Worker with its own core; a
build node runs `docker build` and `docker run`. An image is a config plus
one disk image of files, made through the verified store, so an image holds
at most 16 MiB (8 MiB a file, 128 entries). `RUN` runs its command as a task
in the image being built. Base images: `python:3.12` and `ruby:3.4` (the
prebuilt interpreters plus rbox's applets), `rbox` / `busybox`, `scratch`.

**What is page JavaScript, not verified.** The control plane (object store,
deployment, replica set, endpoint and Gateway API controllers, scheduler,
kubelet), the registry, the CLIs and the in-page network. Nothing goes
over a socket: curl's request is handed to the target as an object. The
CLIs are written from the Docker, kubectl, curl and HTTPie references, not
taken from those projects; manifests are parsed with js-yaml (pinned), so
standard YAML works unchanged.

**Two kinds of container.** A container with a port (`containerPort` or
`EXPOSE`) is a server: each request runs its command once as a task, CGI
style (RFC 3875: the request in the environment, the body on stdin, the
response on stdout), with the pod's disk carried between requests. A
Python request takes about 60 ms. The kubelet sends one check request at
start (the readiness probe's path, or `/`); a failure is a restart and
`CrashLoopBackOff`. A container without a port is a process: one service
task with no time limit, in a worker of its own so `kubectl delete` can
stop it; its output reaches `kubectl logs` when it ends (tasks get their
output at exit for now). Why CGI: the prebuilt CPython and CRuby are WASI
0.1 programs, and WASI 0.1 cannot open a socket. The sample apps serve
HTTP themselves when they are not run as CGI, so the same Dockerfiles work
under real Docker.

**Working directory.** The WASI libcs in these programs start in `/` and
ignore `initial-cwd` (which the core now sets from a task's environment
call, `p3_set_env`). For `WORKDIR` the runtime makes a relative script or
path argument absolute, and the base images carry a two-line start-up hook
(`/etc/lab/sitecustomize.py` via `PYTHONPATH`, `/etc/lab/chdir.rb` via
`RUBYOPT`) that changes directory.

**kubectl:** apply / create / delete (`-f FILE|DIR|-`), get (`-o
wide|yaml|json|name|jsonpath`, `-l`, `-A`, `--show-labels`), describe,
logs, exec, run, expose, scale, set image, rollout
status|restart|history|undo, wait, label, cordon / uncordon / drain,
config set-context --current --namespace. Kinds: Namespace, Pod,
Deployment, ReplicaSet, Service (ClusterIP, NodePort, LoadBalancer),
Endpoints, ConfigMap, Event, Node, GatewayClass, Gateway, HTTPRoute (path,
method, header and query matches; URLRewrite, RequestRedirect and header
filters; weighted backends; `allowedRoutes`).

**Not yet:** sockets between tasks (for programs that can use
`wasi:sockets`), `kubectl logs -f` and live process output, Secrets,
volumes, Jobs, StatefulSets, Ingress, NetworkPolicy, saving the cluster
across page reloads.

Checks: `test/kube.mjs` (Node, 39 checks: build, push, `ErrImagePull`
before the push, rollout, spread over the nodes, services, gateway,
pod IPs, scale, rolling update and undo, drain, a crashing container, a
wrong `targetPort`, a route from a namespace the listener does not allow,
a process pod) and `test/browser-kube.mjs` (the demo page in headless
Chromium: the walkthrough typed into the terminal, three node workers, a
long-running process pod stopped by `kubectl delete`, the cluster view and
its namespace filter).

## Checks

* `test/p3.mjs` (Node): 24 command lines (files, directories, pipes,
  redirects, cp, mv, rm, base64, factor, date, error paths), the limits, and
  bad pointers into p3 calls (return area past the end, wrapping, a stream
  buffer past the end, a wrong handle kind).
* `test/fuzz-p3.mjs` (Node): random sequences of calls into every `p3_*`
  and `p2_*` export a task can reach, with random handles and pointers (in range, at
  the end, wrapping); the core must never trap itself, stay under its memory
  maximum, and still serve the next task. Seeded, so failures reproduce.
* `test/p3.mjs` also runs a task spinning with no host calls (`threads
  spin`) under a 300 ms limit: fuel stops it at the limit in `exec`, with no
  worker, and the next task runs.
* `test/browser.mjs` (headless Chromium, `test/browser/tasks.html`): with
  fuel, a spinning task is stopped at its time limit, the worker is not
  killed, and a task beside it finishes while it spins; a service task
  running the same loop is not stopped and tasks beside it finish; without fuel
  (`--fuel 0`), the worker is killed and the next task runs. `test/browser/threads.html`: four
  threads with a mutex, a channel, yields, sleeps and joins; the thread cap
  (63 spawned, then `WouldBlock`, all joined); and a clean failure without
  JSPI.
* `test/compat.mjs` (Node): rbox built for `wasm32-wasip2` and for
  `wasm32-wasip1` (wrapped) runs the same command lines as the 0.3 build;
  `p3/compat`, a small test task built for both, checks clock waits
  (`poll`), stdin, the environment, randomness, directories, exit codes, the
  per-file disk limit and fuel.
* `test/prebuilt.mjs` (Node): `python -c` with the stdlib, a script from the
  disk that writes a file the next task reads, `MemoryError` past the
  128 MiB budget; the same for `ruby -e`, and an endless Ruby loop stopped
  at its time limit.
* `test/browser.mjs`, `test/browser/compat.html`: with JSPI, two 0.1 (and
  two 0.2) tasks sleeping 300 ms at once on one worker finish in about
  300 ms, since a clock wait suspends the task instead of the worker.
* The wasm panic audit and the clippy deny-lints cover all the glue. CI runs
  all of these (`wasm` job in `core.yml`).

## Files

| File | Role |
|---|---|
| `src/lib.rs` | Pulls in the verified sources |
| `src/p3.rs` | **Trusted**: the core as WASI 0.3 host (canonical ABI, handles, streams, threads, WASI) |
| `src/p2.rs` | **Trusted**: WASI 0.2 on the same host (io streams and poll, cli, clocks, random, filesystem) |
| `p3/adapter.sh` | Fetches and checks the WASI 0.1 adapter `p3plan --adapter` wraps 0.1 modules with |
| `p3/compat/` | WASI 0.1 / 0.2 test task, and `build.sh` for it and rbox's 0.1 and 0.2 builds |
| `p3/prebuilt.sh` | Fetches, checks and bundles prebuilt CPython and CRuby (WASI 0.1) |
| `test/compat.mjs`, `test/prebuilt.mjs` | WASI 0.2 / 0.1 checks and the interpreters, under Node |
| `src/guest.rs` | **Trusted**: copies to and from a task's memory, after the verified checks |
| `src/fs.rs` | **Trusted**: paths and directory names over the verified store |
| `src/machine.rs` | **Trusted**: the disk (names), the clock, save and restore for JS |
| `box/` | rbox, the multicall program, and `p3.sh` to build it for `wasm32-wasip3` |
| `p3/plan/` | Build-time tool: component to bundle, with the memory budget and fuel (`src/fuel.rs`) |
| `p3/threads/` | Cooperative-threads test task (Rust `std::thread`) and the wasi-libc build it needs |
| `web/core.js` | Loads core.wasm; the shell |
| `web/task.js`, `web/task-worker.js` | Many tasks on one core; the worker that is killed at the time limit |
| `web/p3.js` | Runs a bundle as a task: instantiation, canon functions into the core, the thread scheduler |
| `web/index.html`, `web/wasm.js` | The page |
| `editor/` | js-yaml for `kubectl`, bundled into `web/yaml.js`; and the page's code editor (CodeMirror 6, Python and Ruby highlighting), pinned in `package-lock.json` and bundled into `web/editor.js` by `build.sh` |
| `web/term.js`, `web/style.css` | Terminal, IndexedDB disk, window chrome |
| `test/p3.mjs` | Headless task checks under Node |
| `test/fuzz-p3.mjs` | Random calls into the p3 host; the core must never trap |
| `test/browser.mjs`, `test/browser/` | Task checks that need a browser (threads) |
| `web/kube/` | The Kubernetes lab: `node.js` / `node-worker.js` (a node: a core in a worker), `runtime.js` (containers, CGI), `image.js` (images, Dockerfile builder, registry), `cluster.js` (control plane and kubelet), `net.js` (names and routing), `kubectl.js`, `cli.js` (docker, curl, http), `samples.js`, `view.js` (the live cluster view and logs), `browser.js` (the Browser tab), `lint.js` (`yamllint`, and the editor's YAML checks) |
| `test/kube.mjs`, `test/browser-kube.mjs` | The Kubernetes lab under Node and in the demo page |
