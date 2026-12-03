# The core in the browser (WebAssembly)

The verified isolation core's pointer checks and file store, built for
WebAssembly and used as the WASI 0.3 host of short, lambda-style **tasks**
in a web page.

```sh
./build.sh          # build rbox (wasm32-wasip3), p3/plan and the core, then the headless checks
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
  coreutils](https://github.com/uutils/coreutils) applets in one multicall
  binary built for `wasm32-wasip3`. The browser runs each command natively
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
* **Per-task limits.** Memory: `p3plan --max-mib N` (64 by default) writes a
  maximum into the task's memory, so the wasm engine itself fails
  `memory.grow` past it and the task sees its own out-of-memory error
  (`sort` on more input than fits prints `sort: out of memory`). In the core:
  at most 4096 handles, 64 threads and 16 MiB each of stdout and stderr.
  Time: a wall-clock limit (10 s by default), checked at every call the task
  makes into the core and at every refuel, with killing the worker as the
  backstop. The handle table
  and thread table are the verified `slots.rs`, and the output caps the
  verified `policy::Budget`.
* **Devices are JavaScript.** Console through xterm.js, clock from
  `performance.now()`, the file store saved to IndexedDB after every change
  and restored at boot through the verified `Store::create` (so the disk
  limits hold for restored data too). All tasks share this one filesystem
  for now.
* **Not yet:** `wasi:sockets`, streams or futures with both ends inside a
  task, `future.new`/`future.write`, and resources a task exports. These
  stop the task with a message.

There is no CPU interpreter and no aarch64 program in the browser build.

## Checks

* `test/p3.mjs` (Node): 24 command lines (files, directories, pipes,
  redirects, cp, mv, rm, base64, factor, date, error paths), the limits, and
  bad pointers into p3 calls (return area past the end, wrapping, a stream
  buffer past the end, a wrong handle kind).
* `test/fuzz-p3.mjs` (Node): random sequences of calls into every `p3_*`
  export a task can reach, with random handles and pointers (in range, at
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
* The wasm panic audit and the clippy deny-lints cover all the glue. CI runs
  all of these (`wasm` job in `core.yml`).

## Files

| File | Role |
|---|---|
| `src/lib.rs` | Pulls in the verified sources |
| `src/p3.rs` | **Trusted**: the core as WASI 0.3 host (canonical ABI, handles, streams, threads, WASI) |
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
| `web/term.js`, `web/style.css` | Terminal, IndexedDB disk, window chrome |
| `test/p3.mjs` | Headless task checks under Node |
| `test/fuzz-p3.mjs` | Random calls into the p3 host; the core must never trap |
| `test/browser.mjs`, `test/browser/` | Task checks that need a browser (threads) |
