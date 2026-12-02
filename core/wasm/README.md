# The core in the browser (WebAssembly)

A proof of concept that the isolation core can run in a web page, and a plan
for taking it the rest of the way. Prompted by
[pithings/unkernel](https://github.com/pithings/unkernel), which runs a real
Linux kernel compiled to wasm in the browser.

```sh
./build.sh          # build app/ (aarch64) and the wasm core, then the headless check
./build.sh serve    # the same, then open http://localhost:8000
```

## What runs today

```
  page (web/)                         core.wasm (src/)                          app/ (aarch64 ELF)
  ─────────────────────────────────   ────────────────────────────────────────   ──────────────────
  xterm.js  ── key() ──────────────▶  machine.rs: syscalls, loader, devices  ◀── svc #0 ── wsh, a tiny shell
            ◀─ out_ptr()/out_len() ─   ├─ sys.rs   VERIFIED pointer checks         at "EL0"
  IndexedDB ◀─ snapshot()/restore() ─  ├─ mmu.rs   VERIFIED page map + L3 PTEs
  performance.now() ── now_ms ──────▶  ├─ files.rs VERIFIED disk limits
  setTimeout loop ── run(budget) ───▶  └─ a64.rs   A64 interpreter = the CPU + MMU walk
```

* **The verified sources compile to wasm32 unchanged.** `mmu.rs`, `sys.rs`,
  `files.rs` and `pages.rs` are included by path, exactly as `guest/` does,
  with ghost code erased by plain rustc. The one source change is a third
  `cfg` branch in `sys.rs`'s trusted `raw` module (outside `verus!`), so the
  copy into app memory lands in the arena instead of a physical address.
* **An aarch64 program runs under them.** `app/` is a static aarch64 ELF
  with no libc that talks to the core only through Linux system calls
  (`read`, `write`, `openat`, `close`, `getdents64`, `unlinkat`,
  `clock_gettime`, `uname`, `exit`). The core loads it through the verified
  `sys::load_segment` and `PageMap::set` (W^X, stack read-write), and
  `a64.rs` interprets it. Every fetch, load and store walks the level-3
  descriptors in `PageMap::l3`, the same words the hardware MMU walks on the
  Pi or under QEMU, checking the EL0, read-only and UXN bits as
  `mmu::walk3` specifies.
* **The isolation story survives the move.** `badptr` asks the core to read
  core memory and gets `EFAULT` from the verified `read_user`; `poke` stores
  into core memory, the walk refuses it, and the core restarts the app with
  its files intact. `exit` restarts it too.
* **Devices are JavaScript.** Console through xterm.js (falls back to a plain
  `<pre>` if the CDN is unreachable), clock from `performance.now()`, the
  file store saved to IndexedDB after every change and restored at boot
  through the verified `Store::create` (so the disk limits hold for restored
  data too), and the timer is the instruction budget of each `run` call.
* **Checked.** `test/smoke.mjs` drives the shell under Node and requires
  each answer, including the two attacks and the restart. `selftest` in
  the shell compares 5 integer workloads run by the interpreter against the
  answers rustc computed at compile time; planting a bug in `rbit` or
  `umulh` makes it fail. CI runs both (`wasm` job in `core.yml`). It was
  also run in headless Chromium: xterm.js, input, restart and a file
  surviving a page reload through IndexedDB.

Size: `core.wasm` is about 145 KB, with the shell embedded.

## What it is not (yet)

* **Not the real core.** `guest/core.rs` (scheduler, threads, netd, the
  Linux layer in `linux.rs` and `sock.rs`) is not built here; `machine.rs`
  is a small stand-in with one process and one CPU.
* **Not unmodified Linux binaries.** `a64.rs` covers the base integer A64
  set a no-libc program needs. A musl `std` program, and so the tokio and
  hyper servers, also needs FP and AdvSIMD (musl's `memcpy`, Rust's float
  formatting), LSE atomics, and the rest of the syscalls `linux.rs`
  already answers.
* **No network.** See the plan.

## Mapping the aarch64 specifics

| On the Pi / QEMU | In the browser | Effect on assurance |
|---|---|---|
| CPU at EL0, EL1 exception vector | Interpreter returns `Exit::Syscall` / `Fault` to the core | The EL0/EL1 entry assembly (`tests/asm_proof.py`) has no counterpart; the interpreter's trap paths replace it and are trusted |
| MMU walking TTBR0 tables | `Walker` walks the same L3 descriptors | `mmu.rs`'s proofs (the app reaches only its pages, W^X) carry over **relative to the walker**. The walker is ~40 lines and is the natural next thing to verify: it should equal `mmu::walk3`, which Verus can state directly |
| TLB, `tlbi`, `dsb`/`isb`, TTBR switch (`tests/mmu_asm_proof.py`, `tlb_litmus.py`, the Isla VMSA check) | No TLB: every access reads the current descriptor | Those proofs become unnecessary rather than lost: there is nothing to invalidate |
| SMP: one thread per core, GIC, IPIs | One CPU. Several would be Web Workers on a shared `WebAssembly.Memory` with atomics (unkernel's `?cpus=`), needing cross-origin isolation | `threads.rs`'s table and `cores.rs` port as is; the spinlock in `rt.rs` would sit on wasm atomics instead of `ldaxr`/`stlr`, whose memory model is different and trusted |
| Generic timer + GIC watchdog | Instruction budget per `run` call | Simpler: a hung app can never stop the core, since the core decides how long it runs |
| PL011 UART | xterm.js | Trusted JS |
| virtio-blk / virtio-net over MMIO | JS calls (see below) | `virtq.rs`, `blk.rs`, `net.rs` are not used in the browser. Their proofs stay true but are not exercised |
| Physical memory, chunk table | A `Vec<u8>` arena per process inside wasm linear memory | Wasm's own bounds checks are a second wall: even a bug in the core cannot reach outside the module |

## Devices to JavaScript

* **Terminal**: done (xterm.js). Next: a pty-style line discipline in the core
  so `linux.rs`'s `ioctl(TCGETS)` answers come from one place.
* **Clock and timer**: done (`performance.now()`, instruction budget).
* **Disk**: done for the file store (IndexedDB snapshot). For large disks,
  OPFS (`createSyncAccessHandle`, in a worker) gives block-level writes.
* **Network**: browsers cannot open raw sockets, so the two options are
  (a) `fetch()` for outbound HTTP: the core answers a `connect` + `write` of a
  request with the response, easy but HTTP only; or (b) a WebSocket to a
  relay that speaks [Wisp](https://github.com/MercuryWorkshop/wisp-protocol)
  (what unkernel does), carrying TCP streams and DNS. Because the core
  already keeps sockets in `sock.rs` and ownership in the verified
  `netown.rs`, (b) slots in below `sock.rs` as a new backend in place of
  smoltcp. Inbound connections only via the page (like unkernel's
  `vm.fetch()`), or a tailnet.

## Plan and recommendation

1. **Done here:** verified modules on wasm32, interpreter, loader, shell,
   terminal, clock, IndexedDB.
2. **Verify the walker** (`Walker::translate` against `mmu::walk3`), so the
   page-map proofs hold end to end in the browser with no trusted MMU model.
   Small, and it turns the main thing we lose into a gain.
3. **Build `guest/core.rs` for wasm** instead of `machine.rs`: split its
   aarch64 parts (`run_user`, GIC, timer, MMU enable) behind a small `Arch`
   trait with an aarch64 and a wasm implementation, so one core and one
   Linux layer serve both.
4. **Run unmodified musl binaries.** Two ways:
   * *Grow `a64.rs`*: FP, AdvSIMD, LSE atomics. Maybe 3,000 more lines and
     a differential test against QEMU's user mode. Ours, Apache/MIT-friendly,
     and fits a verified walker.
   * *Adopt unkernel's kwemu*: complete (crypto extensions, a JIT), but it
     is GPL-2.0-or-later, written in Zig, and walks **RISC-V Sv48** page
     tables, not aarch64 descriptors, so our `mmu.rs` proofs would not
     describe what it walks without a re-targeted spec.
   * *Or skip emulation*: compile apps to `wasm32-wasip1` and run each as its
     own wasm instance, with the core as its WASI host. Fast and simple, but
     isolation then comes from wasm itself, the page-map proofs no longer
     apply, and apps must be rebuilt.

   **Recommendation: grow `a64.rs`** (with step 2), because it is the only
   path that keeps the verified page map meaningful and keeps the same
   aarch64 binaries running on the Pi and in the page.
5. **Network over Wisp** below `sock.rs` (outbound TCP and DNS).
6. **SMP over Web Workers**, last: it needs cross-origin isolation headers,
   and a single CPU is enough for a terminal.

## Files

| File | Lines | Role |
|---|---|---|
| `src/lib.rs` | ~40 | Pulls in the verified sources |
| `src/machine.rs` | ~690 | **Trusted**: arena, page walk, ELF loader, syscalls, exports to JS |
| `src/a64.rs` | ~790 | **Trusted**: A64 integer interpreter |
| `app/src/main.rs` | ~390 | The shell (aarch64, no libc) |
| `web/index.html`, `web/main.js` | ~150 | Page, xterm.js, IndexedDB, run loop |
| `test/smoke.mjs` | ~80 | Headless check under Node |
