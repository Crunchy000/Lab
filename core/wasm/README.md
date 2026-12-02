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
  xterm.js, shell (rbox.js)  ──────▶   wasi.rs: the WASI host, 29 calls     ◀──  uutils coreutils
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
