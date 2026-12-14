# CPython on the core

CPython 3.14 runs on the aarch64 core (QEMU `virt`, KVM, Pi 5, Graviton)
as an ordinary EL0 program: one static `aarch64-linux-musl` ELF linked at
the app window (`0x4800_0000`), answered by the same Linux-style system
calls as every other program in `guest/linux/` (`guest/linux.rs`,
`guest/sock.rs`). Nothing about it is special to the core.

```sh
./build.sh           # -> out/python (8 MiB) and out/rootfs/usr/lib/python314.zip (4.5 MiB)
# (its smoke test on the core, guest/python.sh, was dropped in December 2026)
```

## How it is built

* **Cross-compiled with Zig's C compiler** (`zig cc -target
  aarch64-linux-musl`), which carries musl and compiler-rt for aarch64,
  so any x86_64 Linux host builds it. Sources (CPython, Zig, zlib) are
  fetched once into `cache/` and checked against pinned SHA-256 hashes.
* **Every extension module built in** (`MODULE_BUILDTYPE=static`, the
  switch CPython's own WASI build uses): the core loads no shared objects.
  Modules whose libraries are not built here are left out: `_ssl`,
  `_hashlib` (the HACL* `hashlib` algorithms are in), `_ctypes`, `_sqlite3`,
  `_lzma`, `_bz2`, `readline`, `_curses`, `_tkinter`, `_uuid`, `_dbm`,
  `_gdbm`.
* **The stdlib is one zip of `.pyc` files** checked by hash, not by
  time (`stdlib_zip.py`), in the container's base tar at
  `/usr/lib/python314.zip`. GUI, the test suite, `ensurepip` and the IDE
  are left out. `PYTHONHOME=/usr` (an `env=` file) points the interpreter
  at it.
* **Sizes on the core.** The interpreter fits the 16 MiB staged-image
  area (`slot=0+16` gives a process all of it) and the stdlib fits the
  16 MiB base tar with room for scripts. A process needs about 30 MiB to
  start; `mem=128` gives it two 64 MiB units.

## What the core added for it

Calls CPython makes that no earlier program did: `uname` (aarch64 Linux),
`readlinkat` (no file is a link), `clock_getres` (microseconds),
`fstat` on stdin/out/err (a character device) and `newfstatat` with
`AT_EMPTY_PATH` (musl's `fstat`), and `socketpair` (AF_UNIX stream, both
ends in one process: asyncio wakes its own loop with one).

## Why not the browser's Wasm CPython

The browser demo (`core/wasm`) runs the prebuilt WASI CPython. On the
aarch64 core the native build is the practical route:

| | native (this) | WASI CPython + a Wasm runtime |
|---|---|---|
| Speed | native | about 20x slower in Wasmi (measured, `../wasm/README.md`); a JIT needs W^X switching and a large runtime |
| Threads, sockets, epoll | the core's own, as for every program | WASI 0.1 has neither threads nor sockets |
| Isolation | EL0 and the verified page tables, as for every program | the same, plus the runtime's (redundant here) |
| Size | 8 MiB + 4.5 MiB | the runtime + a 25 MiB `python.wasm` |

A Wasm runtime is on the core too, for unmodified Wasm programs:
[`../wasm/`](../wasm/README.md) runs this same CPython, built for WASI
(`out/python.wasm`), in the Wasmi interpreter. On the same five workloads
it is about 20 times slower than this native build (QEMU's emulation:
ratios only; the `interp-bench` workflow also times both on arm64 Linux).

## QuickJS

`../quickjs/build.sh` builds [QuickJS](https://bellard.org/quickjs/)
(2026-06-04) the same way: `qjs`, 1.3 MiB, static, with its `std` and `os`
modules. `guest/quickjs.sh` runs `../quickjs/test/smoke.js` on the core.
It needed one fix in the core: a path argument near the top of the stack
(as `qjs FILE` passes its `argv`) was refused, because the path was read
as one 255-byte block that ran into the unmapped page above; paths are
now read a page at a time up to their NUL.

## Under the capability ABI (`cap/`)

`cap/build.sh` builds the same CPython a second way: its own WASI port,
compiled natively against `../wasilibc`, so it runs under `abi=cap` with
WASI preview 1 calls only (`out-cap/python`, 7 MiB). `cap/lib/serve.py`
serves an app's `handle(request)` behind the gateway, as a template or as
registry tenants on a shared runtime (`../../pyhttp.sh`, and
`../../../CAPABI.md`, "Python: CPython on this libc").
