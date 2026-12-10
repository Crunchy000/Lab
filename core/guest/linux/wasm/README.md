# Unmodified Wasm on the core

`wasm` runs WebAssembly programs built for WASI preview 1
(`wasm32-wasip1`) on the aarch64 core, in the
[Wasmi](https://github.com/wasmi-labs/wasmi) interpreter (2.0.5). It is a
plain Rust std program for `aarch64-unknown-linux-musl`, like the rest of
`guest/linux`, so the core runs it at EL0 like any other process.

```sh
cargo build --release
# on the core's command line, with the module in the base tar:
#   wasm [--dir HOST[::GUEST]]... [--env KEY=VALUE]... [--time] /app/prog.wasm ARGS...
../../wasm.sh          # CPython 3.14 and QuickJS, built for WASI, run in it on the core
../../interp-bench.sh  # the same five workloads native vs in Wasm (below)
```

* **What a module sees:** its arguments, the `--env` variables,
  stdin/stdout/stderr, and only the `--dir` directories (WASI's
  capability model, through wasi-common and cap-std). The exit code of
  `proc_exit` is the process's.
* **Fuel.** The core restarts a thread that runs 3 s of CPU without a
  system call, and Wasm that only computes makes none. So the module runs
  on Wasmi's fuel: every 20 M units it pauses, the runner yields the CPU
  (a system call), and the call resumes. Functions are translated before
  the run (eager), because a lazy translation that runs out of fuel cannot
  be resumed.
* **Why an interpreter:** a JIT (Wasmtime's Cranelift) needs memory that
  turns from writable to executable and a runtime several times larger
  than the 16 MiB image area. Wasmi is 2.5 MiB, safe Rust, and
  audited. A JIT is the next step if the ratio below matters.

## What the core added for it

WASI's file access opens every path one directory at a time, relative to
a directory descriptor. The core's `*at` calls (`openat`, `newfstatat`,
`mkdirat`, `unlinkat`, `renameat`, `readlinkat`) took every relative path
from `/` and ignored the descriptor; they now resolve it from the
descriptor's directory, still lexically, with the verified
`policy::normalize`, so never above the container's root. And `F_GETFL`
answered "read-write" for every descriptor, so rustix, which reopens a
directory with its own flags to list it, asked for a directory with write
access and got `EISDIR`; it now gives each descriptor's real access mode.

## Native vs Wasm

`../interp-bench/` holds five workloads written the same way in Python
and JavaScript: recursive calls (`fib`), float arithmetic, building and
sorting a list, a dictionary of strings, and a JSON round trip. Each runs
in the same CPython 3.14.11 and the same QuickJS engine (`jsrun`: the
engine with only `print` and `now`), built once static for aarch64 and
once for WASI with the same flags, so the only difference is Wasmi.

On the core under QEMU's emulation (TCG, so the milliseconds are QEMU's
and only the ratios carry over), one core:

| workload | Python native | Python in Wasm | ratio | JS native | JS in Wasm | ratio |
|---|--:|--:|--:|--:|--:|--:|
| fib | 43.6 | 611.9 | 14.0x | 22.8 | 357.0 | 15.7x |
| float | 163.5 | 1899.6 | 11.6x | 58.5 | 1026.2 | 17.5x |
| sort | 166.7 | 3660.9 | 22.0x | 231.0 | 4421.6 | 19.1x |
| dict | 302.5 | 6646.7 | 22.0x | 178.4 | 4909.7 | 27.5x |
| json | 121.9 | 2746.0 | 22.5x | 137.9 | 2667.4 | 19.3x |
| total | 798.2 | 15565.1 | 19.5x | 628.5 | 13381.8 | 21.3x |

Wasmi took a further 1.5 s (python.wasm, 7 MiB) and 0.4 s (jsrun.wasm,
1 MiB) to translate before running. The `interp-bench` workflow runs the
same binaries natively on an arm64 Linux runner as well
(`../interp-bench/linux.sh`), for real times; its tables are in each
run's summary.
