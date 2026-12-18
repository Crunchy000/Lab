# CPython on the core

CPython 3.14 runs on the core as a capability task (`abi=cap`,
`../../../CAPABI.md`): CPython's own WASI port, compiled natively by clang
against `../wasilibc` (wasi-libc built for the machine, not for Wasm), so
its only system calls are WASI preview 1 calls and the core's own few
(`cap/_lab.c`: `task_freeze`, its command line and environment as they are
now, rescanning its directories, accepting connections).

```sh
cap/build.sh   # -> out-cap/python (7 MiB) and out-cap/rootfs/usr/lib/python314.zip,
               #    out-cap/rootfs/usr/lib/lab/ (the HTTP runtime, cap/lib/)
```

* **Every extension module built in** (`MODULE_BUILDTYPE=static`, as
  CPython's WASI build does): the core loads no shared objects.
* **The stdlib is one zip of `.pyc` files** checked by hash, not by time
  (`stdlib_zip.py`), at `/usr/lib/python314.zip`, granted read-only
  (`dir=/usr::/usr:ro`). `PYTHONHOME=/usr` (an `env=` file) points the
  interpreter at it.
* **Sizes on the core.** The interpreter fits the 16 MiB staged-image area
  (`slot=0+16`); a task needs about 30 MiB to start, so `mem=128`.

`cap/lib/serve.py` serves an app's `handle(request)` behind the gateway, as
a template whose clones answer one request each, or as registry tenants'
layers on a shared runtime (`../../pyhttp.sh`; `../../../CAPABI.md`,
"Python: CPython on this libc"). Templates, clones and layers on their own:
`../../clone.sh` (`cap/test/clone.py`), `../../layers.sh`
(`cap/test/layers.py`, `cap/test/tenant.py`) and `../../clone-bench.sh`.

A handler takes a WebSocket by returning one for a handshake
(`request.websocket`): `wasi_http.WebSocket`, subclassed or given
`on_open`, `on_message` and `on_close` (each sync or async), with `send`
(str as text, bytes as binary, at most 1 MiB) and `close(code, reason)`.
The gateway does the framing (`../../../CAPABI.md`, "WebSockets"), so
`serve.py` gets each message as a record, joins fragments, checks text as
UTF-8 (else it closes with 1007) and closes with 1011 if a callback
raises. A socket is never closed for being idle (the gateway pings), and
keeps its clone or run going until it closes. `../../pyhttp.sh` checks it
(`cap/test/hello.py`'s `/ws`).

The Linux build of the same CPython (a static `aarch64-linux-musl` binary
on the core's Linux system calls) went with the Linux layer (December
2026): customers' Python runs as capability tasks.
