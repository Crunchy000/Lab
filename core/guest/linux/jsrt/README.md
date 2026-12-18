# jsrt: JavaScript for untrusted handlers

jsrt runs a tenant's JavaScript in a capability-only sandbox (`abi=cap`,
[../../../CAPABI.md](../../../CAPABI.md)). Its pieces:

* **The engine is quickjs-ng**, the maintained fork of QuickJS, reached
  through [rquickjs](https://crates.io/crates/rquickjs) built without
  Rust's std.
* **The C library is wasi-libc built native** (`../wasilibc`), so every
  system call the task can make is a WASI preview 1 call (`svc #2`).
* **There is one thread and one poll loop** for timers, microtasks and
  connections. With no other threads, a template of it can be frozen and
  cloned per request.

`guest/jsrt.sh` builds it and runs both modes under the core.

## Modes

* **Serve.** This mode is used when fd 3 is a listener (`listen=NAME` on
  the command line). The module's default export is a Workers-style
  handler:

  ```js
  export default {
    async fetch(request, env, ctx) {
      const url = new URL(request.url);
      return Response.json({ path: url.pathname });
    },
  };
  ```

  Each connection the gateway opens carries one HTTP/1.1 request. The
  runtime turns it into a `Request`, and writes the handler's `Response`
  (or the promise of one) back with its own framing before closing the
  connection. Requests run concurrently, so one awaiting a timer doesn't
  hold up the others. The runtime answers some cases itself:
  * A handler that throws or rejects, or returns something other than a
    `Response`, gets 500.
  * JavaScript that runs past its limit is interrupted and gets 500.
  * A request with no response by its deadline gets 504.
  * A request the runtime refuses gets 400, 413, 431 or 501.
* **Serve, a fresh clone per request.** Run as a template
  (`abi=cap listen=NAME template=NAME pool=MiB`, with clone slots
  `clone_of=NAME`), the runtime runs the module and checks the handler,
  collects garbage, then freezes (`task_freeze`, CAPABI.md). Each request
  then runs in a clone that resumes from that point with the template's
  memory, copy-on-write. The clone reseeds `Math.random` (the engine's
  seed would otherwise be the same in every clone), answers its one
  connection and exits. Nothing a request does can reach a later one,
  and start-up is paid once. Outside a template the runtime serves on as
  above. `guest/jsrt.sh` gets about 240 requests a second this way under
  QEMU, against about 450 for one long-lived handler.
* **A shared base, with a layer per tenant.** One jsrt, run as a shared
  template (`template=NAME shared=1`, no listener), sets up for no tenant
  and freezes. That covers the engine, the native modules, the prelude
  and the Node modules in JS. Each tenant's layer (`clone_of=NAME
  template=TENANT listen=TENANT`, its own `tenant=` and `env=`) resumes
  from there with its own arguments, environment and listener. It reseeds
  `Math.random`, loads the tenant's module, checks the handler and
  freezes again, and the tenant's clone slots serve from the layer.
  Outside a template the base's freeze answers INVAL, and the runtime
  runs its module as a script.
* **From the registry.** The same base can be a registry's shared
  runtime (`template=rt shared=1 tenants=FILE`), with one line per JS
  tenant: `acme tenant=20 env=/app/acme.env dir=/srv/acme::/app:ro jsrt
  acme`. A builder slot
  builds a tenant's layer on its first request, runner slots run its
  requests, and an idle layer is dropped. A clone serves what its run is
  given (`reuse=N` on the tenant's line) and exits once the listener hangs
  up and its connections are done, or after a second with none.
  `guest/jsrt-registry.sh` checks this with 15 tenants on four slots.

The tenant's module is a file: `/app/app.js`, or the path in
`JSRT_MODULE`, beneath a directory the task was given read-only
(`dir=HOST::/app:ro` on its command line, its layer or its registry
line). A layer reads its own directories after it resumes, since they
arrive after wasi-libc's start-up. A path import (`./lib.js`,
`../x.js`, `/app/x.js`, and `import()` of one) is read the same way,
from the importing module's directory. Any other name (`node:buffer`,
`zlib`) is one of the modules built in. Nothing outside the task's
directories can be read: the core resolves every path beneath one, never
above it. A layer with no module file fails to build. A task that isn't
a layer and has no file runs the module built in.

* **Script.** This mode is used when there is no listener. The module runs,
  then its timers and promises (top-level await included), and the task
  exits once nothing is left. The exit code is 1 if the module threw.

`env` holds the task's environment (its `env=` files). `ctx.waitUntil`
and `ctx.passThroughOnException` exist.

## What a handler has

The engine provides the language itself: ES2023 and later, BigInt,
`Atomics` left out, `DOMException` and `performance`. [src/prelude.js](src/prelude.js)
adds the following on top:

* `console`, with `%s`/`%d`/`%j` formatting. It writes to stdout, or to
  stderr for `warn`, `error` and `trace`.
* `setTimeout`, `setInterval`, `clearTimeout`, `clearInterval` and
  `queueMicrotask`.
* `crypto`: LLRT's, native, on RustCrypto, with random bytes from the
  entropy device. It is a global, with `getRandomValues`, `randomUUID` and
  `crypto.subtle` (Web Crypto: digests, HMAC, AES-GCM/CBC/CTR/KW, ECDSA,
  ECDH, Ed25519, X25519, RSA, HKDF, PBKDF2, ML-DSA and ML-KEM). The `crypto`
  and `node:crypto` modules add `createHash` and `createHmac` (MD5, SHA-1,
  SHA-2), `randomBytes`, `randomInt`, `randomFill`, `randomFillSync`,
  `Crc32` and `Crc32c`. The `subtle` methods compute at once and return
  settled promises: nothing in them waits.
* `zlib` and `node:zlib`: LLRT's module over codecs without std (see
  [llrt/VENDORED.md](llrt/VENDORED.md)). It has `deflate`, `deflateRaw`,
  `gzip`, `inflate`, `inflateRaw`, `gunzip`, `brotliCompress`,
  `brotliDecompress`, `zstdCompress` and `zstdDecompress`, each with a
  `*Sync` form, and the `level` and `maxOutputLength` options. There are
  no streams (`createGzip` and the like) yet. zstd compresses at about
  zstd's level 1 whatever level is asked for, and a zstd frame may ask
  for a window of at most 8 MiB.
* `events` and `node:events`: LLRT's `EventEmitter` (native), with the
  globals `EventTarget`, `Event` and `CustomEvent`.
* `string_decoder` and `node:string_decoder`: LLRT's `StringDecoder`.
* In JS ([src/node](src/node)): `path` (POSIX), `util` (`format`,
  `inspect`, `promisify`, `callbackify`, `inherits`, `deprecate`,
  `isDeepStrictEqual`, `types`), `os` and `process`, with a global
  `process` (`env`, `nextTick`, `hrtime`, `cwd` of `/`, and an `exit` that
  throws).
* Stubs, so a library that imports them still loads: `fs`,
  `fs/promises`, `child_process`, `net`, `http`, `https`, `http2`, `dns`,
  `tls`, `dgram`, `worker_threads`, `cluster` and `vm`. Their functions
  throw an Error with code `ERR_JSRT_UNSUPPORTED`; `fs.existsSync` says
  `false`, and `net.isIP` works.

Each Node module has its `node:` name as well.
* `TextEncoder` and `TextDecoder` (UTF-8, natively, with `fatal`),
  `atob` and `btoa`.
* `URL` and `URLSearchParams`: LLRT's, native, on the WHATWG `url` crate.
  They are globals, and the `url` and `node:url` modules add
  `fileURLToPath`, `pathToFileURL`, `domainToASCII`, `domainToUnicode`,
  `urlToHttpOptions` and `format`.
* `Headers` (with `getSetCookie`), `Request` and `Response` (with `json`,
  `redirect` and `error`). Bodies are bytes: `text`, `json`, `arrayBuffer`
  and `bytes`. There's no `ReadableStream` yet.
* `fetch(input, init)` for outgoing requests, from a registry tenant whose
  line says `fetch=N` (CAPABI.md, "Outgoing requests"): each one a link to
  the node's egress task (`fetch_open`), at most N for each request the
  handler serves and six open at once (a seventh waits for one to end).
  Redirects are followed as the Fetch spec says (each counts), and
  `redirect: "manual"` and `"error"` work. A refusal is a `TypeError` with
  `code`, wasi:http's error name (`HTTP-request-denied` past the cap,
  `destination-IP-prohibited` for an address that is not public). Answers
  are read whole, up to `JSRT_FETCH_MB` (32 MiB). `guest/fetch.sh`.
* `call(name, input, init)` for calls to the tenant's other functions,
  from a registry tenant whose line names them (`call=NAME,...`; CAPABI.md,
  "Calls between functions"): `input` is a path (`"/v1?x=1"`, the default
  `"/"`), a URL (its path and query) or a `Request`, `init` as `fetch`'s,
  and it resolves to the function's `Response`. Each is a link to the
  node's egress task (`call_open`), which routes it to that function and
  retries what cannot have reached it; at most 32 for each request, six
  open at once with the fetches. Redirects are not followed. A refusal is
  a `TypeError` with `code` (`HTTP-request-denied` for a name not on
  `call=`). `guest/calls.sh`.
* `WebSocketPair` and `WebSocket`, Workers-style, for a handler that takes
  a WebSocket handshake: `const [client, server] = Object.values(new
  WebSocketPair())`, `server.accept()`, `server.addEventListener("message",
  ...)` (and `"close"`, or `onmessage`), `server.send(text or bytes)`,
  `server.close(code, reason)`, then `return new Response(null, { status:
  101, webSocket: client, headers })`. The gateway does the framing, pings
  and limits (CAPABI.md, "WebSockets"); messages arrive whole (text as a
  string, checked as UTF-8, else the socket closes with 1007; binary as an
  `ArrayBuffer`), at most 1 MiB. A listener that throws (or an async one
  that rejects) closes it with 1011, and a client that goes away is a
  `close` event with 1006. A socket has no request deadline, and keeps a
  clone going until it closes. A `webSocket` Response to a request that is
  no handshake is a 500. Outgoing WebSockets (`new WebSocket(url)`) are not
  there yet. `guest/jsrt.sh`.
* `structuredClone`, by JSON for now.
* `Buffer`, LLRT's native one (see [llrt/VENDORED.md](llrt/VENDORED.md)), as a
  global and as `buffer` or `node:buffer`. It has:
  * `from`, `alloc`, `concat`, `byteLength` and `isBuffer`;
  * the utf8, base64, base64url, hex, latin1 and utf16le encodings;
  * `toString`, `write`, `subarray` and `copy`;
  * the integer and float `read*` and `write*` methods.

  The prelude adds `compare`, `equals`, `indexOf`, `includes`, `slice` and
  `toJSON`, which LLRT leaves out.

## Limits

* At most 120 connections at once.
* A request head of up to 16 KiB and a body of up to 1 MiB.
* `JSRT_RUN_MS`: how long any one entry into JavaScript may run (a
  request, a timer or the module). Default 10000.
* `JSRT_REQUEST_MS`: how long a request may take from accept to response.
  Default 30000.
* `JSRT_HEAP_MB`: the size of the JavaScript heap. Default 24.
* The binary is about 6.4 MB, most of it RustCrypto and the brotli
  encoder, so it takes more than one 4 MiB image slot: give it `slot=0+8`
  (as `guest/jsrt.sh` does).

The last three are read from the environment.

## Building

`./build.sh [APP.js]` builds `target/aarch64-unknown-none/release/jsrt`
with `APP.js` embedded (by default `test/app.js`, the handler the test
serves). A task given a module file runs that instead. It needs clang,
lld, llvm-ar, libclang (for the bindings) and the `aarch64-unknown-none`
Rust target.

## Performance

The five workloads of `guest/interp-bench.sh` (linux/interp-bench/bench.js),
under QEMU's emulation (TCG, cortex-a57, one core), so the ratios matter
and the milliseconds don't. jsrt runs quickjs-ng through rquickjs under
`abi=cap`. "QuickJS" is Bellard's engine as `jsrun`, a static musl
program under the Linux ABI (linux/quickjs).

| ms | fib | float | sort | dict | json | total |
|---|---|---|---|---|---|---|
| QuickJS (Linux ABI) | 23 | 58 | 224 | 170 | 135 | 610 |
| jsrt (quickjs-ng) | 26 | 67 | 246 | 223 | 184 | 740 |

* jsrt is about 1.2x the time overall. Most of the gap is in `dict` and
  `json`, where allocation is a large part of the work. jsrt uses
  wasi-libc's dlmalloc and QuickJS uses musl's malloc, and quickjs-ng has
  its own engine differences.
* Building quickjs-ng with `-ffreestanding` made it 1.4x. That flag is
  now gone (build.sh).
* On a shared base (`guest/jsrt.sh`, boot 4), the base freezes in about
  150 ms with 1,697 pages mapped (403 writable). A tenant's layer then
  adds only its own pages:

  | tenant | source | layer frozen after | its own pages |
  |---|---|---|---|
  | test/tenant2.js | 12 lines | 18 ms | 114 (456 KiB) |
  | test/app.js | 110 lines, every API | 28 ms | 131 (524 KiB) |
  | Hono + zod/mini, bundled and minified | 35 KB | 70–80 ms | 292 (1.1 MiB) |

  About 110 pages is the floor for any layer (the resumed task's own
  heap, stack and libc state). Running a GC before the layer freezes
  doesn't change the count. The Hono tenant was measured locally; it isn't
  in the test. Loaded from the registry (`guest/jsrt-registry.sh`), a
  tenant whose module is a few lines builds its layer in 6–7 ms (108
  pages), and requests spread over twelve such tenants run at about 115
  a second under QEMU on two runners, each in a fresh run of its layer.
* Start-up, from boot to exit for an empty module: about 75 ms more than
  QuickJS's under TCG. That time goes on the native modules, the prelude
  and compiling the Node modules in JS. A template pays it once: the
  test's freezes after about 165 ms, with 1,691 pages mapped (403
  writable).
* The serve test's keep-alive run gets about 450–480 requests per second
  through the gateway under TCG.

## Next

* **Streams.** `node:stream` from `readable-stream`, as LLRT's own does,
  then `ReadableStream` bodies and zlib's `createGzip` and the like.
* **Outgoing `fetch`, more**: response bodies as streams, `AbortSignal`,
  and a request body that is not whole up front.
