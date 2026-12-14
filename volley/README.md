# volley

A fast HTTP load generator, scripted in Python or JavaScript, meant as a
faster replacement for Locust and k6.

The design follows the per-core shape of the core's redesign: one worker
process per core, pinned to it, running one current-thread tokio loop with
its share of the virtual users (VUs). Nothing is shared between workers.
Each worker records into its own latency histograms (HdrHistogram) and the
coordinator merges them once, at the end, as wrk does.

Python never touches HTTP. Each worker embeds its own CPython, so every
core has its own interpreter and lock. A script's `await
self.client.get(...)` yields a request object to the Rust engine, which
sends it on the VU's own connection, times it, records it and resumes the
coroutine with the response. Headers and body are copied into Python only
if the script reads them. This is why Locust is slow and volley is not:
Locust runs its HTTP stack (requests/urllib3, or geventhttpclient plus
gevent switching) and its stats in Python on every request.

## Results

One generator core (cpu 0) against nginx on the other three cores of a
4-vCPU cloud VM (Xeon 2.3 GHz), 64 connections, 10 s per run, median of 3
interleaved runs ([bench/](bench/), `python3 bench/bench.py`). wrk 4.2,
k6 1.8.3, Locust 2.48.0 on Python 3.13.

| workload | tool | req/s on one core | p99 latency |
|---|---|---:|---:|
| GET / | wrk | 118,110 | 0.68 ms |
| GET / | volley, URL only | 114,776 | 0.93 ms |
| GET / | volley, declared scenario | 107,810 | 0.91 ms |
| GET / | volley, Python user | 84,285 | 1.45 ms |
| GET / | volley, JS user | 48,087 | 2.67 ms |
| GET / | k6 | 16,536 | 8.48 ms |
| GET / | Locust FastHttpUser | 9,182 | 9.00 ms |
| GET / | Locust HttpUser | 2,464 | 38.00 ms |
| login, then 80/20 mix | volley, declared scenario | 107,858 | 0.90 ms |
| login, then 80/20 mix | volley, Python user | 56,199 | 2.06 ms |
| login, then 80/20 mix | volley, JS declared scenario | 107,621 | 0.89 ms |
| login, then 80/20 mix | volley, JS user | 44,323 | 2.56 ms |
| login, then 80/20 mix | k6 | 13,541 | 11.68 ms |
| login, then 80/20 mix | Locust FastHttpUser | 7,805 | 13.00 ms |

On one core, volley with no script runs at about 97% of wrk's rate, and a
declared scenario keeps close to that. A Python user that runs a coroutine
per request does about 5x k6 and 9x Locust's FastHttpUser on the plain GET,
and on the login-then-mix flow about 4x k6 and 7x FastHttpUser. A
JavaScript user (QuickJS, an interpreter like k6's goja) does about 3x k6;
the JS rows come from a later run of the same benchmark (k6 16,637 and
14,272 req/s in it, the Python user 82,661 and 57,832).

The VM is noisy: single runs of the same tool vary by up to about 15%.

**On the isolation core** (a Raspberry Pi 5, the core under KVM, against a
server on the Pi; [core/results-2026-12-10.md](core/results-2026-12-10.md)):
volley as one process per core, each running its own TCP, does 115,453
req/s on one core and 218,469 on two. The same binary on the Pi's Linux,
with no VM, does 161,177 and 326,724 (0.72x and 0.67x), and wrk 179,866 and
352,471. p99 on the core is 0.58 and 0.56 ms.

## Use

```sh
cargo build --release
B=target/release/volley

$B serve -p 8080 --cpus 2,3 &                 # a fast target to try it on
$B run http://127.0.0.1:8080/ -c 64 -d 10s    # wrk-style: one URL
$B run http://127.0.0.1:8080/ -c 100 -R 20000 # open model: 20,000 req/s on a fixed schedule
$B run http://127.0.0.1:8080 -s examples/users.py -c 200 -d 1m
```

| option | |
|---|---|
| `-c N` | connections in all, one per VU, spread across the workers |
| `-d 10s` | duration (`ms`, `s`, `m`, `h`) |
| `-w N`, `--cpus 0,1` | worker count, or the exact CPUs (one worker each); default one per CPU |
| `-R N` | open model: N iterations per second in all, on a fixed schedule |
| `-s script` | a Python (`.py`) or JavaScript (`.js`) script (below) |
| `--http 1\|2\|3` | HTTP/1.1 (default), HTTP/2 (h2c on `http://`), HTTP/3 (`https://` only) |
| `--h1 volley\|hyper` | which HTTP/1.1 client (volley's own is faster) |
| `-k` | do not verify the server's TLS certificate |
| `-X`, `-H`, `--body` | method, headers and body for the one-URL mode |
| `--timeout 30s` | per request |
| `--json out.json` | the results as JSON too |
| `--warmup 3s` | run this long first, unrecorded |
| `--part I/N` | run only part I of N, in this process, and print one `volley-part` line; `volley merge` adds the parts up (for machines with no fork, such as the core) |

Without `-R`, each VU starts its next iteration when the last ends (the
closed model of wrk, k6's default and Locust). With `-R`, iterations start
on a schedule whatever the server does, and the first request of each is
timed from when it was due, not from when a connection was free, so a slow
server cannot hide its latency by holding the generator back (coordinated
omission). The report then shows the start lag too.

## Scripts

Python (`.py`) or JavaScript (`.js`, `.mjs`), each in two styles. All run
the same engine.

**Declared** (fastest). The script runs once per worker to build a
`Scenario`; the engine then loops through it natively and calls Python only
for `extract` hooks. `${name}` placeholders in paths, header values and
bodies are filled from the VU's variables (`vu`, `worker`, `iter`, and
whatever hooks returned). Steps with no placeholders are serialized once.

```python
import volley

scenario = volley.Scenario(
    on_start=[
        volley.post("/login", json={"user": "u${vu}"},
                    extract=lambda r: {"token": r.json()["token"]}),
    ],
    headers={"Authorization": "Bearer ${token}"},
    tasks=[
        (8, volley.get("/")),
        (2, [volley.get("/json"), volley.post("/json", json={"n": 1}, expect=[200, 201])]),
    ],
    think=(0, 0),            # seconds after each task, or (lo, hi)
)
```

**Users** (most flexible), Locust-style, with tasks as coroutines:

```python
import volley

class Shopper(volley.User):
    weight = 1                          # VUs per class, relative
    wait_time = volley.between(0.5, 2)  # timed by the engine, not Python

    async def on_start(self):
        r = await self.client.post("/login", json={"user": f"u{self.vu}"})
        self.client.headers["Authorization"] = "Bearer " + r.json()["token"]

    @volley.task(3)
    async def browse(self):
        r = await self.client.get("/items", name="items")
        assert r.ok, r.status

    @volley.task(1)
    async def chat(self):
        ws = await self.client.websocket("/ws")
        reply = await ws.request("ping")   # send, wait for the reply, timed
        await ws.close()
        await volley.sleep(1)
```

`self.client` has `get`, `post`, `put`, `patch`, `delete`, `head` and
`request(method, path, ...)`, each taking `headers=`, `json=`, `data=`,
`name=` (the stats row) and `expect=` (statuses that count as success;
default below 400). A response has `status`, `ok`, `headers`, `content`,
`text`, `json()`, `elapsed` and `error` (set when no response came).
`self.client.websocket(path)` opens a WebSocket (ws:// or wss:// as the base
URL is http or https) with `send`, `recv`, `request` and `close`.

Only volley's awaitables (requests, WebSockets, `volley.sleep`) can be
awaited in a task: asyncio is not running. An exception in a task is
counted under its type and the VU carries on; the first few tracebacks are
printed. A script's `print` goes to stderr.

### JavaScript

QuickJS (rquickjs), one runtime per worker and one context per VU, so
module-level variables are per VU, as in k6. `http.get()` returns a promise
that the engine settles; the VU's driver runs the jobs that follow until
the iteration's promise settles. Import from `"volley"`; relative imports
(`./lib.js`) work; `console.log` goes to stderr; `__VU` and `__WORKER` are
globals.

```js
import { http, check, sleep } from "volley";

export const options = { thinkTime: [0.5, 2] };   // seconds after each iteration

export async function onStart() {
  const r = await http.post("/login", { json: { user: `u${__VU}` } });
  http.headers["Authorization"] = "Bearer " + r.json().token;
}

// One iteration. Or weighted: export const tasks = [[8, async () => ...], [2, ...]];
export default async function () {
  const r = await http.get("/items", { name: "items", expect: [200, 304] });
  check(r.ok, "items");                    // throws: the iteration counts as a failure
  const ws = await http.websocket("/ws");
  await ws.request("ping");
  await ws.close();
  await sleep(1);
}
```

Declared, the same as Python's:

```js
import { scenario as declare, get, post } from "volley";

export const scenario = declare({
  onStart: [post("/login", { json: { user: "u${vu}" }, extract: (r) => ({ token: r.json().token }) })],
  headers: { Authorization: "Bearer ${token}" },
  tasks: [[8, get("/")], [2, [get("/json"), post("/json", { json: { n: 1 } })]]],
});
```

`http` has `get`, `post`, `put`, `patch`, `del`, `head` and
`request(method, path, opts)`, with `opts` of `headers`, `json`, `body`,
`name` and `expect`. A response has `status`, `ok`, `body` (text),
`headers`, `json()`, `elapsed` and `error`. A WebSocket message is a string
or an ArrayBuffer (send a Uint8Array or ArrayBuffer for binary). Only
volley's promises can be awaited: an iteration waiting on anything else
(a bare `new Promise`) is counted as stalled and its VU stops.

## Protocols

| | client | notes |
|---|---|---|
| HTTP/1.1 | volley's own (`src/http.rs`), or hyper | one write and one read per request; keep-alive, Content-Length, chunked |
| HTTP/2 | hyper | one connection per VU; h2c by prior knowledge on `http://`, ALPN h2 on `https://` |
| HTTP/3 | h3 + quinn | one QUIC endpoint (UDP socket) per worker, a connection per VU |
| TLS | rustls (ring) | webpki roots; `-k` to skip verification |
| WebSocket | tokio-tungstenite | Python and JavaScript users |

volley's own HTTP/1.1 client stays the default because hyper's measured
about 15% slower on one core against nginx (`--h1 hyper` to compare).

`volley serve` answers all of these for testing: HTTP/1.1 by hand,
HTTP/2 by hyper (h2c, or ALPN with `--tls`), HTTP/3 with `--tls` on the
same port over UDP, and a WebSocket echo at `/ws`. Routes: `/login`
(a JSON token), `/json`, `/status/<code>`, `/delay/<ms>`, anything else
"Hello, World!".

## On the isolation core

**To fix.** Everything below ran volley on the core as a Linux program
(`svc #0`, with apptcp), and the core no longer has a Linux layer: only
capability tasks run there now (`../core/CAPABI.md`). `core/check.sh` and
`core/bench.py` stop with a "to fix" message until volley is ported. The
results stand as measured on 2026-12-10.

`core/build.sh` builds volley for the core (`../core`): a static aarch64
musl binary, pure Rust (no TLS, HTTP/3 or scripting: `--no-default-features
--features core`), linked with apptcp, so each process runs its own TCP
(`tcp=own`). The core has no fork, so each part is a process of its own,
pinned to its core, and the parts print their results to the console:

    volley image=0 core=0 tcp=own out=10.0.2.2:8090 run http://10.0.2.2:8090/ -c 32 -d 15s --part 0/2
    volley image=0 core=1 tcp=own out=10.0.2.2:8090 run http://10.0.2.2:8090/ -c 32 -d 15s --part 1/2
    volley merge serial.log

`core/check.sh` does that under QEMU (CI). `core/bench.py` compares it on
a Raspberry Pi 5 under KVM with volley, wrk and k6 on the Pi's Linux
(`core/README.md`). The same static binary runs on aarch64 Linux too: with
no core underneath, apptcp's calls go straight to the kernel.

## Tests

```sh
cargo test --release           # unit tests: HTTP parsing, templates, weights, stats merging
python3 tests/smoke.py         # every mode, language and protocol against volley serve
```

CI runs both (`.github/workflows/volley.yml`). The embedded Python is the
one `python3` finds at build time; its `libpython` must be on the library
path at run time.

## Not yet

- WebSocket steps in declared scenarios.
- Distributed runs (a coordinator on another machine), which the core
  needs since it has no loopback.
- TLS, HTTP/3 and scripts on the core: they need ring and the interpreters
  cross-built for aarch64 musl (`../core/guest/linux/zig.sh` can do it).
