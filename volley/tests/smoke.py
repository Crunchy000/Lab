#!/usr/bin/env python3
"""End-to-end checks: volley against its own `volley serve`, every mode.

    python3 tests/smoke.py [path/to/volley]
"""
import json
import os
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
B = sys.argv[1] if len(sys.argv) > 1 else os.path.join(ROOT, "target/release/volley")
PORT = 18080
TLS_PORT = 18443
URL = f"http://127.0.0.1:{PORT}"
TLS = f"https://127.0.0.1:{TLS_PORT}"
failed = []


def run(*args, ok=True):
    with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as f:
        out = f.name
    p = subprocess.run([B, "run", *args, "--json", out], capture_output=True, text=True, timeout=120)
    sys.stdout.write(p.stdout)
    if p.returncode != 0:
        sys.stdout.write(p.stderr)
        if ok:
            raise SystemExit(f"volley {' '.join(args)} exited {p.returncode}")
        return p, None
    with open(out) as f:
        return p, json.load(f)


def check(what, cond):
    print(("ok   " if cond else "FAIL ") + what)
    if not cond:
        failed.append(what)


def names(r):
    return {n["name"]: n for n in r["names"]}


srv = subprocess.Popen([B, "serve", "-p", str(PORT), "-w", "2"])
tls_srv = subprocess.Popen([B, "serve", "-p", str(TLS_PORT), "-w", "2", "--tls"])
try:
    time.sleep(0.5)

    _, r = run(URL + "/", "-c", "16", "-d", "1s", "-w", "2")
    check("plain GET: requests, no failures", r["requests"] > 1000 and r["failures"] == 0)
    check("plain GET: every status 200", list(r["status"]) == ["200"])

    _, r = run(URL + "/", "-c", "16", "-d", "2s", "-w", "2", "-R", "2000")
    check("open model holds its rate (2000/s within 5%)", abs(r["rps"] - 2000) < 100)
    check("open model reports start lag", r["start_lag"] is not None)

    _, r = run(URL + "/status/503", "-c", "4", "-d", "1s", "-w", "1")
    check("a 503 counts as a failure", r["failures"] == r["requests"] > 0)

    _, r = run(URL + "/json", "-X", "POST", "--body", '{"a":1}', "-H", "Content-Type: application/json", "-c", "4", "-d", "1s", "-w", "1")
    check("POST with a body", r["requests"] > 0 and r["failures"] == 0 and "POST /json" in names(r))

    _, r = run(URL, "-s", os.path.join(ROOT, "examples/declared.py"), "-c", "8", "-d", "1s", "-w", "2")
    n = names(r)
    check("declared: on_start ran once per VU", n["POST /login"]["requests"] == 8)
    check("declared: no failures", r["failures"] == 0 and not r["errors"])
    g, j = n["GET /"]["requests"], n["GET /json"]["requests"]
    check("declared: weights 8:2 hold", 3.0 < g / max(j, 1) < 5.0)

    _, r = run(URL, "-s", os.path.join(ROOT, "examples/users.py"), "-c", "8", "-d", "1s", "-w", "2")
    n = names(r)
    check("users: on_start ran once per VU", n["POST /login"]["requests"] == 8)
    check("users: no failures and no Python errors", r["failures"] == 0 and not r["errors"])
    check("users: iterations counted", r["iterations"] > 1000)

    with tempfile.NamedTemporaryFile("w", suffix=".py", delete=False) as f:
        f.write(
            "import volley\n"
            "class U(volley.User):\n"
            "    wait_time = volley.constant(0.01)\n"
            "    @volley.task\n"
            "    async def t(self):\n"
            "        r = await self.client.get('/status/404', name='missing', expect=404)\n"
            "        assert r.status == 404 and r.ok is False\n"
            "        await volley.sleep(0.01)\n"
            "        await self.client.get('/', headers={'X-A': 'b'})\n"
        )
        script = f.name
    _, r = run(URL, "-s", script, "-c", "4", "-d", "1s", "-w", "1")
    n = names(r)
    check("users: expect= makes a 404 a success", n["missing"]["failures"] == 0 and n["missing"]["requests"] > 0)
    check("users: think time and volley.sleep pace the VUs (about 50/s each)", 100 < r["iterations"] < 260)

    with tempfile.NamedTemporaryFile("w", suffix=".py", delete=False) as f:
        f.write("import volley\nclass U(volley.User):\n    @volley.task\n    async def t(self):\n        1/0\n")
        script = f.name
    _, r = run(URL, "-s", script, "-c", "2", "-d", "300ms", "-w", "1")
    check("a task's exception is counted, not fatal", r["errors"].get("python ZeroDivisionError", 0) > 0)

    with tempfile.NamedTemporaryFile("w", suffix=".py", delete=False) as f:
        f.write("x = (\n")
        script = f.name
    p, _ = run(URL, "-s", script, "-c", "2", "-d", "1s", ok=False)
    check("a broken script stops the run with its error", p.returncode != 0 and "SyntaxError" in p.stderr)

    _, r = run("http://127.0.0.1:9/", "-c", "2", "-d", "300ms", "-w", "1")
    check("refused connections are errors", any(k.startswith("connect") for k in r["errors"]))
    # Protocols.
    for label, args in [
        ("HTTP/1.1 with hyper's client", [URL + "/json", "--h1", "hyper"]),
        ("HTTP/2 by prior knowledge (h2c)", [URL + "/json", "--http", "2"]),
        ("HTTPS, HTTP/1.1", [TLS + "/json", "-k"]),
        ("HTTPS, HTTP/2", [TLS + "/json", "-k", "--http", "2"]),
        ("HTTP/3", [TLS + "/json", "-k", "--http", "3"]),
    ]:
        _, r = run(*args, "-c", "8", "-d", "1s", "-w", "2")
        check(f"{label}: requests, no failures", r["requests"] > 500 and r["failures"] == 0 and not r["errors"])
        _, r = run(*args[:1], *args[1:], "-X", "POST", "--body", "x" * 3000, "-c", "2", "-d", "300ms", "-w", "1")
        check(f"{label}: POST with a 3000-byte body", r["requests"] > 10 and r["failures"] == 0 and not r["errors"])

    _, r = run(TLS + "/json", "-c", "2", "-d", "300ms", "-w", "1")
    check("a self-signed certificate is refused without -k", r["requests"] == 0 and any("certificate" in k for k in r["errors"]))

    for label, args in [("HTTP/2", [URL, "--http", "2"]), ("HTTP/3", [TLS, "-k", "--http", "3"])]:
        _, r = run(*args, "-s", os.path.join(ROOT, "examples/users.py"), "-c", "8", "-d", "1s", "-w", "2")
        n = names(r)
        check(f"users over {label}: logins, no failures", n["POST /login"]["requests"] == 8 and r["failures"] == 0 and not r["errors"])
        _, r = run(*args, "-s", os.path.join(ROOT, "examples/declared.py"), "-c", "8", "-d", "1s", "-w", "2")
        check(f"declared over {label}: no failures", names(r)["POST /login"]["requests"] == 8 and r["failures"] == 0 and not r["errors"])

    for label, base in [("ws://", [URL]), ("wss://", [TLS, "-k"])]:
        _, r = run(*base, "-s", os.path.join(ROOT, "examples/websocket.py"), "-c", "8", "-d", "1s", "-w", "2")
        n = names(r)
        check(f"WebSocket {label}: 8 handshakes, echoes timed, no failures",
              n["WS connect /ws"]["requests"] == 8 and n["WS /ws"]["requests"] > 500
              and r["failures"] == 0 and not r["errors"]
              # A message sent as the clock ran out may have had no reply yet.
              and 0 <= r["ws_sent"] - r["ws_received"] <= 8)
    # JavaScript.
    for label, args in [("HTTP/1.1", [URL]), ("HTTP/2", [URL, "--http", "2"]), ("HTTP/3", [TLS, "-k", "--http", "3"])]:
        _, r = run(*args, "-s", os.path.join(ROOT, "examples/users.js"), "-c", "8", "-d", "1s", "-w", "2")
        n = names(r)
        check(f"JS users over {label}: one login per VU, no failures",
              n["POST /login"]["requests"] == 8 and r["failures"] == 0 and not r["errors"] and r["iterations"] > 500)
        _, r = run(*args, "-s", os.path.join(ROOT, "examples/declared.js"), "-c", "8", "-d", "1s", "-w", "2")
        n = names(r)
        check(f"JS declared over {label}: one login per VU, no failures",
              n["POST /login"]["requests"] == 8 and r["failures"] == 0 and not r["errors"])
        g, j = n["GET /"]["requests"], n["GET /json"]["requests"]
        check(f"JS declared over {label}: weights 8:2 hold", 3.0 < g / max(j, 1) < 5.0)

    for label, base in [("ws://", [URL]), ("wss://", [TLS, "-k"])]:
        _, r = run(*base, "-s", os.path.join(ROOT, "examples/websocket.js"), "-c", "8", "-d", "1s", "-w", "2")
        n = names(r)
        check(f"JS WebSocket {label}: 8 handshakes, text and binary echoes, no failures",
              n["WS connect /ws"]["requests"] == 8 and n["WS /ws"]["requests"] > 500
              and r["failures"] == 0 and not r["errors"])

    d = tempfile.mkdtemp()

    def js(name, src):
        p = os.path.join(d, name)
        with open(p, "w") as f:
            f.write(src)
        return p

    js("lib.js", 'export const path = "/json";\n')
    script = js("imports.js",
                'import { http, sleep, check } from "volley";\n'
                'import { path } from "./lib.js";\n'
                'export const options = { thinkTime: 0.01 };\n'
                'export default async function () {\n'
                '  console.log("to stderr", { vu: __VU });\n'
                '  const r = await http.get("/status/404", { expect: 404, name: "missing" });\n'
                '  check(r.status === 404 && !r.ok, "404");\n'
                '  await sleep(0.01);\n'
                '  check((await http.get(path)).json().message === "Hello, World!", "relative import");\n'
                '}\n')
    _, r = run(URL, "-s", script, "-c", "4", "-d", "1s", "-w", "1")
    n = names(r)
    check("JS: expect=, sleep, think time, relative imports, console.log",
          n["missing"]["failures"] == 0 and 100 < r["iterations"] < 260 and r["failures"] == 0 and not r["errors"])

    _, r = run(URL, "-s", js("throw.js", 'export default async function () { throw new TypeError("boom"); }\n'),
               "-c", "2", "-d", "300ms", "-w", "1")
    check("JS: an exception is counted under its type, not fatal", r["errors"].get("js TypeError", 0) > 10)

    _, r = run(URL, "-s", js("stall.js", "export default async function () { await new Promise(() => {}); }\n"),
               "-c", "2", "-d", "300ms", "-w", "1")
    check("JS: a VU awaiting something volley does not run stops, counted", r["errors"].get("js stalled") == 2)

    p, _ = run(URL, "-s", js("syntax.js", "export default async function ( {\n"), "-c", "2", "-d", "1s", ok=False)
    check("JS: a broken script stops the run with its error", p.returncode != 0 and "SyntaxError" in p.stderr)
finally:
    srv.terminate()
    tls_srv.terminate()

if failed:
    raise SystemExit(f"{len(failed)} check(s) failed")
print("all checks passed")
