#!/usr/bin/env python3
"""Requests per second from ONE generator core, against nginx on the other
three, for volley, wrk, k6 and Locust. Each tool runs ROUNDS times,
interleaved, and the median is reported.

    nginx -c $PWD/nginx.conf
    WRK=... K6=... LOCUST=... python3 bench.py [seconds] [rounds]
"""
import csv
import json
import os
import re
import statistics
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
VOLLEY = os.environ.get("VOLLEY", os.path.join(ROOT, "target/release/volley"))
WRK = os.environ.get("WRK", "wrk")
K6 = os.environ.get("K6", "k6")
LOCUST = os.environ.get("LOCUST", "locust")
BASE = "http://127.0.0.1:8090"
SECS = int(sys.argv[1]) if len(sys.argv) > 1 else 10
ROUNDS = int(sys.argv[2]) if len(sys.argv) > 2 else 3
CONNS = 64
CPU = ["taskset", "-c", "0"]


def volley(*args):
    out = tempfile.mktemp(suffix=".json")
    subprocess.run([VOLLEY, "run", BASE, "-c", str(CONNS), "-d", f"{SECS}s", "--cpus", "0", "--json", out, *args],
                   check=True, capture_output=True)
    r = json.load(open(out))
    assert r["failures"] == 0 and not r["errors"], r
    return r["rps"], r["latency"]["p99_us"] / 1000


def wrk():
    p = subprocess.run([*CPU, WRK, "-t1", f"-c{CONNS}", f"-d{SECS}s", "--latency", BASE + "/"],
                       check=True, capture_output=True, text=True).stdout
    rps = float(re.search(r"Requests/sec:\s+([\d.]+)", p).group(1))
    m = re.search(r"99%\s+([\d.]+)(us|ms|s)", p)
    p99 = float(m.group(1)) * {"us": 0.001, "ms": 1, "s": 1000}[m.group(2)]
    return rps, p99


def k6(script):
    out = tempfile.mktemp(suffix=".json")
    subprocess.run([*CPU, K6, "run", "-q", "--summary-export", out, os.path.join(HERE, script)],
                   check=True, capture_output=True, env={**os.environ, "DURATION": f"{SECS}s", "BASE": BASE})
    m = json.load(open(out))["metrics"]
    return m["http_reqs"]["rate"], m["http_req_duration"].get("p(99)") or m["http_req_duration"]["p(95)"]


def locust(script, client="fast"):
    d = tempfile.mkdtemp()
    subprocess.run([*CPU, LOCUST, "-f", os.path.join(HERE, script), "--headless", "-u", str(CONNS), "-r", "10000",
                    "-t", f"{SECS}s", "-H", BASE, "--csv", os.path.join(d, "s"), "--only-summary"],
                   check=True, capture_output=True, env={**os.environ, "LOCUST_CLIENT": client})
    for row in csv.DictReader(open(os.path.join(d, "s_stats.csv"))):
        if row["Name"] == "Aggregated":
            return float(row["Requests/s"]), float(row["99%"])


CASES = [
    # (group, tool, function)
    ("GET /", "wrk", wrk),
    ("GET /", "volley, URL only", lambda: volley()),
    ("GET /", "volley, declared scenario", lambda: volley("-s", os.path.join(HERE, "volley_hello_declared.py"))),
    ("GET /", "volley, Python user", lambda: volley("-s", os.path.join(ROOT, "examples/hello.py"))),
    ("GET /", "volley, JS user", lambda: volley("-s", os.path.join(ROOT, "examples/hello.js"))),
    ("GET /", "k6", lambda: k6("k6_hello.js")),
    ("GET /", "Locust FastHttpUser", lambda: locust("locust_hello.py", "fast")),
    ("GET /", "Locust HttpUser", lambda: locust("locust_hello.py", "http")),
    ("login, then 80/20 mix", "volley, declared scenario", lambda: volley("-s", os.path.join(ROOT, "examples/declared.py"))),
    ("login, then 80/20 mix", "volley, Python user", lambda: volley("-s", os.path.join(ROOT, "examples/users.py"))),
    ("login, then 80/20 mix", "volley, JS declared scenario", lambda: volley("-s", os.path.join(ROOT, "examples/declared.js"))),
    ("login, then 80/20 mix", "volley, JS user", lambda: volley("-s", os.path.join(ROOT, "examples/users.js"))),
    ("login, then 80/20 mix", "k6", lambda: k6("k6_scenario.js")),
    ("login, then 80/20 mix", "Locust FastHttpUser", lambda: locust("locust_scenario.py")),
]

only = os.environ.get("ONLY")
cases = [c for c in CASES if not only or re.search(only, c[1])]
results = {c[:2]: [] for c in cases}
for r in range(ROUNDS):
    for group, tool, f in cases:
        rps, p99 = f()
        results[(group, tool)].append((rps, p99))
        print(f"round {r + 1}  {group:24} {tool:28} {rps:>10.0f}/s  p99 {p99:.2f}ms", flush=True)

print()
print(f"One generator core, {CONNS} connections, {SECS}s per run, median of {ROUNDS} runs.")
print()
print("| workload | tool | req/s on one core | p99 latency |")
print("|---|---|---:|---:|")
for (group, tool), v in results.items():
    rps = statistics.median(x[0] for x in v)
    p99 = statistics.median(x[1] for x in v)
    print(f"| {group} | {tool} | {rps:,.0f} | {p99:.2f} ms |")
