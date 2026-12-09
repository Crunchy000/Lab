#!/usr/bin/env python3
"""results/raw.json -> results/results.md (findings.md, hand-written, goes on top)."""
import json, os

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.environ.get("OUT", os.path.join(HERE, "results"))
r = json.load(open(os.path.join(OUT, "raw.json")))
L = []
w = L.append


def f(v, d=0):
    if v is None:
        return "–"
    if isinstance(v, (int, float)):
        return f"{v:,.{d}f}"
    return str(v)


def table(head, rows):
    w("| " + " | ".join(head) + " |")
    w("|" + "|".join("---" if i == 0 else "---:" for i in range(len(head))) + "|")
    for row in rows:
        w("| " + " | ".join(row) + " |")
    w("")


def cores(section):
    return sorted(r.get(section, {}), key=int)


def label(n):
    return f"{n} (shared)" if r.get("host", {}).get("layouts", {}).get(str(n), {}).get("shared") else str(n)


w("# The core under KVM on a Raspberry Pi 5: web workload")
w("")
fp = os.path.join(OUT, "findings.md")
if os.path.exists(fp):
    w(open(fp).read().rstrip())
    w("")

BEFORE = os.environ.get("BEFORE")
if BEFORE and os.path.exists(os.path.join(BEFORE, "raw.json")):
    b = json.load(open(os.path.join(BEFORE, "raw.json")))
    w("## Before and after the fixes")
    w("")
    w(f"Before: `{b.get('host', {}).get('commit', '?')}` (origin/main). After: this branch. Same Pi, same driver, same settings; medians as below.")
    w("")

    def g(d, path):
        for k in path.split("/"):
            if not isinstance(d, dict) or k not in d:
                return None
            d = d[k]
        return d

    def best(d, n):
        cap = g(d, f"capacity/{n}") or {}
        return max((v.get("rps", 0) for v in cap.values()), default=None)

    metrics = [
        ("HTTP c1 req/s", "http/{n}/c1/rps", 0), ("HTTP c16 req/s", "http/{n}/c16/rps", 0),
        ("HTTP c16 p99 ms", "http/{n}/c16/p99_ms", 2), ("HTTP c64 req/s", "http/{n}/c64/rps", 0),
        ("HTTP c64 p99 ms", "http/{n}/c64/p99_ms", 1), ("HTTP c256 req/s", "http/{n}/c256/rps", 0),
        ("HTTP c256 p99 ms", "http/{n}/c256/p99_ms", 1), ("HTTP c256 errors", "http/{n}/c256/errors", 0),
        ("new conn per request, c16 req/s", "http/{n}/close_c16/rps", 0),
        ("lambda, pool of 1, sequential p50 ms", "lambda/{n}/pool1/sequential_close/p50_ms", 2),
        ("lambda, pool of 1, 30 ms gaps p50 ms", "lambda/{n}/pool1/sequential_think30ms/p50_ms", 2),
        ("lambda, pool of 15, req/s", "lambda/{n}/pool15/concurrent/rps", 0),
        ("8 tasks, own netd: total req/s", "capacity/{n}/webs8/rps", 0),
        ("8 tasks, own netd: worst p99 ms", "capacity/{n}/webs8/p99_ms", 1),
        ("15 tasks, one netd: total req/s", "capacity/{n}/webshared15/rps", 0),
        ("15 tasks, one netd: worst p99 ms", "capacity/{n}/webshared15/p99_ms", 1),
        ("UDP 16 in flight, dgram/s", "udp/{n}/w16/pps", 0),
        ("boot to first 200, s", "http/{n}/boot_to_first_200_s", 3),
    ]
    ns = sorted(set(r.get("http", {})) & set(b.get("http", {})), key=int)
    rows = []
    for name, path, d in metrics:
        row = [name]
        for n in ns:
            x, y = g(b, path.format(n=n)), g(r, path.format(n=n))
            row.append(f"{f(x, d)} → **{f(y, d)}**" if x is not None or y is not None else "–")
        rows.append(row)
    row = ["most req/s, any many-task setup"]
    for n in ns:
        row.append(f"{f(best(b, n))} → **{f(best(r, n))}**")
    rows.append(row)
    table(["guest cores →"] + [label(n) for n in ns], rows)

h = r.get("host", {})
w("## Host")
w("")
table(["", ""], [[k, f"`{h[k]}`" if k in ("kernel", "commit") else str(h[k])] for k in
                 ("model", "ram_mib", "os", "kernel", "page_size", "cpus", "cpu_max_mhz", "governor", "qemu", "kvm",
                  "vhost_net", "wrk", "commit", "date", "reps", "secs", "net") if k in h])
if h.get("dmesg_kvm"):
    w("```")
    w("\n".join(h["dmesg_kvm"]))
    w("```")
    w("")

w("## Pinning")
w("")
w("Each vCPU thread is pinned to its own physical core before the guest starts (QEMU is started with `-S`; the thread ids come from QMP `query-cpus-fast`). QEMU's other threads (main loop, RCU, I/O workers, the `vhost-<pid>` worker) and every load generator (wrk, the UDP client) are pinned to the remaining cores (`hk`). With 4 guest cores there is no spare core: the vCPUs are still pinned one per core, and everything else floats over all four.")
w("")
table(["guest cores", "vCPU i on host core", "QEMU I/O + vhost + clients on"],
      [[label(n), ", ".join(map(str, l["vcpu"])), ", ".join(map(str, l["hk"])) + (" (shared with the vCPUs)" if l["shared"] else "")]
       for n, l in sorted(h.get("layouts", {}).items())])
ex = next((r["http"][n]["layout"]["threads"] for n in cores("http") if "layout" in r["http"][n]), None)
if ex:
    w("Example, 1 guest core, the QEMU threads and their affinity during the HTTP run: " +
      ", ".join(f"`{k}` → {v}" for k, v in ex.items()))
    w("")

# ---------------------------------------------------------------- summary
w("## Summary by guest cores")
w("")
rows = []
for n in sorted(set(cores("http")) | set(cores("capacity")) | set(cores("udp")), key=int):
    hh = r.get("http", {}).get(n, {})
    cap = r.get("capacity", {}).get(n, {})
    best = max((v.get("rps", 0), k) for k, v in cap.items()) if cap else (None, "")
    u = r.get("udp", {}).get(n, {})
    lam = r.get("lambda", {}).get(n, {}).get("pool1", {}).get("sequential_close", {})
    rows.append([label(n), f(hh.get("boot_to_first_200_s"), 3), f(hh.get("c1", {}).get("rps")),
                 f(hh.get("c16", {}).get("rps")), f(hh.get("c64", {}).get("rps")), f(hh.get("c256", {}).get("rps")),
                 f(hh.get("close_c16", {}).get("rps")), f(best[0]) + (f" ({best[1]})" if best[1] else ""),
                 f(u.get("w16", {}).get("pps")), f(u.get("w1", {}).get("p50_ms"), 3), f(lam.get("p50_ms"), 2),
                 f(sum(hh.get("idle", {}).get("vcpu_pct", [])) + hh.get("idle", {}).get("qemu_other_pct", 0), 1) if hh.get("idle") else "–"])
table(["guest cores", "boot to first 200 (s)", "HTTP c1 req/s", "c16", "c64", "c256", "new conn per req, c16",
       "most req/s, many tasks", "UDP 16 in flight (dgram/s)", "UDP 1 in flight p50 (ms)", "lambda p50 (ms)", "idle host CPU (%)"], rows)

# ---------------------------------------------------------------- http
w("## One web service")
w("")
w("`linux/web` (tokio + hyper, current-thread) with `conns=400` and its own netd. wrk keep-alive `GET /`, threads = min(connections, client cores). Median of the runs; latencies are wrk's (from the client cores), p99.9 from wrk's histogram. vCPU % is each vCPU thread's host CPU time over the run (100 = that core never idles); wrk % is wrk's own CPU (100 = one core).")
w("")
for n in cores("http"):
    hh = r["http"][n]
    rows = []
    for k, name in (("c1", "1 conn"), ("c16", "16 conns"), ("c64", "64 conns"), ("c256", "256 conns"), ("close_c16", "16 conns, new connection per request")):
        x = hh.get(k)
        if not x:
            continue
        rows.append([name, f(x["rps"]), f(x["p50_ms"], 3), f(x["p99_ms"], 3), f(x["p999_ms"], 2), f(x["errors"]),
                     " / ".join(f(v) for v in x["vcpu_pct"]), f(x["qemu_other_pct"]), f(x["wrk_cpu_pct"]),
                     " / ".join(f(v) for v in x.get("rate_all", []))])
    w(f"**{label(n)} guest core(s)**")
    w("")
    table(["load", "req/s", "p50 ms", "p99 ms", "p99.9 ms", "errors", "vCPU %", "QEMU other %", "wrk %", "req/s of each run"], rows)

# ---------------------------------------------------------------- spinup
w("## Spin-up")
w("")
w("Boot: from starting QEMU (exec of `vm.sh`) to the first HTTP 200, less the pause while the vCPUs were pinned. N web tasks each with its own netd (`webs`, `conns=48`). Polled every 2 ms per port with 50 ms connect timeouts.")
w("")
rows = []
for n in cores("spinup"):
    s = r["spinup"][n]
    row = [label(n)]
    for t in (1, 4, 8):
        x = s.get(f"tasks{t}")
        row += [f(x["first_200_s"], 3), f(x["all_200_s"], 3)] if x else ["–", "–"]
    hh = r.get("http", {}).get(n, {})
    row.append(f(hh.get("restart_after_panic_s", {}).get("median"), 3))
    row.append(", ".join(f(v, 2) for v in hh.get("restart_after_panic_s", {}).get("all", [])))
    rows.append(row)
table(["guest cores", "1 task: first 200 (s)", "all", "4 tasks: first", "all", "8 tasks: first", "all",
       "`/panic` to serving again (s), median", "each of 5"], rows)

w("### Lambda tasks: per-request spin-up")
w("")
w("A lambda pool (`vm.sh core lambda`, as `guest/pool.sh`: one staged image, `image=0`, one netd for all copies): every connection gets a freshly loaded copy, wiped after it. Sequential: 300 requests one after another, each on a new connection, timed by the client from connect to the server's close. The same client against the long-running web service gives the baseline; the difference is the per-request cost of starting a task. Concurrent: wrk with `Connection: close` at concurrency = pool size.")
w("")
rows = []
for n in cores("lambda"):
    web = r.get("http", {}).get(n, {}).get("sequential_close", {})
    rows.append([label(n), "web (long-running)", f(web.get("p50_ms"), 2), f(web.get("p99_ms"), 2), f(web.get("rate_per_s")), "", "", "", "", "", ""])
    for k, x in sorted(r["lambda"][n].items(), key=lambda kv: int(kv[0][4:])):
        sq, c, th = x.get("sequential_close", {}), x.get("concurrent", {}), x.get("sequential_think30ms", {})
        rows.append(["", f"lambda, pool of {k[4:]}", f(sq.get("p50_ms"), 2), f(sq.get("p99_ms"), 2), f(sq.get("rate_per_s")),
                     f(th.get("p50_ms"), 2) if th else "–", f(th.get("p99_ms"), 2) if th else "–",
                     f(c.get("rps")), f(c.get("p50_ms"), 1), f(c.get("p99_ms"), 1), f(c.get("errors"))])
table(["guest cores", "server", "back-to-back p50 ms", "p99 ms", "req/s", "30 ms gaps p50 ms", "p99 ms",
       "concurrent req/s", "p50 ms", "p99 ms", "errors"], rows)

# ---------------------------------------------------------------- capacity
w("## Capacity: many web tasks at once")
w("")
w("M web tasks, each on its own port, `conns=48`. `webs`: each with its own netd (2 processes per task, so 8 tasks fill the 16 process slots). `webshared`: one netd for all (M + 1 processes). VM RAM = 128 + 64 × processes MiB. One wrk per port at 16 connections, 1 thread each, all wrks on the client cores at once. Aggregate req/s, the worst task's p99, and the spread of per-task req/s.")
w("")
for n in cores("capacity"):
    rows = []
    import re
    for k, x in sorted(r["capacity"][n].items(), key=lambda kv: (re.sub(r"\d+$", "", kv[0]), int(re.sub(r"^\D+", "", kv[0]) or 0))):
        if "error" in x:
            rows.append([k, "failed: " + x["error"].splitlines()[0][:80], "", "", "", "", "", ""])
            continue
        per = x.get("per_task_rps", [])
        rows.append([k, f(x["rps"]), f(x["p50_ms"], 2), f(x["p99_ms"], 2), f(x["errors"]),
                     f"{f(min(per))}–{f(max(per))}" if per else "", " / ".join(f(v) for v in x["vcpu_pct"]), f(x["wrk_cpu_pct"])])
    w(f"**{label(n)} guest core(s)**")
    w("")
    table(["tasks", "total req/s", "worst p50 ms", "worst p99 ms", "errors", "per-task req/s", "vCPU %", "wrk %"], rows)

# ---------------------------------------------------------------- idle
w("## Idle host CPU")
w("")
w("The web service booted and serving nothing, measured over 10 s, 5 s after the first response: host CPU time of each vCPU thread and of QEMU's other threads (100 = one host core).")
w("")
table(["guest cores", "each vCPU %", "QEMU other %", "QEMU total %"],
      [[label(n), " / ".join(f(v, 1) for v in r["http"][n]["idle"]["vcpu_pct"]), f(r["http"][n]["idle"]["qemu_other_pct"], 1),
        f(sum(r["http"][n]["idle"]["vcpu_pct"]) + r["http"][n]["idle"]["qemu_other_pct"], 1)] for n in cores("http") if "idle" in r["http"][n]])

# ---------------------------------------------------------------- udp
w("## UDP echo")
w("")
w("`linux/udp` (std UDP echo; UDP goes through the core's own verified UDP path, no netd). 64-byte datagrams, round trip per datagram, the client of `../run.py` pinned to the client cores.")
w("")
table(["guest cores", "1 in flight: dgram/s", "p50 ms", "p99 ms", "16 in flight: dgram/s", "p50 ms", "p99 ms", "lost"],
      [[label(n)] + [f(r["udp"][n].get(k, {}).get(m), d) for k in ("w1",) for m, d in (("pps", 0), ("p50_ms", 3), ("p99_ms", 3))]
       + [f(r["udp"][n].get("w16", {}).get(m), d) for m, d in (("pps", 0), ("p50_ms", 3), ("p99_ms", 3), ("lost", 0))]
       for n in cores("udp")])

# ---------------------------------------------------------------- split
if r.get("split"):
    w("## netd on a core of its own")
    w("")
    w("The one web service again, with its netd started with `core=1` (so the web task and its TCP server run on different guest cores), against the same run with both on one core (above). wrk keep-alive.")
    w("")
    rows = []
    for n in cores("split"):
        for c in ("c1", "c16", "c64"):
            x, same = r["split"][n].get(c, {}), r.get("http", {}).get(n, {}).get(c, {})
            rows.append([label(n), c[1:], f(same.get("rps")), f(x.get("rps")), f(same.get("p99_ms"), 3), f(x.get("p99_ms"), 3),
                         " / ".join(f(v) for v in x.get("vcpu_pct", []))])
    table(["guest cores", "connections", "same core req/s", "own core req/s", "same core p99 ms", "own core p99 ms", "own core: vCPU %"], rows)

# ---------------------------------------------------------------- slirp
if r.get("http_slirp"):
    w("## What user-mode NAT (slirp) costs")
    w("")
    w("The same one-web-service run on QEMU's `-netdev user` with a host port forward (as `../run.py` does), against the tap + vhost-net runs above.")
    w("")
    for n in cores("http_slirp"):
        s, t = r["http_slirp"][n], r.get("http", {}).get(n, {})
        rows = []
        for k, name in (("c1", "1 conn"), ("c16", "16 conns"), ("c64", "64 conns"), ("c256", "256 conns"), ("close_c16", "new conn per request, c16")):
            if k in s:
                rows.append([name, f(t.get(k, {}).get("rps")), f(s[k]["rps"]), f(t.get(k, {}).get("p99_ms"), 3), f(s[k]["p99_ms"], 3),
                             f(s[k]["qemu_other_pct"])])
        rows.append(["sequential new connections, p50 ms", f(t.get("sequential_close", {}).get("p50_ms"), 3), f(s.get("sequential_close", {}).get("p50_ms"), 3), "", "", ""])
        w(f"**{label(n)} guest core(s)**")
        w("")
        table(["load", "tap req/s", "slirp req/s", "tap p99 ms", "slirp p99 ms", "slirp: QEMU other threads %"], rows)

# ---------------------------------------------------------------- thermal
w("## Temperature and throttling")
w("")
th = r.get("thermal", [])
if th:
    hot = max(th, key=lambda x: float(x["temp"].rstrip("'C")))
    flags = sorted({x["throttled"] for x in th})
    w(f"{len(th)} readings (`vcgencmd measure_temp`, `get_throttled`) before and after every section. Hottest: {hot['temp']} ({hot['at']}). `get_throttled` values seen: {', '.join(flags)}.")
    w("")
    table(["time", "at", "temp", "throttled"], [[x["time"], x["at"], x["temp"], x["throttled"]] for x in th])
if r.get("failures"):
    w("## Failures")
    w("")
    for k, v in r["failures"].items():
        w(f"* `{k}`: {v.splitlines()[0][:300]}")
    w("")
open(os.path.join(OUT, "results.md"), "w").write("\n".join(L) + "\n")
print("wrote", os.path.join(OUT, "results.md"))
