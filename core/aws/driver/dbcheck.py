#!/usr/bin/env python3
"""The lab's database cluster (images/db-stage.sh: the gateway, the
registry's runtime, the egress and db tasks on S3) checked from outside,
as a client would see it: through the balancer, which sends each request
to any node whose db task answers /health.

  dbcheck.py up URL NODE=HOST:PORT... [state=FILE] [wait=S] [load=S]
  dbcheck.py failover URL NODE=HOST:PORT... gone=NODE state=FILE [within=S]

URL is the balancer (http://HOST[:PORT]); each NODE=HOST:PORT a node's db
task's health port (8091). Requests name a function by their Host header,
FUNCTION.lab, as the gateways route them.

up: every node healthy; each database d0..d5 made through the balancer,
held by exactly one node (its /db/NAME/health 200 there, 503 elsewhere);
rows written through the balancer read back; calls from caller to each
d answered with the same count (a call sent to the node holding that
database once the node it landed on knows where it is); then LOAD
seconds (default 30) of writes from 8 threads to every database, none of
which may fail, with their latency. Writes the rows acknowledged and each
database's owner to FILE (default dbcheck.json), and prints `owner d0
NODE`, the node to stop for `failover`.

failover (after the node GONE stopped): writes to d0 until one is
answered, which must happen within S seconds (default 60) of the time
FILE says it stopped (`stopped` in it, set by the caller); then every row
`up` saw acknowledged, in every database, read back through the
balancer; d0 held by one of the nodes left; and the other databases
GONE held, too.

Prints `ok    dbcheck: ...` per check, then `ok    dbcheck: pass`, or
`FAIL  dbcheck: ...` and exits 1.
"""
import concurrent.futures
import http.client
import json
import random
import sys
import threading
import time
import urllib.parse

DBS = [f"d{i}" for i in range(6)]


def fail(what, extra=""):
    print(f"FAIL  dbcheck: {what}" + (f"\n{str(extra)[-3000:]}" if extra else ""), flush=True)
    sys.exit(1)


def ok(what):
    print(f"ok    dbcheck: {what}", flush=True)


class Cluster:
    def __init__(self, url, nodes):
        u = urllib.parse.urlsplit(url)
        self.host, self.port = u.hostname, u.port or 80
        self.nodes = nodes  # name -> (host, port)
        self.local = threading.local()

    def conn(self):
        c = getattr(self.local, "c", None)
        if c is None:
            c = self.local.c = http.client.HTTPConnection(self.host, self.port, timeout=30)
        return c

    def get(self, who, route, **q):
        """One request through the balancer: (status, JSON or None)."""
        target = f"{route}?{urllib.parse.urlencode(q)}" if q else route
        for again in (0, 1):
            c = self.conn()
            try:
                c.request("GET", target, headers={"Host": f"{who}.lab"})
                r = c.getresponse()
                b = r.read()
                if r.getheader("connection", "").lower() == "close":
                    c.close()
                    self.local.c = None
                try:
                    return r.status, json.loads(b)
                except ValueError:
                    return r.status, None
            except (OSError, http.client.HTTPException):
                c.close()
                self.local.c = None
                if again:
                    raise
        raise AssertionError

    def call(self, who, route, tries_s=20, **q):
        """As get, while the answer is retryable (a lease moving) or the
        balancer has no node: (status, JSON), the last one."""
        end = time.time() + tries_s
        while True:
            try:
                st, j = self.get(who, route, **q)
            except (OSError, http.client.HTTPException) as e:
                st, j = 0, {"error": repr(e)}
            if st == 200 and j and (j.get("ok") or not j.get("retryable")):
                return st, j
            if time.time() > end:
                return st, j
            time.sleep(0.25)

    def health(self, name, path):
        h, p = self.nodes[name]
        try:
            c = http.client.HTTPConnection(h, p, timeout=5)
            c.request("GET", path)
            r = c.getresponse()
            r.read()
            return r.status
        except (OSError, http.client.HTTPException):
            return 0

    def owners(self, db, among=None):
        return [n for n in (among or self.nodes) if self.health(n, f"/db/{db}/health") == 200]


def args(argv):
    nodes, kv = {}, {}
    for a in argv:
        k, _, v = a.partition("=")
        if ":" in v and k not in ("state", "wait", "load", "gone", "within"):
            h, _, p = v.rpartition(":")
            nodes[k] = (h, int(p))
        else:
            kv[k] = v
    return nodes, kv


def up(cl, kv):
    state = kv.get("state", "dbcheck.json")
    wait = float(kv.get("wait", 300))
    end = time.time() + wait
    while not all(cl.health(n, "/health") == 200 for n in cl.nodes):
        if time.time() > end:
            fail(f"not every node's db task answered /health within {wait:.0f} s", {n: cl.health(n, "/health") for n in cl.nodes})
        time.sleep(2)
    ok(f"every node's db task answers /health ({', '.join(cl.nodes)})")
    while True:
        try:
            st, j = cl.get("plain", "/hello")
            if st == 200 and j and j.get("ok"):
                break
        except (OSError, http.client.HTTPException):
            pass
        if time.time() > end:
            fail(f"the balancer never answered for plain (no database) within {wait:.0f} s")
        time.sleep(2)
    ok("the balancer sends requests to the gateways (plain, no database, answered)")

    acked = {d: [] for d in DBS}
    for d in DBS:
        st, j = cl.call(d, "/setup", tries_s=60)
        if not (st == 200 and j and j.get("ok")):
            fail(f"{d}: its table not made", (st, j))
    owners = {}
    for d in DBS:
        o = cl.owners(d)
        if len(o) != 1:
            fail(f"{d} held by {o}, not by exactly one node")
        owners[d] = o[0]
    spread = sorted({o for o in owners.values()})
    ok(f"each database held by exactly one node: {owners} ({len(spread)} of {len(cl.nodes)} nodes hold one)")

    for d in DBS:
        for i in range(10):
            k = f"first-{i}"
            st, j = cl.call(d, "/put", k=k, v=f"{d} {k}")
            if not (st == 200 and j and j.get("ok") and j["meta"]["changes"] == 1):
                fail(f"{d}: write {k} not answered", (st, j))
            acked[d].append(k)
        st, j = cl.call(d, "/get", k="first-9")
        if not (st == 200 and j and j.get("v") == f"{d} first-9"):
            fail(f"{d}: a row written through the balancer not read back", (st, j))
    ok("ten rows written to each database through the balancer, read back")

    # Three rounds: a node that has not read a database's lease runs the
    # call itself (its batches sent to the owner), and sends the next call
    # to that node.
    for _ in range(3):
        for d in DBS:
            st, j = cl.call("caller", "/call", fn=d, path="/count")
            b = (j or {}).get("body") or {}
            if not (st == 200 and j and j.get("status") == 200 and b.get("n") == len(acked[d])):
                fail(f"caller's call to {d} (held by {owners[d]}) not answered with its {len(acked[d])} rows", (st, j))
    ok("caller called each database's function three times, through the balancer (run where it landed, or sent to the node holding that database): every count right")

    secs = float(kv.get("load", 30))
    lock = threading.Lock()
    lat, bad = [], []
    stop = time.time() + secs

    def writer(w):
        n = 0
        while time.time() < stop:
            d = random.choice(DBS)
            k = f"load-{w}-{n}"
            n += 1
            t0 = time.time()
            st, j = cl.call(d, "/put", k=k, v="x" * 100)
            dt = time.time() - t0
            with lock:
                if st == 200 and j and j.get("ok"):
                    acked[d].append(k)
                    lat.append(dt)
                else:
                    bad.append((d, k, st, j))

    with concurrent.futures.ThreadPoolExecutor(8) as ex:
        list(ex.map(writer, range(8)))
    if bad:
        fail(f"{len(bad)} of {len(bad) + len(lat)} writes under load failed", bad[:5])
    lat.sort()
    q = lambda f: lat[min(len(lat) - 1, int(f * len(lat)))] * 1000
    ok(f"{secs:.0f} s of writes from 8 threads: {len(lat)} answered, none failed, {len(lat) / secs:.0f}/s; latency p50 {q(0.5):.0f} ms, p99 {q(0.99):.0f} ms, max {lat[-1] * 1000:.0f} ms")

    json.dump({"acked": acked, "owners": owners}, open(state, "w"))
    print(f"owner d0 {owners['d0']}", flush=True)
    ok("pass")


def failover(cl, kv):
    state = kv["state"]
    gone = kv["gone"]
    within = float(kv.get("within", 60))
    s = json.load(open(state))
    stopped = float(s.get("stopped", time.time()))
    left = [n for n in cl.nodes if n != gone]
    end = stopped + within + 30
    first = None
    n = 0
    while time.time() < end:
        try:
            st, j = cl.get("d0", "/put", k=f"after-{n}", v="after")
        except (OSError, http.client.HTTPException):
            st, j = 0, None
        if st == 200 and j and j.get("ok"):
            first = time.time()
            break
        n += 1
        time.sleep(0.25)
    if first is None:
        fail(f"no write to d0 answered within {within + 30:.0f} s of {gone} stopping")
    took = first - stopped
    if took > within:
        fail(f"d0 took {took:.1f} s to answer a write after {gone} stopped: over {within:.0f} s")
    ok(f"{gone} stopped; d0 answered a write {took:.1f} s later (within {within:.0f} s)")
    for d, keys in s["acked"].items():
        missing = []
        for k in keys:
            st, j = cl.call(d, "/get", tries_s=60, k=k)
            if not (st == 200 and j and j.get("row")):
                missing.append((k, st, j))
        if missing:
            fail(f"{d}: {len(missing)} of {len(keys)} acknowledged rows not read back after the failover", missing[:5])
        st, j = cl.call(d, "/count", tries_s=60)
        if not (st == 200 and j and j.get("n", 0) >= len(keys)):
            fail(f"{d}: {j and j.get('n')} rows, fewer than the {len(keys)} acknowledged", (st, j))
    total = sum(len(k) for k in s["acked"].values())
    ok(f"every row acknowledged before ({total} across {len(s['acked'])} databases) read back after the failover")
    for d in DBS:
        o = cl.owners(d, left)
        if len(o) != 1:
            fail(f"{d} held by {o} of the nodes left, not by exactly one")
    ok(f"every database held by exactly one of the nodes left ({', '.join(left)}), those {gone} held included")
    ok("pass")


def main():
    if len(sys.argv) < 3 or sys.argv[1] not in ("up", "failover"):
        sys.exit(__doc__)
    nodes, kv = args(sys.argv[3:])
    if len(nodes) < 2:
        sys.exit("dbcheck.py: two nodes at least (NODE=HOST:PORT)")
    cl = Cluster(sys.argv[2], nodes)
    (up if sys.argv[1] == "up" else failover)(cl, kv)


if __name__ == "__main__":
    main()
