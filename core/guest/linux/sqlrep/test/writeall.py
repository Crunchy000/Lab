#!/usr/bin/env python3
"""Write-all, read-one (`writeall`): a write is answered only once every node
of the set holds it on disk, and any one node answers a read, while it holds
a lease. Three sqlrep nodes on this machine; the link from the primary to
node 2 goes through a proxy here, so it can be cut while node 2 stays up.
Each check prints "ok ..." or stops with "FAIL ...".

  python3 test/writeall.py target/<host>/release/sqlrep

1. Every answered write is on every node when its answer arrives, and a
   read on any replica right after it, with no bookmark, sees it.
2. A replica killed: writes are refused at once (503) and reads go on.
   Removed by hand: writes are answered again. Started again: it catches
   up, rejoins by itself, and writes wait for it again.
3. The link to a live replica cut: it stops answering reads once its lease
   is out (503, never the old value), writes stop until it is removed, and
   the newer value is never read there. The link back: it rejoins and
   reads the newer value.
4. The primary killed during writes from 4 clients, with node 2 frozen
   just before and killed with it, so node 1 holds commits node 2 lacks
   (none answered). Node 2
   is promoted and stops, naming node 1; node 1 is promoted, the dead
   primary removed: every answered write is on both nodes left. The old
   primary started again rejoins.
"""
import http.client, json, os, shutil, signal, socket, subprocess, sys, tempfile, threading, time

BIN = os.path.abspath(sys.argv[1])
TMP = tempfile.mkdtemp(prefix="sqlrep-writeall-")
LEASE_MS = 1000
procs = {}


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


class Proxy:
    """TCP from a local port to another; `cut` closes every connection and
    refuses new ones until `heal`."""

    def __init__(self, to):
        self.to = to
        self.l = socket.socket()
        self.l.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.l.bind(("127.0.0.1", 0))
        self.l.listen(16)
        self.port = self.l.getsockname()[1]
        self.open, self.cut_now, self.lock = [], False, threading.Lock()
        threading.Thread(target=self.accept, daemon=True).start()

    def accept(self):
        while True:
            a, _ = self.l.accept()
            if self.cut_now:
                a.close()
                continue
            try:
                b = socket.create_connection(("127.0.0.1", self.to), timeout=2)
            except OSError:
                a.close()
                continue
            with self.lock:
                self.open += [a, b]
            for x, y in ((a, b), (b, a)):
                threading.Thread(target=self.pipe, args=(x, y), daemon=True).start()

    def pipe(self, x, y):
        try:
            while True:
                d = x.recv(65536)
                if not d or self.cut_now:
                    break
                y.sendall(d)
        except OSError:
            pass
        for s in (x, y):
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

    def cut(self):
        self.cut_now = True
        with self.lock:
            for s in self.open:
                try:
                    s.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
            self.open = []

    def heal(self):
        self.cut_now = False


class Cluster:
    def __init__(self, n):
        self.n = n
        # Every link to node 2 goes through a proxy (its port taken first,
        # so that no other is given the same).
        self.proxy = Proxy(None)
        self.rep = [free_port() for _ in range(n)]
        self.http = [free_port() for _ in range(n)]
        self.proxy.to = self.rep[2]

    def log(self, i):
        return f"{TMP}/n{i}.log"

    def start(self, i, primary):
        peers = [f"peer={j}@127.0.0.1:{self.proxy.port if j == 2 else self.rep[j]}" for j in range(self.n) if j != i]
        args = [BIN, f"id={i}", f"primary={primary}", f"dir={TMP}/n{i}", f"rep={self.rep[i]}", f"http={self.http[i]}", "hb=50", "v",
                "writeall", f"lease={LEASE_MS}", *peers]
        log = open(self.log(i), "ab")
        procs[i] = subprocess.Popen(args, stdout=log, stderr=log)
        end = time.time() + 20
        while time.time() < end:
            try:
                self.status(i)
                return
            except OSError:
                time.sleep(0.05)
        fail(f"node {i} did not start")

    def kill(self, i, sig=signal.SIGKILL):
        procs[i].send_signal(sig)
        if sig == signal.SIGKILL:
            procs[i].wait()

    def req(self, i, method, path, body=None, timeout=15):
        c = http.client.HTTPConnection("127.0.0.1", self.http[i], timeout=timeout)
        c.request(method, path, body=body)
        r = c.getresponse()
        data = r.read().decode()
        c.close()
        return r.status, data, dict(r.getheaders())

    def status(self, i):
        return json.loads(self.req(i, "GET", "/status", timeout=2)[1])

    def put(self, i, k, v):
        s, body, h = self.req(i, "PUT", f"/kv/{k}", v)
        if s != 200:
            fail(f"PUT {k} on node {i}: {s} {body}")
        return int(h["X-Lsn"])

    def get(self, i, k, timeout=15):
        s, v, _ = self.req(i, "GET", f"/kv/{k}", timeout=timeout)
        return s, v

    def set_of(self, i):
        return {m["node"]: m["state"] for m in self.status(i)["writeall"]["set"]}

    def wait(self, what, cond, timeout=20):
        end = time.time() + timeout
        while time.time() < end:
            if cond():
                return
            time.sleep(0.05)
        fail(f"timed out waiting for {what}")

    def settle(self, nodes, timeout=20):
        end = time.time() + timeout
        while time.time() < end:
            st = [self.status(i) for i in nodes]
            if len({(s["lsn"], s["chain"]) for s in st}) == 1:
                return st[0]
            time.sleep(0.05)
        fail(f"nodes {nodes} did not reach the same position: {[(s['id'], s['lsn']) for s in st]}")

    def same_pages(self, nodes, what):
        st = self.settle(nodes)
        hs = {i: self.req(i, "GET", "/dbhash")[1].strip() for i in nodes}
        if len(set(hs.values())) != 1:
            fail(f"{what}: databases differ: {hs}")
        return st

    def writer(self, i, prefix, acked, stop):
        c = http.client.HTTPConnection("127.0.0.1", self.http[i], timeout=15)
        k = 0
        while not stop.is_set():
            try:
                c.request("PUT", f"/kv/{prefix}{k}", f"value {k} " + "x" * (k % 300))
                r = c.getresponse()
                r.read()
                if r.status == 200:
                    acked.append((f"{prefix}{k}", int(r.getheader("X-Lsn"))))
            except (OSError, http.client.HTTPException):
                return
            k += 1


def fail(m):
    print(f"FAIL  {m}")
    for f in sorted(os.listdir(TMP)):
        if f.endswith(".log"):
            print(f"--- {f} (tail)")
            print("".join(open(f"{TMP}/{f}", errors="replace").readlines()[-30:]))
    cleanup()
    sys.exit(1)


def cleanup():
    for p in procs.values():
        if p.poll() is None:
            p.send_signal(signal.SIGCONT)
            p.kill()
            p.wait()
    shutil.rmtree(TMP, ignore_errors=True)


try:
    c = Cluster(3)
    for i in range(3):
        c.start(i, 0)
    c.wait("the set to form", lambda: all(c.status(i)["writeall"]["lease"] for i in range(3)))

    # ------------------------------------------------------------------ 1
    for k in range(200):
        lsn = c.put(0, f"a{k}", f"v{k}")
        for i in (1, 2):
            if c.status(i)["lsn"] < lsn:
                fail(f"write {k} was answered at position {lsn} before node {i} held it")
        r = 1 + k % 2
        s, v = c.get(r, f"a{k}")
        if (s, v) != (200, f"v{k}"):
            fail(f"a read of a{k} on node {r} right after its write: {s} {v!r}")
    acked, stop = [], threading.Event()
    ws = [threading.Thread(target=c.writer, args=(0, f"b{w}-", acked, stop)) for w in range(4)]
    t0 = time.time()
    for w in ws:
        w.start()
    time.sleep(3)
    stop.set()
    for w in ws:
        w.join()
    rate = len(acked) / (time.time() - t0)
    top = max(l for _, l in acked)
    for i in (1, 2):
        if c.status(i)["lsn"] < top:
            fail(f"answered up to {top}, node {i} holds less")
    c.same_pages([0, 1, 2], "after the writes")
    print(f"ok    1. each of 200 writes was on all three nodes when its answer came, and read back at once on a replica "
          f"with no bookmark; then {rate:.0f} writes/s from 4 clients, all on every node")

    # ------------------------------------------------------------------ 2
    c.kill(1)
    c.wait("the primary to see node 1 gone", lambda: c.req(0, "PUT", "/kv/probe", "x")[0] == 503)
    t0 = time.time()
    s, body, _ = c.req(0, "PUT", "/kv/while-down", "1")
    if s != 503 or time.time() - t0 > 1:
        fail(f"a write with a replica down: {s} {body!r} after {time.time() - t0:.1f} s (want 503 at once)")
    if c.get(0, "a5") != (200, "v5") or c.get(2, "a6") != (200, "v6"):
        fail("reads stopped with a replica down")
    s, body, _ = c.req(0, "POST", "/remove?node=1")
    if s != 200:
        fail(f"remove: {s} {body}")
    t0 = time.time()
    lsn = c.put(0, "after-remove", "2")
    took = time.time() - t0
    if c.set_of(0)[1] != "out":
        fail(f"node 1 should be out: {c.set_of(0)}")
    for k in range(50):
        c.put(0, f"r{k}", "x")
    c.start(1, 0)
    c.wait("node 1 to rejoin", lambda: c.set_of(0)[1] == "in")
    if c.get(1, "after-remove") != (200, "2"):
        fail("the rejoined node lacks a write made while it was out")
    c.kill(1)
    c.wait("writes to stop again", lambda: c.req(0, "PUT", "/kv/probe2", "x")[0] == 503)
    c.start(1, 0)
    c.wait("node 1 back", lambda: c.req(0, "PUT", "/kv/back", "x")[0] == 200)
    print(f"ok    2. a replica killed: writes refused at once (503), reads went on; removed by hand, writes answered again "
          f"(the first in {took:.2f} s); started again it caught up, rejoined by itself, and writes waited for it again")

    # ------------------------------------------------------------------ 3
    c.put(0, "k", "old")
    if c.get(2, "k") != (200, "old"):
        fail("node 2 did not read the old value")
    c.proxy.cut()
    t0 = time.time()
    s, _, _ = c.req(0, "PUT", "/kv/k", "lost?")
    if s == 200:
        fail("a write was answered with the link to node 2 cut")
    s, body, _ = c.req(0, "POST", "/remove?node=2")
    if s != 200:
        fail(f"remove: {s} {body}")
    lsn = c.put(0, "k", "new")
    stale = []
    end = time.time() + 2
    while time.time() < end:
        s, v = c.get(2, "k", timeout=10)
        if s == 200 and v != "new":
            stale.append(v)
        if s == 503:
            break
    if stale:
        fail(f"node 2, cut off and removed, answered the old value {stale[0]!r} after the new one was written")
    if s != 503:
        fail(f"node 2, cut off, answered {s} {v!r} (want 503: no lease)")
    c.proxy.heal()
    c.wait("node 2 to rejoin", lambda: c.set_of(0)[2] == "in")
    if c.get(2, "k") != (200, "new"):
        fail("node 2 back does not read the new value")
    print(f"ok    3. the link to a live replica cut: writes stopped until it was removed, then it answered reads only 503 "
          f"(never the old value) once its lease was out; with the link back it rejoined and read the new value")

    # ------------------------------------------------------------------ 4
    c.same_pages([0, 1, 2], "before failover")
    acked, stop = [], threading.Event()
    ws = [threading.Thread(target=c.writer, args=(0, f"c{w}-", acked, stop)) for w in range(4)]
    for w in ws:
        w.start()
    time.sleep(1.5)
    # Node 2 frozen first, then killed with the primary and started again:
    # the commits in flight reached node 1 and not node 2's disk, so node 1
    # holds more of the old log than node 2 (none of it answered).
    c.kill(2, signal.SIGSTOP)
    time.sleep(0.3)
    c.kill(0)
    c.kill(2)
    c.start(2, 0)
    stop.set()
    for w in ws:
        w.join()
    l1, l2 = c.status(1)["lsn"], c.status(2)["lsn"]
    if l1 <= l2:
        fail(f"node 1 ({l1}) should be ahead of node 2 ({l2}) by the commits in flight")
    first, other = (1, 2) if l1 <= l2 else (2, 1)
    s, body, _ = c.req(first, "POST", "/promote", timeout=60)
    if s != 200:
        fail(f"promote: {s} {body}")
    stepped = ""
    if l1 != l2:
        c.wait(f"node {first} to step down", lambda: c.status(first)["role"] == "replica")
        if f"promote node {other} instead" not in open(c.log(first), errors="replace").read():
            fail(f"node {first} stepped down without naming node {other}")
        stepped = f"node {first} ({min(l1, l2)}) was promoted first and stepped down naming node {other} ({max(l1, l2)}); "
        first, other = other, first
        s, body, _ = c.req(first, "POST", "/promote", timeout=60)
        if s != 200:
            fail(f"promote: {s} {body}")
    s, body, _ = c.req(first, "POST", "/remove?node=0")
    if s != 200:
        fail(f"remove the old primary: {s} {body}")
    # Refused (503) until every node of its set has answered it; then each
    # write waits out the old primary's leases once (2.25 s).
    t0 = time.time()
    c.wait("the new primary to take writes", lambda: c.req(first, "PUT", "/kv/after-failover", "yes")[0] == 200)
    took = time.time() - t0
    for i in (first, other):
        missing = [k for k, _ in acked if c.get(i, k)[0] != 200]
        if missing:
            fail(f"{len(missing)} of {len(acked)} answered writes are not on node {i}, such as {missing[:3]}")
    c.start(0, first)
    c.wait("the old primary to rejoin", lambda: c.set_of(first)[0] == "in")
    st = c.same_pages([0, 1, 2], "after failover")
    print(f"ok    4. the primary killed after {len(acked)} answered writes; {stepped}node {first} promoted, the dead primary removed: "
          f"its first write answered after {took:.1f} s; every answered write is on both nodes left; the old primary started again rejoined, all three identical at {st['lsn']}")
    cleanup()
except SystemExit:
    raise
except Exception as e:
    import traceback
    traceback.print_exc()
    fail(repr(e))
