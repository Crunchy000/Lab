#!/usr/bin/env python3
"""Write-all, read-one (`writeall`): a write is answered only once every node
of the set holds it on disk, and any one node answers a read, while it holds
a lease. Three sqlrep nodes on this machine; the link from the primary to
node 2 goes through a proxy here, so it can be cut while node 2 stays up.
Each check prints "ok ..." or stops with "FAIL ...".

  python3 test/writeall.py target/<host>/release/sqlrep [grpc]

grpc: the nodes talk gRPC over UDP (transport=grpc, each with a pinned
certificate), and the proxy to node 2 relays datagrams.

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
5. Writes sent to every node, the replicas included, from 4 clients each:
   a replica passes each on to the (new) primary and passes its answer
   back, so every answered write is on all three nodes; with the primary
   down a write sent to a replica is refused (503 or 421), never lost
   silently.
6. A removal survives a restart and a failover: a replica killed and
   removed, then the primary restarted: the replica is still out and
   writes go on without removing it again. Then the primary killed and
   the other replica promoted: the removed node is out there too (each
   replica keeps who is out from the primary's appends), so only the dead
   primary is removed by hand. Both started again: they rejoin.
"""
import http.client, json, os, shutil, signal, socket, subprocess, sys, tempfile, threading, time

BIN = os.path.abspath(sys.argv[1])
GRPC = sys.argv[2:] == ["grpc"]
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


class UdpProxy:
    """UDP from a local port to another, one socket out per sender;
    `cut` drops every datagram both ways until `heal`."""

    def __init__(self, to):
        self.to = to
        self.l = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.l.bind(("127.0.0.1", 0))
        self.port = self.l.getsockname()[1]
        self.out, self.cut_now = {}, False
        threading.Thread(target=self.front, daemon=True).start()

    def front(self):
        while True:
            d, a = self.l.recvfrom(65536)
            if a not in self.out:
                o = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                o.bind(("127.0.0.1", 0))
                self.out[a] = o
                threading.Thread(target=self.back, args=(o, a), daemon=True).start()
            if not self.cut_now:
                self.out[a].sendto(d, ("127.0.0.1", self.to))

    def back(self, o, a):
        while True:
            d, _ = o.recvfrom(65536)
            if not self.cut_now:
                self.l.sendto(d, a)

    def cut(self):
        self.cut_now = True

    def heal(self):
        self.cut_now = False


class Cluster:
    def __init__(self, n):
        self.n = n
        # Every link to node 2 goes through a proxy (its port taken first,
        # so that no other is given the same).
        self.proxy = UdpProxy(None) if GRPC else Proxy(None)
        self.rep = [free_port() for _ in range(n)]
        self.http = [free_port() for _ in range(n)]
        self.proxy.to = self.rep[2]

    def log(self, i):
        return f"{TMP}/n{i}.log"

    def start(self, i, primary):
        peers = [f"peer={j}@127.0.0.1:{self.proxy.port if j == 2 else self.rep[j]}/{self.http[j]}" for j in range(self.n) if j != i]
        args = [BIN, f"id={i}", f"primary={primary}", f"dir={TMP}/n{i}", f"rep={self.rep[i]}", f"http={self.http[i]}", "hb=50", "v",
                "writeall", f"lease={LEASE_MS}", *peers]
        if GRPC:
            args += ["transport=grpc", f"tls={TMP}/tls"]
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
    if GRPC:
        subprocess.run([BIN, "certs", f"dir={TMP}/tls", "ids=0,1,2"], check=True, stdout=subprocess.DEVNULL)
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
    # Seen gone with no write sent meanwhile: a write sent before the link's
    # loss shows (over gRPC, its timeout) commits on the primary and node 2
    # and leaves them unable to show anything (503, the outcome not known)
    # until node 1 is back or removed.
    c.wait("the primary to see node 1 gone", lambda: not [p for p in c.status(0)["peers"] if p["id"] == 1][0]["connected"])
    t0 = time.time()
    s, body, _ = c.req(0, "PUT", "/kv/while-down", "1")
    if s != 503 or time.time() - t0 > 1:
        fail(f"a write with a replica down: {s} {body!r} after {time.time() - t0:.1f} s (want 503 at once)")
    for i, k in ((0, 5), (2, 6)):
        if c.get(i, f"a{k}") != (200, f"v{k}"):
            fail(f"reads stopped on node {i} with a replica down: {c.get(i, f'a{k}')}")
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

    # ------------------------------------------------------------------ 5
    reps = [i for i in range(3) if i != first]
    for i in reps:
        s, body, h = c.req(i, "PUT", "/kv/via", f"node {i}")
        if s != 200 or h.get("X-Role") != "replica" or "X-Lsn" not in h:
            fail(f"a write sent to replica {i}: {s} {body!r} {h}")
        lsn = int(h["X-Lsn"])
        for j in range(3):
            if c.status(j)["lsn"] < lsn or c.get(j, "via") != (200, f"node {i}"):
                fail(f"a write passed on by node {i} was answered before node {j} held it")
    acked, stop = [], threading.Event()
    ws = [threading.Thread(target=c.writer, args=(i, f"d{i}{w}-", acked, stop)) for i in range(3) for w in range(4)]
    t0 = time.time()
    for w in ws:
        w.start()
    time.sleep(3)
    stop.set()
    for w in ws:
        w.join()
    by = {i: sum(1 for k, _ in acked if k.startswith(f"d{i}")) for i in range(3)}
    if min(by.values()) == 0:
        fail(f"some node answered no writes: {by}")
    rate = len(acked) / (time.time() - t0)
    st = c.same_pages([0, 1, 2], "after writes through every node")
    for i in range(3):
        missing = [k for k, _ in acked if c.get(i, k)[0] != 200]
        if missing:
            fail(f"{len(missing)} answered writes are not on node {i}, such as {missing[:3]}")
    c.kill(first)
    t0 = time.time()
    s, body, _ = c.req(reps[0], "PUT", "/kv/nobody", "x", timeout=30)
    if s not in (421, 503):
        fail(f"a write sent to a replica with the primary dead: {s} {body!r}")
    print(f"ok    5. writes sent to all three nodes ({by[first]} answered on the primary, {by[reps[0]]} and {by[reps[1]]} passed on "
          f"by the replicas, {rate:.0f}/s in all): every one on all three nodes; with the primary dead a write sent to a "
          f"replica got {s} after {time.time() - t0:.1f} s")

    # ------------------------------------------------------------------ 6
    a, (b, x) = first, reps
    c.start(a, a)
    c.kill(x)
    c.wait("the restarted primary to see the replica gone", lambda: c.req(a, "PUT", "/kv/probe6", "x")[0] == 503)
    s, body, _ = c.req(a, "POST", f"/remove?node={x}")
    if s != 200:
        fail(f"remove: {s} {body}")
    c.wait("writes without the removed node", lambda: c.req(a, "PUT", "/kv/e0", "1")[0] == 200)
    c.kill(a)
    c.start(a, a)
    if c.set_of(a)[x] != "out":
        fail(f"node {x}, removed, is back in after the primary restarted: {c.set_of(a)}")
    t0 = time.time()
    c.wait("writes after the restart, with nothing removed again", lambda: c.req(a, "PUT", "/kv/e1", "2")[0] == 200)
    took = time.time() - t0
    c.kill(a)
    s, body, _ = c.req(b, "POST", "/promote", timeout=60)
    if s != 200:
        fail(f"promote node {b}: {s} {body}")
    if c.set_of(b)[x] != "out":
        fail(f"node {x}, removed by the old primary, is in on the new one: {c.set_of(b)}")
    s, body, _ = c.req(b, "POST", f"/remove?node={a}")
    if s != 200:
        fail(f"remove the old primary: {s} {body}")
    c.wait("writes on the new primary", lambda: c.req(b, "PUT", "/kv/e2", "3")[0] == 200)
    if c.get(b, "e1") != (200, "2"):
        fail("a write answered by the restarted primary is not on the new one")
    c.start(a, b)
    c.start(x, b)
    c.wait("both to rejoin", lambda: c.set_of(b)[a] == "in" and c.set_of(b)[x] == "in")
    st = c.same_pages([0, 1, 2], "after the rejoins")
    print(f"ok    6. a replica removed stayed out when the primary restarted (writes answered {took:.1f} s after it was up, "
          f"nothing removed again) and when the other replica was promoted (only the dead primary removed by hand); "
          f"both started again rejoined, all three identical at {st['lsn']}")
    cleanup()
except SystemExit:
    raise
except Exception as e:
    import traceback
    traceback.print_exc()
    fail(repr(e))
