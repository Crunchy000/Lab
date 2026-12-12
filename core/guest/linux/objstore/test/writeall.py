#!/usr/bin/env python3
"""Three objstore nodes in write-all, read-one (`writeall`): a change is
acknowledged only once every node of the set has synced it, and each node
answers reads from its own disk alone, while it holds a lease. Every link
between two nodes goes through a proxy here, so a node can be cut off while
it stays up. Through boto3; each check prints "ok ..." or stops with
"FAIL ...".

  1. Puts through each node read back at once from the other two (no peer
     asked); then writers on all three nodes at once, and every
     acknowledged put reads back from every node.
  2. A node killed: puts refused at once (503), reads go on on the other
     two. Removed by hand through one node (the other is told): puts are
     acknowledged again. Started again: it catches up from both, rejoins,
     and puts wait for it again.
  3. A live node cut off from the other two: once removed, its reads are
     refused (503), never the old object, while the others take a new one.
     Its links back: it rejoins and reads the new object.
  4. A removal survives a restart: a node killed and removed, then both
     other nodes restarted, together: it is still out on both (kept in
     their superblocks), and puts are acknowledged without it. Started
     again, it rejoins both.
  5. A quick rejoin: a node killed, removed and started again at once,
     so one node takes it back while the other has not yet let it go: it
     rejoins both, gets its lease and reads (repeated 3 times).

usage: test/writeall.py BINARY
"""
import json, os, signal, socket, subprocess, sys, tempfile, threading, time, urllib.request
from botocore.exceptions import ClientError

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from s3test import KEY, SECRET, client, code  # noqa: E402

BIN = sys.argv[1]
TMP = tempfile.mkdtemp()
LEASE_MS = 1000
procs = [None, None, None]


class Proxy:
    """TCP from a local port to another; `cut` closes every connection and
    refuses new ones until `heal`."""

    def __init__(self):
        self.to = None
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


# One proxy per link (i -> j), taken before the nodes' ports.
LINK = {(i, j): Proxy() for i in range(3) for j in range(3) if i != j}


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


PORTS = [free_port() for _ in range(3)]
CPORTS = [free_port() for _ in range(3)]
for (i, j), p in LINK.items():
    p.to = CPORTS[j]


def ok(msg):
    print(f"ok    {msg}", flush=True)


def fail(msg):
    print(f"FAIL  {msg}", flush=True)
    for i in range(3):
        f = os.path.join(TMP, f"node{i}.log")
        if os.path.exists(f):
            print(f"--- node {i} (tail)")
            print("".join(open(f, errors="replace").readlines()[-25:]))
    for p in procs:
        if p:
            p.send_signal(signal.SIGCONT)
            p.kill()
    sys.exit(1)


def check(cond, msg):
    if not cond:
        fail(msg)


def start(i):
    peers = ",".join(f"127.0.0.1:{LINK[(i, j)].port}" for j in range(3) if j != i)
    log = open(os.path.join(TMP, f"node{i}.log"), "a")
    p = subprocess.Popen([BIN, f"file={TMP}/region{i}", f"size={512 << 20}", "extent=8", f"port={PORTS[i]}", f"cport={CPORTS[i]}", f"key={KEY}",
                          f"secret={SECRET}", f"node={i}", f"peers={peers}", "writeall", f"lease={LEASE_MS}"], stdout=log, stderr=subprocess.STDOUT)
    procs[i] = p
    wait(f"node {i} to listen", lambda: stats(i) is not None)


def stop(i):
    procs[i].kill()
    procs[i].wait()
    procs[i] = None


def stats(i):
    try:
        r = urllib.request.Request(f"http://127.0.0.1:{PORTS[i]}/_objstore/stats", headers={"x-objstore-secret": SECRET})
        return json.loads(urllib.request.urlopen(r, timeout=5).read())
    except OSError:
        return None


def admin(i, what):
    r = urllib.request.Request(f"http://127.0.0.1:{PORTS[i]}/_objstore/{what}", method="POST", headers={"x-objstore-secret": SECRET})
    return urllib.request.urlopen(r, timeout=30).read().decode()


def set_of(i):
    return {str(m["node"]): m["state"] for m in stats(i)["writeall"]["set"]}


def lease(i):
    s = stats(i)
    return s is not None and s["writeall"]["lease"]


def wait(what, cond, timeout=30):
    end = time.time() + timeout
    while time.time() < end:
        if cond():
            return
        time.sleep(0.05)
    fail(f"timed out waiting for {what}")


def get(c, b, k):
    return c.get_object(Bucket=b, Key=k)["Body"].read()


def err_of(f):
    try:
        f()
        return None
    except ClientError as e:
        return code(e)


try:
    for i in range(3):
        start(i)
    wait("every node's lease", lambda: all(lease(i) for i in range(3)))
    cs = [client(f"http://127.0.0.1:{p}") for p in PORTS]
    cs[0].create_bucket(Bucket="wall")
    for c in cs[1:]:
        check(c.head_bucket(Bucket="wall")["ResponseMetadata"]["HTTPStatusCode"] == 200, "the bucket is not on every node at once")

    # ------------------------------------------------------------------ 1
    big = os.urandom(3 << 20)
    for k in range(60):
        w = k % 3
        body = big if k == 30 else f"value {k}".encode()
        cs[w].put_object(Bucket="wall", Key=f"a{k}", Body=body)
        for r in range(3):
            if r != w:
                got = get(cs[r], "wall", f"a{k}")
                check(got == body, f"a{k}, put through node {w}, read through node {r} at once: {len(got)} bytes")
    acked, lock, stop_now = [], threading.Lock(), threading.Event()

    def writer(w, n):
        c = client(f"http://127.0.0.1:{PORTS[w % 3]}")
        k = 0
        while not stop_now.is_set():
            key = f"w{n}-{k}"
            try:
                c.put_object(Bucket="wall", Key=key, Body=key.encode())
                with lock:
                    acked.append(key)
            except Exception:
                pass
            k += 1

    ws = [threading.Thread(target=writer, args=(n, n)) for n in range(6)]
    t0 = time.time()
    for t in ws:
        t.start()
    time.sleep(3)
    stop_now.set()
    for t in ws:
        t.join()
    rate = len(acked) / (time.time() - t0)
    for r in range(3):
        bad = [k for k in acked if get(cs[r], "wall", k) != k.encode()]
        check(not bad, f"{len(bad)} acknowledged puts do not read back at once from node {r}, such as {bad[:3]}")
    ok(f"60 puts through each node in turn (one of 3 MiB) read back at once from the other two; then {rate:.0f} puts/s from 6 "
       f"writers on all three nodes, every one of {len(acked)} on every node")

    # ------------------------------------------------------------------ 2
    stop(2)
    wait("node 2 seen down", lambda: err_of(lambda: cs[0].put_object(Bucket="wall", Key="probe", Body=b"x")) == "ServiceUnavailable")
    t0 = time.time()
    e = err_of(lambda: cs[1].put_object(Bucket="wall", Key="while-down", Body=b"x"))
    check(e == "ServiceUnavailable" and time.time() - t0 < 2, f"a put with node 2 down: {e} after {time.time() - t0:.1f} s")
    check(get(cs[0], "wall", "a1") == b"value 1" and get(cs[1], "wall", "a2") == b"value 2", "reads stopped with a node down")
    said = admin(0, "remove?node=2")
    check(f"127.0.0.1:{LINK[(0, 1)].port}: node 2 removed" in said, f"node 1 was not told: {said!r}")
    wait("node 2 out on both", lambda: set_of(0).get("2") == "out" and set_of(1).get("2") == "out")
    cs[1].put_object(Bucket="wall", Key="after-remove", Body=b"yes")
    cs[0].put_object(Bucket="wall", Key="after-remove-0", Body=b"yes")
    start(2)
    wait("node 2 to rejoin both", lambda: set_of(0).get("2") == "in" and set_of(1).get("2") == "in" and lease(2))
    check(get(cs[2], "wall", "after-remove") == b"yes" and get(cs[2], "wall", "after-remove-0") == b"yes", "the rejoined node lacks a put made while it was out")
    stop(2)
    wait("puts to stop again", lambda: err_of(lambda: cs[0].put_object(Bucket="wall", Key="probe2", Body=b"x")) == "ServiceUnavailable")
    start(2)
    wait("node 2 back", lambda: err_of(lambda: cs[0].put_object(Bucket="wall", Key="back", Body=b"x")) is None)
    ok("a node killed: puts refused at once (503), reads went on; removed by hand through one node (the other told), puts acknowledged "
       "again; started again it caught up, rejoined both, and puts waited for it again")

    # ------------------------------------------------------------------ 3
    cs[0].put_object(Bucket="wall", Key="k", Body=b"old")
    check(get(cs[2], "wall", "k") == b"old", "node 2 did not read the old object")
    for l in [(0, 2), (1, 2), (2, 0), (2, 1)]:
        LINK[l].cut()
    admin(0, "remove?node=2")
    # Node 2 may have been cut off before it told the others how it sees
    # them (just restarted, above): they then grant no lease until it is
    # out, and node 0 holds one again at its next lease request.
    wait("node 2 out, node 0 with a lease", lambda: set_of(0).get("2") == "out" and set_of(1).get("2") == "out" and lease(0))
    cs[0].put_object(Bucket="wall", Key="k", Body=b"new")
    e = None
    end = time.time() + 5
    while time.time() < end:
        try:
            got = get(cs[2], "wall", "k")
            check(got == b"new", f"node 2, cut off and removed, answered {got!r} after the new object was written")
        except ClientError as x:
            e = code(x)
            break
    check(e == "ServiceUnavailable", f"node 2, cut off, answered {e} (want 503: no lease)")
    for l in [(0, 2), (1, 2), (2, 0), (2, 1)]:
        LINK[l].heal()
    wait("node 2 to rejoin", lambda: set_of(0).get("2") == "in" and set_of(1).get("2") == "in" and lease(2))
    check(get(cs[2], "wall", "k") == b"new", "node 2 back does not read the new object")
    ok("a live node cut off and removed answered reads only 503 (never the old object) while the others took a new one; "
       "with its links back it rejoined and read the new one")

    # ------------------------------------------------------------------ 4
    stop(2)
    admin(0, "remove?node=2")
    wait("node 2 out on both", lambda: set_of(0).get("2") == "out" and set_of(1).get("2") == "out")
    cs[0].put_object(Bucket="wall", Key="before-restart", Body=b"1")
    stop(0)
    stop(1)
    start(0)
    start(1)
    check(set_of(0).get("2") == "out" and set_of(1).get("2") == "out", f"node 2 is back in after a restart: {set_of(0)} {set_of(1)}")
    t0 = time.time()
    wait("puts on the restarted nodes", lambda: err_of(lambda: cs[1].put_object(Bucket="wall", Key="after-restart", Body=b"2")) is None)
    took = time.time() - t0
    cs[0].put_object(Bucket="wall", Key="after-restart-0", Body=b"3")
    check(get(cs[0], "wall", "after-restart") == b"2" and get(cs[1], "wall", "before-restart") == b"1", "a put lost across the restart")
    start(2)
    wait("node 2 to rejoin both", lambda: set_of(0).get("2") == "in" and set_of(1).get("2") == "in" and lease(2))
    check(get(cs[2], "wall", "after-restart-0") == b"3", "node 2 back lacks a put made while it was out")
    ok(f"a node killed and removed stayed out when the other two restarted (their puts acknowledged {took:.1f} s after "
       "they were up, without it); started again it rejoined both")

    # ------------------------------------------------------------------ 5
    for n in range(3):
        stop(2)
        admin(0, "remove?node=2")
        start(2)
        wait(f"node 2 to rejoin both at once (round {n + 1})", lambda: set_of(0).get("2") == "in" and set_of(1).get("2") == "in" and lease(2))
        cs[0].put_object(Bucket="wall", Key=f"quick{n}", Body=b"q")
        check(get(cs[2], "wall", f"quick{n}") == b"q", "node 2 back does not read a new put")
    ok("a node killed, removed and started again at once (3 times) rejoined both nodes, got its lease and read the next put")
    for p in procs:
        if p:
            p.kill()
except SystemExit:
    raise
except Exception as e:
    import traceback
    traceback.print_exc()
    fail(repr(e))
