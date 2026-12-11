#!/usr/bin/env python3
"""The durable mode (`durable archive=STORE`): a write is answered only once
the archive holds its commit. Three sqlrep nodes on this machine, the
archive a directory they share. Each check prints "ok ..." or stops with
"FAIL ...".

  python3 test/durable.py target/<host>/release/sqlrep [objstore [3]]

With the path of our object store's server (guest/linux/objstore) the
archive is a bucket on it, over S3, and the fence is the server's own; the
store "down" is then the server killed, and "back" the server started
again on the same disk file.

With "3" the store is three such servers (a put is acknowledged once 2 of
3 hold it) and each database node uses the store node beside it, as on
three machines. Then in 2 a write is still answered with one store node
down and not with two, and in 3 the primary's store node is killed with
the primary: the machine is gone, and nothing answered is.

1. Every answered write is already in the archive when its answer arrives;
   a read on a replica sees it; the write rate with one put per group.
2. The store stops taking objects: a write is not answered (503 after the
   wait), the archive's position does not move. The store comes back: the
   commit is stored after all and writes are answered again.
3. A replica is frozen while writes go on, then the primary is killed and
   the replica that is behind is promoted: it takes what it lacks from the
   archive first, and holds every answered write.
4. No replication link at all: a primary, and a second node that shares
   only the archive. The second is promoted, rebuilds the database from the
   archive, and the store then refuses the first, which steps down without
   answering its next write.
"""
import datetime, hashlib, hmac, http.client, json, os, shutil, signal, socket, subprocess, sys, tempfile, threading, time

BIN = os.path.abspath(sys.argv[1])
OBJSTORE = os.path.abspath(sys.argv[2]) if len(sys.argv) > 2 else None
NSTORE = int(sys.argv[3]) if len(sys.argv) > 3 else 1
STORE = "a shared directory" if not OBJSTORE else "our object store (S3, its own fence)" if NSTORE == 1 else f"our object store, {NSTORE} nodes (a put on 2 of 3)"
KEY, SECRET = "lab", "lab-secret"
ENV = dict(os.environ, AWS_ACCESS_KEY_ID=KEY, AWS_SECRET_ACCESS_KEY=SECRET)
TMP = tempfile.mkdtemp(prefix="sqlrep-durable-")
procs = {}


def s3_request(port, method, path):
    """One signed (SigV4) request with no body."""
    now = datetime.datetime.now(datetime.timezone.utc)
    date, day = now.strftime("%Y%m%dT%H%M%SZ"), now.strftime("%Y%m%d")
    ph = hashlib.sha256(b"").hexdigest()
    host = f"127.0.0.1:{port}"
    creq = f"{method}\n{path}\n\nhost:{host}\nx-amz-content-sha256:{ph}\nx-amz-date:{date}\n\nhost;x-amz-content-sha256;x-amz-date\n{ph}"
    scope = f"{day}/us-east-1/s3/aws4_request"
    sts = f"AWS4-HMAC-SHA256\n{date}\n{scope}\n{hashlib.sha256(creq.encode()).hexdigest()}"
    k = ("AWS4" + SECRET).encode()
    for part in (day, "us-east-1", "s3", "aws4_request"):
        k = hmac.new(k, part.encode(), hashlib.sha256).digest()
    sig = hmac.new(k, sts.encode(), hashlib.sha256).hexdigest()
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    c.request(method, path, headers={"x-amz-content-sha256": ph, "x-amz-date": date,
                                     "Authorization": f"AWS4-HMAC-SHA256 Credential={KEY}/{scope}, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature={sig}"})
    r = c.getresponse()
    body = r.read()
    c.close()
    return r.status, body


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


class Cluster:
    def __init__(self, name, n, linked=True):
        self.name, self.n = name, n
        self.rep = [free_port() for _ in range(n)]
        self.http = [free_port() for _ in range(n)]
        self.store = f"{TMP}/{name}-store"
        self.linked = linked
        if OBJSTORE:
            self.s3ports = [free_port() for _ in range(NSTORE)]
            self.cports = [free_port() for _ in range(NSTORE)]
            for j in range(NSTORE):
                self.store_up(j)
            st, body = s3_request(self.s3ports[0], "PUT", "/lab")
            if st != 200:
                fail(f"creating the bucket: {st} {body}")

    def archive(self, i):
        """Database node i's archive: with several store nodes, the one beside it."""
        if not OBJSTORE:
            return f"dir:{self.store}"
        return f"s3://lab/{self.name}?endpoint=127.0.0.1:{self.s3ports[i % NSTORE]}"

    def store_up(self, j=0):
        """Dir: the log directory back in place. S3: store node j started (again) on its disk file."""
        if not OBJSTORE:
            os.remove(f"{self.store}/log")
            os.rename(f"{self.store}/log.away", f"{self.store}/log")
            return
        args = [OBJSTORE, f"file={self.store}.region{j}", f"size={256 << 20}", "extent=8", f"port={self.s3ports[j]}", f"cport={self.cports[j]}", f"key={KEY}", f"secret={SECRET}"]
        if NSTORE > 1:
            args += [f"node={j}", "peers=" + ",".join(f"127.0.0.1:{self.cports[k]}" for k in range(NSTORE) if k != j)]
        log = open(f"{TMP}/{self.name}-store{j}.log", "ab")
        procs[(self.name, "store", j)] = subprocess.Popen(args, stdout=log, stderr=log)
        end = time.time() + 20
        while time.time() < end:
            try:
                socket.create_connection(("127.0.0.1", self.s3ports[j]), timeout=1).close()
                return
            except OSError:
                time.sleep(0.05)
        fail(f"store node {j} did not start")

    def store_down(self, j=0):
        """Dir: a file where the log directory was, so every put fails. S3: store node j killed."""
        if not OBJSTORE:
            os.rename(f"{self.store}/log", f"{self.store}/log.away")
            open(f"{self.store}/log", "w").close()
            return
        p = procs[(self.name, "store", j)]
        p.kill()
        p.wait()

    def log(self, i):
        return f"{TMP}/{self.name}-n{i}.log"

    def start(self, i, primary):
        # Without links, each node's peers are ports nobody listens on.
        peers = [f"peer={j}@127.0.0.1:{self.rep[j] if self.linked else free_port()}" for j in range(self.n) if j != i]
        args = [BIN, f"id={i}", f"primary={primary}", f"dir={TMP}/{self.name}-n{i}", f"rep={self.rep[i]}", f"http={self.http[i]}", "hb=50", "v",
                "durable", f"archive={self.archive(i)}", "snapevery=100000", *peers]
        log = open(self.log(i), "ab")
        procs[(self.name, i)] = subprocess.Popen(args, stdout=log, stderr=log, env=ENV)
        end = time.time() + 20
        while time.time() < end:
            try:
                self.status(i)
                return
            except OSError:
                time.sleep(0.05)
        fail(f"{self.name} node {i} did not start")

    def kill(self, i, sig=signal.SIGKILL):
        p = procs[(self.name, i)]
        p.send_signal(sig)
        if sig == signal.SIGKILL:
            p.wait()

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
            fail(f"PUT {k} on {self.name} node {i}: {s} {body}")
        return int(h["X-Lsn"])

    def settle(self, nodes, timeout=15):
        end = time.time() + timeout
        while time.time() < end:
            st = [self.status(i) for i in nodes]
            if len({(s["lsn"], s["chain"]) for s in st}) == 1:
                return st[0]
            time.sleep(0.05)
        fail(f"{self.name} nodes {nodes} did not reach the same position: {[(s['id'], s['lsn']) for s in st]}")

    def same_pages(self, nodes, what):
        st = self.settle(nodes)
        hs = {i: self.req(i, "GET", "/dbhash")[1].strip() for i in nodes}
        if len(set(hs.values())) != 1:
            fail(f"{what}: databases differ: {hs}")
        return st

    def writer(self, i, prefix, n, acked, stop=None):
        c = http.client.HTTPConnection("127.0.0.1", self.http[i], timeout=15)
        for k in range(n):
            if stop and stop.is_set():
                return
            try:
                c.request("PUT", f"/kv/{prefix}{k}", f"value {k} " + "x" * (k % 300))
                r = c.getresponse()
                r.read()
                if r.status == 200:
                    acked.append((f"{prefix}{k}", int(r.getheader("X-Lsn"))))
            except (OSError, http.client.HTTPException):
                return


def fail(m):
    print(f"FAIL  {m}")
    for f in sorted(os.listdir(TMP)):
        if f.endswith(".log"):
            print(f"--- {f} (tail)")
            print("".join(open(f"{TMP}/{f}", errors="replace").readlines()[-25:]))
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
    c = Cluster("a", 3)
    for i in range(3):
        c.start(i, 0)

    # ------------------------------------------------------------------ 1
    for k in range(200):
        lsn = c.put(0, f"a{k}", f"v{k}")
        d = c.status(0)["durable"]
        if d < lsn:
            fail(f"write {k} was answered at position {lsn} with the archive at {d}")
    s, v, h = c.req(1, "GET", f"/kv/a199?after={lsn}")
    if (s, v) != (200, "v199"):
        fail(f"a replica's read with bookmark {lsn}: {s} {v!r}")
    acked, stop = [], threading.Event()
    ws = [threading.Thread(target=c.writer, args=(0, f"b{w}-", 100000, acked, stop)) for w in range(4)]
    t0 = time.time()
    for w in ws:
        w.start()
    time.sleep(3)
    stop.set()
    for w in ws:
        w.join()
    dt = time.time() - t0
    st = c.status(0)
    objs = st["archive"]["uploads"]
    if st["durable"] < max(l for _, l in acked):
        fail(f"answered up to {max(l for _, l in acked)}, the archive holds {st['durable']}")
    c.same_pages([0, 1, 2], "after the writes")
    print(f"      the archive: {STORE}")
    print(f"ok    1. each of 200 writes was in the archive when its answer came; a replica's bookmark read saw the last. "
          f"Then {len(acked) / dt:.0f} writes/s from 4 clients, {st['lsn'] / max(objs, 1):.1f} commits to an object")

    # ------------------------------------------------------------------ 2
    still = ""
    if NSTORE == 3:
        # One store node down (not the primary's): 2 of 3 are left, enough.
        c.store_down(2)
        for k in range(20):
            c.put(0, f"one-down-{k}", "0")
        still = "with one of the three store nodes down 20 writes were answered as before; "
        c.store_down(1)
    else:
        c.store_down()
    before = c.status(0)["durable"]
    t0 = time.time()
    s, body, h = c.req(0, "PUT", "/kv/while-down", "1", timeout=20)
    if s != 503:
        fail(f"a write with the store down was answered {s} {body!r}")
    if c.status(0)["durable"] != before:
        fail("the archive's position moved with the store down")
    waited = time.time() - t0
    if NSTORE == 3:
        c.store_up(1)
        c.store_up(2)
    else:
        c.store_up()
    lsn = c.put(0, "after-down", "2")
    s, v, _ = c.req(0, "GET", "/kv/while-down")
    if (s, v) != (200, "1"):
        fail(f"the commit made with the store down: {s} {v!r}")
    down = "two of them down" if NSTORE == 3 else "the store down"
    print(f"ok    2. {still}with {down} a write was not answered (503 after {waited:.1f} s, the archive's position unmoved); "
          f"with the store back its commit was stored after all and writes are answered again (position {lsn})")

    # ------------------------------------------------------------------ 3
    c.settle([0, 1, 2])
    c.kill(2, signal.SIGSTOP)
    acked, stop = [], threading.Event()
    ws = [threading.Thread(target=c.writer, args=(0, f"c{w}-", 100000, acked, stop)) for w in range(4)]
    for w in ws:
        w.start()
    time.sleep(1.5)
    c.kill(0)
    if NSTORE == 3:
        c.store_down(0)  # the primary's machine is gone: its database and its store node
    stop.set()
    for w in ws:
        w.join()
    c.kill(2, signal.SIGCONT)
    behind = max(l for _, l in acked) - c.status(2)["lsn"]
    if behind <= 0:
        fail("the frozen replica was not behind: nothing to show")
    s, body, _ = c.req(2, "POST", "/promote", timeout=60)
    if s != 200:
        fail(f"promote: {s} {body}")
    said = open(c.log(2), errors="replace").read()
    if "commits from the archive" not in said:
        fail("the promoted replica did not take its missing commits from the archive")
    c.put(2, "after-failover", "yes")
    missing = [k for k, _ in acked if c.req(2, "GET", f"/kv/{k}")[0] != 200]
    if missing:
        fail(f"{len(missing)} of {len(acked)} answered writes are not on the new primary, such as {missing[:3]}")
    if NSTORE == 3:
        c.store_up(0)
    c.start(0, 2)
    st = c.same_pages([0, 1, 2], "after failover")
    gone = " and its store node" if NSTORE == 3 else ""
    print(f"ok    3. primary{gone} killed after {len(acked)} answered writes; the replica that was {behind} commits behind was promoted, "
          f"took them from the archive, and holds every answered write; all three identical at {st['lsn']}")

    # ------------------------------------------------------------------ 4
    d = Cluster("b", 2, linked=False)
    d.start(0, 0)
    keys = {f"x{k}": f"first {k}" for k in range(20)}
    for k, v in keys.items():
        d.put(0, k, v)
    d.start(1, 0)
    if d.status(1)["lsn"] != 0:
        fail("the second node should have nothing: it has no link to the first")
    s, body, _ = d.req(1, "POST", "/promote", timeout=60)
    if s != 200:
        fail(f"promote: {s} {body}")
    d.put(1, "second", "leads")
    for k, v in keys.items():
        s, got, _ = d.req(1, "GET", f"/kv/{k}")
        if (s, got) != (200, v):
            fail(f"the promoted node lacks {k}: {s} {got!r}")
    s, body, _ = d.req(0, "PUT", "/kv/too-late", "x", timeout=20)
    if s == 200:
        fail("the old primary answered a write after another node took over the archive")
    end = time.time() + 5
    while d.status(0)["role"] != "replica" and time.time() < end:
        time.sleep(0.05)
    if d.status(0)["role"] != "replica":
        fail("the old primary, refused by the store, did not step down")
    if d.req(1, "GET", "/kv/too-late")[0] != 404:
        fail("the old primary's refused write is on the new primary")
    t0, t1 = d.status(0)["term"], d.status(1)["term"]
    if t1 <= t0:
        fail(f"the new primary's term {t1} is not above the old one's {t0}")
    print(f"ok    4. with no link between them, a second node was promoted, rebuilt all 20 answered writes from the archive and took "
          f"writes (term {t1}); the store then refused the old primary (term {t0}), which answered {s} and stepped down")
    cleanup()
except SystemExit:
    raise
except Exception as e:
    import traceback
    traceback.print_exc()
    fail(repr(e))
