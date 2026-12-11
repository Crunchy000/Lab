#!/usr/bin/env python3
"""Three sqlrep nodes on this machine (a primary and two replicas), driven
over HTTP. Each check prints "ok ..." or stops with "FAIL ...".

  python3 test/linux.py target/<host>/release/sqlrep [grpc] [region]

With "grpc" the nodes talk gRPC over UDP (transport=grpc, each with a
certificate the others pin) instead of framed TCP; the checks are the same.
With "region" each node keeps its database, WAL and side files on a raw
region (region.rs; here a 64 MiB file) instead of in its directory.

1. Writes on the primary reach both replicas; a read with a bookmark
   (?after=) on a replica sees the write; every page of all three databases
   is identical (/dbhash), and so is the chain hash.
2. A replica killed (SIGKILL) and restarted while writes go on catches up
   from the primary's recent batches (no snapshot).
3. A replica down for longer than the primary keeps batches for is rebuilt
   from a snapshot.
4. A replica whose chain hash is wrong (its file edited) is caught at
   once and rebuilt from a snapshot.
5. The primary is killed (SIGKILL) during a burst of writes: a replica is
   promoted, takes writes, and the old primary comes back as a replica,
   its commits that never left it dropped (snapshot); the writes it had
   acknowledged that the new primary lacks are counted (the loss window).
6. The primary is frozen (SIGSTOP), a replica promoted; thawed, the old
   primary hears the newer term and steps down.
7. Async cost: write rate on the primary, and how far behind a replica
   runs under it.
"""
import http.client, json, os, shutil, signal, socket, subprocess, sys, tempfile, threading, time

BIN = os.path.abspath(sys.argv[1])
TMP = tempfile.mkdtemp(prefix="sqlrep-")
N = 3


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


REP = [free_port() for _ in range(N)]
GRPC = "grpc" in sys.argv[2:]
REGION = "region" in sys.argv[2:]
VIA = "gRPC over UDP" if GRPC else "TCP"
LINK = []
if GRPC:
    subprocess.run([BIN, "certs", f"dir={TMP}/tls", "ids=" + ",".join(str(i) for i in range(N))], check=True, stdout=subprocess.DEVNULL)
    LINK = ["transport=grpc", f"tls={TMP}/tls"]
HTTP = [free_port() for _ in range(N)]
procs = [None] * N
if REGION:
    for i in range(N):
        with open(f"{TMP}/n{i}.region", "wb") as f:
            f.truncate(64 << 20)


def start(i, primary, extra=()):
    peers = [f"peer={j}@127.0.0.1:{REP[j]}" for j in range(N) if j != i]
    store = [f"region={TMP}/n{i}.region"] if REGION else []
    args = [BIN, f"id={i}", f"primary={primary}", f"dir={TMP}/n{i}", f"rep={REP[i]}", f"http={HTTP[i]}", "hb=50", "v", *LINK, *store, *peers, *extra]
    log = open(f"{TMP}/n{i}.log", "ab")
    procs[i] = subprocess.Popen(args, stdout=log, stderr=log)
    wait_up(i)


def wait_up(i):
    end = time.time() + 20
    while time.time() < end:
        try:
            status(i)
            return
        except OSError:
            time.sleep(0.05)
    fail(f"node {i} did not start")


def kill(i, sig=signal.SIGKILL):
    procs[i].send_signal(sig)
    if sig == signal.SIGKILL:
        procs[i].wait()


def req(i, method, path, body=None, timeout=10):
    c = http.client.HTTPConnection("127.0.0.1", HTTP[i], timeout=timeout)
    c.request(method, path, body=body)
    r = c.getresponse()
    data = r.read().decode()
    c.close()
    return r.status, data, dict(r.getheaders())


def status(i):
    return json.loads(req(i, "GET", "/status", timeout=2)[1])


def put(i, k, v):
    s, body, h = req(i, "PUT", f"/kv/{k}", v)
    if s != 200:
        fail(f"PUT {k} on {i}: {s} {body}")
    return int(h["X-Lsn"])


def get(i, k, after=0):
    s, body, h = req(i, "GET", f"/kv/{k}?after={after}")
    return s, body, int(h.get("X-Lsn", 0))


def query(i, sql, after=0):
    s, body, _ = req(i, "POST", f"/query?after={after}", sql)
    if s != 200:
        fail(f"query on {i}: {s} {body}")
    return body


def dbhash(i):
    return req(i, "GET", "/dbhash")[1].strip()


def fail(m):
    print(f"FAIL  {m}")
    for i in range(N):
        p = f"{TMP}/n{i}.log"
        if os.path.exists(p):
            print(f"--- node {i} log (tail)")
            print("".join(open(p, errors="replace").readlines()[-30:]))
    cleanup()
    sys.exit(1)


def cleanup():
    for p in procs:
        if p and p.poll() is None:
            p.kill()
            p.wait()
    shutil.rmtree(TMP, ignore_errors=True)


def settle(nodes, timeout=10):
    """Wait until every node in `nodes` is at the same position."""
    end = time.time() + timeout
    while time.time() < end:
        st = [status(i) for i in nodes]
        if len({s["lsn"] for s in st}) == 1 and len({s["chain"] for s in st}) == 1:
            return st[0]
        time.sleep(0.05)
    fail(f"nodes {nodes} did not reach the same position: {[ (s['id'], s['lsn'], s['chain'][:12]) for s in st]}")


def same_pages(nodes, what):
    st = settle(nodes)
    hs = {i: dbhash(i) for i in nodes}
    if len(set(hs.values())) != 1:
        fail(f"{what}: databases differ: {hs}")
    return st


def writer(i, prefix, n, acked, stop=None):
    """Write keys prefix0..; record each acknowledged (key, lsn)."""
    c = http.client.HTTPConnection("127.0.0.1", HTTP[i], timeout=5)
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


try:
    # ------------------------------------------------------------------ 1
    for i in range(N):
        start(i, 0)
    lsn = put(0, "hello", "world")
    for i in (1, 2):
        s, v, at = get(i, "hello", after=lsn)
        if s != 200 or v != "world" or at < lsn:
            fail(f"replica {i} read with bookmark {lsn}: {s} {v!r} at {at}")
    acked = []
    writer(0, "a", 500, acked)
    st = same_pages([0, 1, 2], "after 500 writes")
    print(f"ok    1. 501 writes on the primary reached both replicas; bookmark reads see them; "
          f"all three databases identical page for page at position {st['lsn']}")

    # ------------------------------------------------------------------ 2
    kill(2)
    acked = []
    t = threading.Thread(target=writer, args=(0, "b", 400, acked))
    t.start()
    time.sleep(0.2)
    start(2, 0)
    t.join()
    st = same_pages([0, 1, 2], "after a replica restart")
    if status(2)["snapshots_installed"] != 0:
        fail("the restarted replica was sent a snapshot; it should have been replayed")
    print(f"ok    2. a replica killed and restarted during writes caught up from the primary's recent batches (no snapshot), identical at {st['lsn']}")

    # ------------------------------------------------------------------ 3
    # Restart the primary with a small ring (1 MiB), then keep a replica
    # down for more than that.
    kill(0)
    start(0, 0, ["ring=1"])
    settle([0, 1, 2])
    kill(2)
    acked = []
    writer(0, "c", 800, acked)  # ~ 800 commits of 1-2 pages: past 1 MiB
    start(2, 0)
    st = same_pages([0, 1, 2], "after a long outage")
    if status(2)["snapshots_installed"] != 1:
        fail(f"the replica should have been rebuilt from one snapshot: {status(2)}")
    print(f"ok    3. a replica down past the primary's kept batches was rebuilt from a snapshot, identical at {st['lsn']}")

    # ------------------------------------------------------------------ 4
    kill(1)
    if REGION:
        side = subprocess.run([BIN, "side", f"region={TMP}/n1.region", "chain"], check=True, capture_output=True, text=True).stdout
        pos, h = side.splitlines()[0].split()
        subprocess.run([BIN, "side", f"region={TMP}/n1.region", "chain", f"{pos} {'0' * 63}1"], check=True)
    else:
        side = f"{TMP}/n1/chain"
        lines = open(side).read().splitlines()
        pos, h = lines[0].split()
        open(side, "w").write(f"{pos} {'0' * 63}1\n")
    before = status(0)["peers"]
    start(1, 0)
    put(0, "after-tamper", "1")
    st = same_pages([0, 1, 2], "after a wrong chain hash")
    if status(1)["snapshots_installed"] != 1:
        fail(f"replica 1 with a wrong chain hash was not rebuilt: {status(1)}")
    print("ok    4. a replica whose chain hash disagreed with the primary's was caught and rebuilt from a snapshot")

    # ------------------------------------------------------------------ 5
    acked = []
    stop = threading.Event()
    t = threading.Thread(target=writer, args=(0, "d", 100000, acked, stop))
    t.start()
    time.sleep(1.0)
    kill(0)
    stop.set()
    t.join()
    killed_at = acked[-1][1] if acked else 0
    time.sleep(0.2)
    s1, s2 = status(1), status(2)
    best = 1 if (s1["lsn"], s1["lsn_term"]) >= (s2["lsn"], s2["lsn_term"]) else 2
    other = 3 - best
    req(best, "POST", "/promote")
    lost = [(k, l) for (k, l) in acked if l > status(best)["lsn"]]
    put(best, "after-failover", "yes")
    settle([1, 2])
    start(0, best)  # the old primary, told who the primary is now
    st = same_pages([0, 1, 2], "after failover")
    if status(0)["role"] != "replica":
        fail("the old primary did not come back as a replica")
    s, v, _ = get(0, "after-failover", after=st["lsn"])
    if v != "yes":
        fail("the old primary does not have the new primary's write")
    rate = len(acked) / 1.0
    print(f"ok    5. primary killed during {len(acked)} acknowledged writes (~{rate:.0f}/s); replica {best} (the furthest ahead) "
          f"promoted; old primary back as a replica, identical at {st['lsn']}. "
          f"Lost: {len(lost)} acknowledged writes that had not reached a replica")

    # ------------------------------------------------------------------ 6
    p = best
    kill(p, signal.SIGSTOP)
    req(other, "POST", "/promote")
    put(other, "after-freeze", "1")
    kill(p, signal.SIGCONT)
    end = time.time() + 5
    while status(p)["role"] != "replica" and time.time() < end:
        time.sleep(0.05)
    if status(p)["role"] != "replica":
        fail("the frozen old primary did not step down")
    st = same_pages([0, 1, 2], "after a frozen primary came back")
    print(f"ok    6. a frozen primary, thawed after a promotion elsewhere, stepped down on hearing the newer term; identical at {st['lsn']}")

    # ------------------------------------------------------------------ 7
    prim = other
    acked = []
    lags = []
    stop = threading.Event()

    def sample():
        while not stop.is_set():
            ps = status(prim)["peers"]
            lags.append(max(x["lag"] for x in ps))
            time.sleep(0.02)

    ws = [threading.Thread(target=writer, args=(prim, f"e{w}-", 100000, acked, stop)) for w in range(4)]
    sm = threading.Thread(target=sample)
    t0 = time.time()
    for w in ws:
        w.start()
    sm.start()
    time.sleep(3)
    stop.set()
    for w in ws:
        w.join()
    sm.join()
    dt = time.time() - t0
    settle([0, 1, 2])
    lags.sort()
    print(f"ok    7. over {VIA}{' on regions' if REGION else ''}: {len(acked) / dt:.0f} writes/s on the primary (4 clients, each commit fsynced); "
          f"replica lag sampled {len(lags)} times: median {lags[len(lags) // 2]}, max {lags[-1]} commits")

    # ------------------------------------------------------------------ 8
    if GRPC:
        # A process that says it is the primary, in a term far ahead, which
        # the replicas would follow (and take its empty database) if they
        # let it in. First with a certificate of its own, which no node
        # pins; then with replica r's certificate and key, sending as the
        # primary.
        reps = [i for i in range(N) if i != prim]
        before = {i: (status(i)["lsn"], status(i)["term"], dbhash(i)) for i in reps}
        for what, own, why in (("a certificate no node pins", None, "invalid peer certificate"),
                               ("another node's certificate", reps[0], f"certificate, sending as node {prim}")):
            d = f"{TMP}/fake-{own}"
            shutil.copytree(f"{TMP}/tls", f"{d}/tls")
            if own is None:
                subprocess.run([BIN, "certs", f"dir={d}/new", f"ids={prim}"], check=True, stdout=subprocess.DEVNULL)
                src = f"{d}/new/{prim}"
            else:
                src = f"{TMP}/tls/{own}"
            for ext in ("cert", "key"):
                shutil.copy(f"{src}.{ext}", f"{d}/tls/{prim}.{ext}")
            os.makedirs(f"{d}/db")
            open(f"{d}/db/meta", "w").write("1000000\n")
            hp = free_port()
            log = open(f"{d}/log", "ab")
            fake = subprocess.Popen([BIN, f"id={prim}", f"primary={prim}", f"dir={d}/db", f"rep={free_port()}", f"http={hp}", "hb=50", "v", "transport=grpc",
                                     f"tls={d}/tls", *[f"peer={j}@127.0.0.1:{REP[j]}" for j in reps]], stdout=log, stderr=log)
            time.sleep(2.5)
            fake.kill()
            fake.wait()
            said = open(f"{d}/log", errors="replace").read()
            if why not in said:
                fail(f"a false primary with {what} was not refused with {why!r}:\n{said[-2000:]}")
            for i in reps:
                now = (status(i)["lsn"], status(i)["term"], dbhash(i))
                if now != before[i]:
                    fail(f"replica {i} followed a false primary with {what}: {before[i][:2]} -> {now[:2]}\n" + open(f"{d}/log", errors="replace").read()[-2000:])
        put(prim, "after-strangers", "1")
        st = same_pages([0, 1, 2], "after false primaries")
        print(f"ok    8. a false primary in a far later term was refused twice: with a certificate no node pins, and with a replica's "
              f"certificate while sending as the primary; identical at {st['lsn']}")
    cleanup()
except SystemExit:
    raise
except Exception as e:
    import traceback
    traceback.print_exc()
    fail(repr(e))
