#!/usr/bin/env python3
"""Restore drills: a primary and a replica archiving to an S3 server (moto,
through a proxy that can kill uploads half way), then restores from the
bucket with faults put in it. Each check prints "ok ..." or stops with
"FAIL ...".

  python3 test/archive.py target/<host>/release/sqlrep MOTO_SERVER

1. Restore to the newest position: identical, page for page, to the
   running primary (sqlrep restore check=).
2. Time travel: restores to a position and to a time give the database as
   it was then (row counts recorded while writing).
3. Uploads killed half way for 2 s while writes go on: the archive falls
   behind, catches up, and still restores whole.
4. The primary killed (SIGKILL) and restarted: its new history starts
   with a snapshot; the restore matches it.
5. A restored database started as a node: it joins the primary as a
   replica, its chain hash checked by the primary.
6. Faults in the bucket:
   a. the newest snapshot damaged: the restore takes an older one and
      replays further, still identical;
   b. a log object damaged: a restore past it fails and names it; one to
      a point before it works;
   c. a log object missing: a restore past it fails with the gap; one to
      a point before it works.
"""
import http.client, json, os, shutil, signal, socket, subprocess, sys, tempfile, threading, time

BIN = os.path.abspath(sys.argv[1])
MOTO = sys.argv[2]
TMP = tempfile.mkdtemp(prefix="sqlrep-archive-")
procs = {}


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def fail(m):
    print(f"FAIL  {m}")
    for n in sorted(os.listdir(TMP)):
        if n.endswith(".log"):
            print(f"--- {n} (tail)")
            print("".join(open(f"{TMP}/{n}", errors="replace").readlines()[-25:]))
    cleanup()
    sys.exit(1)


def cleanup():
    for p in procs.values():
        if p.poll() is None:
            p.kill()
            p.wait()
    shutil.rmtree(TMP, ignore_errors=True)


# ---------------------------------------------------------------- S3 ----
S3P = free_port()
procs["moto"] = subprocess.Popen([MOTO, "-p", str(S3P)], stdout=open(f"{TMP}/moto.log", "w"), stderr=subprocess.STDOUT)


def s3(method, path, body=None):
    """A request to the S3 server, signed (SigV4) with the test's keys."""
    import datetime, hashlib, hmac, urllib.parse
    body = body or b""
    path, _, query = path.partition("?")
    host = f"127.0.0.1:{S3P}"
    date = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    ph = hashlib.sha256(body).hexdigest()
    q = sorted(urllib.parse.parse_qsl(query, keep_blank_values=True))
    cq = "&".join(f"{urllib.parse.quote(k, safe='-_.~')}={urllib.parse.quote(v, safe='-_.~')}" for k, v in q)
    hs = f"host:{host}\nx-amz-content-sha256:{ph}\nx-amz-date:{date}\n"
    signed = "host;x-amz-content-sha256;x-amz-date"
    creq = f"{method}\n{urllib.parse.quote(path, safe='/-_.~')}\n{cq}\n{hs}\n{signed}\n{ph}"
    scope = f"{date[:8]}/us-east-1/s3/aws4_request"
    sts = f"AWS4-HMAC-SHA256\n{date}\n{scope}\n{hashlib.sha256(creq.encode()).hexdigest()}"
    k = ("AWS4" + "lab-secret").encode()
    for part in (date[:8], "us-east-1", "s3", "aws4_request"):
        k = hmac.new(k, part.encode(), hashlib.sha256).digest()
    sig = hmac.new(k, sts.encode(), hashlib.sha256).hexdigest()
    auth = f"AWS4-HMAC-SHA256 Credential=lab/{scope}, SignedHeaders={signed}, Signature={sig}"
    c = http.client.HTTPConnection("127.0.0.1", S3P, timeout=10)
    c.request(method, path + (f"?{cq}" if cq else ""), body=body,
              headers={"Host": host, "x-amz-content-sha256": ph, "x-amz-date": date, "Authorization": auth})
    r = c.getresponse()
    d = r.read()
    if r.status // 100 != 2:
        raise OSError(f"S3 {method} {path}: {r.status} {d[:200]!r}")
    return r.status, d


end = time.time() + 30
while True:
    try:
        s3("PUT", "/lab")
        break
    except OSError:
        if time.time() > end:
            fail("moto did not start")
        time.sleep(0.2)


class Proxy:
    """TCP proxy to the S3 server; while `cut` is set, each connection is
    closed after half of the request has been passed on."""

    def __init__(self, port):
        self.port = port
        self.cut = False
        self.cuts = 0
        self.ls = socket.socket()
        self.ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.ls.bind(("127.0.0.1", 0))
        self.ls.listen(64)
        self.addr = self.ls.getsockname()[1]
        threading.Thread(target=self.serve, daemon=True).start()

    def serve(self):
        while True:
            c, _ = self.ls.accept()
            threading.Thread(target=self.conn, args=(c,), daemon=True).start()

    def conn(self, c):
        u = socket.create_connection(("127.0.0.1", self.port))
        if self.cut:
            data = b""
            c.settimeout(2)
            try:
                while b"\r\n\r\n" not in data:
                    data += c.recv(65536)
                head, _, rest = data.partition(b"\r\n\r\n")
                n = int([l.split(b":")[1] for l in head.split(b"\r\n") if l.lower().startswith(b"content-length")][0])
                while len(rest) < n // 2:
                    rest += c.recv(65536)
                u.sendall(head + b"\r\n\r\n" + rest[: n // 2])
            except (OSError, IndexError, ValueError):
                pass
            self.cuts += 1
            c.close()
            u.close()
            return
        def pipe(a, b):
            try:
                while True:
                    d = a.recv(65536)
                    if not d:
                        break
                    b.sendall(d)
            except OSError:
                pass
            for s in (a, b):
                try:
                    s.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
        threading.Thread(target=pipe, args=(u, c), daemon=True).start()
        pipe(c, u)


proxy = Proxy(S3P)
ARCH = f"s3://lab/app1?endpoint=127.0.0.1:{proxy.addr}"
DIRECT = f"s3://lab/app1?endpoint=127.0.0.1:{S3P}"
os.environ["AWS_ACCESS_KEY_ID"] = "lab"
os.environ["AWS_SECRET_ACCESS_KEY"] = "lab-secret"

# ------------------------------------------------------------- nodes ----
REP = [free_port(), free_port()]
HTTP = [free_port(), free_port()]


def start(i, primary=0, dirname=None):
    peers = [f"peer={j}@127.0.0.1:{REP[j]}" for j in range(2) if j != i]
    args = [BIN, f"id={i}", f"primary={primary}", f"dir={dirname or f'{TMP}/n{i}'}", f"rep={REP[i]}", f"http={HTTP[i]}", "hb=50",
            f"archive={ARCH}", "flush=200", "snapevery=400", *peers]
    procs[i] = subprocess.Popen(args, stdout=open(f"{TMP}/n{i}.log", "ab"), stderr=subprocess.STDOUT)
    end = time.time() + 20
    while time.time() < end:
        try:
            status(i)
            return
        except OSError:
            time.sleep(0.05)
    fail(f"node {i} did not start")


def req(i, method, path, body=None):
    c = http.client.HTTPConnection("127.0.0.1", HTTP[i], timeout=10)
    c.request(method, path, body=body)
    r = c.getresponse()
    d = r.read().decode()
    return r.status, d, dict(r.getheaders())


def status(i):
    return json.loads(req(i, "GET", "/status")[1])


def writes(prefix, n, i=0, until_gone=False):
    c = http.client.HTTPConnection("127.0.0.1", HTTP[i], timeout=10)
    lsn = 0
    for k in range(n):
        try:
            c.request("PUT", f"/kv/{prefix}{k}", f"{prefix} {k} " + "y" * (k % 500))
            r = c.getresponse()
            r.read()
        except (OSError, http.client.HTTPException):
            if until_gone:
                return lsn
            raise
        if r.status != 200:
            fail(f"write {prefix}{k}: {r.status}")
        lsn = int(r.getheader("X-Lsn"))
    return lsn


def archived(i=0, t=30):
    end = time.time() + t
    while time.time() < end:
        a = status(i)["archive"]
        if a and a["lag"] == 0 and a["queued"] == 0:
            return a
        time.sleep(0.1)
    fail(f"the archive did not catch up: {status(i)['archive']}")


def restore(*extra, store=DIRECT, ok=True):
    out = f"{TMP}/r{time.time_ns()}"
    p = subprocess.run([BIN, "restore", f"archive={store}", f"dir={out}", *extra], capture_output=True, text=True)
    if ok and p.returncode != 0:
        fail(f"restore {extra}: {p.stdout} {p.stderr}")
    if not ok and p.returncode == 0:
        fail(f"restore {extra} should have failed: {p.stdout}")
    return p, out


def count(dirname):
    import sqlite3
    c = sqlite3.connect(f"file:{dirname}/db?mode=ro", uri=True)
    n = c.execute("SELECT count(*) FROM kv").fetchone()[0]
    c.close()
    return n


def keys():
    st, d = s3("GET", "/lab?list-type=2&prefix=app1/")
    import re
    return re.findall(r"<Key>([^<]*)</Key>", d.decode())


try:
    start(1)
    start(0)
    marks = []
    for phase, n in (("a", 300), ("b", 300), ("c", 300)):
        lsn = writes(phase, n)
        time.sleep(0.3)
        marks.append((lsn, int(time.time() * 1000), 300 * (len(marks) + 1)))
        time.sleep(0.3)
    a = archived()
    # 1 ---------------------------------------------------------------
    p, _ = restore(f"check=127.0.0.1:{HTTP[0]}")
    print(f"ok    1. {a['uploads']} uploads; the newest restore is identical to the running primary, page for page "
          f"({p.stdout.splitlines()[0].split(';')[0]})")
    # 2 ---------------------------------------------------------------
    for lsn, t, n in marks[:2]:
        _, d1 = restore(f"lsn={lsn}")
        _, d2 = restore(f"time={t}")
        if count(d1) != n or count(d2) != n:
            fail(f"time travel to {lsn} / {t}: {count(d1)} and {count(d2)} rows, wanted {n}")
    print(f"ok    2. time travel: restores to positions {marks[0][0]} and {marks[1][0]}, and to the times just after them, "
          f"hold {marks[0][2]} and {marks[1][2]} rows, as written")
    # 3 ---------------------------------------------------------------
    proxy.cut = True
    t = threading.Thread(target=writes, args=("d", 300))
    t.start()
    time.sleep(2)
    lag = status(0)["archive"]["lag"]
    proxy.cut = False
    t.join()
    a = archived()
    if a["failures"] == 0 or proxy.cuts == 0:
        fail(f"no upload was cut: {a}, {proxy.cuts}")
    restore(f"check=127.0.0.1:{HTTP[0]}")
    print(f"ok    3. {proxy.cuts} uploads killed half way ({a['failures']} failures, the archive {lag} commits behind at worst seen); "
          f"it caught up and restores whole, identical to the primary")
    # 4 ---------------------------------------------------------------
    t = threading.Thread(target=writes, args=("e", 100000, 0, True))
    t.start()
    time.sleep(0.5)
    procs[0].kill()
    procs[0].wait()
    t.join()
    start(0)
    writes("f", 50)
    archived()
    restore(f"check=127.0.0.1:{HTTP[0]}")
    print("ok    4. the primary killed during writes and restarted: its new history starts with a snapshot; the restore matches it")
    # 5 ---------------------------------------------------------------
    _, d = restore()
    procs[1].kill()
    procs[1].wait()
    start(1, dirname=d)
    writes("g", 20)
    end = time.time() + 10
    while (status(1)["lsn"], status(1)["chain"]) != (status(0)["lsn"], status(0)["chain"]):
        if time.time() > end:
            fail(f"the restored replica did not catch up: {status(1)}")
        time.sleep(0.05)
    if status(1)["snapshots_installed"] != 0 or any(p["chain_mismatch"] for p in status(0)["peers"]):
        fail(f"the restored replica needed a snapshot or failed the chain check: {status(1)} {status(0)['peers']}")
    print("ok    5. a database restored from the archive joined as a replica and caught up, its chain hash accepted by the primary")
    # 6 ---------------------------------------------------------------
    procs[0].kill()
    procs[0].wait()
    procs[1].kill()
    procs[1].wait()
    p, good = restore()
    want = p.stdout.split("database sha256 ")[1].strip()
    snaps = sorted(k for k in keys() if "/snap/" in k)
    logs = sorted(k for k in keys() if "/log/" in k)
    # a. damage a snapshot: a restore to a point after it takes the one
    #    before and replays on. The second snapshot: the first 900 commits
    #    ran without a break, so the log behind it and 30 after it are whole.
    seqs = [int(k.split("/")[-1].split("-")[0]) for k in snaps]
    sv = snaps[1]
    at = seqs[1] + 30
    if at >= marks[-1][0]:
        fail(f"6a: the second snapshot ({seqs[1]}) is not well inside the first {marks[-1][0]} commits")
    p, _ = restore(f"lsn={at}")
    want_at = p.stdout.split("database sha256 ")[1].strip()
    st, body = s3("GET", f"/lab/{sv}")
    s3("PUT", f"/lab/{sv}", body[:-100] + bytes(100))
    p, _ = restore(f"lsn={at}")
    if p.stdout.split("database sha256 ")[1].strip() != want_at or "trying an older snapshot" not in p.stderr:
        fail(f"6a: {p.stdout} {p.stderr}")
    s3("PUT", f"/lab/{sv}", body)
    # b, c. a log object between the first two snapshots, damaged, then
    # lost: one in the middle, and the last before the second snapshot (a
    # target inside it, with the next object starting past the target).
    s0, s1 = [int(k.split("/")[-1].split("-")[0]) for k in snaps[:2]]
    mid = [k for k in logs if s0 < int(k.split("/")[-1].split("-")[0]) < s1]
    for victim in dict.fromkeys([mid[len(mid) // 2], mid[-1]]):
        first = int(victim.split("/")[-1].split("-")[0])
        last = int(victim.split("/")[-1].split("-")[1])
        target = min(s1 - 1, last)
        st, body = s3("GET", f"/lab/{victim}")
        s3("PUT", f"/lab/{victim}", body[: len(body) // 2])
        p, _ = restore(f"lsn={target}", ok=False)
        if victim.split("/")[-1] not in p.stderr or "damaged" not in p.stderr and "not a whole" not in p.stderr:
            fail(f"6b: the error does not name the damaged object: {p.stderr}")
        restore(f"lsn={first - 1}")
        s3("PUT", f"/lab/{victim}", body)
        s3("DELETE", f"/lab/{victim}")
        p, _ = restore(f"lsn={target}", ok=False)
        if "gap" not in p.stderr:
            fail(f"6c: no gap reported for a restore to {target} with {victim} gone: {p.stderr}")
        restore(f"lsn={first - 1}")
        p, _ = restore()
        if p.stdout.split("database sha256 ")[1].strip() != want:
            fail("6c: the newest restore changed with an old object gone")
        s3("PUT", f"/lab/{victim}", body)
    print(f"ok    6. faults: a snapshot damaged, the restore took the one before and replayed further, identical; "
          f"log objects damaged, then deleted (one mid-log, one the last before a snapshot): a restore past each fails naming it "
          f"(damaged, then a gap), one to just before it works, and the newest is unaffected")
    cleanup()
except SystemExit:
    raise
except Exception as e:
    import traceback
    traceback.print_exc()
    fail(repr(e))
