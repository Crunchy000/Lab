#!/usr/bin/env python3
"""The database on a raw region (region.rs) survives power cuts.

  python3 test/region.py target/<host>/release/sqlrep [trials]

One node (a primary with no replicas) keeps its database, WAL and side
files on a 64 MiB file used as a region. Each trial starts it with
SQLREP_CRASH_AT=N: at its Nth write to the region it stops as a power cut
would, each 512-byte sector written since the last flush kept or put back
as it was, at random (unflushed writes lost, torn and reordered). Writes go
on until then, with values of up to 12 KiB (overflow pages) and a
checkpoint every 20 frames (the database written, the WAL restarted).

After each cut the node is started again, normally, and must hold: SQLite's
integrity check passes; every write it acknowledged, in this trial and all
before, reads back with its value; its position is at least the last one
acknowledged; and its chain hash continues (it starts, and takes writes).

Then the speed of the same node, with nothing simulated: writes/s with
each commit fsynced, against the same node with the database in a
directory (`dir=`), on this machine's disk.
"""
import http.client, json, os, random, shutil, subprocess, sys, tempfile, time, socket

BIN = os.path.abspath(sys.argv[1])
TRIALS = int(sys.argv[2]) if len(sys.argv) > 2 else 40
TMP = tempfile.mkdtemp(prefix="sqlrep-region-")
REGION = f"{TMP}/region.img"
proc = None


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


HTTP = free_port()


def fail(m):
    print(f"FAIL  {m}")
    p = f"{TMP}/log"
    if os.path.exists(p):
        print("--- log (tail)")
        print("".join(open(p, errors="replace").readlines()[-30:]))
    cleanup()
    sys.exit(1)


def cleanup():
    if proc and proc.poll() is None:
        proc.kill()
        proc.wait()
    shutil.rmtree(TMP, ignore_errors=True)


def start(where, env=None, extra=()):
    global proc
    log = open(f"{TMP}/log", "ab")
    args = [BIN, "id=0", "primary=0", f"dir={TMP}/d", f"rep={free_port()}", f"http={HTTP}", "ckpt=20", *where, *extra]
    proc = subprocess.Popen(args, stdout=log, stderr=log, env={**os.environ, **(env or {})})
    end = time.time() + 20
    while time.time() < end:
        if proc.poll() is not None:
            return False
        try:
            status()
            return True
        except OSError:
            time.sleep(0.02)
    fail("the node did not start")


def req(method, path, body=None, timeout=10):
    c = http.client.HTTPConnection("127.0.0.1", HTTP, timeout=timeout)
    c.request(method, path, body=body)
    r = c.getresponse()
    data = r.read().decode()
    c.close()
    return r.status, data, dict(r.getheaders())


def status():
    return json.loads(req("GET", "/status", timeout=2)[1])


def value(trial, k):
    rnd = random.Random(trial * 100003 + k)
    n = rnd.choice([10, 100, 1000, 5000, 12000])
    return f"{trial}:{k}:" + "".join(rnd.choice("abcdefgh") for _ in range(n))


def write_until_down(trial, acked):
    c = http.client.HTTPConnection("127.0.0.1", HTTP, timeout=5)
    for k in range(100000):
        try:
            c.request("PUT", f"/kv/t{trial}-{k}", value(trial, k))
            r = c.getresponse()
            r.read()
            if r.status != 200:
                return
            acked.append((trial, k, int(r.getheader("X-Lsn"))))
        except (OSError, http.client.HTTPException):
            return


def check(acked, what):
    s, body, _ = req("POST", "/query", "PRAGMA integrity_check")
    if s != 200 or body.strip() != "ok":
        fail(f"{what}: integrity check: {s} {body[:300]}")
    for (t, k, _) in acked:
        s, v, _ = req("GET", f"/kv/t{t}-{k}")
        if s != 200 or v != value(t, k):
            fail(f"{what}: acknowledged write t{t}-{k} reads back as {s} {v[:40]!r}")
    st = status()
    if acked and st["lsn"] < max(l for (_, _, l) in acked):
        fail(f"{what}: position {st['lsn']} is behind the last acknowledged {max(l for (_, _, l) in acked)}")
    return st


def rate(where, seconds=3):
    start(where)
    n = 0
    c = http.client.HTTPConnection("127.0.0.1", HTTP, timeout=5)
    t0 = time.time()
    while time.time() - t0 < seconds:
        c.request("PUT", f"/kv/r{n}", "x" * 100)
        r = c.getresponse()
        r.read()
        n += 1
    dt = time.time() - t0
    st = status()
    proc.kill()
    proc.wait()
    return n / dt, st


try:
    with open(REGION, "wb") as f:
        f.truncate(64 << 20)
    acked = []
    cuts = 0
    rng = random.Random(7)
    for trial in range(TRIALS):
        at = rng.randint(1, 250)
        up = start([f"region={REGION}"], {"SQLREP_CRASH_AT": str(at), "SQLREP_CRASH_SEED": str(trial + 1)})
        before = len(acked)
        if up:
            write_until_down(trial, acked)
        proc.wait(timeout=20)
        if proc.returncode == 99:
            cuts += 1
        elif proc.returncode is not None and proc.returncode != 0:
            fail(f"trial {trial}: the node exited {proc.returncode}, not by the simulated cut")
        if not start([f"region={REGION}"]):
            fail(f"trial {trial}: the node did not start after a cut at write {at}")
        st = check(acked, f"trial {trial} (cut at write {at}, {len(acked) - before} writes acknowledged)")
        # It takes writes again, its chain continuing.
        s, _, _ = req("PUT", f"/kv/after{trial}", "x")
        if s != 200:
            fail(f"trial {trial}: no write after the restart")
        proc.kill()
        proc.wait()
    print(f"ok    {cuts} simulated power cuts (unflushed sectors lost or kept at random) during {len(acked)} acknowledged writes "
          f"of up to 12 KiB with a checkpoint every 20 frames: after each, the integrity check passed, every acknowledged write "
          f"read back and the node took writes again (position {st['lsn']})")

    os.remove(REGION)
    with open(REGION, "wb") as f:
        f.truncate(256 << 20)
    shutil.rmtree(f"{TMP}/d", ignore_errors=True)
    r_region, st = rate([f"region={REGION}"])
    shutil.rmtree(f"{TMP}/d", ignore_errors=True)
    r_dir, _ = rate([])
    reg = st["region"]
    print(f"ok    speed, each commit fsynced, one client: {r_region:.0f} writes/s on the region "
          f"({reg['writes'] / max(reg['syncs'], 1):.1f} write requests and 1 flush per sync), "
          f"{r_dir:.0f} writes/s with the database in a directory")
    cleanup()
except SystemExit:
    raise
except Exception as e:
    import traceback
    traceback.print_exc()
    fail(repr(e))
