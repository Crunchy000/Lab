#!/usr/bin/env bash
# Functions' own SQL databases (db_open, SQLSHARD.md): JS and Python
# registry tenants (env.DB, test/db.js; lab_db, test/db.py) running
# batches on their own database through the node's db task (linux/db,
# role=db), which holds each database's lease in S3-compatible object
# storage (moto, on the host) and writes every commit to the database's
# log there before it answers. Two boots of one node on the same bucket:
# the second is a new node (its own name), which takes each database once
# the first's lease on it runs out (or was given up) and restores it from
# the store. Each language on its own prefix (sql-js/, sql-py/);
# DB_LANGS="js" for one.
#
#   alpha  tenant=20 db       alpha2 tenant=20 db (a database of its own)
#   beta   tenant=21 db       gamma  tenant=22 (no db: none)
#   the db task: tenant 7, s3://lab/sql-LANG, lease_ms=3000, idle_s=8,
#   snap_every=5, its keys in /secrets/7/db.env, health on port 8091
#
# Checks, in the first boot: a table made, rows written and read (first(),
# first(col), raw()); every kind of value back as it went in (an integer,
# a real, text, bytes, null, a boolean as 1); a batch is one transaction
# (one that fails keeps none of its statements); twenty writes at once
# from one request all answered, in fewer groups than writes (group
# commit; Python's in one batch); BEGIN, a writable PRAGMA and ATTACH refused; alpha2, another
# function of the same tenant, has a database of its own; beta's database
# too; the 33rd call in a request refused, 32 again in the next; gamma
# refused; each database's health check 200 on this node, 503 for one it
# does not hold; the store holds each database's lease, log and a
# snapshot, under sql-LANG/ only, nothing for gamma; beta, idle for 8 s,
# has its lease given up (the store's lease lasts 0 ms) and is taken again
# and restored on its next request. In the second: the same rows, read
# through a new node that took each database over (a new epoch) and
# restored it from its snapshot and the records after it; a write there,
# kept.
set -euo pipefail
cd "$(dirname "$0")"
moto="${DB_MOTO:-${OBJECTS_MOTO:-$(command -v moto_server || echo /tmp/moto/bin/moto_server)}}"
[ -x "$moto" ] || { echo "FAIL  no moto_server (pip install 'moto[server]', or set DB_MOTO)"; exit 1; }
cargo build --release --features isolation -q
linux/jsrt/build.sh linux/jsrt/test/app.js
py=linux/python/out-cap
if [[ " ${DB_LANGS:-js py} " == *" py "* ]]; then
  [[ -x $py/python && -f $py/rootfs/usr/lib/python314.zip ]] || linux/python/cap/build.sh >/dev/null
fi
(cd linux/relay && cargo build --release -q)
linux/db/build.sh >/dev/null
js=linux/jsrt/target/aarch64-unknown-none/release/jsrt
relay=linux/relay/target/aarch64-unknown-none/release/relay
dbt=linux/db/target/aarch64-unknown-none/release/db
tmp="$(mktemp -d)"
qpid=
mpid=
log=
trap 'kill $qpid $mpid 2>/dev/null || true; [ -n "${SHOW_LOG:-}" ] && [ -n "$log" ] && cat "$log"; rm -rf "$tmp"' EXIT

s3port="$(./port.sh)"
"$moto" -H 127.0.0.1 -p "$s3port" > "$tmp/moto.log" 2>&1 &
mpid=$!
for _ in $(seq 100); do
  python3 -c "import socket,sys; socket.create_connection(('127.0.0.1', $s3port), 0.5)" 2>/dev/null && break
  sleep 0.2
done
# The bucket (moto takes any signature).
python3 - "$s3port" <<'PY'
import http.client, sys
c = http.client.HTTPConnection("127.0.0.1", int(sys.argv[1]), timeout=30)
c.request("PUT", "/lab", headers={"Authorization": "AWS4-HMAC-SHA256 Credential=dbkey/20260101/us-east-1/s3/aws4_request, SignedHeaders=host, Signature=0"})
r = c.getresponse()
assert r.status == 200, (r.status, r.read())
PY

fail() {
  echo "FAIL  $1"
  echo "--- serial log, last 80 lines"
  tail -n 80 "$log"
  exit 1
}

# LANG's root file system: its runtime's files, the test app, the
# registry and the db task's keys.
stage() {
  local lang=$1 root="$tmp/root-$1" ttail
  rm -rf "$root"
  mkdir -p "$root/etc" "$root/srv/app" "$root/secrets/7"
  cp -r linux/rootfs/. "$root/"
  if [[ $lang == js ]]; then
    cp linux/jsrt/test/db.js "$root/srv/app/app.js"
    ttail="jsrt"
  else
    cp -r "$py/rootfs/." "$root/"
    cp linux/python/cap/lib/*.py "$root/usr/lib/lab/"
    cp linux/python/cap/test/db.py "$root/srv/app/app.py"
    printf 'PYTHONHOME=/usr\nPYTHONDONTWRITEBYTECODE=1\n' > "$root/etc/python.env"
    ttail="python /app/app.py"
  fi
  {
    echo "# NAME tenant=T [db] ... ARGS..."
    echo "alpha tenant=20 db dir=/srv/app::/app:ro $ttail"
    echo "alpha2 tenant=20 db dir=/srv/app::/app:ro $ttail"
    echo "beta tenant=21 db dir=/srv/app::/app:ro $ttail"
    echo "gamma tenant=22 dir=/srv/app::/app:ro $ttail"
  } > "$root/etc/tenants"
  printf 'AWS_ACCESS_KEY_ID=dbkey\nAWS_SECRET_ACCESS_KEY=dbsecret0123456789\n' > "$root/secrets/7/db.env"
  tar --format=ustar --owner=0 --group=0 -C "$root" -cf "$tmp/$lang.tar" .
}

# One boot: the gateway, LANG's runtime from the registry (a builder, two
# runners) and the db task; then the checks of phase PHASE.
boot() {
  local lang=$1 phase=$2 rt rtcmd
  log="$tmp/$lang-boot$phase.log"
  if [[ $lang == js ]]; then
    rt=$js
    rtcmd="abi=cap tenant=6 slot=0+8 template=rt shared=1 pool=64 tenants=/etc/tenants jsrt"
  else
    rt=$py/python
    rtcmd="abi=cap slot=0+8 env=/etc/python.env dir=/usr::/usr:ro mem=128 tenant=6 template=rt shared=1 pool=64 tenants=/etc/tenants python /usr/lib/lab/serve.py"
  fi
  port="$(./port.sh)"
  hport="$(./port.sh)"
  printf '%s\0' "abi=cap relay 8080 * lambda=8080 tenant=9 slot=8+4 core=0 link=@rt restarts=0" > "$tmp/cmd0"
  printf '%s\0' "abi=cap relay 8080 * lambda=8080 tenant=9 slot=8+4 core=1 link=@rt restarts=0" > "$tmp/cmd1"
  printf '%s\0' "$rtcmd" > "$tmp/cmd2"
  printf '%s\0' "abi=cap tenant=6 slot=0+8 builder=rt core=0" > "$tmp/cmd3"
  printf '%s\0' "abi=cap tenant=6 slot=0+8 runner=rt core=0" > "$tmp/cmd4"
  printf '%s\0' "abi=cap tenant=6 slot=0+8 runner=rt core=1" > "$tmp/cmd5"
  # The db task: its own TCP (its health port, and the store's one
  # address, out=, which the core checks), the store's keys in its own
  # tenant's secrets.
  printf '%s\0' "net=8091 abi=cap db s3://lab/sql-$lang?endpoint=10.0.2.2:$s3port node=node$phase lease_ms=3000 idle_s=8 snap_every=5 max_mib=8 region=64 role=db tenant=7 slot=12+4 core=1 tcp=own listen=db out=10.0.2.2:$s3port env=/secrets/7/db.env" > "$tmp/cmd6"
  # The db task's disk cache (region=64): a disk of its own each boot.
  truncate -s 80M "$tmp/$lang-disk$phase.img"
  local loaders=()
  for k in 0 1 2 3 4 5 6; do
    loaders+=(-device "loader,file=$tmp/cmd$k,addr=$(printf '0x%x' $((0x46ff0000 + k * 0x1000))),force-raw=on")
  done
  timeout 400 "${QEMU_AARCH64:-qemu-system-aarch64}" -M virt,highmem-ecam=off -cpu cortex-a57 -m 1024M -smp 2 -display none \
    -nodefaults -no-reboot -serial "file:$log" -semihosting-config enable=on,target=native \
    -kernel "${CORE_KERNEL:-target/aarch64-unknown-none/release/core}" \
    -object rng-random,id=rng0,filename=/dev/urandom -device virtio-rng-pci,rng=rng0 \
    -drive "file=$tmp/$lang-disk$phase.img,if=none,format=raw,id=d0" -device virtio-blk-pci,drive=d0 \
    -device "loader,file=$rt,addr=0x47000000,force-raw=on" \
    -device "loader,file=$relay,addr=0x47800000,force-raw=on" \
    -device "loader,file=$dbt,addr=0x47c00000,force-raw=on" \
    -device "loader,file=$tmp/$lang.tar,addr=0x46000000,force-raw=on" \
    "${loaders[@]}" \
    -netdev "user,id=n0,hostfwd=tcp:127.0.0.1:$port-:8080,hostfwd=tcp:127.0.0.1:$hport-:8091" -device virtio-net-pci,romfile=,netdev=n0 &
  qpid=$!
  python3 - "$phase" "$port" "$hport" "$log" "$s3port" "$lang" < "$tmp/check.py" || fail "the $lang database checks of boot $phase failed"
  kill $qpid 2>/dev/null || true
  wait $qpid 2>/dev/null || true
  qpid=
  grep -aq -- "ok    db: process 6 takes the database calls of tenants with db on" "$log" || fail "the db task was not set up"
  grep -aq "abi=cap: a system call outside" "$log" && fail "a sandboxed task made a call outside the capability ABI"
  grep -aq "^FAIL" "$log" && fail "the core reported a failure"
  return 0
}

cat > "$tmp/check.py" <<'PY'
import http.client, json, re, sys, time, urllib.parse
phase, port, hport, log, s3port, lang = int(sys.argv[1]), int(sys.argv[2]), int(sys.argv[3]), sys.argv[4], int(sys.argv[5]), sys.argv[6]
P = f"sql-{lang}/"

def call(fn, route, timeout=120, **q):
    # The gateway takes the function from the host name's first label.
    host = f"{fn}.example"
    t0 = time.time()
    while True:
        c = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
        c.request("GET", f"{route}?{urllib.parse.urlencode(q)}", headers={"Host": host})
        r = c.getresponse()
        b = r.read()
        assert r.status == 200, (fn, route, q, r.status, b)
        j = json.loads(b)
        # Retryable: this node does not hold the database yet (a new node
        # waits for the old one's lease to run out).
        if j.get("retryable") and time.time() - t0 < 60:
            time.sleep(0.5)
            continue
        return j

def health(path):
    c = http.client.HTTPConnection("127.0.0.1", hport, timeout=10)
    c.request("GET", path)
    r = c.getresponse()
    return r.status, r.read().decode()

def serial():
    with open(log, "rb") as f:
        return f.read().decode("utf-8", "replace")

def need(cond, what, extra=""):
    if not cond:
        print(str(extra)[-3000:])
        raise SystemExit(f"FAIL  {what}")
    print(f"ok    db ({lang}, boot {phase}): {what}")

def stored():
    c = http.client.HTTPConnection("127.0.0.1", s3port, timeout=30)
    c.request("GET", "/lab?list-type=2&max-keys=1000", headers={"Authorization": "AWS4-HMAC-SHA256 Credential=dbkey/20260101/us-east-1/s3/aws4_request, SignedHeaders=host, Signature=0"})
    r = c.getresponse()
    b = r.read()
    assert r.status == 200, (r.status, b)
    return sorted(k for k in re.findall(r"<Key>([^<]+)</Key>", b.decode()) if k.startswith(P))

t0 = time.time()
while True:
    try:
        c = http.client.HTTPConnection("127.0.0.1", port, timeout=2)
        c.request("GET", "/", headers={"Host": "nope.example"})
        c.getresponse().read()
        break
    except (OSError, http.client.HTTPException):
        if time.time() - t0 > 180:
            raise SystemExit("the gateway never answered")
        time.sleep(0.5)

if phase == 1:
    r = call("alpha", "/setup")
    need(r["ok"], "a table made", r)
    r = call("alpha", "/put", k="a", v="apple")
    need(r["ok"] and r["meta"]["changes"] == 1 and r["meta"]["last_row_id"] == 1, "a row written: its changes and row id", r)
    call("alpha", "/put", k="b", v="banana")
    r = call("alpha", "/get", k="a")
    need(r["row"] == {"k": "a", "v": "apple"} and r["v"] == "apple", "read back with first() and first(column)", r)
    need(call("alpha", "/get", k="zzz")["row"] is None, "first() of no rows: null")
    r = call("alpha", "/raw")
    need(r["raw"] == [["k", "v"], ["a", "apple"], ["b", "banana"]], "raw() with its column names", r)
    r = call("alpha", "/types")
    need(r["i"] == -42 and r["r"] == 2.5 and r["s"] == "héllo ✓" and r["b"] == [0, 1, 2, 254, 255] and r["bIsBytes"] and r["tb"] == "blob" and r["n"] is None and r["f"] == 1,
         "every kind of value back as it went in (bytes as a blob)", r)
    r = call("alpha", "/batch", ok=0, tag="x")
    need(not r["ok"] and r["kind"] == "sql" and "UNIQUE" in r["error"], "a batch whose third statement fails: an error", r)
    need(call("alpha", "/get", k="x1")["row"] is None, "and none of its statements kept")
    r = call("alpha", "/batch", ok=1, tag="y")
    need(r["ok"] and r["n"] == 3 and r["changes"] == [1, 1, 1] and call("alpha", "/get", k="y3")["v"] == "z", "a batch that runs: all three kept", r)
    def tally():  # alpha's groups and batches so far, from the status page
        m = re.search(r"^db alpha: .*, (\d+) groups of (\d+) batches", health("/status")[1], re.M)
        return (int(m[1]), int(m[2])) if m else (None, None)
    g0, b0 = tally()
    r = call("alpha", "/together", n=20)
    need(r["ok"] and r["answered"] == 20 and r["changes"] == 20, "twenty writes at once from one request: each answered" + (" (in one batch)" if lang == "py" else ""), r)
    g1, b1 = tally()
    if lang == "js":
        need(None not in (g0, g1) and b1 - b0 == 20 and g1 - g0 < 20, f"in {None if None in (g0, g1) else g1 - g0} groups, not 20 (group commit)", (g0, b0, g1, b1))
    else:
        need(None not in (g0, g1) and b1 - b0 == 1 and g1 - g0 == 1, "in one group", (g0, b0, g1, b1))
    r = call("alpha", "/refused")
    need(r["begin"] == "sql" and r["pragma"] == "sql" and r["attach"] == "sql", "BEGIN, a writable PRAGMA and ATTACH refused", r)
    r = call("alpha2", "/count")
    need(not r["ok"] and "no such table" in r["error"], "alpha2, another function of tenant 20: a database of its own, without alpha's table", r)
    call("alpha2", "/setup")
    call("alpha2", "/put", k="a", v="alpha2's")
    need(call("alpha2", "/get", k="a")["v"] == "alpha2's" and call("alpha", "/get", k="a")["v"] == "apple", "each keeps its own rows")
    call("beta", "/setup")
    call("beta", "/put", k="b", v="beta's row")
    need(call("beta", "/get", k="b")["v"] == "beta's row", "beta's database")
    for _ in range(2):
        r = call("alpha", "/many", n=34)
        need(r["ok"] == 32 and r["failed"] == 2 and "32" in (r["error"] or ""), "alpha's 33rd call in a request refused, 32 again in the next", r)
    r = call("gamma", "/count")
    need(not r["ok"] and "no db on" in r["error"], "gamma (no db) refused", r)
    for d in ("alpha", "alpha2", "beta"):
        call(d, "/count")
        st, b = health(f"/db/{d}/health")
        need(st == 200 and f"serving {d}" in b, f"{d}'s health check: 200 on this node", (st, b))
    st, b = health("/db/nope/health")
    need(st == 503, "a database it does not hold: 503", (st, b))
    st, b = health("/status")
    need(st == 200 and "alpha" in b, "the status page names the databases in memory", b)
    keys = stored()
    need(all(P + f"db/{d}/lease" in keys for d in ("alpha", "alpha2", "beta")) and not any(k.startswith(P + "shard/") for k in keys), "each database's lease, beside its log", keys)
    need(any(k.startswith(P + "db/alpha/log/") for k in keys) and any(k.startswith(P + "db/alpha2/log/") for k in keys) and any(k.startswith(P + "db/beta/log/") for k in keys), "each database's log", keys)
    need(any(k.startswith(P + "db/alpha/snap/") for k in keys), "alpha's snapshot (snap_every=5)", keys)
    need(not any("gamma" in k for k in keys), "nothing for gamma")
    out = serial()
    need(re.search(r"db: alpha: a snapshot at record \d+", out), "the db task logs its snapshots", out[-2000:])
    # Idle for idle_s: beta's lease given up, then taken again.
    t0 = time.time()
    while "db: beta: no request for 8 s: its lease given up" not in serial() and time.time() - t0 < 30:
        time.sleep(0.5)
    need("db: beta: no request for 8 s: its lease given up" in serial(), f"beta, idle 8 s: its lease given up ({time.time() - t0:.1f} s)", serial()[-2000:])
    st, b = health("/db/beta/health")
    need(st == 503, "and no longer served", b)
    c = http.client.HTTPConnection("127.0.0.1", s3port, timeout=30)
    c.request("GET", f"/lab/{P}db/beta/lease", headers={"Authorization": "AWS4-HMAC-SHA256 Credential=dbkey/20260101/us-east-1/s3/aws4_request, SignedHeaders=host, Signature=0"})
    body = c.getresponse().read().decode()
    need(" lease_ms=0" in body, "the store's lease on it lasts 0 ms", body)
    t1 = time.time()
    need(call("beta", "/get", k="b")["v"] == "beta's row", f"beta's next request: taken again and restored ({time.time() - t1:.2f} s)")
    m = re.findall(r"db: beta: restored under epoch (\d+): .* in (\d+) ms", serial())
    need(len(m) >= 2 and int(m[-1][0]) == int(m[0][0]) + 1, f"under the next epoch, restored in {m and m[-1][1]} ms", serial()[-2000:])
    if lang == "js":
        # A database bigger than its cache (max_mib=8), from JavaScript (the
        # same db task serves both languages): 12 MB of rows in
        # alpha2, folded into its page table by a checkpoint.
        for i in range(4):
            r = call("alpha2", "/fill", **{"from": i * 3000, "n": 3000})
            need(r["ok"] and r["changes"] == 3000, f"alpha2: 3000 rows of 1000 bytes ({i + 1} of 4)", r)
        r = call("alpha2", "/big")
        need(r["n"] == 12000 and r["bytes"] == 12_000_000, "alpha2: 12,000 rows, 12 MB, more than its 8 MiB cache", r)
        snaps = r"db: alpha2: a snapshot at record (\d+): (\d+) KiB of changed pages folded into its table in (\d+) ms; (\d+) KiB of it cached"
        t0 = time.time()
        while not any(int(x[1]) > 10_000 for x in re.findall(snaps, serial())) and time.time() - t0 < 30:
            call("alpha2", "/put", k="tick", v=str(time.time()))
            time.sleep(0.2)
        m = [x for x in re.findall(snaps, serial()) if int(x[1]) > 10_000]
        need(m, "alpha2's checkpoint: its changed pages folded into its table", serial()[-3000:])
        keys = stored()
        chunks = [k for k in keys if k.startswith(P + "db/alpha2/chunk/")]
        need(len(chunks) >= 40 and any(k.startswith(P + "db/alpha2/table/") for k in keys), f"alpha2's table in the store: {len(chunks)} chunks of 256 KiB and its leaf ({m[-1][1]} KiB folded in {m[-1][2]} ms)", keys)
        st, b = health("/status")
        c = re.search(r"^db alpha2: .*; (\d+) KiB of pages changed since its table, (\d+) KiB of its chunks cached", b, re.M)
        need(c and int(c[2]) <= 8192, f"alpha2 in memory: {c and c[2]} KiB of its chunks cached, at most 8 MiB", b)
    n = call("alpha", "/count")
    open(sys.argv[4] + ".count", "w").write(json.dumps(n))
else:
    t1 = time.time()
    r = call("alpha", "/count")
    need(r["ok"] and r["n"] == 25, f"alpha's rows read through the new node after it took alpha's lease ({time.time() - t1:.1f} s)", r)
    need(call("alpha", "/get", k="t19")["v"] == "together 19" and call("alpha", "/get", k="y3")["v"] == "z", "the same rows as written")
    need(call("alpha", "/types")["b"] == [0, 1, 2, 254, 255], "and blobs")
    need(call("alpha2", "/get", k="a")["v"] == "alpha2's" and call("beta", "/get", k="b")["v"] == "beta's row", "alpha2's and beta's too")
    out = serial()
    m = re.search(r"db: alpha: restored under epoch (\d+): the (?:table|snapshot) at record \d+.*, \d+ records after it", out)
    need(m and int(m.group(1)) >= 2, f"alpha restored from its snapshot and the records after it, under a new epoch ({m and m.group(1)})", out[-3000:])
    if lang == "js":
        # alpha2, restored from its table's root and leaf and page 1's chunk:
        # a row by its key reads a few chunks, a scan all of them.
        t1 = time.time()
        r = call("alpha2", "/bigget", k=7777)
        need(r["len"] == 1000, f"alpha2: a row of its 12 MB by its key ({time.time() - t1:.2f} s)", r)
        m = re.search(r"db: alpha2: restored under epoch \d+: the table at record \d+ \(1 leaves\), \d+ records after it \((\d+) bytes\), (\d+) bytes, in (\d+) ms", serial())
        need(m and int(m[2]) > 12_000_000, f"alpha2 restored from its table: {m and m[2]} bytes, {m and m[1]} bytes of records after it, in {m and m[3]} ms", serial()[-3000:])
        st, b = health("/status")
        c = re.search(r"^db alpha2: .*; (\d+) KiB of pages changed since its table, (\d+) KiB of its chunks cached", b, re.M)
        need(c and int(c[2]) <= 2048, f"and only {c and c[2]} KiB of its chunks read for it", b)
        t1 = time.time()
        r = call("alpha2", "/big")
        need(r["n"] == 12000 and r["bytes"] == 12_000_000, f"alpha2: a scan of all of it ({time.time() - t1:.2f} s)", r)
        st, b = health("/status")
        c = re.search(r"^db alpha2: .*; (\d+) KiB of pages changed since its table, (\d+) KiB of its chunks cached", b, re.M)
        need(c and int(c[2]) <= 8192, f"and {c and c[2]} KiB of its chunks cached after, at most 8 MiB", b)
        d = re.search(r"^disk cache: (\d+) of (\d+) slots of 256 KiB in use; (\d+) chunks read, (\d+) written, (\d+) calls failed", b, re.M)
        need(d and int(d[1]) >= 40 and int(d[4]) >= 40 and d[5] == "0", f"the disk cache (region=64): {d and d[1]} of {d and d[2]} slots in use, {d and d[4]} chunks written", b)
        t1 = time.time()
        r = call("alpha2", "/big")
        need(r["n"] == 12000, f"a second scan ({time.time() - t1:.2f} s)", r)
        st, b2 = health("/status")
        d2 = re.search(r"^disk cache: (\d+) of (\d+) slots of 256 KiB in use; (\d+) chunks read, (\d+) written", b2, re.M)
        need(d2 and int(d2[3]) - int(d[3]) >= 10 and int(d2[4]) == int(d[4]), f"what its 8 MiB in memory did not hold, from the disk: {d2 and int(d2[3]) - int(d[3])} chunks read there, none from the store", (b, b2))
    call("alpha", "/put", k="after", v="written by the second node")
    need(call("alpha", "/get", k="after")["v"] == "written by the second node", "a write on the new node, kept")
    st, b = health("/status")
    need(st == 200, "the status page", b)
PY

for lang in ${DB_LANGS:-js py}; do
  stage "$lang"
  boot "$lang" 1
  boot "$lang" 2
done
echo "ok    db: JS and Python functions' own SQL databases through the db task, each commit stored before it is answered, leases and logs in object storage, restored by a new node"
