#!/usr/bin/env bash
# Replicated SQLite on the core: three VMs, each running the core with one
# app, linux/sqlrep (libSQL, its own TCP), keeping its database on a
# persistent volume (vol=). VM 0 is the primary and streams each commit's
# WAL frames to VMs 1 and 2 over the apps' own TCP; the VMs reach each
# other through the host (10.0.2.2 and a forwarded port each), the one
# place their out= lists allow.
#
#   1. writes on the primary reach both replicas; a bookmark read
#      (?after=) on a replica sees them; all three databases identical page
#      for page (/dbhash) with equal chain hashes.
#   2. a replica VM is killed (QEMU killed) and booted again from its disk:
#      its database comes back from its volume and it catches up.
#   3. the primary VM is killed: a replica is promoted and takes writes; the
#      old primary boots again from its disk as a replica and catches up.
#   4. write rate and replica lag, under QEMU (printed, not checked).
#
# SQLREP_SYNC=normal fsyncs only at checkpoints (sqlrep sync=normal).
# SQLREP_STORE=region: each database, its WAL and side files straight on
# the app's raw region of the disk (core region=64, the app's
# region=/dev/region: sqlrep's region.rs VFS) instead of in /data on a
# volume; the disk is write-back (QEMU cache=writeback), flushed at each sync.
# SQLREP_MOTO=<moto_server>: the primary also archives to an S3 server on
# the host (moto), and at the end the newest restore from the bucket, on
# the host, must be identical page for page to the primary in its VM.
# SQLREP_TRANSPORT=grpc: the nodes talk gRPC over UDP (linux/grpcudp: QUIC
# and TLS inside the app, over the app's own UDP: apptcp) instead of
# framed TCP, each with a certificate the others pin (sqlrep transport=grpc).
# SQLREP_DURABLE=1 (with SQLREP_MOTO): the durable mode (sqlrep durable): a
# write is answered only once the archive holds its commit, and the replica
# promoted in step 3 first takes over the archive.
# SQLREP_WRITEALL=1: write-all, read-one (sqlrep writeall, lease=
# SQLREP_LEASE ms, 2000): a write answered only once on all three VMs; in
# step 2 the killed replica is removed by hand while down and rejoins by
# itself, in step 3 the dead primary is removed on the promoted replica
# and rejoins once booted again.
# In every mode a write sent to a replica VM is passed on to the primary
# (each peer given with its HTTP port, which its out= list allows).
# KVM: QEMU_AARCH64=$PWD/kvm/qemu runs the same VMs under KVM on an arm64
# host (kvm/README.md), or in CI under emulation with the same command line.
set -euo pipefail
# To fix: this runs Linux programs on the core, which has no Linux layer
# any more (core/ROADMAP.md, "Removing the Linux layer").
echo "sqlrep.sh: to fix: the core has no Linux layer (core/ROADMAP.md)" >&2
exit 2
cd "$(dirname "$0")"
cargo build --release --features isolation,linux -q
app="$(linux/sqlrep/build.sh core | tail -1)"
tmp="$(mktemp -d)"
pids=()
# A VM is killed by its serial log's name, which only its QEMU's command
# line holds (QEMU_AARCH64 may be a wrapper with QEMU as its child).
cleanup() { pkill -KILL -f "file:$tmp/vm" 2>/dev/null || true; for p in "${pids[@]}"; do kill "$p" 2>/dev/null || true; done; rm -rf "$tmp"; }
trap cleanup EXIT

mkdir -p "$tmp/root"
cp -r linux/rootfs/. "$tmp/root/"
arch="" archout=""
if [[ -n ${SQLREP_MOTO:-} ]]; then
  s3port=$(./port.sh)
  "$SQLREP_MOTO" -p "$s3port" > "$tmp/moto.log" 2>&1 &
  pids[9]=$!
  for _ in $(seq 100); do curl -s -o /dev/null "http://127.0.0.1:$s3port/" && break; sleep 0.2; done
  python3 - "$s3port" <<'PY'
import http.client, sys
c = http.client.HTTPConnection("127.0.0.1", int(sys.argv[1]))
c.request("PUT", "/lab")
assert c.getresponse().status == 200
PY
  printf 'AWS_ACCESS_KEY_ID=lab\nAWS_SECRET_ACCESS_KEY=lab-secret\n' > "$tmp/root/etc/sqlrep.env"
  arch=" archive=s3://lab/core1?endpoint=10.0.2.2:$s3port flush=300 snapevery=100${SQLREP_DURABLE:+ durable} env=/etc/sqlrep.env"
  archout=",10.0.2.2:$s3port"
fi
store="dir=/data/db" disk="vol=8192" cache=writethrough how="volumes"
if [[ ${SQLREP_STORE:-volume} == region ]]; then
  store="dir=/tmp/db region=/dev/region" disk="region=64" cache=writeback how="raw regions"
fi
export HOSTBIN="$(linux/sqlrep/build.sh host | tail -1)"
link="" fwd=tcp via="the apps' own TCP"
if [[ ${SQLREP_TRANSPORT:-tcp} == grpc ]]; then
  # One image for the three VMs, so each holds all three keys here; a real
  # node is given every certificate and its own key only.
  "$HOSTBIN" certs "dir=$tmp/root/etc/tls" ids=0,1,2 > /dev/null
  link=" transport=grpc tls=/etc/tls" fwd=udp via="gRPC over the apps' own UDP"
fi
wa=""
if [[ -n ${SQLREP_WRITEALL:-} ]]; then
  wa=" writeall lease=${SQLREP_LEASE:-2000}"
fi
tar --format=ustar --owner=0 --group=0 -C "$tmp/root" -cf "$tmp/base.tar" .
declare -a HTTP REP
for i in 0 1 2; do
  HTTP[$i]=$(./port.sh)
  REP[$i]=$(./port.sh $([[ $fwd == udp ]] && echo udp))
  # vol=8192 KiB: two copies of /data and a header in the volume's region;
  # or region=64 MiB after it.
  python3 -c "open('$tmp/disk$i.img','wb').truncate(128 << 20)"
done

boot() { # node primary
  local i=$1 primary=$2 peers="" outs=""
  for j in 0 1 2; do
    [[ $j == "$i" ]] && continue
    peers+=" peer=$j@10.0.2.2:${REP[$j]}/${HTTP[$j]}"
    outs+="${outs:+,}10.0.2.2:${REP[$j]},10.0.2.2:${HTTP[$j]}"
  done
  # slot=0+8: the program is 5 MiB with gRPC linked in, past the 4 MiB slot.
  printf 'net=8080,7000 sqlrep id=%s primary=%s %s rep=7000 http=8080 ckpt=200 hb=200 sync=%s core v%s%s%s%s tcp=own out=%s%s %s mem=64 slot=0+8 restarts=0\0' \
    "$i" "$primary" "$store" "${SQLREP_SYNC:-full}" "$link" "$wa" "$peers" "$arch" "$outs" "$archout" "$disk" > "$tmp/cmd$i"
  "${QEMU_AARCH64:-qemu-system-aarch64}" -M virt,highmem-ecam=off -cpu cortex-a57 -m 512M -smp 1 -display none \
    -nodefaults -no-reboot -serial "file:$tmp/vm$i.log" -semihosting-config enable=on,target=native \
    -kernel "${CORE_KERNEL:-target/aarch64-unknown-none/release/core}" \
    -object rng-random,id=rng0,filename=/dev/urandom -device virtio-rng-pci,rng=rng0 \
    -drive "file=$tmp/disk$i.img,if=none,format=raw,id=d0,cache=$cache" -device virtio-blk-pci,drive=d0 \
    -device "loader,file=$app,addr=0x47000000,force-raw=on" \
    -device "loader,file=$tmp/base.tar,addr=0x46000000,force-raw=on" \
    -device "loader,file=$tmp/cmd$i,addr=0x46ff0000,force-raw=on" \
    -netdev "user,id=n0,hostfwd=tcp:127.0.0.1:${HTTP[$i]}-:8080,hostfwd=$fwd:127.0.0.1:${REP[$i]}-:7000" \
    -device virtio-net-pci,romfile=,netdev=n0 > /dev/null 2>&1 &
  pids[$i]=$!
}

for i in 0 1 2; do boot "$i" 0; done

export HTTP0=${HTTP[0]} HTTP1=${HTTP[1]} HTTP2=${HTTP[2]} TMP="$tmp" SQLREP_SYNC="${SQLREP_SYNC:-full}" S3PORT="${s3port:-}" VIA="$via" HOW="$how" WA="${SQLREP_WRITEALL:-}"
if ! python3 - <<'PY'
import http.client, json, os, subprocess, time
HTTP = [int(os.environ[f"HTTP{i}"]) for i in range(3)]
WA = bool(os.environ["WA"])

def req(i, method, path, body=None, timeout=20):
    c = http.client.HTTPConnection("127.0.0.1", HTTP[i], timeout=timeout)
    c.request(method, path, body=body)
    r = c.getresponse()
    d = r.read().decode()
    c.close()
    return r.status, d, dict(r.getheaders())

def status(i):
    s, d, _ = req(i, "GET", "/status", timeout=5)
    if s != 200:
        raise OSError(f"status {s}")
    return json.loads(d)

def up(i, t=240):
    end = time.time() + t
    while True:
        try:
            return status(i)
        except (OSError, http.client.HTTPException, ValueError):
            if time.time() > end:
                raise SystemExit(f"FAIL  VM {i} did not come up")
            time.sleep(0.5)

def put(i, k, v):
    s, d, h = req(i, "PUT", f"/kv/{k}", v)
    assert s == 200, (k, s, d)
    return int(h["X-Lsn"])

def settle(nodes, t=120):
    end = time.time() + t
    while True:
        st = [status(i) for i in nodes]
        if len({s["lsn"] for s in st}) == 1 and len({s["chain"] for s in st}) == 1 and st[0]["chain"]:
            return st[0]
        if time.time() > end:
            raise SystemExit(f"FAIL  {nodes} not at the same position: {[(s['id'], s['lsn']) for s in st]}")
        time.sleep(0.2)

def same_pages(nodes, what):
    st = settle(nodes)
    hs = {i: req(i, "GET", "/dbhash")[1].strip() for i in nodes}
    if len(set(hs.values())) != 1:
        raise SystemExit(f"FAIL  {what}: databases differ: {hs}")
    return st

def set_of(i):
    return {m["node"]: m["state"] for m in status(i)["writeall"]["set"]}

def wait(what, cond, t=120):
    end = time.time() + t
    while not cond():
        if time.time() > end:
            raise SystemExit(f"FAIL  timed out waiting for {what}")
        time.sleep(0.3)

def remove(p, i):
    s, d, _ = req(p, "POST", f"/remove?node={i}")
    if s != 200:
        raise SystemExit(f"FAIL  remove node {i} on {p}: {s} {d}")

def kill_vm(i):
    log = os.environ["TMP"] + f"/vm{i}.log"
    subprocess.run(["pkill", "-KILL", "-f", f"file:{log}"], check=True)
    end = time.time() + 30
    while subprocess.run(["pgrep", "-f", f"file:{log}"], capture_output=True).returncode == 0:
        if time.time() > end:
            raise SystemExit(f"FAIL  VM {i} did not stop")
        time.sleep(0.1)

def writes(i, prefix, n):
    c = http.client.HTTPConnection("127.0.0.1", HTTP[i], timeout=30)
    last = 0
    for k in range(n):
        c.request("PUT", f"/kv/{prefix}{k}", f"value {k} " + "x" * (k % 200))
        r = c.getresponse(); r.read()
        assert r.status == 200, r.status
        last = int(r.getheader("X-Lsn"))
    return last

for i in range(3):
    up(i)
# The primary is up before it has reached its replicas: wait for both.
end = time.time() + 120
while not all(p["connected"] for p in status(0)["peers"]):
    if time.time() > end:
        raise SystemExit(f"FAIL  the primary did not reach its replicas: {status(0)}")
    time.sleep(0.5)

# 1 ---------------------------------------------------------------------
lsn = put(0, "hello", "core")
for i in (1, 2):
    s, v, h = req(i, "GET", f"/kv/hello?after={lsn}")
    if s != 200 or v != "core":
        raise SystemExit(f"FAIL  replica {i}, bookmark {lsn}: {s} {v!r}")
writes(0, "a", 100)
# A write sent to a replica VM: passed on to the primary, answered back.
for i in (1, 2):
    s, d, h = req(i, "PUT", f"/kv/via{i}", f"vm {i}")
    if s != 200 or h.get("X-Role") != "replica":
        raise SystemExit(f"FAIL  a write sent to replica VM {i}: {s} {d!r} {h}")
    s0, v0, _ = req(0, "GET", f"/kv/via{i}")
    if (s0, v0) != (200, f"vm {i}"):
        raise SystemExit(f"FAIL  a write passed on by VM {i} is not on the primary: {s0} {v0!r}")
st = same_pages([0, 1, 2], "after 103 writes")
wa = " (each answered once on all three)" if WA else ""
print(f"ok    1. 101 writes on the primary VM reached both replica VMs over {os.environ['VIA']}{wa}; bookmark reads see them; "
      f"a write sent to each replica VM was passed on to the primary; identical page for page at position {st['lsn']}")

# 2 ---------------------------------------------------------------------
kill_vm(2)
how2 = ""
if WA:
    # Writes stop at once (503) until VM 2 is removed by hand.
    wait("writes to stop with VM 2 down", lambda: req(0, "PUT", "/kv/down", "x")[0] == 503)
    remove(0, 2)
    t0 = time.time()
    wait("writes without VM 2", lambda: req(0, "PUT", "/kv/removed", "x")[0] == 200)
    how2 = f" (write-all: writes refused until it was removed, then answered {time.time() - t0:.1f} s later; it rejoined by itself)"
writes(0, "b", 50)
open(os.environ["TMP"] + "/reboot", "w").write("2 0\n")
while os.path.exists(os.environ["TMP"] + "/reboot"):
    time.sleep(0.2)
s2 = up(2)
print(f"      replica VM 2 booted again from its disk at position {s2['lsn']}", flush=True)
if WA:
    wait("VM 2 to rejoin", lambda: set_of(0)[2] == "in")
st = same_pages([0, 1, 2], "after a replica VM restart")
print(f"ok    2. a replica VM killed and booted again kept its database on its {os.environ['HOW'][:-1]} and caught up{how2}; identical at {st['lsn']}")

# 3 ---------------------------------------------------------------------
kill_vm(0)
time.sleep(1)
s1, s2 = status(1), status(2)
best = 1 if (s1["lsn"], s1["lsn_term"]) >= (s2["lsn"], s2["lsn_term"]) else 2
s, d, _ = req(best, "POST", "/promote")
assert s == 200, d
if WA:
    # Writes wait for every node of the new primary's set: the dead one
    # is removed, and its leases run out.
    remove(best, 0)
    wait("writes on the promoted VM", lambda: req(best, "PUT", "/kv/after-failover", "yes")[0] == 200)
else:
    put(best, "after-failover", "yes")
other = 3 - best
# The other replica passes writes on once it follows the new primary (over
# gRPC that waits for the new primary's link to it); until then it would
# pass them to the dead one and answer 503.
wait(f"replica VM {other} to follow VM {best}", lambda: status(other)["primary"] == best)
s, d, h = req(other, "PUT", "/kv/via-after", "yes")
if s != 200:
    raise SystemExit(f"FAIL  a write sent to replica VM {other} after the failover: {s} {d!r}")
open(os.environ["TMP"] + "/reboot", "w").write(f"0 {best}\n")
while os.path.exists(os.environ["TMP"] + "/reboot"):
    time.sleep(0.2)
up(0)
if WA:
    wait("the old primary to rejoin", lambda: set_of(best)[0] == "in")
st = same_pages([0, 1, 2], "after failover")
if status(0)["role"] != "replica":
    raise SystemExit("FAIL  the old primary did not come back as a replica")
print(f"ok    3. primary VM killed; replica {best} promoted{' (the dead primary removed on it)' if WA else ''} and took writes, "
      f"a write sent to the other replica too; the old primary booted again as a replica and caught up; identical at {st['lsn']}")

# 4 ---------------------------------------------------------------------
n, t0 = 100, time.time()
writes(best, "c", n)
dt = time.time() - t0
t1 = time.time()
settle([0, 1, 2])
sync = os.environ.get("SQLREP_SYNC", "full")
where = "region" if os.environ["HOW"] == "raw regions" else "volume"
how = f"each commit flushed to the {where}" if sync == "full" else f"flushed to the {where} at checkpoints"
if os.environ.get("SQLREP_DURABLE"):
    how += ", each answered once the archive held it"
if WA:
    how += ", each answered once on all three VMs"
if os.environ["S3PORT"]:
    end = time.time() + 120
    while True:
        a = status(best)["archive"]
        if a and a["lag"] == 0 and a["queued"] == 0:
            break
        if time.time() > end:
            raise SystemExit(f"FAIL  the primary's archive did not catch up: {a}")
        time.sleep(0.3)
    env = dict(os.environ, AWS_ACCESS_KEY_ID="lab", AWS_SECRET_ACCESS_KEY="lab-secret")
    p = subprocess.run([os.environ["HOSTBIN"], "restore", f"archive=s3://lab/core1?endpoint=127.0.0.1:{os.environ['S3PORT']}",
                        f"dir={os.environ['TMP']}/restored", f"check=127.0.0.1:{HTTP[best]}"], capture_output=True, text=True, env=env)
    if p.returncode != 0:
        raise SystemExit(f"FAIL  restore from the archive: {p.stdout} {p.stderr}")
    print(f"ok    archive: the primary VM uploaded to S3 ({a['uploads']} objects); restored on the host, identical page for page "
          f"to the primary in its VM ({p.stdout.splitlines()[0].split(';')[0]})")
print(f"ok    4. under QEMU's emulation, sync={sync}: {n / dt:.0f} writes/s on the primary (one client, {how}); "
      f"replicas level {1000 * (time.time() - t1):.0f} ms after the last write")
PY
then
  for i in 0 1 2; do echo "--- VM $i"; tail -40 "$tmp/vm$i.log"; done
  echo "FAIL  replicated SQLite on the core"
  exit 1
fi &
check=$!
# Reboot requests from the check (a VM's number and the primary it boots
# under), so the VMs stay this shell's children.
while kill -0 $check 2>/dev/null; do
  if [[ -f $tmp/reboot ]]; then
    read -r i p < "$tmp/reboot"
    wait "${pids[$i]}" 2>/dev/null || true
    boot "$i" "$p"
    rm -f "$tmp/reboot"
  fi
  sleep 0.2
done
wait $check
for i in 0 1 2; do grep -aq "sqlrep $i: serving HTTP" "$tmp/vm$i.log" || { echo "FAIL  VM $i: no sqlrep"; exit 1; }; done
echo "ok    replicated SQLite on the core: three VMs, $via, $how${SQLREP_WRITEALL:+, write-all}"
