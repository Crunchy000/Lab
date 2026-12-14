#!/usr/bin/env bash
# Three object store nodes on the core: three VMs, each the core with one
# app, linux/objstore, on its own TCP and its own raw disk region, one of
# three (node=, peers=: 2-of-3 writes and reads). The nodes reach each
# other through the host (10.0.2.2, a forwarded cluster port each); the
# host talks S3 to each through another forwarded port.
#
#   1. written through one VM, read through the others: objects, versions,
#      a delete, a listing, a 6 MiB multipart object;
#   2. VM 2 killed (QEMU killed): writes and reads go on through VMs 0 and
#      1; VM 2 booted again from its disk catches up on its own;
#   3. the fence: raised through one VM, the old writer refused through
#      another, read by a probe through the third.
#
# OBJSTORE_WRITEALL=1: write-all, read-one (objstore writeall, lease=
# OBJSTORE_LEASE ms, 2000): every put on all three VMs when acknowledged.
# In step 2 puts are refused until VM 2 is removed by hand (through VM 0,
# which tells VM 1); then VM 0 is killed and booted again and still has
# VM 2 out (its superblock's note on /dev/region); VM 2 booted again
# rejoins both by itself.
set -euo pipefail
# To fix: this runs Linux programs on the core, which has no Linux layer
# any more (core/ROADMAP.md, "Removing the Linux layer").
echo "objcluster.sh: to fix: the core has no Linux layer (core/ROADMAP.md)" >&2
exit 2
cd "$(dirname "$0")"
cargo build --release --features isolation,linux -q
(cd linux/objstore && cargo build --release -q --target aarch64-unknown-linux-musl)
app=linux/objstore/target/aarch64-unknown-linux-musl/release/objstore
tmp="$(mktemp -d)"
declare -a pids S3P CLP
cleanup() { for p in "${pids[@]:-}"; do [[ -n $p ]] && kill -KILL "$p" 2>/dev/null || true; done; rm -rf "$tmp"; }
trap cleanup EXIT
tar --format=ustar --owner=0 --group=0 -C linux/rootfs -cf "$tmp/base.tar" .
wa=""
[[ -n ${OBJSTORE_WRITEALL:-} ]] && wa=" writeall lease=${OBJSTORE_LEASE:-2000}"
for i in 0 1 2; do
  S3P[$i]=$(./port.sh)
  CLP[$i]=$(./port.sh)
  truncate -s 200M "$tmp/disk$i.img"
done

boot() { # node
  local i=$1 peers="" outs=""
  for j in 0 1 2; do
    [[ $j == "$i" ]] && continue
    peers+="${peers:+,}10.0.2.2:${CLP[$j]}"
  done
  printf 'net=9000,9001 objstore port=9000 cport=9001 node=%s peers=%s extent=8 key=objkey secret=objsecret0123456789%s tcp=own out=%s region=128 mem=256 restarts=0\0' \
    "$i" "$peers" "$wa" "$peers" > "$tmp/cmd$i"
  "${QEMU_AARCH64:-qemu-system-aarch64}" -M virt,highmem-ecam=off -cpu cortex-a57 -m 512M -smp 1 -display none \
    -nodefaults -no-reboot -serial "file:$tmp/vm$i.log" -semihosting-config enable=on,target=native \
    -kernel "${CORE_KERNEL:-target/aarch64-unknown-none/release/core}" \
    -object rng-random,id=rng0,filename=/dev/urandom -device virtio-rng-pci,rng=rng0 \
    -drive "file=$tmp/disk$i.img,if=none,format=raw,id=d0,cache=writeback" -device virtio-blk-pci,drive=d0 \
    -device "loader,file=$app,addr=0x47000000,force-raw=on" \
    -device "loader,file=$tmp/base.tar,addr=0x46000000,force-raw=on" \
    -device "loader,file=$tmp/cmd$i,addr=0x46ff0000,force-raw=on" \
    -netdev "user,id=n0,hostfwd=tcp:127.0.0.1:${S3P[$i]}-:9000,hostfwd=tcp:127.0.0.1:${CLP[$i]}-:9001" \
    -device virtio-net-pci,romfile=,netdev=n0 > /dev/null 2>&1 &
  pids[$i]=$!
  disown "${pids[$i]}" 2>/dev/null || true
}
up() { # node
  for _ in $(seq 600); do
    grep -aq "objstore: listening" "$tmp/vm$1.log" 2>/dev/null && return 0
    sleep 0.2
  done
  echo "FAIL  node $1 did not come up"; tail -30 "$tmp/vm$1.log"; exit 1
}
for i in 0 1 2; do boot "$i"; done
for i in 0 1 2; do up "$i"; done

export S3P0=${S3P[0]} S3P1=${S3P[1]} S3P2=${S3P[2]} TMP="$tmp" WA="${OBJSTORE_WRITEALL:-}"
step() { # what to run: a python step against the three nodes
  PYTHONPATH=linux/objstore/test python3 - "$1" <<'PY'
import json, os, sys, time, urllib.request
from botocore.exceptions import ClientError
from s3test import client, code, fenced_put
P = [int(os.environ[f"S3P{i}"]) for i in range(3)]
c = [client(f"http://127.0.0.1:{p}") for p in P]
WA = bool(os.environ["WA"])

def stats(i):
    r = urllib.request.Request(f"http://127.0.0.1:{P[i]}/_objstore/stats", headers={"x-objstore-secret": "objsecret0123456789"})
    return json.loads(urllib.request.urlopen(r, timeout=20).read())

def admin(i, what):
    r = urllib.request.Request(f"http://127.0.0.1:{P[i]}/_objstore/{what}", method="POST", headers={"x-objstore-secret": "objsecret0123456789"})
    return urllib.request.urlopen(r, timeout=60).read().decode()

def set_of(i):
    return {m["node"]: m["state"] for m in stats(i)["writeall"]["set"]}

def wait(what, cond, t=180):
    end = time.time() + t
    while time.time() < end:
        try:
            if cond():
                return
        except (OSError, ClientError, KeyError):
            pass
        time.sleep(0.5)
    check(False, f"timed out waiting for {what}")

def put_ok(i, k, body):
    try:
        c[i].put_object(Bucket="data", Key=k, Body=body)
        return True
    except ClientError as e:
        check(code(e) == "ServiceUnavailable", f"a put through VM {i}: {code(e)}")
        return False

def get(i, k, **kw):
    return c[i].get_object(Bucket="data", Key=k, **kw)["Body"].read()

def check(cond, msg):
    if not cond:
        print(f"FAIL  {msg}"); sys.exit(1)

if sys.argv[1] == "one":
    if WA:
        wait("every VM's lease", lambda: all(stats(i)["writeall"]["lease"] for i in range(3)))
    c[0].create_bucket(Bucket="data")
    objs = {}
    for n in range(12):
        body = os.urandom([10, 5000, 300_000, 1_200_000][n % 4])
        c[n % 3].put_object(Bucket="data", Key=f"obj/{n:02}", Body=body)
        objs[f"obj/{n:02}"] = body
        check(get((n + 1) % 3, f"obj/{n:02}") == body, f"obj/{n:02} written on VM {n % 3}, read on VM {(n + 1) % 3}")
    c[1].delete_object(Bucket="data", Key="obj/00")
    try:
        c[2].head_object(Bucket="data", Key="obj/00")
        check(False, "a delete on VM 1 not seen on VM 2")
    except ClientError as e:
        check(code(e) in ("404", "NoSuchKey"), code(e))
    keys = [o["Key"] for o in c[2].list_objects_v2(Bucket="data", Prefix="obj/")["Contents"]]
    check(keys == sorted(objs)[1:], keys)
    c[2].create_bucket(Bucket="vers")
    c[0].put_bucket_versioning(Bucket="vers", VersioningConfiguration={"Status": "Enabled"})
    vids = [c[i % 3].put_object(Bucket="vers", Key="k", Body=f"{i}".encode())["VersionId"] for i in range(3)]
    check([v["VersionId"] for v in c[1].list_object_versions(Bucket="vers")["Versions"]] == vids[::-1], "versions from three VMs")
    import io
    from boto3.s3.transfer import TransferConfig
    big = os.urandom(6 << 20)
    c[1].upload_fileobj(io.BytesIO(big), "data", "multi", Config=TransferConfig(multipart_threshold=5 << 20, multipart_chunksize=5 << 20))
    check(get(0, "multi") == big, "multipart through VM 1 read through VM 0")
    print("ok    written through one VM, read through the others: 12 objects, a delete, a listing, versions from three VMs, a multipart object")
elif sys.argv[1] == "down":
    if WA:
        wait("puts refused with VM 2 down", lambda: not put_ok(0, "probe", b"x"))
        said = admin(0, "remove?node=2")
        check("node 2 removed" in said, said)
        wait("VM 2 out on VMs 0 and 1", lambda: set_of(0)[2] == "out" and set_of(1)[2] == "out")
    for n in range(8):
        c[n % 2].put_object(Bucket="data", Key=f"down/{n}", Body=b"y" * (n + 1) * 1000)
        check(get((n + 1) % 2, f"down/{n}") == b"y" * (n + 1) * 1000, f"down/{n} with VM 2 down")
    print("ok    VM 2 killed: " + ("puts refused until it was removed by hand through VM 0; then " if WA else "") +
          "writes and reads go on through VMs 0 and 1")
elif sys.argv[1] == "restarted":
    check(set_of(0)[2] == "out", f"VM 2, removed, is back in on VM 0 after a reboot: {set_of(0)}")
    wait("a put through VM 0 after its reboot", lambda: put_ok(0, "down/after-reboot", b"z"))
    check(get(1, "down/after-reboot") == b"z", "a put through the rebooted VM 0 read through VM 1")
    print("ok    VM 0 killed and booted again: VM 2 still out (kept in its superblock), puts acknowledged without it")
elif sys.argv[1] == "back":
    if WA:
        wait("VM 2 to rejoin both", lambda: set_of(0)[2] == "in" and set_of(1)[2] == "in" and stats(2)["writeall"]["lease"])
    t = time.time()
    while time.time() - t < 180:
        ss = [stats(i) for i in range(3)]
        if all((s["versions"], s["tombstones"]) == (ss[0]["versions"], ss[0]["tombstones"]) for s in ss):
            break
        time.sleep(1)
    check(all((s["versions"], s["tombstones"]) == (ss[0]["versions"], ss[0]["tombstones"]) for s in ss), f"VM 2 did not catch up: {ss}")
    check(get(2, "down/7") == b"y" * 8000, "what VM 2 missed, read through it")
    print(f"ok    VM 2 booted again from its disk: caught up on its own ({ss[0]['versions']} versions on each VM)")
    c[0].create_bucket(Bucket="fence")
    r1, r2 = 2 << 8 | 1, 3 << 8 | 2
    check(fenced_put(c[0], "fence", f"db/fence/{r1:020}", f"db/={r1}")[0] is None, "raise through VM 0")
    check(fenced_put(c[2], "fence", f"db/fence/{r2:020}", f"db/={r2}")[0] is None, "a new term through VM 2")
    cc, m = fenced_put(c[1], "fence", "db/log/1", f"db/={r1}", b"stale")
    check(cc == "FencedOut" and f"epoch={r2}" in m, f"the old writer through VM 1: {cc} {m}")
    cc, m = fenced_put(c[0], "fence", "db/fence/probe", "db/=0")
    check(cc == "FencedOut" and f"epoch={r2}" in m, f"a probe through VM 0: {cc} {m}")
    print("ok    fence: raised through one VM, the old writer refused through another, read by a probe through the third")
PY
}
step one || { tail -20 "$tmp"/vm*.log; exit 1; }
kill -KILL "${pids[2]}"; pids[2]=""
mv "$tmp/vm2.log" "$tmp/vm2-1.log"
step down || { tail -20 "$tmp"/vm*.log; exit 1; }
if [[ -n $wa ]]; then
  kill -KILL "${pids[0]}"; pids[0]=""
  mv "$tmp/vm0.log" "$tmp/vm0-1.log"
  boot 0; up 0
  step restarted || { tail -20 "$tmp"/vm*.log; exit 1; }
fi
boot 2; up 2
step back || { tail -20 "$tmp"/vm*.log; exit 1; }
n=$(cat "$tmp"/vm*.log | grep -ac "panicked at" || true)
[ "$n" = 0 ] || { echo "FAIL  an app panicked"; grep -a panicked "$tmp"/vm*.log; exit 1; }
mode="2-of-3 writes and reads"; [[ -n $wa ]] && mode="write-all, read-one, a removal kept through a reboot"
echo "ok    three object store nodes on the core: $mode, a VM killed and caught up, the fence"
