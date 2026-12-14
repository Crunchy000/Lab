#!/usr/bin/env bash
# S3-compatible object storage on the core: one VM runs the core with one
# app, linux/objstore (its own TCP), keeping its objects on a raw disk
# region (region=256 MiB, /dev/region) of a write-back virtio-blk disk.
# The host talks S3 to it through a forwarded port with boto3.
#
#   1. the whole S3 suite (linux/objstore/test/s3test.py, no crash part);
#   2. the VM is killed (QEMU killed, no shutdown) and booted again from
#      its disk: every object and version is there;
#   3. put rates and a GET rate under QEMU (printed, not checked).
#
# OBJSTORE_DISK=NVMe puts the disk on an NVMe controller.
set -euo pipefail
# To fix: this runs Linux programs on the core, which has no Linux layer
# any more (core/ROADMAP.md, "Removing the Linux layer").
echo "objstore.sh: to fix: the core has no Linux layer (core/ROADMAP.md)" >&2
exit 2
cd "$(dirname "$0")"
cargo build --release --features isolation,linux -q
(cd linux/objstore && cargo build --release -q --target aarch64-unknown-linux-musl)
app=linux/objstore/target/aarch64-unknown-linux-musl/release/objstore
case "${OBJSTORE_DISK:-virtio-blk}" in
  virtio-blk) disk=virtio-blk-pci ;;
  NVMe) disk=nvme,serial=lab-nvme0 ;;
  *) echo "OBJSTORE_DISK must be virtio-blk or NVMe"; exit 2 ;;
esac
tmp="$(mktemp -d)"
qpid=""
cleanup() { [[ -n $qpid ]] && kill -KILL "$qpid" 2>/dev/null || true; rm -rf "$tmp"; }
trap cleanup EXIT
tar --format=ustar --owner=0 --group=0 -C linux/rootfs -cf "$tmp/base.tar" .
truncate -s 300M "$tmp/disk.img"
port=$(./port.sh)
printf 'net=9000 objstore port=9000 extent=16 key=objkey secret=objsecret0123456789 tcp=own region=256 mem=256 restarts=0\0' > "$tmp/cmd0"
boot() {
  "${QEMU_AARCH64:-qemu-system-aarch64}" -M virt,highmem-ecam=off -cpu cortex-a57 -m 1024M -smp 1 -display none \
    -nodefaults -no-reboot -serial "file:$tmp/vm.log" -semihosting-config enable=on,target=native \
    -kernel "${CORE_KERNEL:-target/aarch64-unknown-none/release/core}" \
    -object rng-random,id=rng0,filename=/dev/urandom -device virtio-rng-pci,rng=rng0 \
    -drive "file=$tmp/disk.img,if=none,format=raw,id=d0,cache=writeback" -device "$disk,drive=d0" \
    -device "loader,file=$app,addr=0x47000000,force-raw=on" \
    -device "loader,file=$tmp/base.tar,addr=0x46000000,force-raw=on" \
    -device "loader,file=$tmp/cmd0,addr=0x46ff0000,force-raw=on" \
    -netdev "user,id=n0,hostfwd=tcp:127.0.0.1:$port-:9000" \
    -device virtio-net-pci,romfile=,netdev=n0 > /dev/null 2>&1 &
  qpid=$!
  disown "$qpid" 2>/dev/null || true
  for _ in $(seq 600); do
    grep -aq "objstore: listening" "$tmp/vm.log" 2>/dev/null && return 0
    if ! kill -0 "$qpid" 2>/dev/null; then break; fi
    sleep 0.2
  done
  echo "FAIL  the object store did not come up"; tail -30 "$tmp/vm.log"; exit 1
}
boot
grep -a "volumes:\|objstore:" "$tmp/vm.log" | sed 's/^/      /'
export S3TEST_ENDPOINT="http://127.0.0.1:$port"
python3 linux/objstore/test/s3test.py || { tail -30 "$tmp/vm.log"; exit 1; }

python3 - <<'PY'
import boto3, os
from botocore.config import Config
s3 = boto3.client("s3", endpoint_url=os.environ["S3TEST_ENDPOINT"], aws_access_key_id="objkey", aws_secret_access_key="objsecret0123456789",
                  region_name="us-east-1", config=Config(s3={"addressing_style": "path"}, signature_version="s3v4"))
s3.put_object(Bucket="alpha", Key="before-kill", Body=b"x" * 3_000_000)
PY
kill -KILL "$qpid"; wait "$qpid" 2>/dev/null || true; qpid=""
mv "$tmp/vm.log" "$tmp/vm1.log"
boot
grep -a "objstore: /dev/region" "$tmp/vm.log" | sed 's/^/      after the kill: /'
PYTHONPATH=linux/objstore/test python3 - <<'PY'
import boto3, os
from botocore.config import Config
from s3test import fenced_put
s3 = boto3.client("s3", endpoint_url=os.environ["S3TEST_ENDPOINT"], aws_access_key_id="objkey", aws_secret_access_key="objsecret0123456789",
                  region_name="us-east-1", config=Config(s3={"addressing_style": "path"}, signature_version="s3v4"))
c, m = fenced_put(s3, "fence", "db/log/9", "db/=513")
assert c == "FencedOut" and "epoch=770" in m, (c, m)
assert s3.get_object(Bucket="alpha", Key="before-kill")["Body"].read() == b"x" * 3_000_000
assert s3.head_object(Bucket="alpha", Key="multi.bin")["ContentLength"] == 23 * (1 << 20) + 777
vs = s3.list_object_versions(Bucket="vers")["Versions"]
assert len(vs) == 2, vs
print("ok    the VM killed and booted again from its disk: objects, the multipart object, versions and the fence are all there")
PY
if [[ -z ${OBJSTORE_NO_BENCH:-} ]]; then
  python3 linux/objstore/test/s3test.py bench
fi
n=$(cat "$tmp/vm.log" "$tmp/vm1.log" | grep -ac "panicked at" || true)
[ "$n" = 0 ] || { echo "FAIL  the app panicked"; grep -a panicked "$tmp"/vm*.log; exit 1; }
echo "ok    S3-compatible object storage on the core, on a raw disk region"
