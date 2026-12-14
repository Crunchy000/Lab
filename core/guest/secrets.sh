#!/usr/bin/env bash
# Environment variables and per-tenant secrets. The base image holds
# /secrets/1/ and /secrets/2/. Process A (tenant 1) gets its environment
# from a public file and from its own tenant's secrets; process B (tenant 2)
# from its own. Each prints its environment, reads its own secret, tries the
# other tenant's and lists /secrets (granted read-only, `dir=`: each sees
# its own tenant's part of it). A third process, C (tenant 1), names
# tenant 2's environment file and must start without it. A fourth, D, loads a
# 200 KiB environment (under the 256 KiB limit) and E one over it. Each is
# the capability task `probe` (guest/linux/probe).
#
# Then two boots that must not start, because a process would be in a tenant
# nobody wrote on its command line (and would read that tenant's secrets): a
# process with no tenant=, whose tenant is its own number, beside a process
# that names that number; and a tenant= that is not a number from 0 to 255.
# Then two that must not start because a tenant cap would cap nothing:
# tenant_udp= (no capability task holds a UDP socket) and tenant_tcp= (a
# task's TCP sockets are in its own memory).
set -euo pipefail
cd "$(dirname "$0")"
cargo build --release --features isolation -q
(cd linux/probe && cargo build --release -q)
probe=linux/probe/target/aarch64-unknown-none/release/probe
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
cp -r linux/rootfs "$tmp/root"
mkdir -p "$tmp/root/etc/env" "$tmp/root/secrets/1" "$tmp/root/secrets/2"
printf '# shared by everyone\nAPP_MODE=production\nREGION=eu\n\n' > "$tmp/root/etc/env/common"
printf 'DB_PASSWORD=one-s3cret\nREGION=us\n' > "$tmp/root/secrets/1/env"
printf 'DB_PASSWORD=two-s3cret\n' > "$tmp/root/secrets/2/env"
echo "tenant-one-db" > "$tmp/root/secrets/1/db"
echo "tenant-two-db" > "$tmp/root/secrets/2/db"
python3 -c "
import sys
open(sys.argv[1], 'w').write(''.join(f'BIG{i}=' + 'x' * 190 + '\n' for i in range(1000)))
open(sys.argv[2], 'w').write(''.join(f'BIG{i}=' + 'x' * 190 + '\n' for i in range(1400)))
" "$tmp/root/etc/env/big" "$tmp/root/etc/env/huge"
tar --format=ustar --owner=0 --group=0 -C "$tmp/root" -cf "$tmp/base.tar" .
printf 'abi=cap dir=/secrets::/secrets:ro probe secrets A 1 2 tenant=1 env=/etc/env/common env=/secrets/1/env\0' > "$tmp/cmd0"
printf 'abi=cap dir=/secrets::/secrets:ro image=0 probe secrets B 2 1 tenant=2 env=/etc/env/common env=/secrets/2/env\0' > "$tmp/cmd1"
printf 'abi=cap image=0 probe secrets C 1 2 tenant=1 env=/secrets/2/env\0' > "$tmp/cmd2"
printf 'abi=cap image=0 probe secrets D 3 1 tenant=3 env=/etc/env/big\0' > "$tmp/cmd3"
printf 'abi=cap image=0 probe secrets E 4 1 tenant=4 env=/etc/env/huge\0' > "$tmp/cmd4"
log="$tmp/serial.log"
timeout 240 "${QEMU_AARCH64:-qemu-system-aarch64}" -M virt,highmem-ecam=off -cpu cortex-a57 -m 768M ${QEMU_SMP:+-smp $QEMU_SMP} -display none \
  -nodefaults -no-reboot -serial "file:$log" -semihosting-config enable=on,target=native \
  -kernel "${CORE_KERNEL:-target/aarch64-unknown-none/release/core}" \
  -device "loader,file=$probe,addr=0x47000000,force-raw=on" \
  -device "loader,file=$tmp/base.tar,addr=0x46000000,force-raw=on" \
  -device "loader,file=$tmp/cmd0,addr=0x46ff0000,force-raw=on" \
  -device "loader,file=$tmp/cmd1,addr=0x46ff1000,force-raw=on" \
  -device "loader,file=$tmp/cmd2,addr=0x46ff2000,force-raw=on" \
  -device "loader,file=$tmp/cmd3,addr=0x46ff3000,force-raw=on" \
  -device "loader,file=$tmp/cmd4,addr=0x46ff4000,force-raw=on" \
  \
  -object rng-random,id=rng0,filename=/dev/urandom -device virtio-rng-pci,rng=rng0 || true

python3 - "$log" <<'PY'
import sys
text = open(sys.argv[1], errors="replace").read()
def lines(p):
    return [l.split(": ", 1)[1].strip() for l in text.splitlines() if l.startswith(f"secrets-probe {p}: ")]
def need(cond, what):
    if not cond:
        print(text[-4000:])
        sys.exit(f"FAIL  {what}")
    print(f"ok    {what}")
A, B, C, D, E = (lines(p) for p in "ABCDE")
need("env APP_MODE=production" in A and "env REGION=us" in A and "env DB_PASSWORD=one-s3cret" in A,
     "A got the public file and its tenant's secrets, the later file winning")
need("env DB_PASSWORD=two-s3cret" in B and "env REGION=eu" in B, "B got its own tenant's environment")
need("own Ok(\"tenant-one-db\")" in A and "own Ok(\"tenant-two-db\")" in B, "each reads its own tenant's secret")
need("other Err(ENOENT)" in A and "other Err(ENOENT)" in B, "neither can read the other tenant's secret (ENOENT)")
need("listing [\"1\"]" in A and "listing [\"2\"]" in B, "each lists only its own directory under /secrets")
need(not any(l.startswith("env DB_PASSWORD") for l in C)
     and "core: process 2: environment file /secrets/2/env not loaded: no such file" in text,
     "C cannot take another tenant's environment file")
need("0 variables, 0 bytes" in C, "C started with an empty environment")
need(any(l.startswith("1000 variables") for l in D), "D got a 1000-variable environment (about 200 KiB)")
need("environment file /etc/env/huge not loaded" in text and "0 variables, 0 bytes" in E,
     "E's environment over 256 KiB was refused and it still started")
need("one-s3cret" not in "\n".join(l for l in text.splitlines() if l.startswith("core:")),
     "the core never logs a value")
PY
echo "ok    environment variables and per-tenant secrets"

unstarted() { # what, the core's reason, process 0's command line, process 1's
  printf '%s\0' "$3" > "$tmp/t0"
  printf '%s\0' "$4" > "$tmp/t1"
  timeout 60 "${QEMU_AARCH64:-qemu-system-aarch64}" -M virt,highmem-ecam=off -cpu cortex-a57 -m 512M ${QEMU_SMP:+-smp $QEMU_SMP} -display none \
    -nodefaults -no-reboot -serial "file:$tmp/t.log" -semihosting-config enable=on,target=native \
    -kernel "${CORE_KERNEL:-target/aarch64-unknown-none/release/core}" \
    -device "loader,file=$probe,addr=0x47000000,force-raw=on" \
    -device "loader,file=$tmp/base.tar,addr=0x46000000,force-raw=on" \
    -device "loader,file=$tmp/t0,addr=0x46ff0000,force-raw=on" \
    -device "loader,file=$tmp/t1,addr=0x46ff1000,force-raw=on" \
    \
    -object rng-random,id=rng0,filename=/dev/urandom -device virtio-rng-pci,rng=rng0 || true
  if grep -aq "secrets-probe" "$tmp/t.log"; then
    grep -a "secrets-probe\|^FAIL" "$tmp/t.log"
    echo "FAIL  $1: the machine started"
    exit 1
  fi
  grep -aqF "FAIL  core: $2" "$tmp/t.log" || { cat "$tmp/t.log"; echo "FAIL  $1: the core did not stop with: $2"; exit 1; }
  echo "ok    $1: the machine does not start"
}
# B is process 1 and names no tenant, so it would be tenant 1: A's tenant.
unstarted "a process with no tenant=, whose number another process names" \
  "process 1 names no tenant, so it is tenant 1, and process 0 says tenant=1" \
  "abi=cap probe secrets A 1 2 tenant=1 env=/secrets/1/env" "abi=cap image=0 probe secrets B 1 2 env=/secrets/1/env"
# 256 is not a tenant number. Read as "no tenant=", it would make B tenant 1 again.
unstarted "a tenant= that is not a number from 0 to 255" \
  "process 1: tenant=256 is not a number from 0 to 255" \
  "abi=cap probe secrets A 1 2 tenant=1 env=/secrets/1/env" "abi=cap image=0 probe secrets B 1 2 tenant=256 env=/secrets/1/env"
echo "ok    no process is in a tenant its command line does not name"
# Caps that would hold nothing back stop the boot rather than be taken in
# silence: no capability task holds a UDP socket, and its TCP sockets are
# in its own memory.
unstarted "a tenant_udp= cap (capability tasks have no UDP)" \
  "tenant 1: tenant_udp= is gone with the Linux layer" \
  "abi=cap probe secrets A 1 2 tenant=1 tenant_udp=6 env=/secrets/1/env" "abi=cap image=0 probe secrets B 1 2 tenant=2 env=/secrets/1/env"
unstarted "a tenant_tcp= cap (a task's TCP is in its own memory)" \
  "tenant 1: tenant_tcp= is gone with netd" \
  "abi=cap probe secrets A 1 2 tenant=1 tenant_tcp=6 env=/secrets/1/env" "abi=cap image=0 probe secrets B 1 2 tenant=2 env=/secrets/1/env"
echo "ok    tenant caps that would cap nothing stop the boot"
