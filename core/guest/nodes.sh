#!/usr/bin/env bash
# The lab's storage cluster on the core, as the AWS native nodes run it:
# three VMs, each the core with objstore and sqlrep (images/node-stage.sh,
# the stage the Graviton `node` image holds), each knowing the others only
# by the fixed addresses 10.42.1.51, 10.42.2.51 and 10.42.3.51 and finding its own id by
# its own address (nodes=). Only the address differs between the VMs.
#
# Each VM has QEMU's user network as 10.42.0.0/16, its own address fixed
# (ip=); the other two nodes' ports (7000, 8080, 9100) are QEMU guest
# forwards at their addresses, which reach the other VMs' host forwards.
# So each node sees the same addresses it would on AWS.
#
#   1. each node took its id from its address: objstore node N and sqlrep
#      N at 10.42.(N+1).51 (their consoles);
#   2. then aws/driver/nodecheck.py, as lab-aws boot-cluster runs it on
#      AWS: every objstore holds a lease, sqlrep's primary takes writes,
#      objects and SQL writes reach all three nodes, databases identical
#      page for page, and timings (printed).
#
# Needs nc (netcat) for the guest forwards. NODE_FLAGS (images/node-stage.sh)
# passes words to the core: NODE_FLAGS="lockstats=on netpoll=on" polls the
# card as an ENA is polled on AWS.
set -euo pipefail
# To fix: this runs Linux programs on the core, which has no Linux layer
# any more (core/ROADMAP.md, "Removing the Linux layer").
echo "nodes.sh: to fix: the core has no Linux layer (core/ROADMAP.md)" >&2
exit 2
cd "$(dirname "$0")"
command -v nc > /dev/null || { echo "nodes.sh: needs nc (netcat)"; exit 1; }
cargo build --release --features isolation,linux -q
tmp="$(mktemp -d)"
# NODES_LOGS=DIR keeps the three consoles there.
cleanup() {
  pkill -KILL -f "file:$tmp/vm" 2>/dev/null || true
  [[ -n ${NODES_LOGS:-} ]] && mkdir -p "$NODES_LOGS" && cp "$tmp"/vm*.log "$NODES_LOGS"/ 2>/dev/null
  rm -rf "$tmp"
}
trap cleanup EXIT
declare -A P
for i in 0 1 2; do
  for p in 9000 9100 8080 7000; do P[$i,$p]=$(./port.sh); done
  ../images/node-stage.sh "$tmp/stage$i.img" "10.42.$((i + 1)).51/16" > /dev/null
  # Regions of 1024 and 256 MiB: a sparse 2 GiB disk each.
  python3 -c "open('$tmp/disk$i.img','wb').truncate(2 << 30)"
done
for i in 0 1 2; do
  me="10.42.$((i + 1)).51"
  net="user,id=n0,net=10.42.0.0/16,host=10.42.0.1,dhcpstart=10.42.0.100"
  for p in 9000 9100 8080 7000; do net+=",hostfwd=tcp:127.0.0.1:${P[$i,$p]}-$me:$p"; done
  for j in 0 1 2; do
    [[ $j == "$i" ]] && continue
    for p in 9100 8080 7000; do net+=",guestfwd=tcp:10.42.$((j + 1)).51:$p-cmd:nc 127.0.0.1 ${P[$j,$p]}"; done
  done
  "${QEMU_AARCH64:-qemu-system-aarch64}" -M virt,highmem-ecam=off -cpu cortex-a57 -m 1G -smp 1 -display none \
    -nodefaults -no-reboot -serial "file:$tmp/vm$i.log" -semihosting-config enable=on,target=native \
    -kernel "${CORE_KERNEL:-target/aarch64-unknown-none/release/core}" \
    -object rng-random,id=rng0,filename=/dev/urandom -device virtio-rng-pci,rng=rng0 \
    -drive "file=$tmp/disk$i.img,if=none,format=raw,id=d0,cache=writeback" -device virtio-blk-pci,drive=d0 \
    -device "loader,file=$tmp/stage$i.img,addr=0x46000000,force-raw=on" \
    -netdev "$net" -device virtio-net-pci,romfile=,netdev=n0 > "$tmp/qemu$i.err" 2>&1 &
done

# Each node took its id from its own address (the console says so), then
# the same checks lab-aws boot-cluster runs on AWS (aws/driver/nodecheck.py).
end=$((SECONDS + 600))
for i in 0 1 2; do
  until grep -aq "sqlrep $i: node $i of 3 (nodes=), at 10.42.$((i + 1)).51" "$tmp/vm$i.log" && grep -aq "objstore: node $i of 3" "$tmp/vm$i.log"; do
    if (( SECONDS > end )) || grep -aq "FAIL\|fatal\|powering off" "$tmp/vm$i.log"; then
      for j in 0 1 2; do echo "--- VM $j (10.42.$((j + 1)).51)"; tail -40 "$tmp/vm$j.log"; cat "$tmp/qemu$j.err"; done
      echo "FAIL  VM $i: objstore and sqlrep did not both take id $i from the address 10.42.$((i + 1)).51"
      exit 1
    fi
    sleep 0.5
  done
done
echo "ok    nodes: each VM took its id from its own address (objstore node N and sqlrep N at 10.42.(N+1).51)"
at=()
for i in 0 1 2; do at+=("127.0.0.1:${P[$i,9000]}:${P[$i,8080]}"); done
if ! python3 ../aws/driver/nodecheck.py "${at[@]}" wait=120; then
  for j in 0 1 2; do echo "--- VM $j (10.42.$((j + 1)).51)"; tail -40 "$tmp/vm$j.log"; done
  exit 1
fi
echo "nodes.sh: pass"
