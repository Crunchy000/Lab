#!/usr/bin/env bash
# The capability ABI (`svc #2`, cap.rs, ../CAPABI.md): a task limited to it
# with `abi=cap`, beside an ordinary Linux task.
#
#   1. `captest all` (linux/capabi, no std, no libc) makes every call of the
#      ABI and checks each answer, its errors included: arguments, stdout,
#      descriptors it does not hold, memory that is not its own, clocks,
#      random bytes, memory maps (never writable and executable), a poll
#      that sleeps on a clock, a thread and its join, futexes, closing a
#      descriptor. The std program (`hello`, Linux calls) runs to its end
#      beside it, so the Linux layer is untouched for everyone else.
#   2. The same with `clock_us=100`: every clock it can read is rounded to
#      100 µs and clock_res_get says so.
#   3. `captest linux` makes one Linux call (getpid): the core stops it
#      before the call is read, and says why. `captest native` makes one of
#      the core's native calls (svc #1): the same.
#   4. Words a capability task cannot use (region=) and any other `abi=`
#      stop the boot with the reason; with `tcp=own` it has its own TCP's
#      network descriptor (the gateway's).
set -euo pipefail
cd "$(dirname "$0")"
cargo build --release --features isolation,linux -q
(cd linux/capabi && cargo build --release -q)
(cd linux/hello && cargo build --release -q)
cap=linux/capabi/target/aarch64-unknown-none/release/captest
hello=linux/hello/target/aarch64-unknown-linux-musl/release/hello
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
tar --format=ustar --owner=0 --group=0 -C linux/rootfs -cf "$tmp/base.tar" .

# A network card for the boots that run their own TCP (`nic=(...)`).
nic=()

# boot CMDLINE...: one process per command line, process 0 the captest
# image and processes 1 and 2 the std program, until the machine powers off; its
# log in $tmp/serial.log.
boot() {
  local k=0
  local loaders=()
  for c in "$@"; do
    printf '%s\0' "$c" > "$tmp/cmd$k"
    loaders+=(-device "loader,file=$tmp/cmd$k,addr=$(printf '0x%x' $((0x46ff0000 + k * 0x1000))),force-raw=on")
    k=$((k + 1))
  done
  timeout 120 "${QEMU_AARCH64:-qemu-system-aarch64}" -M virt,highmem-ecam=off -cpu cortex-a57 -m 512M ${QEMU_SMP:+-smp $QEMU_SMP} -display none \
    -nodefaults -no-reboot -serial "file:$tmp/serial.log" -semihosting-config enable=on,target=native \
    -kernel "${CORE_KERNEL:-target/aarch64-unknown-none/release/core}" \
    -device "loader,file=$cap,addr=0x47000000,force-raw=on" \
    -device "loader,file=$hello,addr=0x47400000,force-raw=on" \
    -device "loader,file=$hello,addr=0x47800000,force-raw=on" \
    -device "loader,file=$tmp/base.tar,addr=0x46000000,force-raw=on" \
    "${loaders[@]}" "${nic[@]}" \
    -object rng-random,id=rng0,filename=/dev/urandom -device virtio-rng-pci,rng=rng0 || true
}

fail() {
  echo "FAIL  $1"
  echo "--- serial log, last 60 lines"
  tail -n 60 "$tmp/serial.log"
  exit 1
}

has() { grep -aq -- "$1" "$tmp/serial.log"; }

# 1. Every call, beside a Linux task.
boot "abi=cap restarts=0 captest all" "restarts=0 hello"
has "ok    abi: process 0 may use only the capability ABI" || fail "no abi line at boot"
grep -a '^ok    cap: \|^FAIL  cap: \|^cap: ' "$tmp/serial.log" || true
has "^FAIL  cap: " && fail "a capability check failed"
has "cap: all checks passed" || fail "captest did not finish"
n="$(grep -ac '^ok    cap: ' "$tmp/serial.log")"
[[ "$n" -ge 30 ]] || fail "only $n capability checks passed"
has "abi=cap: a system call outside" && fail "captest was stopped"
has "linux: unsupported syscall" && fail "a Linux call reached the Linux layer"
has "hello" || fail "the std program did not run beside it"
echo "ok    captest: $n checks of the capability ABI passed at EL0, beside a Linux task"

# 2. A coarse clock.
boot "abi=cap restarts=0 clock_us=100 captest all res=100000" "restarts=0 hello"
has "^FAIL  cap: " && fail "a check failed with clock_us=100"
has "ok    cap: clock_res_get is the task's resolution, and every clock is rounded to it" || fail "no clock resolution check"
echo "ok    captest: with clock_us=100 every clock is rounded to 100 µs and clock_res_get says so"

# 3. Any other system call stops the task, unread.
for mode in linux:0:172 native:1:1; do
  IFS=: read -r m abi num <<< "$mode"
  boot "abi=cap restarts=0 captest $m" "restarts=0 hello"
  has "abi=cap: a system call outside the capability ABI (ABI $abi, number $num), refused unread" || fail "captest $m was not stopped"
  has "FAIL  cap: the" && fail "captest $m: the call returned"
  has "FAIL  cap: the native call wrote this" && fail "captest $m: the native call wrote"
  echo "ok    captest $m: the core stopped it at its first call outside the capability ABI (ABI $abi)"
done

# 4. What a capability task cannot be given: a raw disk region, or
# another ABI. Its own TCP it may have (the gateway's): `net_open` then
# works, and the frames' calls answer.
boot "abi=cap region=4 captest all"
has "abi=cap with region=4: a capability task has no Linux calls to use it" || fail "abi=cap with region=4 was not refused"
boot "abi=wasm captest all"
has "abi=wasm: the one value is \`cap\`" || fail "abi=wasm was not refused"
echo "ok    abi=cap with region=, and abi=wasm, stop the boot with the reason"
nic=(-netdev user,id=n0 -device virtio-net-pci,romfile=,netdev=n0)
boot "net=8080 abi=cap tcp=own restarts=0 captest all own" "restarts=0 hello"
nic=()
has "^FAIL  cap: " && fail "a check failed with tcp=own"
has "ok    cap: net_open: its own TCP was granted (tcp=own)" || fail "net_open was refused with tcp=own"
has "ok    cap: net_block: a block of local ports for connections out" || fail "net_block gave no block with tcp=own"
has "cap: all checks passed" || fail "captest did not finish with tcp=own"
echo "ok    abi=cap with tcp=own: the network descriptor, its address, and its frames' calls (net_open, net_info, net_claim, net_take, net_send, net_block)"

# 5. Listeners and links (listen=, link=) that cannot be. Both ends are
# capability tasks: no Linux call reaches a tenant's handler.
for c in "restarts=0 listen=api hello|abi=cap captest all|listen=api is for a capability task" \
         "abi=cap listen=api captest all|restarts=0 hello|listen=api: no task links to it" \
         "abi=cap captest all|abi=cap image=0 link=api captest all|link=api: no task listens on api" \
         "abi=cap listen=api captest all|restarts=0 link=api hello|link=api is for a capability task (abi=cap): the gateway" \
         "abi=cap listen=api link=api captest all|abi=cap image=0 link=api captest all|link=api: a task does not link to its own listener" \
         "abi=cap listen=api captest all|abi=cap template=t link=api captest all|a template, clone, builder or runner accepts connections, it does not open them"; do
  IFS='|' read -r a b want <<< "$c"
  boot "$a" "$b"
  has "$want" || fail "not refused: $a / $b"
done
# Two linkers only if they are copies of one task on one port (a gateway
# per core): not two unrelated tasks, nor copies of different tenants.
boot "abi=cap listen=api captest all" "abi=cap image=0 link=api captest all" "abi=cap image=0 link=api captest all"
has "they are not copies of one task sharing a port" || fail "two unrelated tasks were both let link to api"
boot "abi=cap listen=api captest all" "abi=cap image=0 lambda=8090 tenant=1 link=api captest all" "abi=cap image=0 lambda=8090 tenant=2 link=api captest all"
has "they are not copies of one task sharing a port" || fail "copies of two tenants were both let link to api"
boot "abi=cap listen=api captest all" "abi=cap image=0 link=api link=api captest all"
has "link=api twice" || fail "link=api twice was not refused"
# Granted, a capability task's link_connect opens the link (the gateway's).
boot "abi=cap listen=api captest all" "abi=cap restarts=0 image=0 link=api captest all linked"
has "ok    link: process 1 may open connections to listener api of process 0" || fail "a capability task was not let link to api"
has "^FAIL  cap: " && fail "a check failed in a capability task that links"
has "ok    cap: fd_close of a link it opened" || fail "the capability task's link was not checked"
[[ "$(grep -ac 'cap: all checks passed' "$tmp/serial.log")" == 2 ]] || fail "captest did not finish beside a capability task that links"
echo "ok    listen= and link= only on capability tasks (link= not on a template or clone, nor to its own listener), several links only from copies of one task on one port: the boot stops otherwise"
