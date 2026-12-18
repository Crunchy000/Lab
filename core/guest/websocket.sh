#!/usr/bin/env bash
# WebSockets through the shared gateway (../CAPABI.md, "WebSockets"): the
# gateway (linux/relay) takes a WebSocket handshake only as RFC 6455 has
# it (the verified ../src/h1.rs), sends it to the tenant its Host names like
# any request, and when the handler answers 101 writes its own 101 with the
# accept value of the request's key (../src/gateway.rs); from then on the
# verified ../src/ws.rs turns the client's frames into records on that
# request's link and the handler's records into frames, answers pings,
# keeps the close handshake and the limits. The handler here is
# linux/dispatch's echo (`GET /ws`): two long-lived tenants and a template
# whose clone takes each socket.
#
# From the host, with a client written here from RFC 6455 (so that it can
# also send what a browser never would): the handshake and its accept
# value, the handler's own accept and extension dropped; echo of text,
# binary and fragments, payloads of every length encoding up to 1 MiB; a
# ping between fragments answered; two sockets to two tenants at once, each
# answered by its own; a socket on a fresh clone; the close handshake from
# either side; the refusals (unmasked, reserved bits, unknown opcodes,
# fragments out of order, long or fragmented control frames, a message over
# 1 MiB, a bad close code) closed with 1002 or 1009; a handler's bad record,
# a forged frame and a crash closed with 1011; handshakes the gateway
# refuses (400, 426); a handler that refuses the upgrade (403); and the
# gateway's ping on a quiet socket (WS_PING=1, 35 s).
set -euo pipefail
cd "$(dirname "$0")"
cargo build --release --features isolation -q
linux/wasilibc/build.sh >/dev/null
(cd linux/dispatch && cargo build --release -q)
(cd linux/relay && cargo build --release -q)
disp=linux/dispatch/target/aarch64-unknown-none/release/dispatch
relay=linux/relay/target/aarch64-unknown-none/release/relay
tmp="$(mktemp -d)"
qpid=
trap 'kill $qpid 2>/dev/null || true; rm -rf "$tmp"' EXIT
tar --format=ustar --owner=0 --group=0 -C linux/rootfs -cf "$tmp/base.tar" .
log="$tmp/serial.log"
port="$(./port.sh)"
printf '%s\0' "abi=cap listen=acme restarts=3 dispatch acme" > "$tmp/cmd0"
printf '%s\0' "abi=cap listen=beta restarts=3 dispatch beta" > "$tmp/cmd1"
printf '%s\0' "abi=cap relay 8080 acme beta fresh lambda=8080 tenant=9 core=0 link=acme link=beta link=fresh restarts=0" > "$tmp/cmd2"
# A template: each connection (each socket) its own clone, from slot 0.
printf '%s\0' "abi=cap listen=fresh tenant=4 image=0 template=fresh pool=8 dispatch fresh" > "$tmp/cmd3"
printf '%s\0' "clone abi=cap tenant=4 image=0 clone_of=fresh core=0" > "$tmp/cmd4"
printf '%s\0' "clone abi=cap tenant=4 image=0 clone_of=fresh core=0" > "$tmp/cmd5"
timeout 400 "${QEMU_AARCH64:-qemu-system-aarch64}" -M virt,highmem-ecam=off -cpu cortex-a57 -m 1280M -smp "${QEMU_SMP:-1}" -display none \
  -nodefaults -no-reboot -serial "file:$log" -semihosting-config enable=on,target=native \
  -kernel "${CORE_KERNEL:-target/aarch64-unknown-none/release/core}" \
  -object rng-random,id=rng0,filename=/dev/urandom -device virtio-rng-pci,rng=rng0 \
  -device "loader,file=$disp,addr=0x47000000,force-raw=on" \
  -device "loader,file=$disp,addr=0x47400000,force-raw=on" \
  -device "loader,file=$relay,addr=0x47800000,force-raw=on" \
  -device "loader,file=$tmp/base.tar,addr=0x46000000,force-raw=on" \
  -device "loader,file=$tmp/cmd0,addr=0x46ff0000,force-raw=on" \
  -device "loader,file=$tmp/cmd1,addr=0x46ff1000,force-raw=on" \
  -device "loader,file=$tmp/cmd2,addr=0x46ff2000,force-raw=on" \
  -device "loader,file=$tmp/cmd3,addr=0x46ff3000,force-raw=on" \
  -device "loader,file=$tmp/cmd4,addr=0x46ff4000,force-raw=on" \
  -device "loader,file=$tmp/cmd5,addr=0x46ff5000,force-raw=on" \
  -netdev "user,id=n0,hostfwd=tcp:127.0.0.1:$port-:8080" -device virtio-net-pci,romfile=,netdev=n0 &
qpid=$!

fail() {
  echo "FAIL  $1"
  echo "--- serial log, last 80 lines"
  tail -n 80 "$log"
  exit 1
}

python3 wsclient.py dispatch "$port" || fail "the WebSocket checks failed"

kill $qpid 2>/dev/null || true
wait $qpid 2>/dev/null || true
grep -q "panicked\|PANIC" "$log" && ! grep -q "asked to crash" "$log" && fail "a panic in the log"
echo "ok    WebSockets through the gateway"
