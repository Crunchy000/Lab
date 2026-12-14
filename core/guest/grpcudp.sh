#!/usr/bin/env bash
# gRPC over UDP at EL0 (guest/linux/grpcudp): tonic over HTTP/3 over QUIC,
# all inside the app, over the core's ordinary UDP sockets. The core knows
# nothing about gRPC, QUIC or TLS.
#
# One VM runs two processes from one image: an echo server, and a client
# that calls a server on the host. The host calls the VM's server at the
# same time. Each side runs every kind of call (unary, 100 at once, server
# and client streaming, bidirectional, a 4 MiB message, an error status,
# a deadline), with each server's certificate pinned by the other side.
# The VM's server also runs its own TCP (apptcp, `tcp=own`) and answers
# HTTP on it from the same tokio runtime, as an app with both would.
set -euo pipefail
# To fix: this runs Linux programs on the core, which has no Linux layer
# any more (core/ROADMAP.md, "Removing the Linux layer").
echo "grpcudp.sh: to fix: the core has no Linux layer (core/ROADMAP.md)" >&2
exit 2
cd "$(dirname "$0")"
cargo build --release --features isolation,linux -q
(cd linux/grpcudp && cargo build --release -q --example echo && cargo build --release -q --example echo --target aarch64-unknown-linux-musl)
host_echo="linux/grpcudp/target/$(rustc -vV | sed -n 's/host: //p')/release/examples/echo"
elf=linux/grpcudp/target/aarch64-unknown-linux-musl/release/examples/echo
tmp="$(mktemp -d)"
mkdir -p "$tmp/root"
cp -r linux/rootfs/. "$tmp/root/"
mkdir -p "$tmp/root/etc/tls"
for who in vm host; do
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 1 \
    -subj "/CN=localhost" -addext "subjectAltName=DNS:localhost" \
    -keyout "$tmp/$who.key.pem" -out "$tmp/$who.cert.pem" 2>/dev/null
  openssl x509 -in "$tmp/$who.cert.pem" -outform DER -out "$tmp/$who.cert.der"
  openssl pkcs8 -topk8 -nocrypt -in "$tmp/$who.key.pem" -outform DER -out "$tmp/$who.key.der"
done
cp "$tmp/vm.cert.der" "$tmp/root/etc/tls/cert.der"
cp "$tmp/vm.key.der" "$tmp/root/etc/tls/key.der"
cp "$tmp/host.cert.der" "$tmp/root/etc/tls/host.der"
tar --format=ustar --owner=0 --group=0 -C "$tmp/root" -cf "$tmp/base.tar" .

vm_port="$(./port.sh udp)"     # the host's end of the VM server's port
http_port="$(./port.sh)"       # and of its HTTP port
host_port="$(./port.sh udp)"   # the host's own server
printf 'net=7000,8080 tcp=own mem=128 echo serve 7000 /etc/tls/cert.der /etc/tls/key.der 8080\0' > "$tmp/cmd0"
printf 'image=0 tcp=own mem=128 restarts=0 echo call 10.0.2.2:%s /etc/tls/host.der\0' "$host_port" > "$tmp/cmd1"

"$host_echo" serve "$host_port" "$tmp/host.cert.der" "$tmp/host.key.der" 2> "$tmp/host-server.log" &
hpid=$!
log="$tmp/serial.log"
timeout 400 "${QEMU_AARCH64:-qemu-system-aarch64}" -M virt,highmem-ecam=off -cpu cortex-a57 -m 512M ${QEMU_SMP:+-smp $QEMU_SMP} -display none \
  -nodefaults -no-reboot -serial "file:$log" -semihosting-config enable=on,target=native \
  -kernel target/aarch64-unknown-none/release/core \
  -device "loader,file=$elf,addr=0x47000000,force-raw=on" \
  -device "loader,file=$tmp/base.tar,addr=0x46000000,force-raw=on" \
  -device "loader,file=$tmp/cmd0,addr=0x46ff0000,force-raw=on" \
  -device "loader,file=$tmp/cmd1,addr=0x46ff1000,force-raw=on" \
  -object rng-random,id=rng0,filename=/dev/urandom -device virtio-rng-pci,rng=rng0 \
  -netdev "user,id=n0,hostfwd=udp:127.0.0.1:$vm_port-:7000,hostfwd=tcp:127.0.0.1:$http_port-:8080" -device virtio-net-pci,romfile=,netdev=n0 &
qpid=$!
trap 'kill $qpid $hpid 2>/dev/null || true; [[ -n ${KEEP:-} ]] && cp "$log" /tmp/grpcudp-serial.log; rm -rf "$tmp"' EXIT

fail=0
echo "== the host calls the server in the VM"
"$host_echo" call "127.0.0.1:$vm_port" "$tmp/vm.cert.der" || fail=1

echo "== HTTP over the VM server's own TCP, beside its gRPC"
if out="$(curl -s --max-time 10 "http://127.0.0.1:$http_port/")" && [[ $out =~ grpcudp\ echo:\ ([0-9]+)\ calls ]] && (( BASH_REMATCH[1] >= 300 )); then
  echo "ok    $out"
else
  echo "FAIL  the VM server's HTTP answer: '$out'"; fail=1
fi

echo "== the VM calls the server on the host"
# The VM's client prints its lines on the serial console; wait for its last.
for _ in $(seq 1 240); do
  grep -aq '^echo: ' "$log" 2>/dev/null && break
  kill -0 $qpid 2>/dev/null || break
  sleep 1
done
sleep 1
# Its lines, from its first check on.
sed -n '/^ok    unary call answered/,$p' "$log" | grep -a '^ok  \|^FAIL\|^info\|^echo:' || true
grep -aq '^echo: 9 checks passed, 0 failed' "$log" || { echo "FAIL  the VM's client did not pass all 9 checks"; fail=1; }
! grep -aq 'panicked\|restarting' "$log" || { echo "FAIL  a process panicked or was restarted"; grep -a 'panicked\|restarting' "$log"; fail=1; }
if [[ $fail != 0 ]]; then
  echo "--- serial log"; cat "$log"
  exit 1
fi
echo "ok    gRPC over UDP both ways between the host and apps on the core"
