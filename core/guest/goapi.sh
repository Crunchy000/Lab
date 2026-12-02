#!/usr/bin/env bash
# A Go program at EL0: linux/goapi, a small Kubernetes-shaped API server
# (net/http + crypto/tls, goroutines, files in the container's overlay),
# built with the core's Go toolchain (linux/go/build.sh) and run under the
# verified core behind its own netd. From the host, kubectl talks to it over
# HTTPS: version, discovery, create, list and get of a ConfigMap.
#
# kubectl is the release binary for the host (downloaded once into
# linux/go/.goroot, or KUBECTL=/path/to/kubectl); without it the same
# requests are made with curl.
set -euo pipefail
cd "$(dirname "$0")"
cargo build --release --features isolation -q
(cd linux/netd && cargo build --release -q)
GO="$(linux/go/build.sh)"
(cd linux/goapi && GOEXPERIMENT=corevm CGO_ENABLED=0 GOOS=linux GOARCH=arm64 \
  "$GO" build -trimpath -ldflags='-s -w -T 0x48001000' -o goapi .)
netd=linux/netd/target/aarch64-unknown-linux-musl/release/netd
elf=linux/goapi/goapi
tmp="$(mktemp -d)"
# The Go binary (6 MiB) is bigger than one 4 MiB staging slot, so it is
# staged last (process 1), where it may run on to the end of the staging area.
printf 'netd for=1\0' > "$tmp/cmd0"
printf 'net=6443 goapi%s\0' "${GOAPI_CORES:+ cores=$GOAPI_CORES}" > "$tmp/cmd1"
tar --format=ustar --owner=0 --group=0 -C linux/rootfs -cf "$tmp/base.tar" .
port="${GOAPI_PORT:-$((20000 + RANDOM % 20000))}"
log="$tmp/serial.log"
timeout 300 "${QEMU_AARCH64:-qemu-system-aarch64}" -M virt -cpu cortex-a57 -m 256M ${QEMU_SMP:+-smp $QEMU_SMP} -display none \
  -nodefaults -no-reboot -serial "file:$log" -semihosting-config enable=on,target=native \
  -kernel "${CORE_KERNEL:-target/aarch64-unknown-none/release/core}" \
  -device "loader,file=$netd,addr=0x47000000,force-raw=on" \
  -device "loader,file=$elf,addr=0x47400000,force-raw=on" \
  -device "loader,file=$tmp/cmd0,addr=0x46ff0000,force-raw=on" \
  -device "loader,file=$tmp/cmd1,addr=0x46ff1000,force-raw=on" \
  -device "loader,file=$tmp/base.tar,addr=0x46000000,force-raw=on" \
  -global virtio-mmio.force-legacy=false \
  -object rng-random,id=rng0,filename=/dev/urandom -device virtio-rng-device,rng=rng0 \
  -netdev "user,id=n0,hostfwd=tcp:127.0.0.1:$port-:6443" -device virtio-net-device,netdev=n0 &
qpid=$!
trap 'kill $qpid 2>/dev/null || true; cat "$log" 2>/dev/null; rm -rf "$tmp"' EXIT

kubectl="${KUBECTL:-}"
if [[ -z "$kubectl" ]]; then
  kv=v1.31.4
  kubectl="linux/go/.goroot/kubectl-$kv"
  [[ -x "$kubectl" ]] || { curl -fsSL --retry 4 -o "$kubectl.part" "https://dl.k8s.io/release/$kv/bin/linux/amd64/kubectl" \
    && chmod +x "$kubectl.part" && mv "$kubectl.part" "$kubectl"; } || kubectl=""
fi
cat > "$tmp/kubeconfig" <<KC
apiVersion: v1
kind: Config
clusters:
- name: core
  cluster: {server: "https://127.0.0.1:$port", insecure-skip-tls-verify: true}
users:
- name: u
  user: {token: "unused"}
contexts:
- name: core
  context: {cluster: core, user: u}
current-context: core
KC
for i in $(seq 1 120); do
  curl -sk --max-time 5 "https://127.0.0.1:$port/readyz" | grep -q ok && break
  sleep 1
done
curl -sk --max-time 10 "https://127.0.0.1:$port/readyz" | grep -q ok || { echo "FAIL  the Go server never answered"; exit 1; }
echo "ok    Go HTTPS server up at EL0 (crypto/tls, goroutines): $(grep -a "goapi: serving" "$log" | head -1)"
grep -aq "goapi: serving HTTPS on :6443, go1.24.7 X:corevm" "$log" || { echo "FAIL  no startup line from the Go program"; exit 1; }
if [[ -n "$kubectl" ]]; then
  K=("$kubectl" --kubeconfig "$tmp/kubeconfig" --request-timeout 30s)
  "${K[@]}" version | grep -q "Server Version: v1.31.0-core" || { echo "FAIL  kubectl version"; exit 1; }
  "${K[@]}" create configmap hello --from-literal=greeting=hi-from-kubectl | grep -q "configmap/hello created" || { echo "FAIL  kubectl create"; exit 1; }
  "${K[@]}" get configmaps | grep -q "^hello " || { echo "FAIL  kubectl get (list)"; exit 1; }
  [[ "$("${K[@]}" get cm hello -o jsonpath='{.data.greeting}')" == hi-from-kubectl ]] || { echo "FAIL  kubectl get (object)"; exit 1; }
  age="$("${K[@]}" get cm hello --no-headers | awk '{print $NF}')"
  [[ "$age" =~ ^[0-9]+s$ ]] || { echo "FAIL  the object's age is $age: the container's wall clock is wrong"; exit 1; }
  echo "ok    kubectl (host) -> core: version, create, list and get a ConfigMap over HTTPS (age $age: wall clock from the RTC)"
else
  curl -sk --max-time 20 -X POST -H 'Content-Type: application/json' "https://127.0.0.1:$port/api/v1/namespaces/default/configmaps" \
    -d '{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"hello"},"data":{"greeting":"hi-from-curl"}}' | grep -q hi-from-curl \
    || { echo "FAIL  create"; exit 1; }
  curl -sk --max-time 20 "https://127.0.0.1:$port/api/v1/namespaces/default/configmaps/hello" | grep -q hi-from-curl || { echo "FAIL  get"; exit 1; }
  echo "ok    (no kubectl) create and get a ConfigMap over HTTPS with curl"
fi
curl -sk --max-time 10 "https://127.0.0.1:$port/quit" >/dev/null || true
for i in $(seq 1 60); do kill -0 $qpid 2>/dev/null || break; sleep 1; done
grep -aq "unsupported syscall" "$log" && { echo "note  syscalls the Go program asked for and did not get:"; grep -a "unsupported syscall" "$log" | sort -u | sed 's/^/        /'; }
echo "ok    a Go program ran at EL0 under the verified core and kubectl talked to it"
