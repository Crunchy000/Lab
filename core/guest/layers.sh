#!/usr/bin/env bash
# Layered templates (src/mmu.rs `layer_of`, src/clones.rs `spawn_layer`),
# on the capability task build of CPython (linux/python/cap, abi=cap):
# process 0 is a shared CPython runtime (template=py shared=1, tenant 0)
# that imports the modules handlers commonly use and freezes; process 1 is
# tenant 1's layer (clone_of=py template=acme): it resumes from the base,
# imports the tenant's app (linux/python/cap/test/tenant.py) and freezes again;
# processes 2 and 3 are tenant 1's clone slots (clone_of=acme), each run
# from the layer's state: it answers one request, writes (2 MiB of its
# own), and exits.
# Checks every run answers from the layer's state with none of an earlier
# run's writes, and prints what the base and the layer hold.
set -euo pipefail
cd "$(dirname "$0")"
cargo build --release --features isolation -q
py=linux/python/out-cap
[[ -x $py/python && -f $py/rootfs/usr/lib/python314.zip ]] || linux/python/cap/build.sh >/dev/null
runs="${LAYER_RUNS:-5}"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/root/app"
cp -r linux/rootfs/. "$py/rootfs/." "$tmp/root/"
cp linux/python/cap/test/layers.py linux/python/cap/test/tenant.py "$tmp/root/app/"
printf 'PYTHONHOME=/usr\nPYTHONDONTWRITEBYTECODE=1\n' > "$tmp/root/etc/python.env"
tar --format=ustar --owner=0 --group=0 -C "$tmp/root" -cf "$tmp/base.tar" .
pyw="abi=cap env=/etc/python.env dir=/usr::/usr:ro dir=/app::/app:ro"
printf '%s\0' "$pyw mem=128 slot=0+16 tenant=0 template=py shared=1 pool=64 python /app/layers.py" > "$tmp/cmd0"
# boot <the layer's pool= in MiB, the most each of its clones may hold>
# <runs per clone slot>
boot() {
  printf '%s\0' "layer abi=cap dir=/app::/app:ro slot=0+16 tenant=1 clone_of=py template=acme pool=$1" > "$tmp/cmd1"
  printf '%s\0' "clone abi=cap slot=0+16 tenant=1 clone_of=acme runs=$2" > "$tmp/cmd2"
  printf '%s\0' "clone abi=cap slot=0+16 tenant=1 clone_of=acme runs=$2${LAYER_CORE2:+ core=$LAYER_CORE2}" > "$tmp/cmd3"
  timeout "${LAYER_TIMEOUT:-300}" "${QEMU_AARCH64:-qemu-system-aarch64}" -M virt,highmem-ecam=off -cpu cortex-a57 -m 1G -smp "${QEMU_SMP:-1}" -display none \
    -nodefaults -no-reboot -serial stdio -semihosting-config enable=on,target=native \
    -kernel "${CORE_KERNEL:-target/aarch64-unknown-none/release/core}" \
    -object rng-random,id=rng0,filename=/dev/urandom -device virtio-rng-pci,rng=rng0 \
    -device "loader,file=$py/python,addr=0x47000000,force-raw=on" \
    -device "loader,file=$tmp/base.tar,addr=0x46000000,force-raw=on" \
    -device "loader,file=$tmp/cmd0,addr=0x46ff0000,force-raw=on" \
    -device "loader,file=$tmp/cmd1,addr=0x46ff1000,force-raw=on" \
    -device "loader,file=$tmp/cmd2,addr=0x46ff2000,force-raw=on" \
    -device "loader,file=$tmp/cmd3,addr=0x46ff3000,force-raw=on" > "$tmp/out.log" 2>&1 || true
}
boot 16 "$runs"
fail() { cp "$tmp/out.log" /tmp/layers-last.log; echo "FAIL  $1"; grep -av "^ok    \(abi\|link\|disk\|memory\|pci\)" "$tmp/out.log" | tail -n 40; exit 1; }
need() { grep -aqF -- "$1" "$tmp/out.log" || fail "$2"; }
need "py: base ready" "the base did not set up"
need "py: layer ready" "the layer did not import the tenant"
base=$(grep -ao "template: app\[0\] froze after [0-9]* ms: [0-9]* pages mapped, [0-9]* of them writable" "$tmp/out.log" | head -1) || fail "the base did not freeze"
layer=$(grep -ao "template: app\[1\] froze after [0-9]* ms: [0-9]* pages mapped, [0-9]* of them writable (a layer: [0-9]* of them its own" "$tmp/out.log" | head -1) || fail "the layer did not freeze"
total=$((2 * runs))
good=$(grep -ac 'py: request .* status=200 body={"id": 42, "total": [0-9.]*} seen=201 token=' "$tmp/out.log" || true)
[[ $good -eq $total ]] || fail "$good of $total runs answered from the layer's state"
tokens=$(grep -ao "seen=201 token=[0-9a-f]*" "$tmp/out.log" | sort -u | wc -l)
[[ $tokens -eq $total ]] || fail "$tokens distinct tokens in $total runs"
need "every process is done; powering off" "the machine did not power off once the runs were made"
own=$(sed 's/.*a layer: \([0-9]*\) of them its own.*/\1/' <<<"$layer")
echo "ok    layers: the shared CPython base (tenant 0) ${base#template: app\[0\] }"
echo "ok    layers: tenant 1's layer on it imported its app and froze: $own pages of its own ($((own * 4)) KiB)"
echo "ok    layers: $total runs of tenant 1's clones, each from the layer's state, none seeing another's ($(grep -ao 'clones: [0-9]* runs; per run on average: [^;]*;' "$tmp/out.log" | tail -1))"

# The layer's pool= is the most each of its clones may hold of the shared
# pool: at 1 MiB (256 pages), a request that writes 2 MiB is stopped (its
# run discarded), and no answer comes.
boot 1 1
grep -aq "py: request" "$tmp/out.log" && fail "a clone answered with more pages than its layer's pool=1 allows"
[[ "$(grep -ac '(a clone) .*its run is discarded' "$tmp/out.log")" -eq 2 ]] || fail "the clones over their pool= were not stopped"
echo "ok    layers: the shared pool is the base's (pool=64); a layer's pool=1 caps each of its clones at 1 MiB of it, and a run that needs more is stopped"

# Boots that must not start: a layer of another tenant on a template
# that is not shared (its memory is its own tenant's), and a shared
# template that reads a tenant's secrets, and listeners where they do not belong.
refuse() {
  local want="$1" what="$2" i=0 loaders=()
  shift 2
  for c in "$@"; do
    printf '%s\0' "$c" > "$tmp/cmd$i"
    loaders+=(-device "loader,file=$tmp/cmd$i,addr=$(printf '0x%x' $((0x46ff0000 + i * 0x1000))),force-raw=on")
    i=$((i + 1))
  done
  timeout 60 "${QEMU_AARCH64:-qemu-system-aarch64}" -M virt,highmem-ecam=off -cpu cortex-a57 -m 1G -smp 1 -display none \
    -nodefaults -no-reboot -serial stdio -semihosting-config enable=on,target=native \
    -kernel "${CORE_KERNEL:-target/aarch64-unknown-none/release/core}" \
    -device "loader,file=$py/python,addr=0x47000000,force-raw=on" \
    -device "loader,file=$tmp/base.tar,addr=0x46000000,force-raw=on" \
    "${loaders[@]}" > "$tmp/no.log" 2>&1 || true
  grep -aqF -- "$want" "$tmp/no.log" || { echo "FAIL  the boot was not refused ($what)"; tail -n 20 "$tmp/no.log"; exit 1; }
}
layer="layer slot=0+16 tenant=1 clone_of=py template=acme pool=16"
refuse "a clone is its template's tenant" "another tenant's layer on a template that is not shared" \
  "$pyw mem=128 slot=0+16 tenant=0 template=py pool=64 python /app/layers.py" "abi=cap $layer"
refuse "a shared template reads no tenant's secrets" "a shared template with a tenant's secrets" \
  "abi=cap env=/secrets/0/python.env dir=/usr::/usr:ro mem=128 slot=0+16 tenant=0 template=py shared=1 pool=64 python /app/layers.py" "abi=cap $layer"
# Listeners (capability tasks; the boot stops before any runs): a shared
# runtime takes no tenant's connections, and a clone takes its template's.
refuse "a shared template does not listen" "a shared template with a listener" \
  "abi=cap slot=0+16 tenant=0 template=py shared=1 pool=64 listen=rt rt" "abi=cap $layer listen=acme" "abi=cap gw slot=0+16 tenant=2 link=rt link=acme"
refuse "a clone takes its template's listeners" "a clone with a listener of its own" \
  "abi=cap slot=0+16 tenant=0 template=py shared=1 pool=64 rt" "abi=cap $layer listen=acme" "clone abi=cap slot=0+16 tenant=1 clone_of=acme listen=own" "abi=cap gw slot=0+16 tenant=2 link=acme link=own"
echo "ok    layers: another tenant's layer is refused on a template that is not shared=1; a shared template may not read a tenant's secrets or listen; a clone listens only on its template's (or layer's) listeners"

