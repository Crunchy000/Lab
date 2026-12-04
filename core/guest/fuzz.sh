#!/usr/bin/env bash
# Fuzz the core's system calls from inside a container, with a second
# container as a canary.
#
#   container A: linux/fuzz (coverage-guided syscall fuzzer) + its own netd
#   container B: linux/web (the tokio server, port 8081) + its own netd
#
# The core is the fuzz build (fuzz.rs; never production): SanitizerCoverage
# inline 8-bit counters give A the edges each call reached, and the proven
# invariants (isolation and W^X on the installed page tables, chunk, core and
# port ownership, EL0-only SPSR) are re-checked after every call. From the
# host, B must answer every request for the whole run.
#
#   FUZZ_SECS=60 FUZZ_SEED=1 guest/fuzz.sh     fuzz with coverage
#   FUZZ_COV=0 ...                             fuzz build without counters
#   FUZZ_CHECKS=0 ...                          invariant checks off
#   FUZZ_REPLAY=corpus.txt ...                 replay a corpus (e.g. on FUZZ_COV=0)
#   FUZZ_DUMP=corpus.txt ...                   save the corpus at the end
#   FUZZ_CORPUS=corpus.txt ...                 start from a saved corpus, then keep fuzzing
#   FUZZ_EDGES=edges.txt ...                   save each coverage counter's address and
#                                              whether it was hit (for tools/fuzz_coverage.py)
#   FUZZ_PROBE=1 ...                           instead of fuzzing: may a Linux process take
#                                              the canary's frames or spoof through svc #1?
#   FUZZ_TRACE=1 ...                           print every call (to find what stopped a run)
#   QEMU_SMP=4 ...                             the processes on a pool of 4 cores
set -euo pipefail
cd "$(dirname "$0")"
secs="${FUZZ_SECS:-60}"
seed="${FUZZ_SEED:-$RANDOM}"
cov="${FUZZ_COV:-1}"
if [[ "$cov" == 1 ]]; then
  # Edge coverage as inline 8-bit counters (one byte increment per edge, no
  # call) and a table of their addresses, for the core crate and its deps.
  RUSTFLAGS="-Cpasses=sancov-module -Cllvm-args=-sanitizer-coverage-level=3 \
-Cllvm-args=-sanitizer-coverage-inline-8bit-counters -Cllvm-args=-sanitizer-coverage-pc-table" \
    cargo build --release --features fuzz-cov --bin core --target-dir target/fuzz-cov -q
  kernel=target/fuzz-cov/aarch64-unknown-none/release/core
else
  cargo build --release --features fuzz --bin core --target-dir target/fuzz -q
  kernel=target/fuzz/aarch64-unknown-none/release/core
fi
(cd linux/fuzz && cargo build --release -q)
(cd linux/web && cargo build --release -q)
(cd linux/netd && cargo build --release -q)
fuzz=linux/fuzz/target/aarch64-unknown-linux-musl/release/fuzz
web=linux/web/target/aarch64-unknown-linux-musl/release/web
netd=linux/netd/target/aarch64-unknown-linux-musl/release/netd
tmp="$(mktemp -d)"
mkdir -p "$tmp/root"
cp -r linux/rootfs/. "$tmp/root/"
args="secs=$secs seed=$seed"
[[ "${FUZZ_CHECKS:-1}" == 0 ]] && args+=" checks=0"
[[ -n "${FUZZ_DUMP:-}" ]] && args+=" dump"
[[ -n "${FUZZ_TRACE:-}" ]] && args+=" trace"
[[ -n "${FUZZ_EDGES:-}" ]] && args+=" edges"
[[ -n "${FUZZ_PROBE:-}" ]] && args+=" probe-native"
if [[ -n "${FUZZ_CORPUS:-}" && -s "${FUZZ_CORPUS}" ]]; then
  mkdir -p "$tmp/root/fuzz"
  cp "$FUZZ_CORPUS" "$tmp/root/fuzz/start"
  args+=" corpus=/fuzz/start"
fi
if [[ -n "${FUZZ_REPLAY:-}" ]]; then
  mkdir -p "$tmp/root/fuzz"
  cp "$FUZZ_REPLAY" "$tmp/root/fuzz/corpus"
  args+=" replay=/fuzz/corpus"
fi
tar --format=ustar --owner=0 --group=0 -C "$tmp/root" -cf "$tmp/base.tar" .
printf 'net=9000,9001 fuzz %s\0' "$args" > "$tmp/cmd0"
printf 'net=8081 web 8081\0' > "$tmp/cmd1"
printf 'netd for=0\0' > "$tmp/cmd2"
printf 'netd for=1\0' > "$tmp/cmd3"
pb="${HTTPD_PORT_B:-$((30000 + RANDOM % 10000))}"
log="$tmp/serial.log"
echo "fuzz.sh: seed $seed, $secs s, coverage $cov, checks ${FUZZ_CHECKS:-1}${FUZZ_REPLAY:+, replaying $FUZZ_REPLAY}"
timeout $((secs + 240)) "${QEMU_AARCH64:-qemu-system-aarch64}" -M virt -cpu cortex-a57 -m 512M ${QEMU_SMP:+-smp $QEMU_SMP} -display none \
  -nodefaults -no-reboot -serial "file:$log" -semihosting-config enable=on,target=native \
  -kernel "$kernel" \
  -device "loader,file=$fuzz,addr=0x47000000,force-raw=on" \
  -device "loader,file=$web,addr=0x47400000,force-raw=on" \
  -device "loader,file=$netd,addr=0x47800000,force-raw=on" \
  -device "loader,file=$netd,addr=0x47c00000,force-raw=on" \
  -device "loader,file=$tmp/base.tar,addr=0x46000000,force-raw=on" \
  -device "loader,file=$tmp/cmd0,addr=0x46ff0000,force-raw=on" \
  -device "loader,file=$tmp/cmd1,addr=0x46ff1000,force-raw=on" \
  -device "loader,file=$tmp/cmd2,addr=0x46ff2000,force-raw=on" \
  -device "loader,file=$tmp/cmd3,addr=0x46ff3000,force-raw=on" \
  -global virtio-mmio.force-legacy=false \
  -object rng-random,id=rng0,filename=/dev/urandom -device virtio-rng-device,rng=rng0 \
  -netdev "user,id=n0,hostfwd=tcp:127.0.0.1:$pb-:8081" -device virtio-net-device,netdev=n0 &
qpid=$!
trap 'kill $qpid 2>/dev/null || true; rm -rf "$tmp"' EXIT

status=0
python3 - "$pb" "$log" "$qpid" <<'PY' || status=$?
import http.client, os, sys, time
port, log, qpid = int(sys.argv[1]), sys.argv[2], int(sys.argv[3])

def text():
    try:
        return open(log, "rb").read().decode(errors="replace")
    except OSError:
        return ""

def alive():
    try:
        os.kill(qpid, 0)
        return True
    except OSError:
        return False

def get(timeout=5):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    c.request("GET", "/")
    r = c.getresponse()
    r.read()
    return r.status

end = time.time() + 180
while True:
    try:
        if get() == 200:
            break
    except (OSError, http.client.HTTPException):
        pass
    if time.time() > end or not alive():
        print("FAIL  the canary never came up"); sys.exit(1)
    time.sleep(0.5)
print("ok    canary up; fuzzing")

ok = bad = 0
fails = []
worst = 0.0
while "fuzz: done" not in text() and alive():
    t = time.time()
    try:
        s = get(timeout=10)
        took = time.time() - t
        worst = max(worst, took)
        if took > 5:
            bad += 1; fails.append(f"took {took:.1f} s")
        elif s == 200:
            ok += 1
        else:
            bad += 1; fails.append(f"HTTP {s}")
    except (OSError, http.client.HTTPException) as e:
        bad += 1; fails.append(repr(e))
    time.sleep(max(0, 0.2 - (time.time() - t)))
# One more after the fuzzer is done: the canary must still answer.
try:
    assert get() == 200
except Exception as e:
    bad += 1; fails.append(f"after the run: {e!r}")
print(f"canary: {ok} requests answered, {bad} failed or slower than 5 s (slowest {worst:.2f} s)")
for f in fails[:10]:
    print(f"  {f}")
sys.exit(1 if bad else 0)
PY
kill $qpid 2>/dev/null || true
wait $qpid 2>/dev/null || true

grep -a "^fuzz\|^core: \|FUZZ\|panicked" "$log" | grep -v "^fuzz-corpus\|^fuzz-edge" | tail -"${FUZZ_TAIL:-40}" || true
if [[ -n "${FUZZ_DUMP:-}" ]]; then
  grep -a "^fuzz-corpus " "$log" | cut -d' ' -f2 > "$FUZZ_DUMP" || true
  echo "corpus: $(wc -l < "$FUZZ_DUMP") programs saved to $FUZZ_DUMP"
fi
if [[ -n "${FUZZ_EDGES:-}" ]]; then
  grep -a "^fuzz-edge " "$log" | cut -d' ' -f2- > "$FUZZ_EDGES" || true
  echo "edges: $(grep -c ' 1$' "$FUZZ_EDGES" || true) of $(wc -l < "$FUZZ_EDGES") hit, saved to $FUZZ_EDGES"
  cp "$kernel" "$FUZZ_EDGES.elf"
fi
grep -aq "FUZZ VIOLATION" "$log" && { echo "FAIL  an invariant of the core was violated"; status=1; }
grep -aq "core fault\|panicked at" "$log" && { echo "FAIL  the core itself faulted or panicked"; status=1; }
grep -aq "fuzz: done" "$log" || { echo "FAIL  the fuzzer did not finish"; status=1; }
grep -aq "core: app\[1\]" "$log" && { echo "FAIL  the canary was restarted"; status=1; }
if grep -aq "core: app\[0\].*restarting" "$log"; then
  echo "note  the fuzzer was restarted by the core:"
  grep -a "core: app\[0\].*restarting" "$log" | head -5
fi
if [[ -n "${FUZZ_PROBE:-}" ]]; then
  grep -aq "native RECV gave this Linux process 0 frames.*returned -1" "$log" \
    || { echo "FAIL  a Linux process used the raw device through the native ABI"; status=1; }
fi
[[ $status == 0 ]] && echo "ok    fuzzed for $secs s (seed $seed): no invariant violated, the core never faulted, the canary never missed a request"
exit $status
