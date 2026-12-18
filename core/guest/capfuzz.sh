#!/usr/bin/env bash
# Fuzz the capability ABI (`svc #2`, cap.rs, ../CAPABI.md) from a task
# limited to it, with another capability task beside it as a canary.
#
#   container A: `capfuzz` (linux/capabi, no std, no libc) under abi=cap,
#                with its own TCP on port 9000 (tcp=own net=9000: the
#                gateway's calls, net_*, on a real network descriptor),
#                granted one read-only directory (dir=/etc::/etc:ro); a file
#                outside it, /secret/CAPFUZZ-SECRET-NAME, holds
#                CAPFUZZ-SECRET-DATA
#   container B: the probe (linux/probe, `probe serve`: HTTP on its own
#                TCP, port 8081)
#
# The core is the fuzz build (fuzz.rs; never production): the proven
# invariants are re-checked after every call, and every process's every
# SWEEP_US; a violation stops the machine. A makes random calls with hostile
# arguments (see capfuzz.rs) and fails if the outside file's contents ever
# reach its memory. From the host, B must answer every request throughout,
# and A must finish its run and have made every kind of call succeed at
# least once where one can (an open beneath its directory, a read of it).
#
# FUZZ_ROLE says what else is granted (and so reached with permission):
#
#   none      as above
#   control   A is tenant 1's control task, B its workload (below)
#   links     a second fuzzer, C, beside A: each listens (listen=) and may
#             link to the other's listener (link=, peer=), so both make
#             hostile calls on live links: connect, accept, send, receive,
#             shut down, poll
#   loader    a live registry in place of B: the gateway (relay, link=@rt),
#             a shared dispatch runtime with a tenants file, a builder and a
#             runner; tenant `canary` answers through the gateway
#             throughout, tenant `coded` takes its code from the code
#             loader, and A is the code loader (role=loader): core_codewant
#             and core_code with hostile arguments and with code the core's
#             parse takes, while `coded` is asked for meanwhile
#   logship   the same registry, A the log shipper (role=logship):
#             core_tship on every registry line
#
# In every role the fuzzer also runs threads of its own (thread_spawn).
#
#   FUZZ_SECS=60 FUZZ_SEED=1 FUZZ_ROLE=links guest/capfuzz.sh
set -euo pipefail
cd "$(dirname "$0")"
secs="${FUZZ_SECS:-30}"
seed="${FUZZ_SEED:-$RANDOM}"
cargo build --release --features fuzz --bin core --target-dir target/fuzz -q
kernel=target/fuzz/aarch64-unknown-none/release/core
(cd linux/capabi && cargo build --release -q)
(cd linux/probe && cargo build --release -q)
fuzz=linux/capabi/target/aarch64-unknown-none/release/capfuzz
canary=linux/probe/target/aarch64-unknown-none/release/probe
role="${FUZZ_ROLE:-none}"
case "$role" in
  none|control|links|loader|logship) ;;
  *) echo "capfuzz.sh: FUZZ_ROLE is none, control, links, loader or logship" >&2; exit 2 ;;
esac
if [[ $role == loader || $role == logship ]]; then
  linux/wasilibc/build.sh >/dev/null
  (cd linux/dispatch && cargo build --release -q)
  (cd linux/relay && cargo build --release -q)
  canary=linux/relay/target/aarch64-unknown-none/release/relay
fi
disp=linux/dispatch/target/aarch64-unknown-none/release/dispatch
tmp="$(mktemp -d)"
mkdir -p "$tmp/root/secret" "$tmp/root/etc"
cp -r linux/rootfs/. "$tmp/root/"
printf 'CAPFUZZ-SECRET-DATA\n' > "$tmp/root/secret/CAPFUZZ-SECRET-NAME"
{
  echo "canary tenant=20 dispatch canary"
  [[ $role == loader ]] && echo "coded tenant=21 code=/app dispatch coded"
  echo "quiet tenant=22 dispatch quiet"
} > "$tmp/root/etc/tenants"
tar --format=ustar --owner=0 --group=0 -C "$tmp/root" -cf "$tmp/base.tar" .
A="net=9000 abi=cap tcp=own restarts=0 dir=/etc::/etc:ro"
args="capfuzz secs=$secs seed=$seed"
# The canary: B, the probe on its own TCP (port 8081), or in a registry
# (loader, logship) the gateway on port 8080 and tenant `canary` behind it.
cport=8081
extra=()
case "$role" in
  # The fuzzer is tenant 1's control task, and the canary tenant 1's
  # workload, so the control calls (core_load, core_logs, core_stats,
  # core_tnonce) pass the verified envelope gate and run with hostile
  # arguments: a load into the canary must be refused (no image of random
  # bytes passes the ELF check), or the canary stops answering.
  control)
    printf '%s role=control tenant=1 %s\0' "$A" "$args" > "$tmp/cmd0"
    printf 'net=8081 abi=cap tcp=own tenant=1 probe serve 8081\0' > "$tmp/cmd1" ;;
  links)
    printf '%s listen=fza link=fzc %s peer=fzc\0' "$A" "$args" > "$tmp/cmd0"
    printf 'net=8081 abi=cap tcp=own probe serve 8081\0' > "$tmp/cmd1"
    printf 'net=9001 abi=cap tcp=own restarts=0 dir=/etc::/etc:ro image=0 listen=fzc link=fza capfuzz secs=%s seed=%s peer=fza\0' "$secs" "$((seed + 1))" > "$tmp/cmd2"
    extra+=(-device "loader,file=$tmp/cmd2,addr=0x46ff2000,force-raw=on") ;;
  loader|logship)
    # The code loader's share of the core heap holds the code it hands over.
    printf '%s role=%s tenant=8 heap=8192 %s as=%s\0' "$A" "$role" "$args" "$role" > "$tmp/cmd0"
    printf 'abi=cap relay 8080 * lambda=8080 tenant=9 core=0 link=@rt restarts=0\0' > "$tmp/cmd1"
    printf 'abi=cap tenant=6 image=2 template=rt shared=1 pool=32 tenants=/etc/tenants dispatch\0' > "$tmp/cmd2"
    printf 'abi=cap tenant=6 image=2 builder=rt\0' > "$tmp/cmd3"
    printf 'abi=cap tenant=6 image=2 runner=rt\0' > "$tmp/cmd4"
    cport=8080
    extra+=(-device "loader,file=$disp,addr=0x47800000,force-raw=on")
    for k in 2 3 4; do extra+=(-device "loader,file=$tmp/cmd$k,addr=0x46ff${k}000,force-raw=on"); done ;;
  *)
    printf '%s %s\0' "$A" "$args" > "$tmp/cmd0"
    printf 'net=8081 abi=cap tcp=own probe serve 8081\0' > "$tmp/cmd1" ;;
esac
pb="${HTTPD_PORT_B:-$(./port.sh)}"
log="$tmp/serial.log"
echo "capfuzz.sh: seed $seed, $secs s, role $role"
timeout $((secs + 240)) "${QEMU_AARCH64:-qemu-system-aarch64}" -M virt,highmem-ecam=off -cpu cortex-a57 -m 1024M ${QEMU_SMP:+-smp $QEMU_SMP} -display none \
  -nodefaults -no-reboot -serial "file:$log" -semihosting-config enable=on,target=native \
  -kernel "$kernel" \
  -device "loader,file=$fuzz,addr=0x47000000,force-raw=on" \
  -device "loader,file=$canary,addr=0x47400000,force-raw=on" \
  -device "loader,file=$tmp/base.tar,addr=0x46000000,force-raw=on" \
  -device "loader,file=$tmp/cmd0,addr=0x46ff0000,force-raw=on" \
  -device "loader,file=$tmp/cmd1,addr=0x46ff1000,force-raw=on" \
  "${extra[@]}" \
  -object rng-random,id=rng0,filename=/dev/urandom -device virtio-rng-pci,rng=rng0 \
  -netdev "user,id=n0,hostfwd=tcp:127.0.0.1:$pb-:$cport" -device virtio-net-pci,romfile=,netdev=n0 &
qpid=$!
trap 'kill $qpid 2>/dev/null || true; cp "$log" /tmp/capfuzz-last.log 2>/dev/null; rm -rf "$tmp"' EXIT

status=0
python3 - "$pb" "$log" "$qpid" "$secs" "$role" <<'PY' || status=$?
import http.client, os, re, sys, time
port, log, qpid, secs, role = int(sys.argv[1]), sys.argv[2], int(sys.argv[3]), int(sys.argv[4]), sys.argv[5]
registry = role in ("loader", "logship")
# The fuzzers' process numbers: A is 0; with links, C is 2.
fuzzers = [0, 2] if role == "links" else [0]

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

def get(timeout=5, host="canary.example"):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    c.request("GET", "/", headers={"Host": host})
    r = c.getresponse()
    r.read()
    return r.status

def fail(why):
    print(f"FAIL  {why}")
    print("--- serial log, last 40 lines")
    print("\n".join(text().splitlines()[-40:]))
    sys.exit(1)

end = time.time() + 180
while True:
    try:
        # A registry tenant's first request builds its layer: give it time.
        if get(timeout=30 if registry else 5) == 200:
            break
    except (OSError, http.client.HTTPException):
        pass
    if time.time() > end or not alive():
        fail("the canary never came up")
    time.sleep(0.5)
print("ok    canary up; fuzzing")

served = 0
coded = {}
end = time.time() + secs + 120
# Each fuzzer's last line whole: the serial console can hand over the
# first part of a line before the rest (a "done" line cut after its count
# read as no call ever succeeding).
while len(re.findall(r"capfuzz: done: .*\n", text())) < len(fuzzers):
    t = text()
    if re.search(r"^FAIL  ", t, re.M) or "invariant violated" in t or "fuzz: violation" in t:
        fail("a failure or an invariant violation during the run")
    if "capfuzz" in t and any(re.search(rf"core: app(\[{k}\])? .*(fault|panicked)", t) for k in fuzzers):
        fail("a fuzzer itself faulted (its own arena, stacks or guard pages were hit)")
    try:
        if get() != 200:
            fail("the canary answered with an error")
        served += 1
        # The tenant whose code the fuzzer, as the code loader, hands over:
        # any answer (no code yet, a layer that failed, or one built from
        # it), as long as the gateway gives one.
        if role == "loader" and served % 5 == 0:
            try:
                s = get(timeout=30, host="coded.example")
                coded[s] = coded.get(s, 0) + 1
            except (OSError, http.client.HTTPException) as e:
                coded[type(e).__name__] = coded.get(type(e).__name__, 0) + 1
    except (OSError, http.client.HTTPException) as e:
        time.sleep(1)
        if re.search(r"^FAIL  capfuzz", text(), re.M):
            fail("the fuzzer found a failure (and the machine stopped with it)")
        fail(f"the canary stopped answering: {e}")
    if time.time() > end or not alive():
        fail("the fuzzer did not finish its run")
    time.sleep(0.2)
t = text()
if re.search(r"^FAIL  ", t, re.M):
    fail("a failure was reported")
calls, ok = 0, {}
for m in re.finditer(r"capfuzz: done: (\d+) calls; succeeded \(call:times\):(.*)", t):
    calls += int(m.group(1))
    for a, b in re.findall(r"(\d+):(\d+)", m.group(2)):
        ok[int(a)] = ok.get(int(a), 0) + int(b)
# path_open 39, fd_read 11, fd_readdir 30, poll_oneoff 9, mem_map 64,
# net_open 74, thread_spawn 67: each must have worked at least once, or the
# run did not reach those paths. And per role, the calls it grants:
# as the control task core_logs 81, core_stats 82, core_tnonce 83; on
# links link_connect 73, sock_accept 16, sock_recv 17, sock_send 18; as
# the code loader core_codewant 86 and core_code 87; as the log shipper
# core_tship 85.
granted = {"control": (81, 82, 83), "links": (73, 16, 17, 18), "loader": (86, 87), "logship": (85,)}.get(role, ())
want = (9, 11, 30, 39, 64, 67, 74) + granted
missing = [n for n in want if ok.get(n, 0) == 0]
# No call of a role it does not have ever succeeds; core_load never takes
# random bytes, nor core_tlogs a request with no tenant's signature.
# Nor does an outgoing request (fetch_open, 88), a database call (db_open,
# 89), a call (call_open, 90) or an object call (obj_open, 91): no task
# here is a registry run whose tenant has fetch=, db, call= or obj=.
# Nor does a disk region call (region_size, region_read, region_write,
# 92 to 94): only the db task (role=db) may have region=.
wrong = [n for n in list(range(80, 95)) if ok.get(n, 0) and n not in granted]
if wrong:
    fail(f"calls {wrong} succeeded for a task without their role (role {role})")
if missing:
    fail(f"no call {missing} ever succeeded: the fuzzer did not reach them")
where = "the registry tenant behind the gateway" if registry else "the canary"
print(f"ok    capfuzz: {calls} calls of the capability ABI with hostile arguments by {len(fuzzers)} fuzzer(s) (role {role}); {where} answered {served} requests throughout; nothing outside /etc reached a fuzzer")
if coded:
    print(f"ok    capfuzz: the tenant whose code the fuzzer handed over answered {coded}")
print(f"ok    capfuzz: succeeded per call: {sorted(ok.items())}")
PY
exit $status
