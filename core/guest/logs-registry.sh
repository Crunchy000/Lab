#!/usr/bin/env bash
# Registry tenants' own logs (tlog.rs, src/logauth.rs): tenants that share
# one runtime and its runners each get their requests' output in a log of
# their own, line by line with the time and the run, and read it through a
# control task they share, with a request signed by their own key that the
# core checks.
#
#   process 0  the gateway (relay, link=@rt)
#   process 1  the shared runtime (dispatch, tenant 6), its registry file
#              naming alpha (tenant 40) and beta (tenant 41), each with key=
#   process 2  a builder, processes 3 and 4 runners (tenant 6)
#   process 5  tenant 6's control task on port 7000, holding tenant 6's
#              key: it relays alpha's and beta's log requests (TLOG)
#
# From the host: alpha's and beta's requests write lines (/log/TEXT, in two
# writes each); alpha's log (signed by alpha's key) holds its lines, each
# stamped with the time and run, its layer's build, and the core's line
# about a run that crashed, and nothing of beta's; beta's the reverse. A
# request for alpha's log signed by beta's key, a replayed one, and one
# whose nonce came to another connection are refused by the core, which
# the relaying task cannot get around. The runners' own logs, which tenant
# 6's control task may read, hold none of the tenants' output.
set -euo pipefail
cd "$(dirname "$0")"
tmp="$(mktemp -d)"
qpid=
trap 'kill $qpid 2>/dev/null || true; [ -n "${SHOW_LOG:-}" ] && cat "$tmp/serial.log"; rm -rf "$tmp"' EXIT
(cd ../tools/bundle && cargo build --release -q)
tool=../tools/bundle/target/release/bundle
for k in runtime alpha beta; do $tool keygen "$tmp/$k.key"; done
cargo build --release --features isolation --bin core -q
linux/wasilibc/build.sh >/dev/null
(cd linux/dispatch && cargo build --release -q)
(cd linux/relay && cargo build --release -q)
(cd linux/control && TENANT_KEY="$tmp/runtime.key.pub" cargo build --release -q --target aarch64-unknown-linux-musl)
disp=linux/dispatch/target/aarch64-unknown-none/release/dispatch
relay=linux/relay/target/aarch64-unknown-none/release/relay
control=linux/control/target/aarch64-unknown-linux-musl/release/control
hex() { od -An -tx1 -v "$1" | tr -d ' \n'; }
mkdir -p "$tmp/extra/etc"
{
  echo "alpha tenant=40 key=$(hex "$tmp/alpha.key.pub") dispatch alpha"
  echo "beta tenant=41 key=$(hex "$tmp/beta.key.pub") dispatch beta"
} > "$tmp/extra/etc/tenants"
tar --format=ustar --owner=0 --group=0 -C linux/rootfs -cf "$tmp/base.tar" .
tar --format=ustar --owner=0 --group=0 -C "$tmp/extra" -rf "$tmp/base.tar" etc/tenants
log="$tmp/serial.log"
port="$(./port.sh)"
cport="$(./port.sh)"
printf '%s\0' "abi=cap relay 8080 * lambda=8080 tenant=9 image=2 core=0 link=@rt restarts=0" > "$tmp/cmd0"
printf '%s\0' "abi=cap tenant=6 image=0 template=rt shared=1 pool=32 tenants=/etc/tenants dispatch" > "$tmp/cmd1"
printf '%s\0' "abi=cap tenant=6 image=0 builder=rt core=0" > "$tmp/cmd2"
printf '%s\0' "abi=cap tenant=6 image=0 runner=rt core=0" > "$tmp/cmd3"
printf '%s\0' "abi=cap tenant=6 image=0 runner=rt core=1" > "$tmp/cmd4"
printf '%s\0' "net=7000 control 7000 role=control tenant=6 tcp=own image=1 core=1" > "$tmp/cmd5"
timeout 300 "${QEMU_AARCH64:-qemu-system-aarch64}" -M virt,highmem-ecam=off -cpu cortex-a57 -m 1024M -smp 2 -display none \
  -nodefaults -no-reboot -serial "file:$log" -semihosting-config enable=on,target=native \
  -kernel "${CORE_KERNEL:-target/aarch64-unknown-none/release/core}" \
  -object rng-random,id=rng0,filename=/dev/urandom -device virtio-rng-pci,rng=rng0 \
  -device "loader,file=$disp,addr=0x47000000,force-raw=on" \
  -device "loader,file=$control,addr=0x47400000,force-raw=on" \
  -device "loader,file=$relay,addr=0x47800000,force-raw=on" \
  -device "loader,file=$tmp/base.tar,addr=0x46000000,force-raw=on" \
  -device "loader,file=$tmp/cmd0,addr=0x46ff0000,force-raw=on" \
  -device "loader,file=$tmp/cmd1,addr=0x46ff1000,force-raw=on" \
  -device "loader,file=$tmp/cmd2,addr=0x46ff2000,force-raw=on" \
  -device "loader,file=$tmp/cmd3,addr=0x46ff3000,force-raw=on" \
  -device "loader,file=$tmp/cmd4,addr=0x46ff4000,force-raw=on" \
  -device "loader,file=$tmp/cmd5,addr=0x46ff5000,force-raw=on" \
  -netdev "user,id=n0,hostfwd=tcp:127.0.0.1:$port-:8080,hostfwd=tcp:127.0.0.1:$cport-:7000" -device virtio-net-pci,romfile=,netdev=n0 &
qpid=$!

fail() {
  echo "FAIL  $1"
  echo "--- serial log, last 80 lines"
  tail -n 80 "$log"
  exit 1
}

python3 - "$port" "$cport" "$tmp" "$log" "$tool" <<'PY' || fail "the checks failed"
import http.client, re, socket, struct, subprocess, sys, time
port, cport, d, log, tool = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3], sys.argv[4], sys.argv[5]

def serial():
    with open(log, "rb") as f:
        return f.read().decode("utf-8", "replace")

def need(cond, what, extra=""):
    if not cond:
        print(extra[-3000:])
        raise SystemExit(f"FAIL  {what}")
    print(f"ok    logs-registry: {what}")

def req(host, path="/", timeout=60):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    c.request("GET", path, headers={"Host": host})
    r = c.getresponse()
    return r.status, r.read()

def recv_all(s):
    out = b""
    while True:
        c = s.recv(65536)
        if not c: return out
        out += c

def ask(kind, sign, key, args, replay=None):
    """One request to the control task: (its answer line, the text, the request sent)."""
    s = socket.create_connection(("127.0.0.1", cport), timeout=30)
    s.sendall(kind)
    nonce = b""
    while len(nonce) < 16:
        c = s.recv(16 - len(nonce))
        if not c:
            s.close()
            return nonce.decode(errors="replace"), "", None
        nonce += c
    if replay is None:
        subprocess.run([tool, sign, f"{d}/{key}.key", nonce.hex(), *args, f"{d}/req"], check=True)
        r = open(f"{d}/req", "rb").read()
    else:
        r = replay
    s.sendall(struct.pack("<I", len(r)) + r)
    s.shutdown(socket.SHUT_WR)
    out = recv_all(s)
    s.close()
    head, _, text = out.partition(b"\n")
    return head.decode(), text.decode("utf-8", "replace"), r

def tlog(name, key, cursor=0, replay=None):
    return ask(b"TLOG", "tlogreq", key, [name, str(cursor)], replay)

def plog(proc, cursor=0):
    return ask(b"LOG?", "logreq", "runtime", [str(proc), str(cursor)])

t0 = time.time()
while True:
    try:
        req("nope.example", timeout=2)
        break
    except (OSError, http.client.HTTPException):
        if time.time() - t0 > 120:
            raise SystemExit("FAIL  the gateway never answered")
        time.sleep(0.5)
t0 = time.time()
while "control: listening on port 7000" not in serial():
    if time.time() - t0 > 60:
        raise SystemExit("FAIL  the control task never listened")
    time.sleep(0.5)
need("ok    registry: a 64 KiB log for each tenant" in serial(), "the core made a log for each registry tenant")

for host, path in [("alpha", "/log/apple-1"), ("beta", "/log/banana-1"), ("alpha", "/log/apple-2"), ("beta", "/log/banana-2")]:
    s, b = req(f"{host}.example", path)
    need(s == 200 and b == b"logged\n", f"{host} logged {path[5:]}", repr((s, b)))
s, _ = req("alpha.example", "/crash")
need(s >= 500, f"alpha's /crash ended its run ({s})")
time.sleep(1)

stamp = r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z"
head, text, alpha_req = tlog("alpha", "alpha")
need(head.startswith("ok 0 "), f"alpha's log, signed by alpha's key, through tenant 6's control task: {head}", text)
runs = [int(m) for m in re.findall(rf"^{stamp} run (\d+): alpha says apple-[12]$", text, re.M)]
need(len(runs) == 2 and runs[0] < runs[1], f"each of alpha's lines whole, with its time and run (runs {runs})", text)
need(re.search(rf"^{stamp} build: dispatch: a layer of the shared runtime, for alpha", text, re.M), "its layer's build output, stamped build", text)
need(re.search(rf"^{stamp} build: \[core\] layer built in \d+ ms", text, re.M), "the core's line about the build", text)
need(re.search(rf"^{stamp} run \d+: \[core\] .*; the run is discarded$", text, re.M), "the core's line about the run that crashed", text)
need("banana" not in text and "beta" not in text, "nothing of beta's", text)
nxt = int(head.split()[2])
print("      alpha's log:\n" + "".join("        " + l + "\n" for l in text.splitlines()), end="")

head, text, _ = tlog("beta", "beta")
need(head.startswith("ok 0 ") and "beta says banana-1" in text and "beta says banana-2" in text, f"beta's log, signed by beta's key: {head}", text)
need("apple" not in text and "alpha" not in text, "nothing of alpha's", text)

s, _ = req("alpha.example", "/log/apple-3")
time.sleep(0.5)
head, text, _ = tlog("alpha", "alpha", nxt)
need(head.startswith(f"ok {nxt} ") and "alpha says apple-3" in text and "apple-1" not in text, f"from the cursor it gave, only what is new: {head}", text)

head, _, _ = tlog("alpha", "beta")
need(head == "refused by the core: errno 1", f"alpha's log signed by beta's key: {head}")
head, _, _ = tlog("alpha", "alpha", replay=alpha_req)
need(head == "refused by the core: errno 1", f"a replayed request (its nonce spent): {head}")
head, _, _ = tlog("gamma", "alpha")
need(head == "refused by the core: errno 2", f"a tenant the registry does not have: {head}")
need("core: process 5 may not read registry tenant alpha's log" in serial(), "the core said why it refused")

# The relaying task holds tenant 6's key and reads tenant 6's processes'
# logs: the runners' and the runtime's hold none of the tenants' output.
for p in (1, 3, 4):
    head, text, _ = plog(p)
    need(head.startswith("ok "), f"tenant 6's control task reads process {p}'s log: {head}", text)
    need("apple" not in text and "banana" not in text and "the run is discarded" not in text, f"process {p}'s log holds nothing of alpha's or beta's", text)
PY
kill $qpid 2>/dev/null || true
wait $qpid 2>/dev/null || true
grep -aq "^FAIL" "$log" && fail "the core reported a failure"
echo "ok    logs-registry: each registry tenant's output in a log of its own, read only with its own key"
