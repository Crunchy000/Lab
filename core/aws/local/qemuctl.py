#!/usr/bin/env python3
"""ec2ctl.py's stand-in on one Linux machine: the native nodes as three
QEMU VMs, each the core with the node stage (images/node-stage.sh), so
that lab.py's NativeCluster runs here as it does against instances
(local/native-rehearse.sh).

  qemuctl.py PORT DIR

DIR holds stage0.img..stage2.img (node i's, its address fixed with ip=)
and the core's ELF as core. Node i is 10.42.(i+1).51 inside its VM
(QEMU's user network as 10.42.0.0/16), reached from here at 127.0.0.(11+i)
on the nodes' own ports; the other two nodes' ports are guest forwards
(through nc) to their host forwards. The same API as ec2ctl.py: a launch
is a new VM with an empty disk, a stop kills QEMU (a power cut), a start
boots the same disk again, a cut refuses and drops the forwards between
a node and the other two.
"""
import http.server, json, os, signal, subprocess, sys, threading, time
from urllib.parse import urlparse, parse_qs

PORT, DIR = int(sys.argv[1]), sys.argv[2]
QEMU = os.environ.get("QEMU_AARCH64", "qemu-system-aarch64")
PORTS = (9000, 9100, 8080, 7000)
LOCK = threading.Lock()
VM = {}       # node -> Popen
STATE = {}    # node -> running | stopped | terminated


def say(m):
    print(f"qemuctl: {m}", flush=True)


def addr(i):
    return f"10.42.{i + 1}.51"


def fwd_script():
    p = f"{DIR}/fwd.sh"
    with open(p, "w") as f:
        # fwd.sh FROM TO HOST PORT: one guest forward's connection, unless
        # either end is cut off. Its name says both ends, for a cut to find it.
        f.write(f'#!/bin/bash\n[ -e "{DIR}/cut$1" ] || [ -e "{DIR}/cut$2" ] && exit 0\n'
                'exec -a "labfwd-$1-$2" nc "$3" "$4"\n')
    os.chmod(p, 0o755)
    return p


FWD = fwd_script()


def boot(i):
    net = "user,id=n0,net=10.42.0.0/16,host=10.42.0.1,dhcpstart=10.42.0.100"
    for p in PORTS:
        net += f",hostfwd=tcp:127.0.0.{11 + i}:{p}-{addr(i)}:{p}"
    for j in range(3):
        if j != i:
            for p in (9100, 8080, 7000):
                net += f",guestfwd=tcp:{addr(j)}:{p}-cmd:{FWD} {i} {j} 127.0.0.{11 + j} {p}"
    VM[i] = subprocess.Popen([QEMU, "-M", "virt,highmem-ecam=off", "-cpu", "cortex-a57", "-m", "1G", "-smp", "1", "-display", "none",
                              "-nodefaults", "-no-reboot", "-serial", f"file:{DIR}/vm{i}.log", "-semihosting-config", "enable=on,target=native",
                              "-kernel", f"{DIR}/core", "-object", "rng-random,id=rng0,filename=/dev/urandom", "-device", "virtio-rng-pci,rng=rng0",
                              "-drive", f"file={DIR}/disk{i}.img,if=none,format=raw,id=d0,cache=writeback", "-device", "virtio-blk-pci,drive=d0",
                              "-device", f"loader,file={DIR}/stage{i}.img,addr=0x46000000,force-raw=on",
                              "-netdev", net, "-device", "virtio-net-pci,romfile=,netdev=n0"],
                             stdout=open(f"{DIR}/qemu{i}.err", "ab"), stderr=subprocess.STDOUT)
    STATE[i] = "running"


def kill(i):
    p = VM.pop(i, None)
    if p:
        p.send_signal(signal.SIGKILL)
        p.wait()


def drop_links(i):
    subprocess.run(["pkill", "-f", f"^labfwd-{i}-"], check=False)
    subprocess.run(["pkill", "-f", f"^labfwd-[0-9]-{i} "], check=False)


class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do(self):
        u = urlparse(self.path)
        q = parse_qs(u.query)
        i = int(q.get("node", ["-1"])[0])
        try:
            with LOCK:
                out = {}
                if u.path == "/launch":
                    kill(i)
                    with open(f"{DIR}/disk{i}.img", "wb") as f:
                        f.truncate(2 << 30)
                    open(f"{DIR}/vm{i}.log", "w").close()
                    boot(i)
                    say(f"launched node {i} at {addr(i)} (127.0.0.{11 + i}), an empty disk")
                    out = {"id": f"vm{i}"}
                elif u.path == "/terminate":
                    kill(i)
                    STATE[i] = "terminated"
                    say(f"terminated node {i}")
                elif u.path == "/stop":
                    kill(i)
                    STATE[i] = "stopped"
                    say(f"node {i}: stopped at once (power cut)")
                elif u.path == "/start":
                    boot(i)
                    say(f"node {i}: started again, the same disk")
                elif u.path == "/state":
                    out = {"state": STATE.get(i, "none"), "id": f"vm{i}"}
                elif u.path == "/console":
                    out = {"console": open(f"{DIR}/vm{i}.log", errors="replace").read()[-20000:]}
                elif u.path == "/cut":
                    open(f"{DIR}/cut{i}", "w").close()
                    drop_links(i)
                    say(f"node {i}: cut from the other two")
                elif u.path == "/heal":
                    if os.path.exists(f"{DIR}/cut{i}"):
                        os.remove(f"{DIR}/cut{i}")
                        say(f"node {i}: healed")
                elif u.path == "/end":
                    for j in list(VM):
                        kill(j)
                        STATE[j] = "terminated"
                    say("every node terminated")
                else:
                    raise ValueError(f"no {u.path}")
            b, st = json.dumps(out).encode(), 200
        except Exception as e:  # noqa: BLE001
            b, st = json.dumps({"error": repr(e)}).encode(), 500
        self.send_response(st)
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    do_GET = do_POST = do


say(f"listening on 127.0.0.1:{PORT}")
try:
    http.server.ThreadingHTTPServer(("127.0.0.1", PORT), H).serve_forever()
finally:
    for j in list(VM):
        kill(j)
