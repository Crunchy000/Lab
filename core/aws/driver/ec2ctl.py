#!/usr/bin/env python3
"""The native cluster's hands: what the driver (lab.py, on the client) may
do to the native nodes, done here, on the machine lab-aws runs on, with
its own AWS CLI sign-in. The client reaches it through the SSH session
lab-aws holds to it (a reverse forward to 127.0.0.1:PORT there), so the
client holds no AWS credentials of its own.

  ec2ctl.py PORT STATE.json

STATE.json (lab-aws native writes it): {"region", "run", "ami", "sg",
"subnets": [3 ids], "ips": [3 addresses], "type", "tags": [TAG-SPECs,
{name} in each], "data_gib", "account", "tag"}, and optionally "key" (an
SSH private key, for the EC2 serial console) and "serial_dir".

Only these, and only on the run's three nodes (node i: subnet i, address
i, the node AMI, a data volume, power-off stops it):

  POST /launch?node=I          a new instance for node I (any old one terminated first); its id
  POST /terminate?node=I       terminate node I's instance, and wait until its address is free
  POST /stop?node=I            the power cut: a network ACL drops its traffic with the other
                               two nodes at once, both ways, then it is stopped (--force, its
                               disk kept). A forced stop can leave it running for minutes
  POST /start?node=I           start it again, with the same volumes (reachable again)
  GET  /state?node=I           its state (pending, running, stopped, ...)
  GET  /console?node=I         its console output (EC2's snapshot)
  GET  /serial?node=I&lines=N  the last N lines of its live serial console (streamed to
                               STATE's serial_dir from each time it runs, when STATE names a key)
  POST /cut?node=I             a network ACL on node I's subnet drops its traffic with the other
                               two nodes, both ways (the client, in subnet 0, still reaches it)
  POST /heal?node=I            undo the cut
  POST /end                    terminate every node instance this server started

Everything it does is printed, an instance's ARN when it starts and ends.
"""
import http.server, json, os, subprocess, sys, threading, time
from urllib.parse import urlparse, parse_qs

PORT, ST = int(sys.argv[1]), json.load(open(sys.argv[2]))
REGION, RUN = ST["region"], ST["run"]
LOCK = threading.Lock()
NODES = {}          # node -> instance id
NACL = {}           # node -> its subnet's own network ACL
DARK = set()        # nodes cut off from the others by a power cut under way
ACCOUNT = ST.get("account", "?")
SERIAL = {}         # node -> (its serial console stream, the file it goes to)


def say(m):
    print(f"ec2ctl: {m}", flush=True)


def aws(*args, ok_fail=False):
    r = subprocess.run(["aws", "--region", REGION, "--output", "json", "ec2", *args], capture_output=True, text=True)
    if r.returncode != 0 and not ok_fail:
        raise RuntimeError(f"aws ec2 {args[0]}: {r.stderr.strip()[-400:]}")
    return json.loads(r.stdout) if r.stdout.strip() else {}


def arn(i):
    return f"arn:aws:ec2:{REGION}:{ACCOUNT}:instance/{NODES[i]}"


def state(i):
    if i not in NODES:
        return "none"
    d = aws("describe-instances", "--instance-ids", NODES[i])
    return d["Reservations"][0]["Instances"][0]["State"]["Name"]


def serial(i):
    """Stream node i's serial console, from when its instance runs, to
    serial_dir/node{i}-{id}.serial, each line stamped with the time here
    (EC2's snapshot lags, and misses what a stalled node says last)."""
    if not ST.get("key") or not ST.get("serial_dir"):
        return
    serial_end(i)
    iid = NODES[i]
    path = os.path.join(ST["serial_dir"], f"node{i}-{iid}.serial")
    SERIAL[i] = (None, path)

    def go():
        for _ in range(180):
            if aws("describe-instances", "--instance-ids", iid, ok_fail=True).get("Reservations", [{}])[0] \
                    .get("Instances", [{}])[0].get("State", {}).get("Name") == "running":
                break
            time.sleep(1)
        pub = subprocess.run(["ssh-keygen", "-y", "-f", ST["key"]], capture_output=True, text=True).stdout.strip()
        r = subprocess.run(["aws", "--region", REGION, "ec2-instance-connect", "send-serial-console-ssh-public-key",
                            "--instance-id", iid, "--serial-port", "0", "--ssh-public-key", pub], capture_output=True, text=True)
        if r.returncode != 0:
            say(f"node {i}: no serial console ({r.stderr.strip()[-200:]})")
            return
        p = subprocess.Popen(["ssh", "-T", "-i", ST["key"], "-o", "StrictHostKeyChecking=accept-new",
                              "-o", f"UserKnownHostsFile={ST['key']}.serial_known_hosts", "-o", "ConnectTimeout=10",
                              "-o", "ServerAliveInterval=15", "-o", "LogLevel=ERROR",
                              f"{iid}.port0@serial-console.ec2-instance-connect.{REGION}.aws"],
                             stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        if SERIAL.get(i, (None, None))[1] != path:   # ended meanwhile
            p.kill()
            return
        SERIAL[i] = (p, path)
        say(f"node {i}: serial console streaming to {path}")
        with open(path, "ab") as f:
            for line in p.stdout:
                t = time.time()
                f.write(time.strftime("%H:%M:%S", time.gmtime(t)).encode() + f".{int(t * 1000) % 1000:03d} ".encode() + line)
                f.flush()

    threading.Thread(target=go, daemon=True).start()


def serial_end(i):
    p = SERIAL.get(i, (None, None))[0]
    if p is not None and p.poll() is None:
        p.kill()
    SERIAL.pop(i, None)


def serial_tail(i, n):
    path = SERIAL.get(i, (None, None))[1]
    if path is None:
        # The last stream this node had, if any.
        d = ST.get("serial_dir") or ""
        old = sorted((os.path.join(d, f) for f in os.listdir(d) if f.startswith(f"node{i}-")), key=os.path.getmtime) if os.path.isdir(d) else []
        path = old[-1] if old else None
    if path is None or not os.path.exists(path):
        return ""
    with open(path, "rb") as f:
        f.seek(0, 2)
        f.seek(max(0, f.tell() - 200 * n))
        return b"\n".join(f.read().splitlines()[-n:]).decode(errors="replace")


def terminate(i):
    if i not in NODES:
        return
    serial_end(i)
    aws("terminate-instances", "--instance-ids", NODES[i], ok_fail=True)
    say(f"terminating node {i}: {ST['type']}, {arn(i)}")
    # Its address is free once it is gone: wait for that before a new launch.
    aws("wait", "instance-terminated", "--instance-ids", NODES[i], ok_fail=True)
    say(f"terminated node {i}: {arn(i)}")
    del NODES[i]


def launch(i):
    terminate(i)
    if i in DARK:
        dark(i, False)
    tags = [t.replace("{name}", f"{RUN}-native-node{i}") for t in ST["tags"]]
    # An instance just terminated can keep its interface, and so the fixed
    # address, a little longer: try again for up to 5 min.
    end = time.time() + 300
    while True:
        try:
            d = aws("run-instances", "--image-id", ST["ami"], "--instance-type", ST["type"], "--subnet-id", ST["subnets"][i],
                    "--security-group-ids", ST["sg"], "--private-ip-address", ST["ips"][i],
                    "--block-device-mappings", f"DeviceName=/dev/sdf,Ebs={{VolumeSize={ST.get('data_gib', 2)},VolumeType=gp3,DeleteOnTermination=true}}",
                    "--instance-initiated-shutdown-behavior", "stop", "--tag-specifications", *tags)
            break
        except RuntimeError as e:
            if "InvalidIPAddress.InUse" not in str(e) or time.time() > end:
                raise
            say(f"node {i}: {ST['ips'][i]} is still held by an earlier instance; trying again in 10 s")
            time.sleep(10)
    NODES[i] = d["Instances"][0]["InstanceId"]
    say(f"started node {i}: {ST['type']} at {ST['ips'][i]}, {arn(i)}")
    serial(i)
    return NODES[i]


def nacl(i):
    """Node i's subnet's own network ACL (made once, allowing everything)."""
    if i in NACL:
        return NACL[i]
    sn = ST["subnets"][i]
    vpc = aws("describe-subnets", "--subnet-ids", sn)["Subnets"][0]["VpcId"]
    a = aws("create-network-acl", "--vpc-id", vpc, "--tag-specifications",
            f"ResourceType=network-acl,Tags=[{{Key=lab,Value={ST.get('tag', 'lab-core-aws')}}},{{Key=lab-run,Value={RUN}}},{{Key=Name,Value={RUN}-node{i}}}]")
    acl = a["NetworkAcl"]["NetworkAclId"]
    for eg in ("--ingress", "--egress"):
        aws("create-network-acl-entry", "--network-acl-id", acl, eg, "--rule-number", "100", "--protocol", "-1",
            "--rule-action", "allow", "--cidr-block", "0.0.0.0/0")
    cur = aws("describe-network-acls", "--filters", f"Name=association.subnet-id,Values={sn}")["NetworkAcls"][0]
    assoc = next(x["NetworkAclAssociationId"] for x in cur["Associations"] if x["SubnetId"] == sn)
    aws("replace-network-acl-association", "--association-id", assoc, "--network-acl-id", acl)
    NACL[i] = acl
    say(f"node {i}'s subnet {sn} has its own network ACL {acl}")
    return acl


def dark(i, on):
    """Node i is cut off from the other two nodes at once, both ways (its
    subnet's rules 5 and 6, ahead of the others): a node being stopped is
    gone for the cluster from the moment it is asked to be, as after a power
    cut, rather than once EC2 has stopped it. Only the nodes' addresses: the
    client shares node 0's subnet and must go on reaching nodes 1 and 2
    (and SSH from outside must reach it). The client itself may reach the
    node until EC2 has stopped it."""
    acl = nacl(i)
    for k, j in enumerate(j for j in range(3) if j != i):
        for eg in ("--ingress", "--egress"):
            if on:
                aws("create-network-acl-entry", "--network-acl-id", acl, eg, "--rule-number", str(5 + k), "--protocol", "-1",
                    "--rule-action", "deny", "--cidr-block", f"{ST['ips'][j]}/32", ok_fail=True)
            else:
                aws("delete-network-acl-entry", "--network-acl-id", acl, eg, "--rule-number", str(5 + k), ok_fail=True)
    if on:
        DARK.add(i)
    else:
        DARK.discard(i)
    say(f"node {i}: {'cut off from the other nodes (power cut)' if on else 'reachable again'}")


def cut(i, on):
    acl = nacl(i)
    for k, j in enumerate(j for j in range(3) if j != i):
        for eg in ("--ingress", "--egress"):
            if on:
                aws("create-network-acl-entry", "--network-acl-id", acl, eg, "--rule-number", str(10 + k), "--protocol", "-1",
                    "--rule-action", "deny", "--cidr-block", f"{ST['ips'][j]}/32", ok_fail=True)
            else:
                aws("delete-network-acl-entry", "--network-acl-id", acl, eg, "--rule-number", str(10 + k), ok_fail=True)
    say(f"node {i}: {'cut from' if on else 'healed with'} the other two nodes")


class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do(self):
        u = urlparse(self.path)
        q = parse_qs(u.query)
        i = int(q.get("node", ["-1"])[0])
        try:
            if u.path != "/end" and i not in (0, 1, 2):
                raise ValueError("node=0, 1 or 2")
            with LOCK:
                if u.path == "/launch":
                    out = {"id": launch(i)}
                elif u.path == "/terminate":
                    terminate(i)
                    out = {}
                elif u.path == "/stop":
                    dark(i, True)
                    aws("stop-instances", "--force", "--instance-ids", NODES[i])
                    serial_end(i)
                    say(f"node {i}: stopped at once (power cut), {arn(i)}")
                    out = {}
                elif u.path == "/start":
                    if i in DARK:
                        dark(i, False)
                    aws("start-instances", "--instance-ids", NODES[i])
                    say(f"node {i}: started again, {arn(i)}")
                    serial(i)
                    out = {}
                elif u.path == "/state":
                    out = {"state": state(i), "id": NODES.get(i)}
                elif u.path == "/console":
                    d = aws("get-console-output", "--latest", "--instance-id", NODES[i], ok_fail=True)
                    out = {"console": d.get("Output", "")}
                elif u.path == "/serial":
                    out = {"serial": serial_tail(i, int(q.get("lines", ["200"])[0]))}
                elif u.path in ("/cut", "/heal"):
                    cut(i, u.path == "/cut")
                    out = {}
                elif u.path == "/end":
                    ids = list(NODES.values())
                    for j in list(SERIAL):
                        serial_end(j)
                    if ids:
                        aws("terminate-instances", "--instance-ids", *ids, ok_fail=True)
                        for j in list(NODES):
                            say(f"terminating node {j}: {ST['type']}, {arn(j)}")
                        aws("wait", "instance-terminated", "--instance-ids", *ids, ok_fail=True)
                        for j in list(NODES):
                            say(f"terminated node {j}: {arn(j)}")
                        NODES.clear()
                    out = {}
                else:
                    raise ValueError(f"no {u.path}")
            b, st = json.dumps(out).encode(), 200
        except Exception as e:  # noqa: BLE001
            b, st = json.dumps({"error": str(e)}).encode(), 500
        self.send_response(st)
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    do_GET = do_POST = do


say(f"listening on 127.0.0.1:{PORT} for run {RUN}")
http.server.ThreadingHTTPServer(("127.0.0.1", PORT), H).serve_forever()
