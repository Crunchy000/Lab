#!/usr/bin/env python3
"""The native cluster's hands: what the driver (lab.py, on the client) may
do to the native nodes, done here, on the machine lab-aws runs on, with
its own AWS CLI sign-in. The client reaches it through the SSH session
lab-aws holds to it (a reverse forward to 127.0.0.1:PORT there), so the
client holds no AWS credentials of its own.

  ec2ctl.py PORT STATE.json

STATE.json (lab-aws native writes it): {"region", "run", "ami", "sg",
"subnets": [3 ids], "ips": [3 addresses], "type", "tags": [TAG-SPECs,
{name} in each], "data_gib", "account", "tag"}.

Only these, and only on the run's three nodes (node i: subnet i, address
i, the node AMI, a data volume, power-off stops it):

  POST /launch?node=I          a new instance for node I (any old one terminated first); its id
  POST /terminate?node=I       terminate node I's instance, and wait until its address is free
  POST /stop?node=I            stop it at once (--force: the power cut, its disk kept)
  POST /start?node=I           start it again, with the same volumes
  GET  /state?node=I           its state (pending, running, stopped, ...)
  GET  /console?node=I         its console output (EC2's snapshot)
  POST /cut?node=I             a network ACL on node I's subnet drops its traffic with the other
                               two nodes, both ways (the client, in subnet 0, still reaches it)
  POST /heal?node=I            undo the cut
  POST /end                    terminate every node instance this server started

Everything it does is printed, an instance's ARN when it starts and ends.
"""
import http.server, json, subprocess, sys, threading, time
from urllib.parse import urlparse, parse_qs

PORT, ST = int(sys.argv[1]), json.load(open(sys.argv[2]))
REGION, RUN = ST["region"], ST["run"]
LOCK = threading.Lock()
NODES = {}          # node -> instance id
NACL = {}           # node -> its subnet's own network ACL
ACCOUNT = ST.get("account", "?")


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


def terminate(i):
    if i not in NODES:
        return
    aws("terminate-instances", "--instance-ids", NODES[i], ok_fail=True)
    say(f"terminating node {i}: {ST['type']}, {arn(i)}")
    # Its address is free once it is gone: wait for that before a new launch.
    aws("wait", "instance-terminated", "--instance-ids", NODES[i], ok_fail=True)
    say(f"terminated node {i}: {arn(i)}")
    del NODES[i]


def launch(i):
    terminate(i)
    tags = [t.replace("{name}", f"{RUN}-native-node{i}") for t in ST["tags"]]
    d = aws("run-instances", "--image-id", ST["ami"], "--instance-type", ST["type"], "--subnet-id", ST["subnets"][i],
            "--security-group-ids", ST["sg"], "--private-ip-address", ST["ips"][i],
            "--block-device-mappings", f"DeviceName=/dev/sdf,Ebs={{VolumeSize={ST.get('data_gib', 2)},VolumeType=gp3,DeleteOnTermination=true}}",
            "--instance-initiated-shutdown-behavior", "stop", "--tag-specifications", *tags)
    NODES[i] = d["Instances"][0]["InstanceId"]
    say(f"started node {i}: {ST['type']} at {ST['ips'][i]}, {arn(i)}")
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
                    aws("stop-instances", "--force", "--instance-ids", NODES[i])
                    say(f"node {i}: stopped at once (power cut), {arn(i)}")
                    out = {}
                elif u.path == "/start":
                    aws("start-instances", "--instance-ids", NODES[i])
                    say(f"node {i}: started again, {arn(i)}")
                    out = {}
                elif u.path == "/state":
                    out = {"state": state(i), "id": NODES.get(i)}
                elif u.path == "/console":
                    d = aws("get-console-output", "--latest", "--instance-id", NODES[i], ok_fail=True)
                    out = {"console": d.get("Output", "")}
                elif u.path in ("/cut", "/heal"):
                    cut(i, u.path == "/cut")
                    out = {}
                elif u.path == "/end":
                    ids = list(NODES.values())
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
