# Testing on AWS: staged, layer by layer, then the whole cluster

Everything here is ready to run the moment an AWS account exists. It has
been run end to end without one: every stage and scenario on three network
namespaces on one Linux machine (`local/rehearse.sh`, real dropped packets,
real fsyncs, files or raw block devices), and the controller's create and
delete against a mock AWS (`local/moto-test.sh`). Both run in CI
(`.github/workflows/aws-lab.yml`), on x86-64 and on arm64.

```text
  your laptop                      AWS, one region, a VPC of the run's own
  ───────────                      ─────────────────────────────────────────
  core/aws/lab-aws  ── SSH ──►     client (zone a): driver/lab.py, the load
   (AWS CLI, signed in)               │  HTTP to each node's agent, app, sqlrep, objstore
                                      ▼
                                   n0 (zone a, x86-64)   n1 (zone b, Graviton)   n2 (zone c, x86-64)
                                   ├ node agent          ├ node agent            ├ node agent
                                   ├ objstore ◄──────────┼─ write-all ──────────►┤
                                   ├ sqlrep  ◄───────────┼─ write-all ──────────►┤
                                   ├ order app           ├ order app             ├ order app
                                   └ data volume (EBS gp3, raw partitions: no filesystem)
```

## Tonight: from nothing to results

On the laptop (x86-64 Linux), with this repository checked out:

1. **The AWS CLI v2, signed in.** `aws sso login`, or `aws configure` with
   the key the account gives you; nothing here asks for the key itself.
   Pick a region: `aws configure set region us-east-1` (or `export AWS_REGION=...`).
   Also needed: `ssh`, `curl`, `python3`.
2. **Check the account; nothing is created:**
   `core/aws/lab-aws preflight`. It prints who you are, the zones, which
   instance types each zone offers, whether the x86 type has nested
   virtualization (the core under KVM), the vCPU quota (a default run uses 8),
   your budgets, and any lab instance already running.
3. **Create the run:** `core/aws/lab-aws up`. About 5 minutes: its own VPC
   with three subnets in three zones, a security group (SSH from your
   address only, everything between the run's instances), a key pair
   (kept in `~/.lab-aws/<run>/key`), three nodes and a client, then the
   install (packages, the Linux builds of sqlrep and objstore and the core's
   nightly bundle from the [`nightly` release](https://github.com/Crunchy000/Lab/releases/tag/nightly),
   the node agent). It prints the cost per hour first.
4. **Test:** `core/aws/lab-aws test` (every stage, then every scenario;
   about 25 minutes), or one at a time: `lab-aws stage net`,
   `lab-aws scenario failover`. Output streams to the terminal and to
   `~/.lab-aws/<run>/results/`.
5. **Delete everything:** `core/aws/lab-aws down`. Then
   `core/aws/lab-aws status` should list nothing.

Or all of it in one go, with `down` even if a step fails:
`core/aws/lab-aws all`.

What to send back: `~/.lab-aws/<run>/results/` (the `.log` files and each
`results.jsonl`), and for a native boot the `.console` file.

### What it costs, and why it cannot run away

| | Default | `--big` |
|---|---|---|
| Nodes | n0, n2 `m7i.large` (x86-64, 8 GiB), n1 `m7g.large` (Graviton, 8 GiB) | `m7i.xlarge`, `m7g.xlarge` (16 GiB: the core's `resources` test) |
| Client | `c7i.large` | same |
| Per hour, us-east-1 on demand | about $0.37, plus EBS (4 × 24 GiB gp3, about $0.01) | about $0.66 |
| A full `lab-aws all` | under an hour: about $0.40 | about $0.70 |

* **Every instance terminates itself** after `--ttl` minutes (60 by
  default): its first-boot script schedules a power-off, and every
  instance is launched with `--instance-initiated-shutdown-behavior
  terminate`, so powering off ends it and its volumes
  (`DeleteOnTermination`). `lab-aws extend 30` moves the deadline, but not
  past the reaper's.
* **The reaper** is the safety net that needs nothing of the instance, of
  this machine or of the session driving it. It is a Lambda
  (`reaper/reaper.py`) that an EventBridge rule runs every hour
  (`LAB_REAPER_EVERY` at install, an EventBridge rate such as `15
  minutes`). It terminates any instance launched more than 60 minutes ago
  (`LAB_REAPER_MINUTES` at install), in every region the account has
  enabled, so none lives much past two hours. An instance tagged `lab-reaper=keep` is left alone. Set it up
  once per account:

  ```sh
  core/aws/lab-aws reaper install   # IAM role, function, schedule, log group: all named lab-reaper
  core/aws/lab-aws reaper test      # a t4g.nano of its own, terminated by the reaper (in the run's
                                    # VPC: lab-aws up --native first if the account has no default VPC)
  core/aws/lab-aws reaper status    # the function, its schedule, and what it did in the last 2 hours
  core/aws/lab-aws reaper remove
  ```

  `install` first lists instances in the account that no lab run started,
  and stops there if it finds any (`LAB_REAPER_ALL=1` to cover them too).
  `down` and `sweep` leave the reaper in place. It needs `iam:CreateRole`,
  `iam:PutRolePolicy` and `iam:PassRole`, plus `lambda:*`, `events:*` and
  `logs:*` on resources named lab-reaper.
* **Everything a run makes is tagged** `lab=lab-core-aws` and
  `lab-run=<run>`, and lives in the run's own VPC. `lab-aws down` deletes by
  tag, whatever state the run was left in; `lab-aws sweep` does it for
  every run in the region. Checked against moto: nothing is left.
* `lab-aws up` refuses to start a second run while one is up.
* Cross-zone traffic is $0.01/GB each way; a full run moves a few GB.
* A `.metal` Graviton (`--arm-type c7g.metal`, about $2.32/h, 64 vCPU
  against the quota) is the one way to run the core under KVM on Graviton;
  it is not the default.

### Permissions the AWS identity needs

EC2: create, describe, tag and delete VPCs, subnets, internet gateways,
route tables, security groups, key pairs, instances, volumes, snapshots and
images (`ec2:*` on the account is simplest for a lab account). Also
`ssm:GetParameters` (the Ubuntu AMI's id) and `sts:GetCallerIdentity`.
Optional, for preflight only: `servicequotas:GetServiceQuota`,
`budgets:ViewBudget`. The instances have no IAM role; the reaper's
Lambda has one, `lab-reaper`, that may only describe, stop and terminate
instances and write its own logs. `boot-db` also makes, and `down`
deletes: an S3 bucket (`RUN-db`), an IAM role and instance profile
(`RUN-db`, S3 on that bucket alone, for the db nodes), and an internal ALB
(`RUN-db`) with its target group (`RUN-tg`): `s3:*` on `lab-*` buckets,
`iam:CreateRole`, `PutRolePolicy`, `CreateInstanceProfile`,
`AddRoleToInstanceProfile`, `PassRole` and their deletes on `lab-*`, and
`elasticloadbalancing:*`.

## The stages: one layer at a time

`lab-aws stage NAME` (or `local/rehearse.sh stage NAME`). Each stage starts
from wiped disks and stops what it started.

| Stage | Layer | What it runs | Passes when |
|---|---|---|---|
| `boot` | the core | the nightly bundle's tests on each node: `threads`, `hello`, `shootdown`, and `resources` on 16 GiB nodes. x86-64 under KVM (nested virtualization), Graviton under emulation unless `.metal` | every test passes on every node; the log says `kvm` or `tcg` |
| `net` | network | each pair of nodes, zone to zone: ping (RTT), iperf3 TCP and UDP (at `LAB_UDP_RATE`, 500M); then the harness's own cut and heal | traffic flows; a cut drops both ways and heal restores it |
| `disk` | disk | fio on each node's data volume: synced 4 KiB writes (what a commit waits for) and 1 MiB sequential | fio runs; the numbers are printed |
| `objstore` | object store | three objstore nodes in write-all on raw partitions; the S3 suite (boto3) through node 0; 30 objects (100 B to 3 MiB) each read back at once through every node; load of 4 KiB and 1 MiB puts from 6 clients | every check holds; puts/s and latency printed |
| `sqlite` | replicated SQLite | three sqlrep nodes in write-all over TCP; 100 writes each read at once on both replicas with no bookmark; a write sent to a replica (forwarded); 4 clients of load | every check holds; the three databases identical page for page |
| `sqlite-grpc` | the same over gRPC on UDP | QUIC, TLS 1.3, each node's certificate pinned by the others | the same |
| `app` | applications | the order app on every node, using its own node's sqlrep and objstore: an order is a receipt (an object) then its row (naming the receipt's SHA-256); 6 clients across the three nodes | every acknowledged order reads back through the app on every node, row and receipt agreeing; no write needed sending again |

## The scenarios: the whole cluster, with failures

`lab-aws scenario NAME` or `all`. Each starts the whole stack (objstore,
sqlrep and the app on all three nodes, fresh disks) with the app's load
running throughout, injects its failure, and ends with the same check:
**every acknowledged order is on every node, row and receipt, and the three
databases are identical page for page.** Failover and removal are by hand,
as they are in the product; the driver does what a person would.

| Scenario | The failure | Checked on the way |
|---|---|---|
| `steady` | none (`LAB_STEADY_SECS`, 20) | nothing refused |
| `kill-replica` | n2's processes killed (a crash; the disk survives) | writes refused at once; object reads go on; SQLite reads wait while a write is in doubt (by design: [SQLITE.md](../SQLITE.md), "Reads wait for a write in doubt"); removed by hand, writes go on; started again, n2 catches up and rejoins |
| `cut-replica` | n2 cut off from n0 and n1 by iptables (the client still reaches it) | once removed, n2 refuses reads (503) and never answers the old value of a key written meanwhile; healed, it rejoins and reads the new value |
| `failover` | the primary's node (n0) killed | the replica furthest ahead promoted, n0 removed on it; the apps' writes reach the new primary through forwarding; n0 started again rejoins as a replica |
| `cut-primary` | the primary cut off while it keeps running | it stops acknowledging; a replica promoted; nothing acknowledged by the old primary after the promotion; healed, it steps down and catches up |
| `freeze` | n2 stopped (SIGSTOP) past its lease: a stalled VM, a long pause | writes resume by themselves when it thaws, with no removal |
| `rolling-restart` | each node in turn killed and started again under load, the primary last (after a promotion) | each rejoins both layers |
| `quick-rejoin` | n2 killed, removed and started again at once, inside the lease the removal waits out | it rejoins both layers with a lease (this found a bug: fixed in PR 247) |
| `remove-then-restart` | n2 down and removed, then the primary restarted | writes go on without n2: the removal was kept (PR 246) |
| `replace-node` | n2's machine lost with its disk; an empty one in its place | it is rebuilt from its peers: a snapshot for SQLite, a refill for objects |
| `slow-link` | n2 50 ms (±10) further from the others (tc netem; `LAB_DELAY_MS`) | writes slow, nothing lost; latency before and during printed |

Each check prints `ok`, `FAIL`, `GAP` (a known gap: it says what would
close it), `skip` or `note` (a measurement), and goes to `results.jsonl`.

## The core booted as an instance (Graviton)

```sh
core/aws/lab-aws ami                 # the nightly Graviton disk image, written to a volume by the
                                     # client, snapshotted, registered as an arm64 UEFI AMI with ENA
core/aws/lab-aws boot-native         # c7g.medium; or boot-native c8g.medium, c7g.metal
core/aws/lab-aws ami web             # the web server image instead: boot-native then talks HTTP to it
core/aws/lab-aws ami disk            # a raw region on a data volume, across a stop and start
core/aws/lab-aws ami node            # one storage node of the cluster (objstore and sqlrep), then:
core/aws/lab-aws boot-cluster        # three of them at 10.42.1.51, 10.42.2.51, 10.42.3.51 (a zone each), checked
```

`boot-native` launches at 10.42.1.50 in the first subnet. With `ami web`
the core takes that address from the VPC's DHCP server and serves HTTP on
port 8080 over the ENA card; the client fetches `/` 51 times, downloads
256 KiB from `/big` and checks every byte, measures 16 MiB downloads
(`/mib/16`) three times one after another and four at once, then sends
`/quit`, which ends the run. Its results go to `results/native-TYPE-ID.web`.
With `ami disk`, `boot-native` attaches a 1 GiB gp3 data volume and lets
the instance stop (not terminate) when the core powers off, then starts it
again: boot 1 finds a blank 64 MiB raw region on the data volume (the core
passes over the boot disk, which holds a GPT, and never writes it) and
leaves a 2 MiB pattern; boot 2 must find it whole. Both runs time the
volume (sequential write and read, 4 KiB writes each made stable) into
`results/native-TYPE-ID.disk`; then the instance and its volume go.
The serial console is kept with the time each line came
(`.console.serial.timed`), and `.timeline` says when the loader, the
card, the address and the app came, counted from the launch (c7g.medium:
the first HTTP answer 21 s after the launch).

With `ami node`, `boot-cluster` launches three instances from the one
image, at 10.42.1.51, 10.42.2.51 and 10.42.3.51 (one per zone), each with a 2 GiB gp3 data volume. On
each the core runs objstore (S3 on 9000, its cluster on 9100) and sqlrep
(HTTP on 8080, replication on 7000), write-all, read-one, each store in its
own raw region of the data volume (images/node-stage.sh). Each program
takes its id from the instance's own address, its place in
`nodes=10.42.1.51,10.42.2.51,10.42.3.51`, so nothing differs between the
three instances but the address EC2 gives each; the first is sqlrep's
primary. The client then runs `driver/nodecheck.py`: every objstore holds
a lease, the primary takes writes, objects and SQL writes reach all three
nodes, the databases are identical page for page, and timings for SQL
writes and 64 KiB puts, then 30 s of load (6 clients putting 1 MiB
objects, 2 writing SQL) in which no call may fail and no node may go 5 s
without answering; then all three are terminated (they would end at
their 20 minute deadline anyway). The node image prints, every 10 s
(`lockstats=on`), the longest the network card went unread and how the
big lock was used: an ENA has no interrupt here, so its home core reads
it every millisecond on a timer while a program runs or the disk is
waited on, and every half millisecond when idle. Results: `results/native-cluster-TYPE.check`,
and each node's console and timeline. guest/nodes.sh runs the same check on
three QEMU VMs.

`lab-aws native stage|scenario NAME... | all` runs the driver's own stages
and scenarios against native nodes (`NativeCluster` in `driver/lab.py`).
The driver runs on the client as usual; what it does to a node's instance
is done here, by `driver/ec2ctl.py` with this machine's AWS sign-in,
reached through a reverse forward on the SSH session (the client holds no
AWS credentials). Each stage or scenario starts from three new instances
with empty volumes. A kill is a power cut (the instance stopped at once,
its volume kept) and a restart boots it again from that volume; a cut is
a network ACL on the node's subnet dropping its traffic with the other two
(nodes are one per subnet and zone for that, as in the baseline); a lost
node is a new instance with an empty volume. The order apps run on the
client, one per node. `boot`, `net`, `disk`, `sqlite-grpc`, `freeze` and
`slow-link` need the agent, gRPC or tc on the node and are skipped. Each
node's serial console is streamed live (when the account allows the EC2
serial console) to `results/STAMP.serial/`, and a failed stage or
scenario shows each node's last lines.
`local/native-rehearse.sh` runs the same against three QEMU VMs on one
machine (`local/qemuctl.py` in place of ec2ctl.py).

The image runs `hello` and powers off (deadline 300 s, at most 3 boots, any
failure powers off; see [images/README.md](../images/README.md)). The
console log comes back to `results/` with the ACPI tables, the memory map,
and what the core found: the UART, the GIC, PCI, the NVMe disk, the ENA
card. Turn on EC2 Serial Console access for the account (EC2, Settings,
EC2 Serial Console; per region) first: `boot-native` then streams the live
serial console into the log as well. Without it the log is only EC2's
console snapshot, which lags and is deleted when the instance terminates,
so the end of a short run (the core's own lines) can be missing. That
first boot is the native step; the cluster runs on the core
under KVM and on Linux until the gaps below close.

## The database cluster (boot-db)

The functions' databases (`SQLSHARD.md`) on three Graviton instances,
behind one ALB, on S3 Standard in the run's region:

```sh
core/aws/lab-aws up --native         # the network and a helper
core/aws/lab-aws ami db              # builds the db image here, the run's bucket in it; an AMI of it
core/aws/lab-aws boot-db [TYPE]      # three nodes (default c7g.large), the ALB, the checks; then terminated
core/aws/lab-aws down                # the bucket, role, ALB and target group go with the run
```

`ami db` is built on this machine, not taken from the nightly release: its
stage (`images/db-stage.sh`) names the run's bucket, and S3's address
(resolved now: a task looks up no names) with `host=s3.REGION.amazonaws.com`
for TLS and signing. It needs the repository's Rust toolchain and
graviton.sh's disk tools (gdisk, dosfstools, mtools, zstd), and copies the
image to the helper, which writes it to a volume as for the other images.
Each node runs the gateway on 8080 (two copies), the JavaScript runtime
with the registry (`caller`, `plain` and `d0`..`d5`, each with its own
database; `guest/linux/jsrt/test/db.js`), the egress task (a call to a
function whose database another node holds is sent to that node's
gateway) and the db task, its health port on 8091. Its S3 keys come from
the instance role (`keys=imds`, IMDSv2); none are in the image.

`boot-db` launches the three at 10.42.1.51, 10.42.2.51 and 10.42.3.51
with the role, registers them in one target group (traffic on 8080, the
health check `/health` on 8091 every 5 s) behind an internal ALB, and
runs `driver/dbcheck.py up` on the helper through the ALB: every node
healthy; each database made where its first request landed, held by
exactly one node (`/db/NAME/health` on each); rows written and read back;
calls from `caller` to each; then 30 s of writes from 8 threads
(`LAB_DB_LOAD_S`), none failing, with their latency. Then it stops the node
holding `d0` at once (`stop-instances --force`, a power cut) and runs
`dbcheck.py failover`: a write to `d0` answered within 60 s
(`LAB_DB_WITHIN_S`), every row acknowledged before read back, and every
database held by one of the two left. Results: `results/db-cluster-TYPE.check`,
and each node's console and timeline. `local/db-rehearse.sh` runs the same
on three QEMU VMs with moto as S3 and a balancer of the ALB's shape (the
takeover there: 16 s).

## Rehearse it without AWS

```sh
(cd core/guest/linux/sqlrep && ./build.sh host)
(cd core/guest/linux/objstore && cargo build --release --target "$(rustc -vV | sed -n 's/host: //p')")
sudo core/aws/local/rehearse.sh all                  # every stage and scenario (about 15 min)
sudo LAB_RAW=1 core/aws/local/rehearse.sh stage app  # the stores on raw block devices (loop devices)
sudo LAB_BUNDLE=/path/core-kvm-x86_64 core/aws/local/rehearse.sh stage boot
core/aws/local/moto-test.sh                          # lab-aws up, down and sweep against moto
core/aws/local/db-rehearse.sh                        # boot-db's check on three QEMU VMs, moto as S3
```

## Files

| File | What it is |
|---|---|
| `lab-aws` | the controller, on the laptop: preflight, up, install, stage, scenario, test, down, sweep, ami, boot-native, boot-cluster, boot-db |
| `node/install.sh` | a node's install: data volume, apps, the core bundle, the agent as a service |
| `node/labnode.py` | the node agent: start, signal and log services, cut and heal, delay, run a command, wipe |
| `node/labapp.py` | the order app: SQLite and objects through its own node, SigV4 in the standard library |
| `driver/lab.py` | the stages and the scenarios |
| `driver/dbcheck.py` | the database cluster's check, through the balancer, and its takeover (lab-aws boot-db; local/db-rehearse.sh) |
| `local/db-rehearse.sh` | the database cluster on three QEMU VMs, moto and a balancer of the ALB's shape |
| `driver/nodecheck.py` | the native cluster's check (lab-aws boot-cluster; guest/nodes.sh) |
| `driver/ec2ctl.py` | the native nodes' instances, for the driver: launch, power cut, start, cut, heal (lab-aws native) |
| `local/qemuctl.py`, `local/native-rehearse.sh` | the same with QEMU VMs, and the driver against them |
| `local/rehearse.sh` | three network namespaces in place of three instances |
| `local/moto-test.sh` | lab-aws against moto |
| `reaper/reaper.py` | the reaper: a Lambda that terminates instances over an hour old, in every region |
| `local/reaper-test.py` | the reaper against moto |
| `build-apps.sh` | the `lab-apps-linux-<arch>.tar.gz` bundles the nodes install |

## Gaps

Found and closed while building this:

* **Routing writes to the primary**: replicas now forward writes (PR 246).
  The `sqlite` and `app` stages check it: a write sent to a replica is
  answered, and the app on a replica never has to send a write again.
* **A removal forgotten on restart**: removals are now saved (PR 246); the
  `remove-then-restart` scenario checks it.
* **A node stuck out after a quick rejoin** (objstore): a node killed,
  removed and started again within the lease stayed `expired` on one peer
  for good, never given a lease, its reads refused for ever. Found by
  `rolling-restart`, fixed in PR 247, checked by `quick-rejoin`.
* **objstore on a Linux block device**: it took the device's size from its
  metadata (0 bytes on a block device). It now asks the device, as sqlrep
  does; the raw-partition runs depend on it.

Still open, none blocking the first run:

1. **Native nodes skip what needs the agent.** `lab-aws native` runs the
   storage stages and the scenarios on native nodes, but not `boot`,
   `net`, `disk`, `sqlite-grpc` (the node image runs sqlrep over TCP),
   `freeze` (no SIGSTOP from outside) or `slow-link` (no tc).
2. **ENA on Graviton3 only.** The card runs on c7g.medium (16 MiB
   downloads at about 52 MiB/s, four at once about 130 MiB/s); Graviton4
   (c8g) does not boot yet: its console UART sits in a PCI window. The low-latency
   queue (LLQ), which AWS recommends on Nitro v4 and later, is still to do.
3. **No native x86-64 boot**: there is no UEFI loader for x86-64, so on x86
   the core runs under KVM only (nested virtualization on m7i, c7i, m8i,
   c8i and others).
4. **No KVM on Graviton below `.metal`**: the `boot` stage emulates there.
   Real-hardware numbers for the core on Graviton need a metal instance or
   the native boot.
5. **The cluster's apps run on Linux, not inside the core**, on AWS. The
   write-all runs on core VMs exist on one host (`SQLREP_WRITEALL=1
   guest/sqlrep.sh`, `OBJSTORE_WRITEALL=1 guest/objcluster.sh`); running one
   core VM per instance, its region on the EBS volume and its ports
   forwarded, is the next step, and closes into item 1.
6. **Failover and removal are by hand.** While a dead node is not removed,
   writes stop, and SQLite reads wait too if a write was in flight. A
   watchdog that removes a node after a timeout, and promotes the replica
   furthest ahead, is not built.
7. **Traffic between nodes is not encrypted** except sqlrep over gRPC. sqlrep over
   TCP takes frames from anyone who can reach its port; objstore's peers
   share a secret (`cluster=`); S3 is plain HTTP. On AWS the security group
   admits only the run's own instances.
8. **Object storage past three nodes, and multipart uploads across nodes**,
   are still to do (ROADMAP).
