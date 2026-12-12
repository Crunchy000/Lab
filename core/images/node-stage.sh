#!/usr/bin/env bash
# The programs of one storage node of the lab's cluster, on the core:
# objstore (process 0, S3 on port 9000, its cluster port 9100) and sqlrep
# (process 1, HTTP on 8080, replication on 7000), both write-all, read-one,
# each keeping its data in its own raw region of the data volume.
#
#   images/node-stage.sh OUT.img [IP/N]
#
# One stage for every node: each finds its id by its own address in
# NODES (default 10.42.1.51,10.42.2.51,10.42.3.51, the addresses lab-aws
# gives its native nodes, one per subnet and zone), so on AWS the same image boots as any of them,
# its address from DHCP. IP/N fixes the address instead (ip=, for QEMU).
# The first node starts as sqlrep's primary. Keys and secrets are the AWS
# driver's (aws/driver/lab.py), the lab's own.
#
# DEADLINE (default 2700 s, counted from each boot: a scenario that restarts
# a node late, then reads back every order, ran past 20 min) ends the run;
# restarts=0: a program that dies ends it too (the instance powers off), so
# nothing is hidden.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
core="$(dirname "$here")"
out="${1:?usage: node-stage.sh OUT.img [IP/N]}"
ip="${2:-}"
nodes="${NODES:-10.42.1.51,10.42.2.51,10.42.3.51}"
deadline="${DEADLINE:-2700}"
# Machine-wide words for the core (on objstore's line): lockstats=on prints,
# every 10 s, how long the card went unread and the big lock's use (what a
# stalled node was doing); netpoll=on polls a card that has an interrupt
# (virtio, under QEMU) as an ENA is polled.
flags="${NODE_FLAGS-lockstats=on}"
g="$core/guest/linux"
(cd "$g/objstore" && cargo build --release -q --target aarch64-unknown-linux-musl)
sqlrep="$("$g/sqlrep/build.sh" core | tail -1)"
obj="$g/objstore/target/aarch64-unknown-linux-musl/release/objstore"
outs() { local p o=""; for n in ${nodes//,/ }; do for p in "$@"; do o+="${o:+,}$n:$p"; done; done; echo "$o"; }
# region=: MiB of the data volume (the second NVMe disk on an instance;
# the boot disk, partitioned, is never written).
obj_cmd="net=9000,9100 objstore port=9000 cport=9100 nodes=$nodes extent=16 key=objkey secret=objsecret0123456789 cluster=lab-cluster-secret writeall lease=1000 tcp=own out=$(outs 9100) region=1024 mem=256 restarts=0 deadline=$deadline${ip:+ ip=$ip}${flags:+ $flags}"
# mem=256 ring=16: sqlrep keeps recent batches for replicas that fall
# behind (its ring, 64 MiB unless told), on top of SQLite and its peers'
# buffers, and a replica rejoining takes the whole database as a snapshot
# (a copy or two of it at once while it is sent). On AWS, mem=64 ran out
# under the cluster check's load, and mem=128 sending a 12 MiB snapshot
# after 99k commits (rolling-restart).
# slot=4+8: sqlrep is 5 MiB, past one 4 MiB slot: it takes 8 MiB from 4 MiB on.
sql_cmd="net=8080,7000 sqlrep nodes=$nodes primary=0 dir=/tmp/db region=/dev/region rep=7000 http=8080 hb=100 writeall lease=1000 core tcp=own out=$(outs 7000 8080) region=256 mem=256 ring=16 slot=4+8 restarts=0"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
tar --format=ustar --owner=0 --group=0 -C "$g/rootfs" -cf "$tmp/base.tar" .
python3 "$here/mkstage.py" "$out" --tar "$tmp/base.tar" --proc "$obj_cmd" "$obj" --proc "$sql_cmd" "$sqlrep"
echo "node-stage.sh: $out (objstore and sqlrep; nodes $nodes${ip:+, this one at $ip})"
