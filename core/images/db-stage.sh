#!/usr/bin/env bash
# The programs of one node of the lab's database cluster, on the core
# (SQLSHARD.md, step 6): the gateway on port 8080 (two copies, one a
# core), the JavaScript runtime with the registry (guest/linux/jsrt/test/
# db.js as every function), the egress task (calls between functions,
# sent to the node that holds the callee's database) and the db task
# (port 8091: its health checks and other nodes' batches), on S3.
#
#   images/db-stage.sh OUT.img [IP/N]
#
# One stage for every node, as images/node-stage.sh: the nodes are NODES
# (default 10.42.1.51,10.42.2.51,10.42.3.51, the addresses lab-aws gives
# its native nodes), which the egress task may reach on 8080 and the db
# task on 8091; nothing else differs between them (the db task's lease
# names the node by its own address). IP/N fixes the address (for QEMU);
# on AWS it comes from DHCP.
#
# DB_STORE (required) is the db task's store, its whole URL:
#   s3://BUCKET?endpoint=https://A.B.C.D&host=s3.REGION.amazonaws.com&region=REGION&keys=imds
# on AWS (the address resolved when the image is made: a task looks up no
# names), or s3://BUCKET?endpoint=10.42.0.1:PORT against moto under QEMU.
# DB_OUT: where else the db task may connect, beside the nodes' 8091
# (default: the endpoint's address and port, and 169.254.169.254:80 for
# keys=imds). DB_ENV: a file of AWS_ACCESS_KEY_ID= and
# AWS_SECRET_ACCESS_KEY= lines for a store without keys=imds (moto).
#
# The registry: caller (call= every other), plain (no database) and
# d0..d5, each with its own database. DEADLINE (default 2700 s from each
# boot) ends the run.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
core="$(dirname "$here")"
out="${1:?usage: db-stage.sh OUT.img [IP/N]}"
ip="${2:-}"
nodes="${NODES:-10.42.1.51,10.42.2.51,10.42.3.51}"
deadline="${DEADLINE:-2700}"
store="${DB_STORE:?DB_STORE: the s3:// URL of the db task store}"
g="$core/guest/linux"
# The endpoint's address and port (443 for https://, else 80).
ep="$(python3 -c '
import re, sys
m = re.search(r"[?&]endpoint=(https://)?([0-9.]+)(:[0-9]+)?", sys.argv[1])
print(m[2] + (m[3] or (":443" if m[1] else ":80")) if m else "")' "$store")"
[[ -n $ep ]] || { echo "db-stage.sh: DB_STORE has no endpoint=A.B.C.D[:PORT]"; exit 1; }
imds=""
[[ $store == *keys=imds* ]] && imds=",169.254.169.254:80"
dbout="${DB_OUT:-$ep$imds}"
list() { local n o=""; for n in ${nodes//,/ }; do o+="${o:+,}$n:$1"; done; echo "$o"; }
"$g/jsrt/build.sh" "$g/jsrt/test/app.js" >/dev/null
(cd "$g/relay" && cargo build --release -q)
"$g/egress/build.sh" >/dev/null
"$g/db/build.sh" >/dev/null
js="$g/jsrt/target/aarch64-unknown-none/release/jsrt"
relay="$g/relay/target/aarch64-unknown-none/release/relay"
egress="$g/egress/target/aarch64-unknown-none/release/egress"
dbt="$g/db/target/aarch64-unknown-none/release/db"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
root="$tmp/root"
mkdir -p "$root/etc" "$root/srv/app" "$root/secrets/7"
cp -r "$g/rootfs/." "$root/"
cp "$g/jsrt/test/db.js" "$root/srv/app/app.js"
dbs="d0 d1 d2 d3 d4 d5"
{
  echo "caller tenant=20 call=${dbs// /,},plain dir=/srv/app::/app:ro jsrt"
  echo "plain tenant=20 dir=/srv/app::/app:ro jsrt"
  for d in $dbs; do echo "$d tenant=20 db dir=/srv/app::/app:ro jsrt"; done
} > "$root/etc/tenants"
env=""
if [[ -n ${DB_ENV:-} ]]; then
  cp "$DB_ENV" "$root/secrets/7/db.env"
  env=" env=/secrets/7/db.env"
fi
tar --format=ustar --owner=0 --group=0 -C "$root" -cf "$tmp/base.tar" .
# Image slots (MiB of the 16 at 0x4700_0000): the runtime 0+7, the gateway
# 7+1, the egress task 8+2, the db task 10+3; the copies of a program name
# its slot and have no image of their own.
procs=(
  --proc "abi=cap relay 8080 * lambda=8080 tenant=9 slot=7+1 core=0 link=@rt restarts=0 deadline=$deadline${ip:+ ip=$ip}" "$relay"
  --proc "abi=cap relay 8080 * lambda=8080 tenant=9 slot=7+1 core=1 link=@rt restarts=0" -
  --proc "abi=cap tenant=6 slot=0+7 template=rt shared=1 pool=64 tenants=/etc/tenants jsrt" "$js"
  --proc "abi=cap tenant=6 slot=0+7 builder=rt core=0" -
  --proc "abi=cap tenant=6 slot=0+7 runner=rt core=0" -
  --proc "abi=cap tenant=6 slot=0+7 runner=rt core=1" -
  --proc "abi=cap egress allow=$(list 8080) db_where=dbwhere call_url=http://lab:8080 role=egress tenant=8 slot=8+2 core=1 tcp=own listen=egress out=$(list 8080) link=@rt link=dbwhere" "$egress"
  --proc "net=8091 abi=cap db $store node=node role=db tenant=7 slot=10+3 core=1 tcp=own listen=db listen=dbwhere out=$dbout,$(list 8091)$env" "$dbt"
)
python3 "$here/mkstage.py" "$out" --tar "$tmp/base.tar" "${procs[@]}"
echo "db-stage.sh: $out (the gateway, the registry's runtime, the egress and db tasks; nodes $nodes${ip:+, this one at $ip}; store $(sed 's/[?].*//' <<< "$store"))"
