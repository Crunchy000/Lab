# SQLite for functions: one writer per database, object storage as the backplane

The plan, set on 2026-12-17: bring the database back for functions on the
capability ABI, replacing `sqlrep`'s node-to-node replication (SQLITE.md)
with something simpler to deploy, configure, maintain and debug.

* **Nodes share nothing but object storage.** No discovery, no failure
  detection, no replication between nodes: who owns what, and every
  commit, is decided there. Every node is the same and needs only the
  bucket. The one thing a node sends another is a run's batch for a
  database the other holds, to the address in that database's lease (see
  "Batches from any node"), so a function can run on any node while its
  database calls go to the database's owner, as a Worker's D1 calls do.
* **One writer per database** (matt's choice, 2026-12-18, "A lease per
  database"; until then databases were grouped in 4096 shards, a lease
  each). Whoever holds a database's **lease** in object storage serves it.
  A node takes a lease on the first request for that database and gives
  it up once no request has come for `idle_s` (300 s by default), so only
  databases in use have an owner, and two busy databases need not share
  one.
* **A commit is answered only once object storage holds it.** Each group of
  commits is one numbered object, written only if no object of that number
  exists (`If-None-Match: *`). A node that takes over a database first
  **seals** its log, so an old owner's next commit finds its number taken
  and is refused before anyone is told it happened. That settles any
  conflict between an old and a new owner before a commit is accepted.
* **Any node takes any request.** The balancer needs one target group of
  every node. A database call made on a node that does not hold the
  database goes to the one that does.

The accepted costs are a failover of roughly 10 to 15 s, a cold start
(the database restored from the store) on the first request after it sat
idle, and an object storage round trip on every commit (shared by the
commits that arrive while one is in flight).

## What is in object storage

Every piece of cluster state is a small object a person can read with
`aws s3 cp`. With bucket versioning on, each lease object's history is a
log of who owned the database and when.

```text
db/NAME/lease                     owner=NODE epoch=E renewal=R lease_ms=D [addr=A.B.C.D:PORT]
peer/key                          the key of the links between nodes (64 hex digits)
db/NAME/log/00000000000000000001  a record: a group of commits' WAL frames, or an epoch's start
db/NAME/log/00000000000000000002  ...
db/NAME/snap/00000000000000000040 the whole database after record 40
```

The library that decides all of this is `guest/linux/dbshard` (no I/O,
no std: the db task carries it out).

### The lease (`dbshard::lease`)

* **The owner** writes the lease object again every third of the lease
  (10 s by default), `renewal` one higher, each time only if it is still
  the version it wrote last (`If-Match`). It counts itself the owner until
  the lease, less an eighth, has passed since it *sent* the last renewal
  that stored. A renewal that finds another version there was deposed and
  stops at once.
* **Reads only when asked** (matt, 2026-12-18: not all the time). A node
  reads a lease it does not hold only for a request that needs it: once
  when the request comes and it knows no owner, or when the owner it
  last read turns a batch away or cannot be reached; and every third of a
  lease while a request waits to take the database. A node that is asked
  nothing about a database reads nothing for it, however many there are;
  the owner writes only its own renewals. (Until then every node read
  every lease every third of a lease: 10 nodes and 4096 shards would have
  been some 12,000 reads a second.) A node
  takes a lease only when a request for it has arrived, and only once it
  has seen the same version stay there for a whole lease by its own clock
  (counted from when it first read that version, however long ago).
  It writes itself in with the epoch one higher, only if that version is
  still there. With no lease object yet, the first node that wants the
  database writes one, epoch 1, only if there is still none.
* **No clocks are compared between nodes.** Each node measures only its own
  durations; the eighth left off covers clock rates that differ by up to
  that much.
* **A put whose outcome is not known** (a timeout, a dropped connection) is
  tried again with the same body. If the object then holds exactly that
  body, it stored, and the lease counts from when it was first sent.
* **Released when idle.** A database no request has reached for
  `idle_s` is given up: the node stops serving it, drops it from memory,
  then writes the lease as lasting 0 ms, and the next node to want it
  takes it at once (a node shutting down can release its leases the same
  way). A lease neither held nor wanted is forgotten after 10 minutes, so
  a node keeps state only for the databases it was asked about lately.

The lease decides which node serves, and makes sure a node that lost a
database stops answering reads before another begins. It never decides
whether a commit is accepted: the log does.

### The log (`dbshard::log`, `dbshard::rec`)

* **Records** are numbered from 1 with no gaps. Each names the SHA-256 of
  the record before it and ends with the SHA-256 of its own bytes, so a
  restore checks one unbroken history and names any damaged, missing or
  swapped object instead of skipping it. The epoch is *inside* each record
  (for the person reading it), not in its name: two owners trying the same
  number must collide, or the conditional write would decide nothing.
* **Opening a database** (on the first request for it after its lease is
  taken): the newest snapshot that checks out (an older one if not), every
  record after it (read 16 at a time, each checked in order), then the
  seal, a `Start` record under the node's epoch at the next number. If an
  old owner took that number meanwhile, its record is read too and the
  seal goes at the number after. Once a seal stores, no other node can add
  to the log: a node writes a record only after the one before it, and the
  one before the seal was already there.
* **A commit** is a record at the next number, answered once it stores. If
  the number is taken by a record that is not the node's own, the node was
  deposed: the commit is refused (a definite no, safe to retry elsewhere)
  and the database is dropped from memory. If a put's outcome stays
  unknown past its deadline (5 s), the answer is 503 "outcome unknown" and
  the database is dropped; opening it again finds out.
* **A node that gets a lease back** while it still holds a database in
  memory tries the seal at its own next number (`Log::reseal`). If that
  stores, nothing was written since, and what it holds is the whole
  history; if not, it opens the database again from the store.
* **Snapshots** are the whole database after a record, written by the
  owner every so many records; any snapshot is a valid starting point,
  since it reflects records that can never change.

### Checked (`guest/linux/dbshard`, `cargo test`, in CI)

Case by case, against a store with S3's rules for conditional puts: a
lease taken, renewed under watch for 40 s and never taken over, then taken
only after it ran out, and the old owner deposed on its return; a release
taken at once; a renewal that stored but went unanswered recognised as
the node's own; a new owner sealing and the old one refused; an old
owner's commit that stored late kept, with the seal after it; a seal
stepping past two records an old owner adds while it seals; restores from
the newest good snapshot, from an older one when the newest is damaged,
and refused, naming the object, on a damaged, missing or swapped record.

Then a simulation, 40 runs of three nodes: clocks at rates up to 6% apart,
store calls interleaved at random, 3% failing before and 3% after taking
effect, 2% of answers up to 3 s late, nodes cut off from the store for up
to four leases while still running, and nodes restarted with nothing in
memory. It checks at every step that at most one node counts itself the
owner, at every read that the node holds exactly the store's history, at
every answered commit that the node's history is the store's, and at the
end that every answered commit is in the history in the order answered.
About 11,000 commits, 11,000 reads and 1,700 takeovers in all.

`planted.py` plants seven bugs, each of which the tests must catch: a
takeover after half a lease, a lease counted from the answer instead of
from sending, no margin for clock rates, a database opened without a seal,
a taken number counted as the node's own commit, a restore that ignores
the chain, and a restore past a missing record.

## How it runs on the capability ABI

The rest is to build, one pull request a step.

**The db task** (`role=db`, one per node, like the egress and objects
tasks; `guest/linux/db`, built in step 2): Rust without std on caprt, its
own TCP to object storage through `s3cap`, and **plain SQLite** (the
3.55.0 amalgamation, fetched pinned by its SHA-256) built with no OS layer.
libSQL was used by `sqlrep` only for its WAL frame calls; with a VFS of our
own they are not needed, so the db task does not use libSQL. It has no
libc either: SQLite is compiled against wasi-libc's headers, and the dozen
C functions it calls (the heap, string functions) are Rust's
(`db/src/libc.rs`).

* **The database in memory.** Each database is a byte vector behind the
  task's VFS (`db/src/vfs.rs`), with the journal in SQLite's memory
  (`journal_mode=MEMORY`) and no WAL. Object storage is the only durable
  copy, so the node has no disk to look after. The price is that a
  database is held in RAM: `max_mib=` caps each one (64 MiB by default)
  until capability tasks get a raw region to cache on.
* **What a record holds.** The VFS marks every 4 KiB piece of the file a
  write touches. After a group, the record's payload is the file's size
  and each marked piece as it is now (`db/src/pages.rs`). Only committed
  state is ever in it: the group is taken between transactions, and a
  batch that rolled back leaves its pieces as they were. Applying the
  records in order to the snapshot before them gives the database byte
  for byte (tested over 300 random groups, a shrinking file included).
* **A batch** (`db/src/sql.rs`) is a list of statements with their
  parameters, run as one transaction; an error in any undoes all of it.
  The authorizer refuses a batch's `BEGIN`, `COMMIT`, `ROLLBACK`,
  `SAVEPOINT`, `ATTACH`, `DETACH`, and every `PRAGMA` but those that read
  or check the schema. A batch has a budget of SQLite VM steps (`steps_k=`),
  so a runaway query ends in an error instead of holding the task, which
  serves every database on the node from one thread. Foreign keys are on,
  as in D1.
* **Group commit** (`db/src/shelf.rs`). One group in flight per database.
  Batches that arrive while its record is being stored wait, and form the
  next group together. So concurrent requests share one put, and no answer
  ever shows a commit that may yet be refused. A group that changed
  nothing (reads only) is answered at once if the node still holds the
  lease. A group whose record stored is answered as run. A group whose
  number was taken is answered `retry` (certainly not applied) and the
  database dropped from memory; one whose put stayed unanswered past 5 s
  is `unknown` for the batches that changed something, and the database
  is dropped (opening it again finds out what stored).
* **Health.** The task listens on its own port (`health=`, 8091 by
  default) and answers `GET /health` with 200 while it runs, and
  `GET /db/NAME/health` with 200 only while it serves database NAME. The
  gateway does not change. `GET /status` shows every lease's line and the
  databases in memory.
* **Not the owner.** A request for a database another node holds goes to
  that node ("Batches from any node"). One for a database no node holds
  wakes its lease (one read at once), so the node takes it if it has run
  out (at once if it was released), and waits up to 2 s for it; then it
  is answered `retry`. The node logs how long after the request it took
  the lease, and how long the restore took (a cold start).
  The node wants the lease only while a request waits for it: past that,
  it reads the lease at its turn again (a standby node once asked kept
  reading it every 100 ms).

```text
abi=cap db s3://BUCKET[/PREFIX]?endpoint=A.B.C.D:PORT node=NAME [health=8091] [lease_ms=10000] [idle_s=300] [snap_every=1000] [max_mib=64] [steps_k=100000]
    [peers=on|off] [addr=A.B.C.D:PORT]
    role=db tcp=own net=8091 out=A.B.C.D:PORT,subnet:8091 env=/secrets/T/db.env
```

**Batches from any node** (matt's ask, 2026-12-18: "network accessible
D1 databases, not just durable objects"). A run's database calls reach
its own node's db task, as before; if another node holds the database, that
task sends the batch on to the owner's db task and gives the run its
answer. So a function's run can be on any node, and only its database
calls go to the owner, as a Worker's D1 calls go to wherever its database
is (`guest/linux/db/src/peer.rs`; `peers=off` turns it off).

* **Where.** Each owner writes, in every lease body, where it takes
  other nodes' batches: `addr=`, its own address and health port unless
  given. A node sends the batch to the owner its last read of the lease
  names (`Lease::elsewhere`), unless it saw that same version stay there
  for a whole lease (it ran out), and keeps doing so with no read of the
  store while the owner answers; one that answers `retry` or cannot be
  reached makes it read the lease again. A database no one holds it takes
  as before.
* **The link** is a TCP connection to the owner's health port, kept open
  for the next batch (20 s on the sending side, 60 s on the other, so the
  sender is never the one to find it closed under a batch), at most 16
  idle to one node and 64 served at once. It is encrypted and
  authenticated with the cluster's key: each end sends a fresh 32-byte
  nonce, each direction has its own key (HMAC-SHA256 of the cluster's
  key, the direction and both nonces), and each frame is sealed with
  ChaCha20-Poly1305 under its number in that direction. A frame that does
  not open (another key, changed, replayed, reordered, from another
  connection, or sent back the other way) ends the link; the tests try
  each. The key is `DB_PEER_KEY` (64 hex digits, in the task's `env=`
  file) if given, else `peer/key` in the store, which the first node to
  look writes only if there is none. Keeping it in the store means every
  node that can read the bucket has it, which is what can already read
  every database; `DB_PEER_KEY` keeps it from whoever can read the bucket
  but should not write through a node.
* **What crosses.** The core's tag on the sending node (`TENANT NAME`)
  and the run's JSON batch, which the owner runs as one of its
  own (in the same group commit as its local batches), trusting the tag
  as it trusts its own core's, since only a node with the key can send it.
  Its answer goes back to the run as it is.
* **When ownership moves mid-call.** The owner answers `retry` (certainly
  not run) for a database it no longer serves, and a node that cannot set
  up a link sent nothing: either way the node looks again at where the
  database is and sends it there, or takes it itself once the lease runs
  out, for up to 2 s; then it answers the run `retry`, which the
  runtimes' bindings try again. A link that breaks after the batch went
  is `unknown`, as a store put that went unanswered is: it may have run.
  The log's seal, not the lease view, still keeps a deposed owner from
  accepting a commit.
* **The core** lets the db task open connections only to its `out=`
  list. `subnet:PORT` there is any other address on the node's own
  subnet at that port (`policy::out_allowed`, verified; 8 to 30 bits of
  prefix, never the node itself), so nodes whose addresses are not known
  when the command line is written reach each other's health port and
  nothing else.
* **Cost.** One round trip between nodes in the zone per batch (a
  fraction of a millisecond), beside a commit's store round trip (9 ms on
  Express, 35 ms on Standard). Not yet measured on AWS.
* **With the balancer.** Forwarding is the routing: the balancer sends a
  request to any healthy node, the function runs there, and only its
  database calls go to the owner. (With shards, the plan had been a
  target group per shard and the shard in the host name; a target group
  per database would not scale, and is not needed.)

`guest/dbpeer.sh` checks it on QEMU with three nodes on one moto bucket,
each guest's health port forwarded from the host and named in its lease
(`addr=`), since each guest is 10.0.2.15 to itself: B takes both databases
and writes; A, booted next, answers alpha's and beta's requests, every
read, write, failing batch, value kind and twenty writes at once run on
B (A holds no database, says where it sent them and counts them on its
status page); a forged link to B's port (the right hello, a frame under
another key) is dropped and B goes on answering A; B stops, A takes the
databases once B's leases run out and restores every row, those written
through it included; and C, booted last, sends its batches to A, found
in the new leases.

**`db_open` (call 89)**, mirroring `fetch_open` (call 88) and `obj_open`
(call 91): a link to the db task's listener, which no task reaches by name or `link=`. Before the run
holds its end, the core writes a tag into it from the run's own registry
line, `LAB-DB/1 TENANT NAME`, so a function can open only its own
database and the db task trusts nothing the run says about itself. It is
granted only to registry tenants whose line says `db` (`db=SHARD` until
each database had its own lease). This is the
one addition the capability ABI needs: the verified `connect_tagged`
takes one more kind of listener (`SVC_DB`, beside `SVC_EGRESS` and
`SVC_OBJECTS`), and `capgate` and the fuzzers learn call 89.

**Calls between functions** (`call_open`, call 90) stay on the caller's
node unless the callee's database is held by another node (matt's rule,
2026-12-17). The core's tag on a call to a function whose line says `db`
ends with `db`; for those, the egress task asks its own node's db task
(a second listener, `DB NAME`) where that database is. Held here, or by
no one this node knows of (its lease lapsed, released, never taken, or
not read here yet: the question reads no lease), and the call runs on
this node, as any other; its database calls then find the owner and go
there ("Batches from any node"), and the next call knows it. Held by
another node, and the egress task sends the call to that node's gateway
as `CALLEE.DOMAIN` (`call_url=`), at the address in the lease
(`Lease::elsewhere`) with the gateway's port, or the one `call_map=`
gives for that address (behind NAT, as in the test). A call that cannot
reach that node (no connection, nothing sent) runs here after all. A
callee with no database runs locally as today. Each hop of a chain
decides on the node it runs on. `guest/dbcalls.sh` checks it on two
nodes.

**Python and JavaScript** get a batch API in the shape of D1's: a call
runs a list of statements with their parameters as one transaction and
returns each one's rows, so no transaction is held open across round
trips. The wire between a run and the db task (`db/src/wire.rs`) is a
request head read strictly, then JSON; its tests throw a million random
and mutated requests at it.

**Routing.** One ALB target group of every node, the health check on port
8091 at `/health` (interval 5 s). The balancer knows nothing of
databases: a request runs on whichever node it reaches, and its database
calls go to the owner ("Batches from any node"). This needs no
per-function or per-database configuration at the balancer and scales to
any number of databases; `/db/NAME/health` is there for a person or a
script asking where a database is.

**Failover, end to end.** The owner dies. The next database call on
another node finds its link refused or unanswered, so that node reads the
lease, and takes it once it has seen that version stay for a whole lease
by its own clock (10 s by default); then it restores the database and
serves it. Calls meanwhile are answered `retry` after 2 s, which the
bindings try again. About 10 to 15 s from the first call after the death.
A database nobody calls has nothing to fail over: it is taken at its next
call, and one whose owner gave it up idle is taken at once.

**A cold start** (the first call after the lease was given up, or on a
node that never held it): the lease taken at once (one read, one put),
then the restore: the newest snapshot, the records after it, and the seal
(one put). The task logs both: on QEMU against moto, the lease 20 to
120 ms after the request came and a small database restored in 10 to
70 ms. On AWS, estimated from the measured round trips: about 50 to 70 ms
on Express and 0.2 to 0.3 s on Standard for a small database, plus the
snapshot's transfer for a big one.

**What it costs in requests** (S3 Standard, $0.005 per 1,000 writes): a
renewal every 3.3 s is about $4 a month for a database held all month,
and nothing for one given up idle (a release is one write, a cold start
a read and two writes); a node that does not hold a database reads its
lease only when asked (a read is $0.0004 per
1,000), so nothing while its owner answers; and each group of commits is a
write, $5 per million groups. A busy database is the main cost: 100
groups a second is about $1.30 an hour. S3 Express One Zone writes cost
about a quarter as much and answer in single-digit milliseconds.

**Measured on AWS** (2026-12-18, eu-north-1a: the db task on the core on
c7g.large, booted natively, to its store straight over TLS with the
instance role's keys; a load generator on a third instance in the zone;
p50 / p99 ms, or commits a second):

| | S3 Standard | S3 Express One Zone |
|---|---|---|
| a commit, one client, end to end | 35 / 54 | 9.4 / 10.7 |
| commits a second: 1, 4, 16, 64 clients of one database | 28, 57, 139, 141 | 107, 259, 374, 360 |
| commits a second: 8 databases, 8 clients each | 131 | 413 |
| a commit just after a takeover | 35 / 43 | 9.1 / 31 |
| a read (no call to the store) | 2.6 / 3.0 | 2.6 / 2.9 |
| the first answer after the owner is cut off (lease 10 s) | about 10 s | about 10 s |

Through a signing relay in the zone, which timed each call (earlier the
same day): a record's put (`If-None-Match: *`) 33 / 78 on Standard and
8 / 10 on Express; a renewal (`If-Match`) 42 / 89 and 8 / 9; a record's
get (restore) 24 / 62 and 5 / 6. The Standard column is from a build
that logged a console line per group, which on EC2 was the cap: the
instance's serial console takes about 2.4 KB a second, some 30 such
lines, and the task waits for it once the core's 64 KiB ring is full
(the same build gave Express 56, 52, 133, 136 and 51 commits a second).
The task now logs each database's groups every 10 s; Standard's figures
past one client are lower bounds. TLS cost nothing measurable: connections are kept open, so a
handshake is rare.

Directory buckets take both conditional headers, and the races behave as
on Standard (exactly one of four writers wins, the rest 412). But their
`ListObjectsV2` takes no `start-after` (501), lists unsorted, and takes
only prefixes ending in `/`; and they have no versioning, so the lease's
history is not kept there. `s3cap` lists the whole prefix of a directory
bucket (a name ending `--x-s3`) and drops what sorts up to `after`
itself; it sorts every listing anyway. Directory buckets take only HTTPS,
virtual-hosted at the zone's endpoint, with their own session keys:
`s3cap` (with its `tls` feature, as the db task builds it) names the
endpoint from the bucket, makes a session with `CreateSession` (signed as
service `s3express`), signs every call with its keys and the
`x-amz-s3session-token`, and makes a new one after four of its five
minutes.

On EC2 the core had no wall clock (no PL031 there), so certificates' dates
and signatures could not be checked; the EFI loader now reads the
firmware's clock (UEFI GetTime) and leaves it for the core. A node's keys
come from its instance role (`keys=imds`), never from its image.

**Still to come**, after these steps: a database by name that any
function may be bound to, not only its own (a binding in the registry
line); deleting records older than the
oldest kept snapshot, and old snapshots (retention); a database bigger
than RAM; names for the store (a capability task looks up none: the
endpoint is an address, resolved when the command line is written).

## The migration, step by step

1. [x] The lease and the log, as a library with its tests and planted
   bugs (`guest/linux/dbshard`), and this plan.
2. [x] The db task (`guest/linux/db`): SQLite on an in-memory VFS, the
   changed pieces as each record's payload, batches, group commit, the
   leases and the health port; its database side tested on the host, the
   task built for the core (`s3cap`'s ETags and `start-after` came with
   the objects task). Run on QEMU with step 3, when a run can reach it.
3. [x] `db_open` (call 89) in the core, the `db` word on a registry line,
   the tag, the fuzzers; JavaScript's `env.DB` (D1's shape); the db task
   on QEMU against moto, a second node taking the databases over and
   restoring every database (`guest/db.sh`). The wire between a run and
   the db task is HTTP/1.1-shaped (`POST /` with a JSON body, the answer
   chunked), so the runtimes read it with the parser they use for
   `fetch()`, which is already fuzzed.
4. [x] The egress task routing calls to a callee whose database another
   node holds, to that node's gateway at the address in its lease: `db`
   at the end of the call's tag, the db task's second listener answering
   where a database is, `guest/dbcalls.sh` on two nodes.
5. [x] The batch API for Python (`lab_db`, the same shape as `env.DB`),
   end to end on QEMU: `guest/db.sh` runs every check for both languages.
6. [ ] The AWS driver: one target group of every node, health checks on
   8091 at `/health`.
7. [ ] Remove `sqlrep`'s node-to-node replication (TCP and gRPC
   transports, promotion, write-all, forwarding) and its CI job, keeping
   what moved: the restore drills' ideas.

Beside these steps: [x] batches from any node, sent to the database's
owner over an authenticated link ("Batches from any node",
`guest/dbpeer.sh`); [x] leases read only when asked; [x] a lease per
database, taken on the first request and given up when idle; [x] the
core's `db=N` made plain `db`, the shard out of the tag.
