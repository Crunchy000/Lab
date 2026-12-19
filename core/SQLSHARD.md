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
db/NAME/lease                     owner=NODE epoch=E renewal=R lease_ms=D [addr=A.B.C.D:PORT] [zone=ZONE]
db/NAME/next                      the warm-up claim: node=NODE epoch=E (below)
db/NAME/standby                   its standby's lease, the same body (below)
nodes/NODE                        zone=ZONE addr=A.B.C.D:PORT: the node directory (standby=on)
peer/key                          the key of the links between nodes (64 hex digits)
db/NAME/log/00000000000000000001  a record: a group of commits' WAL frames, or an epoch's start
db/NAME/log/00000000000000000002  ...
db/NAME/snap/00000000000000000040 the page table's root after record 40 (below)
db/NAME/table/HEX, chunk/HEX      its leaves and chunks, each named by its SHA-256
```

The library that decides all of this is `guest/linux/dbshard` (no I/O,
no std: the db task carries it out).

### The lease (`dbshard::lease`)

* **The owner** writes the lease object again every third of the lease
  (5 s by default; 10 s until December 2026), `renewal` one higher, each time only if it is still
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
and refused, naming the object, on a damaged, missing or swapped record;
a lease whose owner's run is gone taken at once (told so, or at this
node's own address), and waited out when another run is named or there is
no proof; of the nodes waiting, one warm-up claim, no claim before the
owner misses a renewal, the others waiting a lease more for its node, and
a stale claim replaced; a database restored while its owner writes, caught
up and sealed past a record that slips in.

Then a simulation, 40 runs of three nodes: clocks at rates up to 6% apart,
store calls interleaved at random, 3% failing before and 3% after taking
effect, 2% of answers up to 3 s late, nodes cut off from the store for up
to four leases while still running, and nodes restarted with nothing in
memory; a restarted node is at its old address, so the others, asking
the owner a lease names, find another run there and take the lease at once
(about 460 times in all). It checks at every step that at most one node counts itself the
owner, at every read that the node holds exactly the store's history, at
every answered commit that the node's history is the store's, and at the
end that every answered commit is in the history in the order answered.
About 11,000 commits, 11,000 reads and 1,700 takeovers in all.

`planted.py` plants bugs each of which the tests must catch (18 with the
page table's, below): a takeover after half a lease, a standby that takes
a database its owner gave up idle, a lease counted from
the answer instead of from sending, no margin for clock rates, a lease
taken as gone when any run is said to be, every other node's lease
counted as gone whatever its address, a takeover that does not give the
warming node its lease first, a database opened without a seal, a warmed
database served without the records since, a taken number counted as the
node's own commit, a restore that ignores the chain, and a restore past a
missing record.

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
  database was held in RAM, capped by `max_mib=`; now a database is a page
  table, read a chunk at a time, `max_mib=` is the RAM each may cache, and
  `max_gib=` caps its size ("Databases bigger than RAM", below).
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
abi=cap db s3://BUCKET[/PREFIX]?endpoint=A.B.C.D:PORT node=NAME [health=8091] [lease_ms=5000] [idle_s=300] [snap_every=1000] [max_mib=64] [max_gib=10] [steps_k=100000]
    [peers=on|off] [addr=A.B.C.D:PORT] [zone=ZONE] [standby=on|off]
    role=db tcp=own [region=MiB] net=8091 out=A.B.C.D:PORT,subnet:8091 env=/secrets/T/db.env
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

**Failover, end to end** (matt, 2026-12-19: "Anything we can do to speed
up the fail over?"; before, 10 to 20 s on EC2). The owner dies. The next
database call on another node finds its link refused or unanswered, so
that node reads the lease, and takes it once it has seen that version
stay for a whole lease by its own clock (5 s by default); then it serves
it. A call waits that long for it (a lease and 2 s), so the run sees no
`retry` in an ordinary failover. Faster in three cases:

* **Drained** (a deploy, a planned stop): `POST /drain` on the health
  port, with `X-Lab-Drain:` the HMAC-SHA256 of `lab-drain/1 RUN` under the
  cluster's key (RUN: the db task's name in leases, on its first log
  line). It takes no database from then on, gives each one up (lasting
  0 ms) once its group in flight is done, answers when all are, and its
  `/health` answers 503 for the balancer. The next call on any node takes
  each at once: on QEMU 0.1 s.
* **The owner's run is provably gone**: another run of a db task answers
  at the address its lease names (`N`, not served here, by run NODE), or
  the lease names this node's own address but an earlier run (the machine
  restarted). Its lease is taken without waiting it out: on QEMU 0.25 to
  0.4 s. Addresses in leases must each be one node's own (as `addr=` and
  the default are). An owner that is only silent may be cut off and still
  serving, so it gets its whole lease.
* **Warmed up**: of the nodes waiting, the one whose claim stores
  (`db/NAME/next`, `node=RUN epoch=E`, once it has seen the owner miss a
  renewal) restores the database while the lease runs out, sealing
  nothing; when it takes the lease it reads only the records since, then
  seals (`Log::restore`, `catch_up`, `seal`). The others give it one more
  lease first, so only one node warms each database. One put per takeover;
  never renewed; a claim for an older epoch is stale and replaced.

On QEMU against moto with `lease_ms=3000`, a dead owner's database was
served again 3.2 s after the first call. A database nobody calls has
nothing to fail over: it is taken at its next call, and one whose owner
gave it up idle is taken at once.

**A warm standby in another zone** (matt, 2026-12-19: "get that ready as
an option when using S3 standard"). With `zone=ZONE` (the node's
availability zone) and `standby=on`, each database a node holds gets a
node in another zone that follows it, so even if the owner's whole zone
goes, the database is served again a lease later, warm. Only on S3
Standard: S3 Express One Zone keeps a database in one zone, so a bucket
whose name ends `--x-s3` with `standby=on` stops the task at its start.

* **The directory.** Each such node writes `nodes/RUN` (its zone and
  address) at its start and deletes it when drained. An entry whose
  address another run answers is of a run that is gone: the one who asked
  deletes it.
* **Asking.** The owner reads the database's standby lease
  (`db/NAME/standby`, the same rules as the database's own) every two
  leases. With no live standby it asks the directory's nodes in other
  zones, in an order that spreads databases over them (by the SHA-256 of
  the name and the run), at most every six leases, over the link between
  nodes (`@standby NAME`, the owner's zone and the run asked), until one
  says yes.
* **Standing by.** That node takes the standby lease while the owner is
  live and in another zone, holds the warm-up claim (`db/NAME/next`) for
  each of the owner's epochs, and reads the owner's records every second
  by their numbers (`Log::follow`: one GET when there is nothing new),
  applying them to the database it restored (restored again from the
  newest table once its changes pass two checkpoints' worth). It reads the
  database's lease every third of a lease and takes it once the owner has
  stopped renewing it, with no request needed; then reads what little it
  had not yet followed, seals, and gives the standby lease up. A database
  given up idle it never takes (`Lease::live_only`): it stops standing by.
* **Cost**, per database with a standby: the standby lease's renewals (as
  many puts as the database's own lease), one GET a second to follow, and
  one GET of the owner's every two leases.

On QEMU against moto (`guest/dbstandby.sh`, a 3 s lease): B in zone zb
stood by for A's database, never C in A's zone; it followed A's writes
within 0.6 s; when A stopped, B took the database by itself 3.0 s later
with 0 records left to read; then C stood by for B.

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
oldest kept snapshot, and old snapshots (retention, step 4 below); names
for the store (a capability task looks up none: the
endpoint is an address, resolved when the command line is written).

## Databases bigger than RAM

The plan, set on 2026-12-18 (matt: "I'd also like to support 10GB
database, with local disk caching, and page tables"). Until now a database
is a byte vector in the db task's memory, restored whole from its newest
snapshot, so `max_mib=` (64 MiB by default) caps it and a cold start reads
all of it. The aim is databases up to 10 GiB (`max_gib=`, 10 by default)
whose cold start reads a few small objects, whatever the size, while the
node's RAM holds only the pages in use and its local disk the pages used
lately.

Nothing changes in who owns a database (its lease), how a commit is
decided (a record at the next number, the seal), or the records
themselves (each group's changed 4 KiB pages, as now). What changes is
the snapshot, which becomes a **page table**, and where a page is read
from.

### In object storage

```text
db/NAME/log/00000000000000000041  a record: a group's changed pages (as now)
db/NAME/snap/00000000000000000040 the root of the page table after record 40
db/NAME/table/0000/...            a leaf of the page table, by its SHA-256
db/NAME/chunk/...                 64 pages (256 KiB) of the database, by its SHA-256
```

* **A chunk** is 64 consecutive pages, the unit read from the store and
  cached on disk. It is named by the SHA-256 of its bytes, written only if
  absent, and never changed. An all-zero chunk is not stored.
* **A leaf** lists 1024 chunks (256 MiB of the database): for each, its
  SHA-256, or none (zeros). It is named by its own SHA-256 too.
* **The root** (`snap/N`, as the snapshot is now) is the file's size and
  the SHA-256 of each leaf: 40 leaves for 10 GiB, a little over a kilobyte.
  Like an MMU's, the table has two levels so a checkpoint rewrites only
  the leaves it touched.

So a database is one hash tree: the root names leaves by hash, the leaves
name chunks by hash, and the db task checks every object it reads against
the hash it came by, the same way a restore now checks the log's chain.
The store, the disk and the network are not trusted for content.

### Opening a database (a cold start)

The root, the leaves (a 10 GiB database's 40, about 1.3 MiB, fetched 16
at a time), then the records after it, each a group's pages, kept in RAM
as the **overlay**: the pages changed since the root. Then the seal, as
now. No chunk is read. On Express that is roughly 30 to 50 ms for any
size (Standard: 0.2 to 0.4 s), plus the records since the last
checkpoint.

### Reading a page

The VFS's read of page P looks in order:

1. the overlay (pages changed since the root), then the RAM cache
   (`max_mib=`, least recently used chunks);
2. the local disk cache (below), checked against the chunk's SHA-256 from
   the leaf;
3. the store: a GET of the chunk, checked, then kept in both caches.

SQLite's VFS calls are synchronous, and the db task runs every database
from one thread, so step 3 cannot wait inside a read. A read that misses
both caches **faults**: the VFS notes the chunk and answers an I/O error,
SQLite rolls the batch back (a batch is one transaction, its journal in
memory), and the task fetches the noted chunks and runs the batch again.
A batch that faulted changed nothing, so running it again is safe, and
nobody was answered yet (a batch whose statements passed over a fault,
as `integrity_check` does, is undone all the same). While a batch runs,
no chunk it read leaves the cache, so each run gets further; up to four
times `max_mib=`, past which the batch is given up with `retry` rather
than hold more. A cold point lookup in a B-tree four levels deep faults
at most four times (one store round trip each, 5 to 10 ms on Express);
the next one finds most of those pages cached. When a fault follows the
last one's chunk (a scan), the chunks after it come too, twice as many
each time up to 64 (16 MiB), and a batch gives up with `retry` after 64
runs. Other databases' groups go on meanwhile: only the faulting batch
waits. With the disk cache (below), a chunk on disk is read inside the
VFS call, so only the store faults.

### Writing, and checkpoints

A group's changed pages go in its record (as now) and into the overlay.
A **checkpoint** folds the overlay into the table: for each chunk the
overlay touches, the chunk as it was (from a cache or the store) with the
overlay's pages on it, put by its hash (skipped if it exists: the same
bytes have the same name); then each leaf that changed; then the root at
`snap/N`. It runs between groups once the overlay passes 16 MiB or
`snap_every=` records, and the overlay drops what it folded only after
the root stored. The database's next group waits while it runs (on QEMU
against moto, 12 MiB folded in about 1.2 s; on Express a few hundred ms);
pages written while a plan is built would stay in the overlay, so a later
change can let groups go on meanwhile. A checkpoint that dies halfway leaves
unreferenced chunks, nothing wrong: the root is the only thing a restore
believes.

Retention: once a root has stored, records up to it and roots before the
last two are deleted; chunks and leaves that neither kept root names are
deleted a lease later (a slow reader of the old root never finds a chunk
gone mid-read). The pass lists `chunk/` and `table/` in pages and runs
behind checkpoints, at most one at a time.

### The local disk cache

* **Where.** A raw region of the node's NVMe disk (instance store on AWS,
  e.g. c7gd) or virtio-blk on QEMU, given to the db task alone:
  `role=db region=MiB`. Only the db task may have `region=`; the boot stops
  for any other task that asks (`guest/cap.sh`). Three calls reach it:
  `region_size` (92), `region_read(offset, buf, len)` (93) and
  `region_write(...)` (94), at most 1 MiB a call, through `vol.rs`'s
  `region_io` (which the layer store already uses) under the kernel lock:
  every sector through the verified `volume::at`, regions disjoint and on
  the disk (`src/volume.rs`), on the verified NVMe and virtio-blk drivers.
  Nothing is flushed: the cache is never needed after a crash.
* **What.** Slots of 256 KiB, one chunk each. The map (chunk hash to slot,
  and each slot's last use) is in RAM only, 40 bytes a slot (40 KiB for
  1,000 slots, 4 MiB for a 100 GiB region); eviction by CLOCK.
* **Not trusted, not kept.** A chunk read from disk is checked against
  its hash and fetched again if wrong. The cache starts empty at each
  boot and is never needed: a node without `region=` reads through RAM
  only. A database moving to another node moves nothing but its lease:
  the new owner's cache fills as it reads.
* **Sizing.** A 10 GiB database fits a 16 GiB region whole. With several
  big databases a node caches each one's working set; RAM (`max_mib=`)
  holds the hottest chunks of all of them.

### What it costs

A cold point read of an uncached page: one GET per B-tree level not
cached (Express $0.0002 per 1,000 GETs, Standard $0.0004). A checkpoint
of 16 MiB of scattered changes: up to 64 chunk puts and a few leaf puts
(a fraction of a cent). Holding 10 GiB in Standard: about $0.23 a month,
plus the chunks of the last two roots while retention catches up.

### Steps

1. [x] The page table as a library (`dbshard::table`, no I/O): chunks,
   leaves, the root, the checks, the overlay, checkpoints' plans, faults.
   Tested against a model of the file over 30 random runs (writes,
   shrinks, reads, checkpoints with writes while they are built, restores
   from the root, a two-chunk cache), with five more planted bugs: a chunk
   or a leaf kept without its hash checked, an overlay page dropped though
   written during a checkpoint, and a shrunk database's old bytes read or
   folded back.
2. [x] The db task's VFS reading through the overlay and a RAM cache, the
   fault and retry, fetching ahead on scans; checkpoints and restore by
   the table; `max_gib=`; a snapshot from before page tables still
   restores. Host test: a database of 6 MiB with 2 MiB of cache, restored
   from its root, a lookup by key (at most four chunks), a scan, a damaged
   chunk refused. `guest/db.sh`: 12 MB of rows with `max_mib=8`, folded
   into 49 chunks; the next node restores it in 48 ms, finds a row by key
   reading 768 KiB, and scans all of it.
3. [x] `region=` for the db task: the three calls in the core (`cap.rs`),
   the fuzzer making them in every role and none ever succeeding
   (`guest/capfuzz.sh`), `region=` refused to any other task
   (`guest/cap.sh`); the disk cache in the db task (`db/src/disk.rs`).
   Host test: chunks served from the disk again after the RAM cache let
   them go, and a disk that corrupts every seventh read: each corrupted
   chunk is refused and fetched from the store again. `guest/db.sh`: the
   next node, with a 64 MiB region on a fresh disk, scans the 12 MB
   database once (51 slots written, about 1 s), then again in 0.15 s with
   16 chunks read from disk and none from the store.
4. [ ] Retention of records, roots, leaves and chunks.
5. [ ] 10 GiB on AWS (c7gd with instance store, Express and Standard):
   cold start, a cold and a warm point read, a scan, commits a second
   with the database far bigger than RAM, and a checkpoint's time.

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
   8091 at `/health`. Built: the node image (`images/db-stage.sh`, the
   Graviton `db` image), `lab-aws ami db` and `boot-db` (the run's bucket,
   an instance role for its keys, an internal ALB), the check through the
   ALB and a power cut of a database's node (`aws/driver/dbcheck.py`),
   rehearsed on three QEMU VMs (`aws/local/db-rehearse.sh`: 1,409 rows
   kept, the takeover 16 s after the node stopped). To run on AWS.
7. [ ] Remove `sqlrep`'s node-to-node replication (TCP and gRPC
   transports, promotion, write-all, forwarding) and its CI job, keeping
   what moved: the restore drills' ideas.

Beside these steps: [x] batches from any node, sent to the database's
owner over an authenticated link ("Batches from any node",
`guest/dbpeer.sh`); [x] leases read only when asked; [x] a lease per
database, taken on the first request and given up when idle; [x] the
core's `db=N` made plain `db`, the shard out of the tag.
