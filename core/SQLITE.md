# SQLite for apps on the core, replicated

> **Being replaced (2026-12-17)** by one writer per shard with object
> storage as the only thing nodes share: `SQLSHARD.md`. What follows is
> `sqlrep`, the Linux app that design migrates from.

The goal, set on 2026-12-10: a SQLite database that an app on the core owns
and uses in-process, as a Cloudflare Durable Object does, with copies on
other machines. Version 1 replicates **asynchronously**: a commit is local
and instant, and its pages stream to read-only replicas. A loss window of
about a second, in the worst case, is accepted. The opt-in **durable mode**
answers a write only once the archive (object storage) holds it, so nothing
acknowledged is lost ("The durable mode", below). The opt-in
**write-all** mode answers a write only once every node holds it, and lets
any one node answer a read ("Write-all, read-one", below).

The code: `guest/linux/sqlrep` (an app, Rust, libSQL linked in, its own TCP
on the core). The tests: `guest/linux/sqlrep/test/linux.py` (three
processes), `guest/linux/sqlrep/test/archive.py` (the archive's restore
drills), `guest/linux/sqlrep/test/durable.py` (the durable mode) and `guest/sqlrep.sh` (three VMs), all in CI (`sqlite` job in `core.yml`): in full
on pushes to main and on pull requests that touch this stack (its apps, their
scripts, the node image's stage, `aws/`), and otherwise only `guest/sqlrep.sh`
once, as a smoke test of the core under it. The AWS driver's rehearsal on QEMU
(`aws/local/native-rehearse.sh all`) runs nightly (`core-nightly.yml`) and on
pull requests that touch the driver, the node image or the node's apps.

## Why libSQL, and what it is used for

Options checked on 2026-12-10:

| | Replication it has | Fit |
|---|---|---|
| **libSQL** (Turso's SQLite fork) | `libsql_wal_get_frame` and `libsql_wal_insert_begin/frame/end`: read a commit's WAL frames on one database, append them to another's WAL. Embedded replicas, and sqld (primary and replicas), are built on them. Maintained; new features go to Turso's rewrite | **Used.** We need only the frame calls; the shipping is ours, over the app's own TCP |
| Turso (Rust rewrite) | `push()` / `pull()`: logical, local-first, multi-writer, against Turso Cloud. Its docs name no open-source sync server. Beta | No: the model is different (row changes, many writers) and the server is closed |
| Litestream | WAL to S3, from a separate process watching files | No separate processes on the core; its idea (WAL to object storage) is in `logship.rs`, below |
| LiteFS | FUSE | No FUSE on the core |
| rqlite, dqlite | Raft over SQL statements, or over pages | A whole server each; the durable mode below takes the parts it needs |

Cloudflare's design (Durable Objects, D1), from their write-up: stock
SQLite, a VFS that catches each commit's WAL pages, the batch sent to 5
followers and acknowledged by 3, an output gate holding the reply until
then, and batches plus snapshots in object storage for 30-day
point-in-time restore. Version 1 here is the same minus the quorum and the
gate; the durable mode adds them back.

## How it works

One owner per database: one process, pinned to one core, opens it. Nothing
else writes it, so there are no locks (SQLite's `locking_mode=EXCLUSIVE`,
the `unix-none` VFS, no `-shm` file and no `mmap` of it).

**A write** (on the primary): `BEGIN IMMEDIATE`, the app's SQL, one row in
a table `_rep` set to (position, term), `COMMIT`. SQLite fsyncs the WAL
(`synchronous=FULL`). Then the frames that commit added are read
(`libsql_wal_get_frame`) as one **batch**, and the reply goes back at once
with the position (`X-Lsn`). The batch is sent to each replica as it is.
Checkpoints happen only when the frames are in hand (`wal_autocheckpoint=0`).

**Position and term live in the database itself**, in the same commit as
the data, so they can never disagree after a crash, on any node. The term is
bumped by each promotion.

**A replica** takes a batch only if its own log ends exactly where the
primary says the batch follows (position and term). It appends the frames
to its own WAL (`libsql_wal_insert_*`), as one transaction: a crash part
way leaves no trace. Its database is then the primary's, **page for page**:
the tests compare SHA-256 of every page (`/dbhash`). Replicas checkpoint on
their own; page images do not care where the WAL is.

**Chain hash.** Each node keeps a running SHA-256 over every batch
(previous hash, position, term, frames). Every batch carries the primary's
hash at the point it follows, and every acknowledgement carries the
replica's. A replica that ever diverges, by a bug or a damaged disk, is
caught on the next message and rebuilt from a snapshot (test 4 edits a
replica's hash file to prove it). The same hash lets a restore from
object storage prove it rebuilt exactly the primary's history (below).

**A replica that falls behind** (down, slow, disconnected) is told apart by
where its log ends:

* within the batches the primary still holds (64 MiB by default, `ring=`):
  they are replayed to it;
* further back, or holding commits the primary does not have (an old
  primary after a failover): it is sent a **snapshot**, the whole database
  (`sqlite3_serialize`, a page copy), which it installs and continues from.

Each replica's lag is in `/status`, and logged when over `maxlag=`. The
primary does not wait for a slow replica.

**Reads** go to any node. Every answer carries the position it reflects; a
read with `?after=N` waits until that node holds position N. A client that
passes back the position of its last write reads its own writes on any
replica (D1's "bookmarks").

**Failover is by hand** in version 1: `POST /promote` on a replica makes it
the primary in a new term. Promote the one furthest ahead (`/status`). An
old primary that comes back, or was only cut off, hears the newer term on
its first contact and becomes a replica; its commits that never reached the
new primary are dropped by a snapshot. Tests 5 and 6 (Linux) and 3 (core).

## The data-loss window

What a crash loses, with `sync=full` (the default):

| What fails | Lost |
|---|---|
| The app or the core restarts, the disk survives | Nothing: every acknowledged commit was fsynced |
| A replica | Nothing; it catches up when back |
| The primary's machine, with its disk, and a replica is promoted | The acknowledged commits not yet on that replica: its lag at that moment. Measured on Linux with 4 writers at ~550 fsynced commits/s: median lag 5 commits, max 42 (about 10 to 80 ms). In the kill test, 0 of 585 acknowledged writes were lost |
| All three machines, disks and all | What the archive had not yet uploaded: a group is sealed 1 s after its first commit (`flush=`) and uploaded at once, so about 1 s plus one upload. `/status` shows the archive's lag |

`sync=normal` fsyncs only at checkpoints (each 1000 frames by default): the
primary's own crash can then lose its last commits too, unless a replica
holds them. On the core it is about 9 times faster (below).

## Measurements

Linux (this container, 4 vCPUs, fsync to its disk), three processes:
about 550 writes/s with each commit fsynced on the primary and each
replica; replicas a median of 5 commits behind.

The core under QEMU's emulation (TCG, not KVM), three VMs, one client:

| | writes/s | replicas level after the last write |
|---|---:|---:|
| `sync=full` | 12 | 0.15 to 0.9 s |
| `sync=normal` | 113 | 6 ms |

The cost under `sync=full` is the core's volume: each fsync saves **all of
`/data`** to the disk (two copies, a header last), 4 KiB request by 4 KiB
request. That is the first thing to change for real use: the database on
a raw region (below) replaces it. KVM numbers on the Pi 5 are still to be
taken.

## The database on a raw region (no filesystem)

SQLite does not need a filesystem: it reaches storage through a VFS, which
reads and writes byte ranges, syncs and locks. `region=PATH` puts the
database there directly: `src/region.rs` is a SQLite VFS that keeps the
database, its WAL and the node's two side files (`meta`, `chain`) in one
fixed-size file, which on the core is `/dev/region`, the process's own
region of the disk (the core keeps the disk and the regions' verified
isolation; the app sees one file of its region's size). On Linux it is
any file or block device. Cloudflare's Durable Objects do the same, a VFS
over their own storage.

```text
  0      superblock copy 0   (layout, file sizes, side files, SHA-256)
  4 KiB  superblock copy 1
  64 KiB rollback journal    (only while a new database turns to WAL)
         WAL                 (walcap=MiB, default an eighth, 4 to 256 MiB)
         database            (the rest; grows with the region)
```

**A commit** writes the WAL's new 4 KiB blocks (gathered in a block cache,
contiguous runs as one request), the superblock when it changed, then one
flush. The superblock changes each commit only because the chain file lives
there; the WAL's saved size runs ahead of its end in 1 MiB steps, so it
alone rarely needs one. A checkpoint writes the database's blocks the
same way. Nothing else is copied, and the database can be as big as the
region, not as the RAM.

**Crash safety** rests on SQLite's own rules plus three of the VFS's:
a new superblock always goes to the copy that was not the last flushed (a
crash leaves the other whole; the higher sequence number wins at open); the
WAL's saved size may run past its real end, as in any WAL that a checkpoint
restarted without truncating, where SQLite's salts and checksums mark the
stale frames; a partial block is read before it is written, so no write
changes bytes outside its range (`POWERSAFE_OVERWRITE`). A snapshot
installed on a replica first makes an empty database durable, so a crash
part way leaves that (and the primary sends the snapshot again), never a
mix of two.

**Tested** by `test/region.py`: 40 simulated power cuts
(`SQLREP_CRASH_AT=N`: the process stops during its Nth write, and each
512-byte sector written since the last flush is kept or put back as it
was, at random: unflushed writes lost, torn and reordered), during writes of
up to 12 KiB with a checkpoint every 20 frames. After each, the integrity
check passes, every acknowledged write reads back, and the node takes
writes again. Planted bugs it catches: the WAL's size never saved, the
superblock written over the last flushed copy, the durable copy not
tracked, a partial block written without reading it first. `test/linux.py
... region` runs the whole replication test (catch-up, snapshot rebuild,
a tampered chain file, failover, fencing) with every node on a region.

Linux (this container, fsync to its disk), one node, one client, each
commit fsynced: about 4,800 writes/s on a region (1.9 write requests and
one flush per commit) against 1,400 to 1,600 with the database in a
directory. Three nodes, 4 clients: about 5,400 writes/s on regions,
1,400 in directories.

On the core (`SQLREP_STORE=region guest/sqlrep.sh`: the core's
`region=64`, the app's `region=/dev/region`, a write-back disk flushed at
each sync), three VMs under QEMU's emulation (TCG), one client, each commit
flushed, on one machine:

| | writes/s | replicas level after the last write |
|---|---:|---:|
| `/data` on a volume | 34 | 34 ms |
| raw region | 314 | 4 ms |
| raw region, gRPC over UDP | 245 | 1.1 s |

About 9 times the volume's rate, with every commit durable. The VMs'
restarts, the failover and (with `SQLREP_MOTO`) the archive restore pass
as on volumes.

## The transport between nodes: TCP, or gRPC over UDP

The node messages travel one of two ways, chosen on the command line; the
node logic, the tests and the on-disk state are the same for both.

* `transport=tcp` (the default): the framed messages of `src/proto.rs` on
  the app's own TCP. No encryption and no authentication: any host that
  can reach the port can send frames.
* `transport=grpc tls=DIR`: the same messages as a gRPC service
  (`proto/replica.proto`) over UDP, on [`grpcudp`](guest/linux/grpcudp/README.md)
  (tonic over HTTP/3 over QUIC, all in the app, on the core's ordinary UDP
  sockets). A link is one `Replicate` call with a stream each way, which
  QUIC keeps in order, so the primary still sends the next append without
  waiting for the answer to the last; a snapshot goes as 256 KiB pieces on
  the same stream. Every node has a certificate (`sqlrep certs`). A primary
  pins the certificate of the replica it calls; a replica takes calls only
  from the other nodes' certificates, and only messages that name as their
  sender the node the certificate belongs to. Everything is encrypted (TLS
  1.3). QUIC runs on a thread of its own; what it has for the node lands in
  an inbox whose fd the node's `poll` loop watches.

Measured side by side (December 2026):

| | TCP | gRPC over UDP |
|---|---:|---:|
| Linux, 4 clients, each commit fsynced: writes/s (3 runs) | 868 to 954 | 832 to 919 |
| Linux: replica lag under that load, median and worst | 5, 12 to 26 commits | 5 to 6, 10 to 13 commits |
| Linux: a killed replica noticed after | at once (connection reset) | 1 s of silence (ten heartbeats, at least 1 s) |
| The core, emulated, `sync=normal`: writes/s | 181 to 228 | 197 to 218 |
| The core, emulated, `sync=normal`: replicas behind at the end of 100 writes | 0 to 1 | 93 |
| The core, emulated, `sync=normal`: replicas level after the last write | 5 to 7 ms | 1.4 to 1.8 s |
| The core, emulated, `sync=full`: writes/s | 14 to 17 | 16 to 19 |
| The core, emulated, `sync=full`: replicas behind at the end of 100 writes | 2 | 91 to 92 |
| The core, emulated, `sync=full`: replicas level after the last write | 0.1 to 0.5 s | 6.5 to 7.0 s |
| The program for the core (stripped) | 2.9 MB | 5.0 MB (needs `slot=0+8`: past the 4 MiB default slot) |

On Linux the two are the same within the spread between runs. On the
emulated core the write rate is the same, but **over gRPC the replicas fall
behind for as long as writes keep coming**, and catch up only when they
stop. With TCP the primary sends a commit's frames inside the commit, on
the one thread, so it cannot commit faster than it sends. With gRPC the
sending is the QUIC thread's work, and the measurements say that thread
gets too little of the processor while the node's loop is busy: with 30 ms
between writes the replicas stay 1 commit behind (level 0.1 s after the
last), with none they are 91 behind after 100. Two costs are the likely
reason (not separated here): QUIC's encryption, which under QEMU's
emulation moves about 1 MB/s (grpcudp's own measurement; a real ARM core
has AES instructions), against 3 MB/s of frames at 200 writes/s to two
replicas; and under `sync=full` the volume's fsync, about 50 ms of each
commit. `-smp 2` changes
nothing. So the loss window of the asynchronous mode, bounded over TCP by
what is in flight, is over gRPC on the core today as long as the burst of
writes. This is why TCP stays the default. What would change it: numbers
from real hardware (KVM on the Pi 5), the incremental volume, and a limit
in the primary on how far its sending may fall behind its commits (the lag
limit of the durable mode, below, serves both).

## The archive: object storage and time travel

`archive=` on the primary streams every commit, and snapshots, to object
storage, so the database can be rebuilt as it was at any position or time
the archive covers, as D1's Time Travel does. It is built as a general
library, `logship.rs`, a batched, hash-chained, write-once log for any
stream with one writer: SQLite is its first user, and process logs and
metrics are meant to plug into the same library (a record is an opaque
payload with a position, a tag and a time). It talks to storage through
`objstore.rs`, a small interface (put once, get, list) backed by S3 (AWS
Signature Version 4, checked against AWS's worked example) or a directory;
our own object store can take S3's place behind the same three calls.

* **Objects**, each written once, each ending in a SHA-256 of its bytes:
  `log/<first>-<last>-<time>-<time>-<chain>` (a group of records, with the
  chain hash before the first and after each), and
  `snap/<position>-<time>-<chain>` (the whole database). The chain prefix
  in the name keeps two histories (a failover, a writer that lost its last
  commits in a crash) from ever sharing one.
* **Writing** never blocks a commit: records are grouped for up to 1 s or
  4 MiB and uploaded on the owner's event loop, one request at a time,
  retried until they land. A snapshot goes first each time the primary
  starts or is promoted, and every 10000 commits (`snapevery=`), so every
  history begins with one whatever was lost before it.
* **The chain hash is one hash** from the primary through the replicas to
  the archive: the replication protocol and the archive compute the same
  SHA-256 per commit.
* **Restoring** (`sqlrep restore archive=... dir=... [lsn=N | time=MS]
  [check=host:port]`): the newest snapshot at or before the target (an
  older one if it is damaged or missing), then each group whose chain hash
  follows on, every record's hash checked; where histories fork, the
  higher term wins. Then SQLite's `integrity_check`, and the position
  recorded inside the database must equal the log's. `check=` compares the
  result page for page with a running node at the same position. The
  directory it writes is a node's: started as a replica, it joins the
  primary and catches up, its chain hash checked by the primary.
* **It fails loudly**: a damaged or missing object past the snapshot, or a
  gap in the log, is an error naming the object, never a silently shorter
  database.

The restore drills (`test/archive.py`, in CI) run against an S3 server
(moto) through a proxy that can kill uploads half way: the newest restore
equals the running primary page for page; restores to a position and to
a time hold the rows written by then; uploads killed half way for 2 s make
the archive fall behind and catch up, nothing lost; a primary killed during
writes and restarted begins a new history with a snapshot; a restored
database joins as a replica; a damaged snapshot makes the restore take the
one before and replay further, to the same bytes; a damaged, then a
deleted, log object makes a restore past it fail naming it, while restores
before it, and the newest, still work. On the core (`guest/sqlrep.sh` with
`SQLREP_MOTO`), the primary VM uploads over its own TCP, and the restore on
the host equals the primary in its VM page for page.

A crash between a commit and the chain file's update is repaired at start
from the commit's frames, still the last in the WAL, so a restarted
primary continues its chain instead of rebuilding its replicas.

## The durable mode

`durable` (with `archive=`) turns the loss window off, per database: **a
write is answered only once the archive holds its commit.** The archive is
then the one place that decides what is durable, and the replicas are read
copies and failover targets. There is no second quorum between the nodes:
when the archive is our own object store, an object it has acknowledged is
on 2 of 3 of its nodes, and that is the quorum.

* **Writes.** The commit is made locally as before; its answer is held on
  the event loop (other requests go on) until `logship` reports the object
  holding it stored. Uploads are eager: a group is sealed as soon as the
  upload before it is acknowledged, so one put is in flight and what
  arrived meanwhile shares the next (1.8 commits to an object with 4
  clients).
* **Reads** show only what the archive holds. On the primary an answer
  waits for the archive to reach the position it shows; a replica waits
  for the primary's word of that position, which every append and
  heartbeat carries.
* **A write that is not answered in 5 s** gets 503: it is committed on the
  primary and may still reach the archive, so its outcome is not known.
  With the store down, nothing is answered and nothing is lost.
* **Failover** (`POST /promote`, by hand). The replica first asks the
  store for the highest epoch it has seen and raises it (an epoch is the
  term, then the node's id, so no two writers share one). Every put
  carries its writer's epoch and the store refuses a lower one, so from
  that moment nothing more of the old primary's is stored. Then it lists
  the archive, and if the archive goes further than its own database it
  rebuilds the archive's newest state (the restore path, with its checks)
  and puts that in place of its own. Only then does it lead. **Any
  replica can be promoted**, however far behind, and holds every answered
  write.
* **An old primary** that is still running finds its next put refused,
  stops being the primary, and answers 503 to the writes it was holding.

The fence is the header `x-objstore-fence: <prefix>=<epoch>` on a put,
answered 409 `FencedOut` with `epoch=<the store's>`. Our object store
(`guest/linux/objstore`) keeps it durably per bucket and prefix; the test
directory store imitates it. A plain S3 server ignores it: there, an old
primary cut off from the replicas but not from the store could still have
writes answered, which the newer primary's history then leaves out.

Checked (`test/durable.py`, three database processes, run three ways: the
archive a bucket on three nodes of our object store, on one node, and a
shared directory):

1. Each of 200 writes is in the archive when its answer arrives.
2. With one of the three store nodes down, writes are answered as before.
   With two down a write gets 503 and the archive does not move; with them
   started again on their disks, the commit is stored.
3. The primary **and the store node beside it** are killed (the machine is
   gone) after about 1300 answered writes, and the replica that was about
   900 commits behind is promoted: it raises the fence on the two store
   nodes left, takes what it lacks from them, and holds every answered
   write.
4. With no link at all between two database nodes, the second is promoted
   from the archive alone, and the store then refuses the first, through
   a store node other than the one the new primary used.

On the core: `SQLREP_DURABLE=1` with `guest/sqlrep.sh` (an S3 mock
there), through a VM restart and a failover.

What it costs (December 2026):

| | asynchronous | durable |
|---|---:|---:|
| Linux, our object store, three nodes (a put on 2 of 3), 1 client: writes/s, median answer | 1242, 0.6 ms | 658, 1.5 ms |
| Linux, the same, 4 clients | 1451, 2.1 ms | 1192, 3.1 ms |
| Linux, our object store, one node, 1 client | 1077, 0.8 ms | 601, 1.6 ms |
| Linux, an S3 mock (moto), 1 client | 1199, 0.7 ms | 271, 3.6 ms |
| The core, emulated, S3 mock, `sync=normal`, 1 client: writes/s | 181 to 228 | 90 to 114 |
| The core, emulated, S3 mock, `sync=full`, 1 client: writes/s | 14 to 17 | 10 |

A write waits for one put on a connection that stays open: the request,
the store's 2 of 3 sync, its answer. All of it is on one machine here:
three machines add the network between them.

## Write-all, read-one

`writeall` (chosen on 2026-12-11, for consistency and persistence first):
**a write is answered only once every node of the set holds its commit on
disk, and any one node answers a read on its own.** There is no quorum:
nothing answered is ever on fewer than all the nodes of the set, so any of
them can be promoted and any of them can answer. The rules are a small
library with no I/O, [`guest/linux/writeall`](guest/linux/writeall/src/lib.rs),
which the object store uses too (OBJSTORE.md).

There is still **one writer per database**: a commit is a step in one
ordered log, made by the primary. An app on any node writes to its own
node all the same: a replica passes a write on to the primary over HTTP
(`X-Forwarded-By`) and passes its answer back, `X-Lsn` and all, so the app
never needs to know which node leads, also after a failover. The order is
the primary's: two writes from two nodes are ordered as the primary takes
them, and a write's answer comes only once it is on every node. The
replicas are told each other's HTTP port with the peer
(`peer=ID@HOST:PORT/HTTP_PORT`; without it, the same port as this node's,
except on loopback); a write passed on once is never passed on again (a
node that is not the primary answers it 421 with `X-Leader`), and
`forward=off` answers every write on a replica 421. With the primary
unreachable, a write sent to a replica is answered 503 (its outcome not
known if it may have reached it). Forwarding is not only for write-all:
it works in every mode. Reads go to any node.

* **Writes.** The primary commits (fsynced) and sends the frames as
  before, and holds the answer until every replica of the set has said
  its log holds them (each replica fsyncs each commit with `sync=full`).
  With a replica of the set not connected, a write is refused at once with
  503 naming it, before anything is committed.
* **Reads.** Every answer shows a position, and goes out only once every
  node of the set holds that position (the primary says how far that is
  on every message, `commit`), so a read never shows a commit that could
  still be lost. A read on any replica after a write's answer sees the
  write, with no bookmark.
* **Leases.** A node answers only while it holds a lease: a replica from
  the primary (each grant names one of the replica's answers and lasts
  `lease=` (1 s) from when that answer was sent), the primary from any
  replica of its set (from when it sent what the replica answered). Timed
  from the holder's own sending, a slow network only shortens a lease;
  clocks may run up to an eighth apart. A replica cut off from the
  primary stops answering reads within a second (503), as does a primary
  cut off from every replica.
* **A node down** stops writes until it is back, or a person removes it:
  `POST /remove?node=N` on the primary. The primary stops granting it
  leases, and leaves it out of writes once the last lease it granted has
  run out (the lease and an eighth: 1.1 s). It keeps trying to reach it:
  once it is back, sent each commit as it happens and within 64 commits,
  writes wait for it again; once it holds everything up to then it is in
  the set, with leases. Nothing removes a node by itself: a person decides
  when the data runs on fewer copies, as failover is already by hand. A
  removal is saved: the primary keeps the nodes out of its set in a side
  file (`set`, synced; in the superblock on a region), and sends the list
  on every message, so each replica keeps it too. A restarted primary, or
  a replica promoted, starts with them out (they rejoin by themselves); a
  primary grants a rejoined node a lease only once its disk says it is
  back in.
* **Reads wait for a write in doubt.** A node that dies without its link
  showing it (a machine lost, not a process: TCP or gRPC then notices only
  at its timeout) may have missed a write the others already hold. That
  write is not answered, and no node shows anything from it on (503,
  "every node holds only up to N"), until the node is back or removed: a
  read never shows a write that may yet be lost. Remove a dead node soon.
* **Failover** (`POST /promote`, by hand). Every answered write is on
  every node of the set, so any replica of the set can be promoted. The
  new primary commits nothing, and refuses writes (503), until every
  replica of its set has answered it, so the dead primary must be removed
  on it (`POST /remove`). A replica of the set that holds more of the old
  history than the new primary had (the old primary died part way through
  a write, which reached one replica and not the other; or the new primary
  had been removed) is never overwritten: the new primary stops, naming it
  ("promote node N instead"), with nothing of its own committed. Its
  commits then count only once each replica has followed the new term for
  twice the lease and its margin (2.25 s): by then the old primary's
  lease, and any it granted, have run out. A node a person removed is
  overwritten when it comes back, as before.
* **With `durable`** too: answered once on every node and in the archive.

What it does not cover: a person removing nodes that are in fact alive and
cut off, on both sides of a cut (each side then writes without the other).
Remove only nodes that are down.

Checked by `test/writeall.py` (three processes; the links to one replica go
through a proxy that can cut them while it stays up), in CI, over TCP and
over gRPC (`grpc`: the nodes on QUIC with pinned certificates, the proxy
relaying datagrams):

1. Each of 200 writes is on all three nodes when its answer arrives, and a
   read on a replica right after it, with no bookmark, sees it. Then 4
   clients: 770 to 780 writes/s, all on every node (asynchronous on the
   same machine: 870 to 950).
2. A replica killed: writes refused at once (503), reads go on. Removed by
   hand: the next write is answered after 1.1 s. Started again: it catches
   up, rejoins by itself, and writes wait for it again.
3. The link to a live replica cut: writes stop; once it is removed its
   reads are refused (503), never the old value, while the primary takes
   a new one. The link back: it rejoins and reads the new value.
4. The primary killed during writes from 4 clients (about 1100 answered),
   one replica frozen just before and killed with it, so the other holds
   a few commits it lacks (none answered). The frozen one is promoted and
   stops, naming the other; that one is promoted, the dead primary removed,
   and its first write is answered 2.3 s later. Every answered write is on
   both nodes left; the old primary started again rejoins, all three
   identical page for page.
5. Writes sent to all three nodes from 4 clients each (about 950/s in
   all): the replicas pass theirs on, and every answered write is on all
   three nodes. With the primary dead, a write sent to a replica is
   answered 503 at once.
6. A replica removed stays out when the primary restarts (its writes go
   on with nothing removed again) and when the other replica is promoted
   (only the dead primary is removed there). Both started again rejoin.

On the core, `SQLREP_WRITEALL=1 guest/sqlrep.sh` (in CI with each database
on its raw region, and over gRPC): three VMs in write-all; a write sent to
each replica VM passed on; a replica VM killed, writes refused until it is
removed by hand, then booted again and rejoined by itself; the primary VM
killed, a replica promoted and the dead primary removed on it, then booted
again as a replica and rejoined; all three identical page for page. Under
emulation, one client: 12 writes/s against 23 without write-all.

## Next

**The durable mode, further.** Continuing the log after a takeover
instead of starting with a snapshot; taking only the missing commits
instead of the whole database; automatic failover (today a person
promotes); the durable mode on the core against our store there, and on
three real machines.

**A shared, D1-style database**: an owner process per database that other
apps query over the network, with the same replication and bookmarks.

**Before production**: TLS to object storage (plain HTTP to the S3
endpoint for now; rustls is already linked by the web app, and s3cap has
it for the db task, `guest/linux/captls`), conditional
writes (`If-None-Match: *`) to enforce write-once on the server too,
retention (deleting objects older than the restore window, a snapshot
boundary at a time), authenticate the replication connection
(`transport=grpc` does, with pinned certificates; over TCP any host that
can reach the port can send frames), stream snapshots instead of holding one in
memory, and bindings for CPython and QuickJS (a C ABI over the same node).
