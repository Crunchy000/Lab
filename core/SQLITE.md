# SQLite for apps on the core, replicated

The goal, set on 2026-12-10: a SQLite database that an app on the core owns
and uses in-process, as a Cloudflare Durable Object does, with copies on
other machines. Version 1 replicates **asynchronously**: a commit is local
and instant, and its pages stream to read-only replicas. A loss window of
about a second, in the worst case, is accepted. A synchronous "durable" mode
(nothing acknowledged is ever lost) comes later, and is designed for here.

The code: `guest/linux/sqlrep` (an app, Rust, libSQL linked in, its own TCP
on the core). The tests: `guest/linux/sqlrep/test/linux.py` (three
processes), `guest/linux/sqlrep/test/archive.py` (the archive's restore
drills) and `guest/sqlrep.sh` (three VMs), all in CI (`sqlite` job).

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
request. That is the first thing to change for real use: the raw disk region
(`region=<MiB>`, `/dev/region`, in the README) is the core side of it, and
a SQLite VFS over it is next. KVM numbers on the Pi 5 are still to be taken.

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

## Next

**The durable mode** (opt-in, per database). The parts were written and
then set aside for version 1 (kept outside the repository):

* the primary waits for 1 of the 2 replicas (2 of 3 counting itself)
  before a write's reply goes out: an output gate in the event loop, so
  other requests keep being served and a request's several commits pay one
  wait, not one each;
* reads that show a commit not yet on a quorum are held the same way;
* automatic failover with Raft's election rules (a vote only for a log at
  least as up to date as the voter's, one vote per term) and a lease, so an
  old primary stops answering before a new one can be chosen; a new primary
  counts a quorum only from its own first commit on (Raft's rule), which
  makes every earlier commit it holds safe too;
* a limit on a connected replica's lag that holds new writes.

**A shared, D1-style database**: an owner process per database that other
apps query over the network, with the same replication and bookmarks.

**Before production**: TLS to object storage (plain HTTP to the S3
endpoint for now; rustls is already linked by the web app), conditional
writes (`If-None-Match: *`) to enforce write-once on the server too,
retention (deleting objects older than the restore window, a snapshot
boundary at a time), authenticate the replication connection (today any
host that can reach its port can send frames; an HMAC key per database, or
TLS with the tenant's key), stream snapshots instead of holding one in
memory, and bindings for CPython and QuickJS (a C ABI over the same node).
