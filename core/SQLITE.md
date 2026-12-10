# SQLite for apps on the core, replicated

The goal, set on 2026-12-10: a SQLite database that an app on the core owns
and uses in-process, as a Cloudflare Durable Object does, with copies on
other machines. Version 1 replicates **asynchronously**: a commit is local
and instant, and its pages stream to read-only replicas. A loss window of
about a second, in the worst case, is accepted. A synchronous "durable" mode
(nothing acknowledged is ever lost) comes later, and is designed for here.

The code: `guest/linux/sqlrep` (an app, Rust, libSQL linked in, its own TCP
on the core). The tests: `guest/linux/sqlrep/test/linux.py` (three
processes) and `guest/sqlrep.sh` (three VMs), both in CI (`sqlite` job).

## Why libSQL, and what it is used for

Options checked on 2026-12-10:

| | Replication it has | Fit |
|---|---|---|
| **libSQL** (Turso's SQLite fork) | `libsql_wal_get_frame` and `libsql_wal_insert_begin/frame/end`: read a commit's WAL frames on one database, append them to another's WAL. Embedded replicas, and sqld (primary and replicas), are built on them. Maintained; new features go to Turso's rewrite | **Used.** We need only the frame calls; the shipping is ours, over the app's own TCP |
| Turso (Rust rewrite) | `push()` / `pull()`: logical, local-first, multi-writer, against Turso Cloud. Its docs name no open-source sync server. Beta | No: the model is different (row changes, many writers) and the server is closed |
| Litestream | WAL to S3, from a separate process watching files | No separate processes on the core; the idea (WAL to object storage) is PR 2 |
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
replica's hash file to prove it). The same hash will let a restore from
object storage prove it rebuilt exactly the primary's history (PR 2).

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
| All three machines at once | Nothing that reached a disk on the node promoted afterwards; with PR 2, also nothing older than the last upload to object storage (about 1 s) |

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
request. That is the first thing to change for real use (an incremental
volume: append the WAL's new bytes, rewrite only changed pages at a
checkpoint). KVM numbers on the Pi 5 are still to be taken.

## Next

**PR 2: object storage and time travel.** The primary also hands each
batch to an archiver on its own loop: write-once objects in an S3 bucket,
`log/<first>-<last>` (a group of batches every ~1 s or 4 MiB, each with its
position, term, time and chain hash) and `snap/<position>` (the database
from `sqlite3_serialize`, with its position, chain hash and SHA-256),
periodically and whenever the log has a gap (an archiver restart). A
restore to a position or a time takes the newest snapshot at or before it,
checks its SHA-256, replays the log while checking the chain, runs
`PRAGMA integrity_check`, and compares position and chain with the
primary's before serving. A replica can be rebuilt the same way. Restore
drills in CI inject faults: a torn object, a missing one, an upload
killed half way. libSQL's bottomless (its S3 backup) is the reference for
the object layout.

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

**Before production**: authenticate the replication connection (today any
host that can reach its port can send frames; an HMAC key per database, or
TLS with the tenant's key), stream snapshots instead of holding one in
memory, and bindings for CPython and QuickJS (a C ABI over the same node).
