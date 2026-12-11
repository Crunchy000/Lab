# Object storage (`guest/linux/objstore`)

An S3-compatible object store that runs as an app on the core, on its own
TCP (`tcp=own`), with its bytes on the process's raw disk region
(`region=<MiB>`, `/dev/region`): no filesystem under it, and nothing held
in memory but the index. On Linux the same program keeps its bytes in a file
or a block device.

```text
objstore [file=/dev/region] [size=BYTES] [extent=MiB] [port=9000]
         [key=ID secret=SECRET | auth=off] [s3region=us-east-1]
```

One node, or one of three (copies on three servers or in three zones,
2-of-3 writes and reads): the second half of this page.

## On the disk

```text
  0      superblock copy 0   (extent size, boot epoch, note, check)
  4 KiB  superblock copy 1
  1 MiB  extent 0            (extent=MiB each, 64 by default)
         extent 1
         ...
```

Every write is an immutable record appended to the open extent: a 128-byte
header (magic, kind, the extent's generation, a sequence number, length,
the payload's SHA-256, the header's own check) and its payload, padded to
4 KiB. Nothing is edited in place.

* **Chunk**: up to 1 MiB of object data, named by its SHA-256. The same
  bytes are stored once (a refcount in memory, rebuilt at start).
* **Version**: one version of one key: size, ETag, content type, user
  metadata, and either its bytes inline (objects up to 1 MiB) or its list of
  chunks. Delete markers and S3's null version are versions too; a version
  id is a millisecond stamp, so newer is larger.
* **Forget**: a version is gone (overwritten in an unversioned bucket, or
  deleted by its id).
* **Bucket**: a bucket made, deleted, or its versioning set.
* **Upload**, **Part**, **UploadEnd**: multipart uploads.

**A put** streams its body into 1 MiB chunks (MD5 for the ETag and SHA-256
as it goes), syncs them, then appends the version record and syncs again. A
version on the disk therefore always has its chunks. Puts that arrive
together share their syncs: the server's poll loop gathers every finished
request into one group commit (one flush for all of them) before it
answers any.

**At start** the store reads every extent from the front, up to the first
record that is torn, from an older generation of that extent, or not newer
than the one before it, and rebuilds the index. Each start bumps the epoch
in the superblock, which is the top of every sequence number, so a record a
crash left past the tail can never look newer than one written after it.
A 300 MiB region with a few thousand objects scans in about 40 ms on the
core under emulation.

A chunk's payload is not read at start (it is checked when read), so a
chunk whose write a killed process cut short is in the index too; a chunk
that no version on the disk names is read and checked before a peer's
version may name it, and dropped if torn, so it is fetched again.

**Garbage** is found by the same rule the index uses: a record is live
while the index needs it (a chunk named by a live version or an open
upload, the latest record of each bucket, a Forget while the version it
hides is still on the disk). A sealed extent whose live bytes fall under
half is compacted: its live records are copied to the open extent and
synced, then its header is zeroed and synced, and it is free. Compaction
runs when the store fills, and on demand (`/_objstore/gc`). A scrub
(`/_objstore/scrub`) reads every record and checks its SHA-256.

## The S3 API

Path-style requests. AWS Signature Version 4 in the header or presigned in
the URL, `aws-chunked` bodies (each chunk's signature checked), plain
chunked bodies and `Expect: 100-continue`.

* Buckets: create, head, delete (only when empty), list; versioning
  (enabled, suspended).
* Objects: put, get (ranges, `If-Match`, `If-None-Match`,
  `If-Modified-Since`, `If-Unmodified-Since`), head, delete, delete many,
  copy (with `REPLACE` metadata), `Content-MD5` and `x-amz-content-sha256`
  checked, user metadata, content type.
* Listing: `ListObjects` v1 and v2 (prefix, delimiter, pages, URL
  encoding), `ListObjectVersions`, `ListMultipartUploads`, `ListParts`.
* Multipart uploads: create, upload part, complete (`EntityTooSmall`, the
  `md5-N` ETag), abort.
* Fencing (below): `x-objstore-fence` on a put.
* Admin (header `x-objstore-secret`): `/_objstore/stats`, `/gc`, `/scrub`.

### Fencing the database archives

A replicated SQLite primary (`SQLITE.md`) archives its log under its own key
prefix, and a primary that lost its term must not write there after the new
one took over. Each of its puts carries `x-objstore-fence: <prefix>=<epoch>`
(signed with the rest), the epoch `(term << 8) | node`. The store keeps the
highest epoch it has seen for each prefix of each bucket, as a **Fence**
record, durable in the same sync as the put that raised it:

* an equal epoch is the current writer: accepted;
* a higher one is a new writer: accepted, and the fence raised;
* a lower one is refused, `409 FencedOut`, the body naming the store's
  epoch as `epoch=N`. A new primary first sends an empty put at epoch 0 to
  read it (accepted when the prefix has no fence yet), then raises the
  fence with an empty put of `fence/<epoch, 20 digits>`.

The epoch is checked when the put starts and again in its commit step, so
a writer fenced out while its body was arriving is refused too.

Not done: virtual-host style, ACLs and policies, lifecycle rules, object
lock, SSE, tagging, SigV2.

## Tests

* `cargo test`: log replay, versions and Forgets after a restart, chunk
  dedup, compaction keeping every live record, a fence's highest epoch kept
  through reopens and compaction, a chunk torn by a killed write not
  trusted for a peer's version, the superblock's note kept through
  reopens and a torn write of it.
* `test/s3test.py BINARY` (boto3, the AWS SDK for Python, as a real
  client): every call above, boto3's transfer manager for multipart, a
  presigned URL, refused signatures, the fence; then the server killed (SIGKILL) during
  eight writers' puts and started again: every acknowledged put reads back
  (about 500 in a run).
* `guest/objstore.sh`: the same suite against the app on the core (one VM,
  `region=256`, its own TCP); then QEMU killed and the VM booted again from
  its disk: objects, the multipart object and versions are all there.
  `OBJSTORE_DISK=NVMe` for an NVMe disk. Then a benchmark.

## Numbers

Small, and taken under emulation (TCG on this container, no KVM), so they
are a floor, not a measure of the design. Each put is acknowledged only
after its sync.

| | on Linux (a file) | on the core (TCG, virtio-blk) |
|---|---|---|
| 4 KiB puts, 1 client | 516/s | 226/s |
| 4 KiB puts, 8 clients | 420/s | 400/s |
| 64 KiB puts, 8 clients | 404/s | 182/s (11 MiB/s) |
| 1 MiB puts, 4 clients | 239 MiB/s (4 MiB puts) | 19 MiB/s |
| GET | | 17 MiB/s |

On Linux boto3 is the limit. On the core the app's TCP buffers and the
emulated CPU are; KVM numbers on the Pi 5 are still to be taken.

## Three nodes (`src/cluster.rs`)

```text
objstore ... node=0 peers=10.0.0.2:9001,10.0.0.3:9001 [cport=9001] [cluster=SECRET]
```

Three nodes, each holding everything: three servers in a rack, or one node
in each of three zones. A change is acknowledged once **two of the three**
have synced it, and a read consults two, so any one node can be lost (or
be slow, or be rebooted) without losing an acknowledged write or serving a
stale one. There is no leader, no election and no membership protocol.

* **Writes.** Any node takes any request. It writes the change to its own
  disk exactly as on one node, then sends the records it wrote (its
  journal: the version, the forgets, a bucket record, a fence) to both
  peers and answers once one of them has synced them too. An object's
  chunks go to the peers as they are cut, ahead of the version that names
  them. With neither peer answering in 10 s the client gets 503 (the
  change is on one node and may still spread).
* **Records are immutable and named**, and a node applies a peer's
  records so that their order does not matter: a version is kept unless
  known or forgotten; of a key's null versions the newest stays; a forget
  leaves a tombstone even for a version not seen yet (tombstones are kept
  for good in a cluster); a bucket's newest record wins; a fence only goes
  up. A version id carries the node that made it in its low 4 bits, and a
  new version's id is above every id its key has, so newest wins means the
  same on every node. Two nodes holding the same records are in the same
  state, however they got them.
* **Reads.** Before a GET, HEAD or listing the node asks one peer what it
  has for that key or prefix and copies what it lacks (read repair), then
  answers from its own disk. Any two nodes share one that synced every
  acknowledged change, so the answer holds them all. With no peer
  reachable: 503, not a possibly stale answer.
* **Catching up.** Every 20 s, and at start, each node compares every
  bucket with each peer (a digest first, the listing only if they differ)
  and pulls what it lacks. A node that was down catches up on its own; a
  failed disk is replaced by starting the node empty, and it fills from
  the other two. Nothing is pushed into a node: it pulls.
* **The fence** is checked by every node that applies a put, against its
  own: a put is refused if the node that took it, or both peers, refuse
  it. A raised fence is on two nodes and any two nodes share one, so a put
  from an older writer is either refused or was stored on two nodes before
  the raise, where the new writer's listing (two nodes too) sees it.
* **Peers** talk HTTP/1.1 on a port of their own (`cport=`, the S3 port +
  1 by default) with the cluster secret (`cluster=`, default the S3
  secret). A thread per peer connection hands the requests to the
  server's thread, which owns the store; it answers them every turn and
  while it waits on a peer itself, so two nodes waiting on each other
  never stall.

Tested by `test/cluster.py` (three processes): what is written through one
node reads back through the others (objects, overwrites, deletes,
versions, multipart, listings); one node down, writes and reads go on; two
down, both get 503; a node back catches up; nodes killed during writes
(every one of about 650 acknowledged puts reads back from every node); a
node's disk wiped and refilled from the others; the fence across nodes;
then the whole S3 suite through one node of three. On the core,
`guest/objcluster.sh`: three VMs, each its own region and TCP, through
cross-VM reads, a VM killed and booted again (it catches up), the fence.

On Linux, one machine (boto3, each put synced on two nodes): 4 KiB puts
about 280 to 400/s with 1 client and 330 to 410/s with 8, 64 KiB puts 270
to 340/s with 8 (17 to 21 MiB/s), against 495/372/347 on one node.

### Write-all, read-one (`writeall`)

```text
objstore ... node=0 peers=... writeall [lease=MS]
```

Chosen on 2026-12-11, for consistency and persistence first: **a change
is acknowledged only once every node of the set has synced it, and each
node answers reads from its own disk, asking no peer.** No quorum. The
rules are shared with replicated SQLite
([`guest/linux/writeall`](guest/linux/writeall/src/lib.rs); SQLITE.md,
"Write-all, read-one"). Any node still takes any write, as above: records
are immutable and named, so no order between nodes is needed.

* **Leases.** A node answers anything only while it holds a lease from a
  peer fully in its set. Each node asks each peer every 250 ms; the peer
  grants it only if every other node still in its own set has the asker
  fully in theirs too, so no write can be acknowledged without the asker
  while it holds one. A lease lasts `lease=` (1 s) from the asking. With
  one node down the other two lease each other and keep answering reads;
  a node cut off from both stops (503) within a second.
* **A node down** stops changes (503 at once, naming it) until it is back
  or a person removes it: `POST /_objstore/remove?node=N` (admin) on any
  node, which tells the others. A removed node is out of the set once the
  last lease each node granted it has run out and every node still in
  agrees; until then changes wait for it. A node refuses to store changes
  from a node it has removed, so a removed node that is still running
  cannot complete a write.
* **Rejoining.** A removed node that asks for a lease again is taken back
  as joining (also from expired, when another node has already taken it
  back and this one would never see it out): changes wait for it from then on, and it pulls everything
  that peer holds (the catching up above, all buckets) and says so; then
  it is in the set again and granted leases. Nothing removes a node by
  itself. A removal is saved: each node keeps the peers out of its set
  (each as its address hashed and its node id) in the superblock's note,
  written to the older copy under the next epoch and synced, so a torn
  write leaves the note before. A restarted node starts with them out
  (they rejoin by themselves), and grants a rejoined node a lease only
  once its superblock says it is back in.
* **One limit:** a change is on a node's disk, and readable there, just
  before it is acknowledged, so while a put is in flight one node may show
  the new object and another the old. After the answer every node shows
  the new one.

Tested by `test/writeall.py` (three processes, every link between two
nodes through a proxy that can cut it): puts through each node read back
at once from the other two, and with 6 writers on all three nodes every
acknowledged put reads back from every node; a node killed: puts refused
at once, reads go on, removed through one node (the other told) puts are
acknowledged again, started again it catches up and rejoins both; a live
node cut off and removed answers reads only 503, never the old object,
while the others take a new one, and with its links back it rejoins and
reads the new one; a node killed and removed stays out when the other
two restart together, whose puts are acknowledged without it; a node
killed, removed and started again at once (one node takes it back before
the other has let it go, so it is never out there: it joins from expired)
rejoins both, three times over. On Linux, one machine, 4 KiB puts with boto3: 280 to
380/s (1 and 8 clients) against 310 to 330/s at 2 of 3: boto3 is the
limit here, as above.

On the core, `OBJSTORE_WRITEALL=1 guest/objcluster.sh` (in CI): three VMs
in write-all; VM 2 killed, puts refused until it is removed by hand
through VM 0 (which tells VM 1); VM 0 then killed and booted again still
has VM 2 out (its superblock on `/dev/region`) and acknowledges puts
without it; VM 2 booted again rejoins both and catches up.

**What it does not do yet:**

* Multipart uploads stay on the node that started them (`uploadId` is that
  node's): send an upload's parts to one node, as a load balancer with
  sticky sessions does. The completed object is replicated like any other.
* Exactly three nodes, each with everything. More capacity than one disk
  needs a placement table (which three nodes hold which buckets or
  prefixes: add, drain, replace by hand), not built yet.
* The catch-up compares a whole bucket's listing when its digest differs,
  and a tombstone costs a 4 KiB record forever: fine for millions of
  objects, not for billions.
* **Erasure coding**: sealed extents turned from three copies into data and
  parity shards in the background (4+2 across six nodes keeps 1.5x instead
  of 3x). New writes keep the simple copies.
