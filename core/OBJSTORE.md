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

This is one node. The plan for three (copies in three zones or on three
servers, a 2-of-3 quorum, erasure coding of sealed extents) is at the end.

## On the disk

```text
  0      superblock copy 0   (extent size, boot epoch, check)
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
  through reopens and compaction.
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

## Next: three copies

The design the project settled on, simple to run with no rebalancing to
tune:

* **One quorum log, the store's own records.** The metadata stays in the
  record kinds above, not in a separate database. A write goes to three
  nodes (three servers in one rack, or one node in each of three zones) and
  is acknowledged when two have synced it. Every record is immutable and
  carries a unique id, and the newest wins, so there is no leader: a read
  asks two nodes and merges, and anti-entropy brings the third up to date.
* **Repair copies whole extents.** A node that was away, or a new disk,
  gets the sealed extents it lacks, checked by their SHA-256; the scrub
  finds damage the same way.
* **An explicit placement table** (which nodes hold which prefix): add a
  node, drain one, replace one. Nothing moves on its own.
* **Erasure coding later, in the background**: sealed extents turn from
  three copies into data and parity shards; new writes keep the simple
  three copies.
* **The fence across three nodes**: raising it returns once two of three
  have recorded the epoch, and a list after it is the union of two nodes'
  answers, so the new primary sees every acknowledged object.
