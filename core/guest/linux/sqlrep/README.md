# sqlrep: replicated SQLite for an app

SQLite (libSQL) that one app owns, with its commits streamed to replicas on
other machines: each commit's WAL frames, asynchronously, over the app's own
TCP on the core, and to object storage for point-in-time restores. The design, the data-loss window and the measurements are
in [`core/SQLITE.md`](../../../SQLITE.md).

```
./build.sh                       # this machine and the core (aarch64 musl, libSQL through Zig)
python3 test/linux.py "$(./build.sh host)"     # three processes
python3 test/linux.py "$(./build.sh host)" grpc   # the same over gRPC on UDP, and a false primary refused
python3 test/linux.py "$(./build.sh host)" region   # each database on a raw region (a file here) instead of a directory
python3 test/region.py "$(./build.sh host)"   # simulated power cuts on a region
SQLREP_STORE=region ../../sqlrep.sh   # three VMs, each database on its raw region (/dev/region)
python3 test/writeall.py "$(./build.sh host)" [grpc]   # write-all, read-one: on every node when answered, a node removed
                                 # and rejoining, writes sent to any node, removals kept through restarts and failover
python3 test/archive.py "$(./build.sh host)" moto_server   # restore drills against an S3 server
python3 test/durable.py "$(./build.sh host)" [../objstore/target/<host>/release/objstore [3]]
                                 # the durable mode: answered only once archived, takeover, an old primary
                                 # refused; with our object store's server, the archive is a bucket on it;
                                 # with 3, on three store nodes (2 of 3), one and then two of them killed
./target/*/release/sqlrep restore archive=s3://bucket/app?endpoint=host:port dir=out [lsn=N | time=MS]
../../sqlrep.sh                  # three VMs running the core
SQLREP_TRANSPORT=grpc ../../sqlrep.sh             # the same over gRPC on the core's UDP
```

Between nodes: framed TCP (`transport=tcp`, the default), or gRPC over UDP
with every node's certificate pinned by the others:

```
sqlrep certs dir=tls ids=0,1,2   # tls/<id>.cert and tls/<id>.key; a node needs every .cert and its own .key
sqlrep id=0 primary=0 transport=grpc tls=tls peer=1@10.0.0.2:7000 peer=2@10.0.0.3:7000 ...
```

The two are compared in [`core/SQLITE.md`](../../../SQLITE.md#the-transport-between-nodes-tcp-or-grpc-over-udp).

| File | Role |
|---|---|
| `src/sql.rs` | libSQL: open (WAL, exclusive), SQL, the frame calls, snapshots |
| `src/region.rs` | A SQLite VFS that puts the database, its WAL and the side files straight on a raw disk region (`region=`), no filesystem |
| `src/proto.rs` | The messages between nodes, and their framing on TCP |
| `proto/replica.proto`, `src/grpc.rs` | The same messages as a gRPC service over UDP (`../grpcudp`), certificates |
| `src/node.rs` | Primary and replica: batches, chain hash, catch-up, snapshots, promotion |
| `../writeall` | Write-all, read-one (`writeall`): the set a write waits for, read leases, removal and rejoining; shared with `../objstore` |
| `src/logship.rs` | A batched, hash-chained, write-once log in object storage, for any stream with one writer; `replay` |
| `src/objstore.rs` | Object storage behind put-once, get, list: S3 (SigV4) or a directory |
| `src/archive.rs` | Restoring the database from its stream, with its checks |
| `src/server.rs` | The event loop (one thread, `poll`) and the demo app's HTTP |
| `src/main.rs` | Arguments |
