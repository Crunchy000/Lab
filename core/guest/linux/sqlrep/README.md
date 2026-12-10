# sqlrep: replicated SQLite for an app

SQLite (libSQL) that one app owns, with its commits streamed to replicas on
other machines: each commit's WAL frames, asynchronously, over the app's own
TCP on the core, and to object storage for point-in-time restores. The design, the data-loss window and the measurements are
in [`core/SQLITE.md`](../../../SQLITE.md).

```
./build.sh                       # this machine and the core (aarch64 musl, libSQL through Zig)
python3 test/linux.py "$(./build.sh host)"     # three processes
python3 test/archive.py "$(./build.sh host)" moto_server   # restore drills against an S3 server
./target/*/release/sqlrep restore archive=s3://bucket/app?endpoint=host:port dir=out [lsn=N | time=MS]
../../sqlrep.sh                  # three VMs running the core
```

| File | Role |
|---|---|
| `src/sql.rs` | libSQL: open (WAL, exclusive), SQL, the frame calls, snapshots |
| `src/proto.rs` | The messages between nodes |
| `src/node.rs` | Primary and replica: batches, chain hash, catch-up, snapshots, promotion |
| `src/logship.rs` | A batched, hash-chained, write-once log in object storage, for any stream with one writer; `replay` |
| `src/objstore.rs` | Object storage behind put-once, get, list: S3 (SigV4) or a directory |
| `src/archive.rs` | Restoring the database from its stream, with its checks |
| `src/server.rs` | The event loop (one thread, `poll`) and the demo app's HTTP |
| `src/main.rs` | Arguments |
