# sqlrep: replicated SQLite for an app

SQLite (libSQL) that one app owns, with its commits streamed to replicas on
other machines: each commit's WAL frames, asynchronously, over the app's own
TCP on the core. The design, the data-loss window and the measurements are
in [`core/SQLITE.md`](../../../SQLITE.md).

```
./build.sh                       # this machine and the core (aarch64 musl, libSQL through Zig)
python3 test/linux.py "$(./build.sh host)"     # three processes
../../sqlrep.sh                  # three VMs running the core
```

| File | Role |
|---|---|
| `src/sql.rs` | libSQL: open (WAL, exclusive), SQL, the frame calls, snapshots |
| `src/proto.rs` | The messages between nodes |
| `src/node.rs` | Primary and replica: batches, chain hash, catch-up, snapshots, promotion |
| `src/server.rs` | The event loop (one thread, `poll`) and the demo app's HTTP |
| `src/main.rs` | Arguments |
