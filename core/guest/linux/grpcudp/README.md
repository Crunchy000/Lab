# grpcudp: gRPC over UDP for apps

A library an app links in to call and serve gRPC over UDP. It is real gRPC
([tonic](https://github.com/hyperium/tonic): services generated from
`.proto` files, status codes, metadata, deadlines, all four kinds of call)
carried by HTTP/3 ([h3](https://github.com/hyperium/h3)) over QUIC
([quinn](https://github.com/quinn-rs/quinn)), with TLS 1.3 (rustls, `ring`).
Everything runs inside the app. On the core the UDP socket is the core's
ordinary one (`socket(SOCK_DGRAM)`), and the core knows nothing about gRPC,
QUIC or TLS. The same program runs on Linux.

```
  your service (tonic, prost)          generated from your .proto
  gRPC framing, status, deadlines      tonic
  HTTP/3 requests, one per call        h3          ┐
  QUIC streams: order, loss recovery,  quinn       │ grpcudp glues these
    congestion and flow control, TLS   rustls      │ (src/server.rs, client.rs)
  UDP datagrams                        socket.rs   ┘
  ─────────────────────────────── the core's UDP (or Linux's)
```

Why QUIC rather than a protocol of our own on UDP: a gRPC call needs a
reliable, ordered byte stream per call, many calls on one connection that do
not block each other, flow control so a fast sender cannot fill a slow
receiver's memory, and congestion control so a bulk transfer does not flood
the network. QUIC is that, specified (RFC 9000) and implemented in quinn,
and gRPC over HTTP/3 is the [gRPC proposal G2](https://github.com/grpc/proposal/blob/master/G2-http3-protocol.md)
(grpc-dotnet speaks it). It brings TLS 1.3 with it, which costs a handshake
per connection (connections are kept and reused) and gives encryption and
peer authentication between machines for free.

| File | Role |
|---|---|
| `src/server.rs` | `Server`: QUIC connections in, HTTP/3 requests on each, every request to the tonic service its path names (`Router`); `grpc-timeout` enforced |
| `src/client.rs` | `Channel`: one QUIC connection to one server, opened on first use and again after it closes; each call a stream of it; what tonic's generated clients take |
| `src/body.rs` | The receiving half of a call as an HTTP body (data, then trailers) |
| `src/tls.rs` | `Identity` (self-signed, DER, PEM), `Trust` (pinned certificates or CAs), `ClientAuth` |
| `src/socket.rs` | quinn's UDP socket: one datagram per `sendto`/`recvfrom` (all the core offers); `Lossy`, which drops some of what it sends, for tests |
| `src/blocking.rs` | For programs without tokio: a background runtime and an `Inbox` whose fd wakes a `poll` loop |
| `proto/echo.proto`, `src/echo/` | The example service: what the tests and `examples/echo.rs` call |

## Use it

Depend on it and generate your service with `tonic-prost-build`, without
tonic's own HTTP/2 transport:

```toml
[dependencies]
grpcudp = { path = "../grpcudp" }
tonic = { version = "0.14", default-features = false, features = ["codegen"] }
tonic-prost = "0.14"
prost = "0.14"

[build-dependencies]
tonic-prost-build = "0.14"
protoc-bin-vendored = "3"      # protoc, nothing to install
```

```rust
// build.rs
std::env::set_var("PROTOC", protoc_bin_vendored::protoc_bin_path().unwrap());
tonic_prost_build::configure().build_transport(false).compile_protos(&["proto/replica.proto"], &["proto"]).unwrap();
```

A server:

```rust
let id = grpcudp::Identity::load("/etc/tls/cert.der", "/etc/tls/key.der")?;   // or Identity::self_signed(&["db-1"])
let server = grpcudp::Server::builder(id).bind("0.0.0.0:7000".parse()?)?;
server.serve(grpcudp::Router::new().add_service(ReplicaServer::new(MyReplica))).await?;
```

A client:

```rust
let ch = grpcudp::Channel::builder(grpcudp::Trust::Pinned(vec![server_cert_der]))
    .connect("10.0.2.2:7000".parse()?).await?;
let mut replica = ReplicaClient::new(ch);          // clone it freely: one connection
let ack = replica.append(req).await?;
```

Handlers find the caller in the request: `req.extensions().get::<grpcudp::ConnInfo>()`
has its address and, with `ClientAuth`, its checked certificate.

**Trust.** Each server has a certificate; self-signed is fine. A client
pins the certificates it accepts (`Trust::Pinned`, names and dates
ignored), or names CAs (`Trust::Roots`, the server's name checked). A
server may require clients to present a pinned or CA-issued certificate
(`ClientAuth`), so that, say, only the primary can append to a replica.

**Messages.** tonic limits a message to 4 MiB by default; raise it on both
ends (`.max_decoding_message_size(n)` / `.max_encoding_message_size(n)` on
the generated client and server). For anything large, such as a database
snapshot, stream it in chunks of a few hundred KiB instead: a message is
held whole in memory at both ends, and a process on the core has 64 MiB
unless `mem=` says more.

**Settings** (`grpcudp::Transport`, on `ServerBuilder::transport` and
`ChannelBuilder::transport`): idle timeout (30 s), client keep-alive (5 s),
receive windows per call (1 MiB) and per connection (4 MiB), calls open at
once per connection (256), largest UDP payload to probe for (1452 bytes).

### Without tokio: a `poll` loop

```rust
let rt = grpcudp::blocking::Runtime::new()?;                  // one thread runs the connections
let ch = rt.block_on(grpcudp::Channel::builder(trust).connect(addr))?;
let mut c = ReplicaClient::new(ch);
let ack = rt.block_on(c.append(req))?;                       // wait here, or:
let inbox = grpcudp::blocking::Inbox::new()?;                // poll inbox.fd() for POLLIN
let mut c2 = c.clone();
rt.start(&inbox, async move { c2.append(req).await });       // go on; the result lands in the inbox
for r in inbox.drain() { /* ... */ }
```

A server runs the same way: `rt.spawn(server.serve(router))`, with handlers
that pass work to the loop through channels.

## For the replicated database and for lambdas

**sqlrep** (`../sqlrep`) sends its node messages (`src/proto.rs`) over the
app's own TCP from a `poll` loop. On grpcudp they would be one service, for
example `rpc Append(AppendRequest) returns (AppendReply)` (Ack or Nack) and
`rpc Snapshot(stream SnapshotChunk) returns (AppendReply)`, with the
primary holding one `Channel` per replica and starting appends through
`blocking::Runtime::start` and an `Inbox` in its `poll` set. A call per
batch replaces the sequence numbers that match acks to appends; the
replica's certificate is pinned by the primary and the primary's by the
replicas (`ClientAuth::Pinned`), so a stranger cannot append. sqlrep
already links `apptcp` on the core, and the example here shows that works
beside grpcudp in one process (below).

**Lambda tasks** serve and call gRPC like any app. One limit is the core's,
not this library's: a lambda pool shares its port through a port group,
and port groups are TCP only today (`src/netown.rs`, `Groups`). A pool
serving gRPC over UDP needs UDP port groups in the core, routing a
datagram to a copy by a hash of the client's address and port as TCP does
(a QUIC connection keeps its client port, so it stays with its copy).
Until then, a single lambda copy, or copies on ports of their own, work.

## Tests

```
cargo test --release            # this machine
../../grpcudp.sh                # the core under QEMU (from core/guest)
```

On Linux (`tests/e2e.rs`): unary calls and the caller's address; 1000
server-streamed messages in order; 200 client-streamed; a bidirectional
call where each reply arrives before the next request is sent; a 32 MiB
message there and back; status codes and messages, including one that ends
a bidirectional stream, after which the channel still works; a deadline
that ends a slow call in time; 500 calls at once on one connection; an
unknown service (UNIMPLEMENTED); a server certificate not pinned, or not
from a trusted CA, refused; client certificates (none or the wrong one
refused); 10% of datagrams dropped each way, with 100 calls and a 4 MiB
message still exact; a server that stops and comes back on the same port,
with the channel connecting again by itself; and a program with no async
code of its own, on a `poll` loop.

On the core (`guest/grpcudp.sh`): one VM runs two processes from one image,
an echo server and a client, and the host runs the same two. The host calls
the VM's server and the VM's client calls the host's server, each running
nine checks (a unary call; 200 in a row with their latency; 100 at once;
256 streamed messages; client streaming; bidirectional; a 4 MiB message;
an error status; a deadline), with each server's certificate pinned. The
VM's server also runs its own TCP (`tcp=own`, apptcp linked in) and answers
HTTP on it from the same tokio runtime.

Measured (December 2026). On an x86-64 Linux host, loopback: a unary call
takes 0.24 ms (median), 256 streamed messages of 4 KiB move at 176 MB/s, a
4 MiB message goes there and back at 40 MB/s each way. On the core under
QEMU's emulation (TCG, no KVM): a unary call 4 to 7 ms, 100 calls at once in
0.1 to 0.25 s, streaming at about 1 MB/s, a 4 MiB message at 0.4 MB/s each
way; emulated AES and the emulated network bound these, not the design.

## Limits

* One datagram per system call. The core's UDP rings (`../udp/src/ring.rs`,
  used by `../h3`) take a batch per call and doubled the echo rate there;
  a ring socket for quinn is the next step for throughput on the core.
* IPv4 on the core (the core's UDP is IPv4 only).
* A server-side deadline covers the handler up to its response; a streaming
  response is not cut off at the deadline by the server (the client's
  deadline still ends the call on its side).
* rustls's `ring` provider has no post-quantum key exchange (rustls marks it
  deprecated for that); `aws-lc-rs` has it but needs CMake and a larger C
  build for the core.
* No 0-RTT: every new connection is a full 1-RTT handshake.
