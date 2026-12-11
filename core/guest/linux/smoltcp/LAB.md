# smoltcp 0.14.0, patched for apptcp

This is smoltcp 0.14.0 from crates.io (0BSD, `LICENSE-0BSD.txt`), with its
tests, examples and benches left out. `apptcp` links it in place of the
crates.io copy (`path =` in `../apptcp/Cargo.toml`). The native `httpd`
(`../../Cargo.toml`) still uses the crates.io copy.

## Why

A profile of one web server on the Pi 5 (KVM, `bench/kvm/prof.py`, 64
connections) put 46% of the app's time in smoltcp, nearly all of it in
two walks over every socket. One walk finds the socket for each segment
that comes in (`process_tcp`). The other asks every socket what it has to
send on each poll (`socket_egress`, then `seq_to_transmit`,
`window_to_update` and `ack_to_transmit`). `apptcp` polls on most calls,
so with n connections each request costs O(n).

## The patch

Every change is marked `Lab patch` in the source.

- **Finding a segment's socket** (`iface/interface/tcp.rs`,
  `iface/socket_set.rs`). `SocketSet` keeps a 512-entry hint table, indexed
  by a hash of the segment's source address and both ports, that holds the
  slot where that tuple last found its socket. The socket in that slot is
  asked `accepts` first. If it doesn't accept, smoltcp scans in order as
  before and records the hit. A stale hint costs one `accepts` call, never
  a wrong delivery.
- **Skipping quiet sockets** (`iface/socket_meta.rs`,
  `iface/interface/mod.rs`). After a dispatch that sent nothing, egress
  stores the socket's own `poll_at` in `Meta::quiet_until`, and later polls
  skip the socket until that time. `PollAt::Ingress` means "until touched".
  Anything that can change a socket clears the mark: `SocketSet::get_mut`,
  `iter_mut`, and a segment processed for it. A socket waiting for a
  neighbor is never skipped.

- **UDP datagrams larger than a frame** (`iface/interface/mod.rs`). Built
  without `proto-ipv4-fragmentation`, smoltcp drops an IPv4 packet larger
  than the MTU. Here it is emitted whole instead, as one oversized frame:
  the core checks it (`netown::app_frame_kind`: one whole UDP datagram of
  ours, from a port the app holds, at most 8184 bytes of payload) and cuts
  it into fragments itself. So the app keeps no fragmentation state and
  never sends a fragment of its own.

One case behaves differently. If two sockets would both accept a segment,
for example a SYN that matches both a TIME_WAIT socket and a listener, the
remembered one takes it instead of the first in slot order.

## Checks

smoltcp's own test suite (673 library tests and 7 others) passes with
these files copied over a fresh 0.14.0 checkout.

The guest suites that run apptcp also pass: web, burst, conns, lambda,
pool, tenants, hostile, control, apptcp, edge and h3, plus containers and
web on 4 cores.
