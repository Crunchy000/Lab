# apptcp: TCP and UDP inside the app

smoltcp running in the app's own process, behind the libc socket calls, for
apps the isolation core starts with `tcp=own` on their command line (every
app that uses TCP or UDP: the core has no sockets of its own). The core hands the app the frames for its ports and checks every
frame it sends (`netown::app_frame_kind`, the port tables, the `out=` list).
A UDP datagram larger than one frame (up to 8184 bytes) goes to the core
whole and the core fragments it; fragments coming in are reassembled in the
core, so the app sees whole datagrams only.
See `PERCORE.md`, stage 6a.

* Rust: add `apptcp = { path = "../apptcp" }` and `use apptcp as _;`. The
  program keeps using std, tokio or mio as before.
* C: link `target/aarch64-unknown-linux-musl/release/libapptcp.a` before libc.

The calls it answers for its own TCP and UDP sockets: socket, bind, listen, accept,
accept4, connect, read, readv, recv, recvfrom, recvmsg, write, writev, send,
sendto, sendmsg, shutdown, close, getsockname, getpeername, getsockopt,
setsockopt, fcntl, ioctl (FIONBIO, FIONREAD), dup, dup2, dup3, epoll_create,
epoll_create1, epoll_ctl, epoll_wait, epoll_pwait, poll, ppoll, select,
pselect. Every other descriptor goes to the core unchanged.

Environment: `APPTCP_RX`, `APPTCP_TX` (bytes per TCP socket buffer, default
32 KiB each way); `APPTCP_UDP_RX`, `APPTCP_UDP_TX` (bytes per UDP socket
buffer, default 256 KiB and 128 KiB). A UDP port counts against the
process's 4 and its tenant's `tenant_udp=`.

Not yet: IPv6, loopback (the core
has none), `sendfile` on a socket.
