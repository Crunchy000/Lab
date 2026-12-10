# apptcp: TCP inside the app

smoltcp running in the app's own process, behind the libc socket calls, for
apps the isolation core starts with `tcp=own` on their command line (every
app that uses TCP: there is no other TCP). The core hands the app the frames for its ports and checks every
frame it sends (`netown::app_frame_kind`, the port table, the `out=` list).
See `PERCORE.md`, stage 6a.

* Rust: add `apptcp = { path = "../apptcp" }` and `use apptcp as _;`. The
  program keeps using std, tokio or mio as before.
* C: link `target/aarch64-unknown-linux-musl/release/libapptcp.a` before libc.

The calls it answers for its own TCP sockets: socket, bind, listen, accept,
accept4, connect, read, readv, recv, recvfrom, recvmsg, write, writev, send,
sendto, sendmsg, shutdown, close, getsockname, getpeername, getsockopt,
setsockopt, fcntl, ioctl (FIONBIO, FIONREAD), dup, dup2, dup3, epoll_create,
epoll_create1, epoll_ctl, epoll_wait, epoll_pwait, poll, ppoll, select,
pselect. Every other descriptor goes to the core unchanged.

Environment: `APPTCP_RX`, `APPTCP_TX` (bytes per socket buffer, default
32 KiB each way).

Not yet: IPv6, UDP (the core's own sockets serve UDP), loopback (the core
has none), `sendfile` on a socket.
