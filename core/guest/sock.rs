//! The Linux process's file-descriptor table beyond stdio: TCP sockets,
//! epoll and eventfd, on the core's smoltcp stack (`netstack.rs`).
//!
//! Enough for tokio's current-thread runtime (mio: epoll with EPOLLET,
//! eventfd wakers, non-blocking accept4/recv/send). Every pointer the app
//! passes goes through the verified `sys::read_user`/`write_user`, and every
//! range is checked *before* socket data is consumed, so a bad pointer never
//! loses bytes.
//!
//! Edge-triggered epoll is approximated per descriptor: a readiness bit is
//! reported again only after something new happened (more bytes arrived, the
//! send buffer was filled and has room again, the peer closed). That is
//! enough for mio and costs no busy loop on idle sockets.
//!
//! Blocking (`epoll_wait` with a timeout, blocking accept/recv) runs the
//! stack in the core until the condition holds; there is one process, so
//! nothing else could run meanwhile.

use alloc::collections::VecDeque;
use alloc::vec;
use alloc::vec::Vec;

use crate::abi;
use crate::linux::{EAGAIN, EBADF, EFAULT, EINVAL};
use crate::netstack::{NetStack, State, OUR_IP};
use crate::vfs::{self, Vfs};
use crate::policy::{self, Budget, Grant};
use crate::slots::Slots;
use crate::slots_ext::SlotsExt;
use alloc::string::String;
use crate::{arch, sys, uring};

const EEXIST: i64 = 17;
const EACCES: i64 = 13;
const EMFILE: i64 = 24;
const EPIPE: i64 = 32;
const EPROTONOSUPPORT: i64 = 93;
const EAFNOSUPPORT: i64 = 97;
const EADDRINUSE: i64 = 98;
const EADDRNOTAVAIL: i64 = 99;
const ENETDOWN: i64 = 100;
const EBUSY: i64 = 16;
const ECONNRESET: i64 = 104;
const ENOTCONN: i64 = 107;
const ENOENT: i64 = 2;
const ENOMEM: i64 = 12;
const EDESTADDRREQ: i64 = 89;
const EMSGSIZE: i64 = 90;
const EOPNOTSUPP: i64 = 95;
const EINPROGRESS: i64 = 115;
const EALREADY: i64 = 114;
const EISCONN: i64 = 106;
const ECONNREFUSED: i64 = 111;
/// Per-process cap on UDP sockets (the machine-wide cap is `netstack::MAX_UDP`).
const MAX_UDP_PER_PROC: usize = 4;

const EPOLLIN: u32 = 0x1;
const EPOLLOUT: u32 = 0x4;
const EPOLLHUP: u32 = 0x10;
const EPOLLRDHUP: u32 = 0x2000;
const EPOLLET: u32 = 1 << 31;

const O_NONBLOCK: u64 = 0x800;
const MAX_FDS: usize = 1024;

/// Most bytes one file read or write copies through the core's heap.
const IO_CHUNK: u64 = 64 * 1024;
const BACKLOG: usize = 4;
/// Per-process cap on open connections (the machine-wide cap is `netstack::MAX_SOCKETS`),
/// unless its command line gives another (`conns=N`, at most `MAX_CONNS`).
const MAX_STREAMS: usize = 12;
pub const MAX_CONNS: usize = 480;
const IO_MAX: u64 = 1 << 20;

#[derive(Clone, Copy)]
struct Interest {
    fd: i32,
    events: u32,
    data: u64,
}

enum Kind {
    Unbound { port: u16 },
    Listener { port: u16, backlog: Vec<usize>, seen: usize },
    Stream { h: usize, seen_rq: usize, out_armed: bool, hup_seen: bool },
    Epoll { interest: Vec<Interest> },
    EventFd { count: u64, seen: bool },
    /// dup/F_DUPFD of another descriptor (mio clones its epoll fd).
    Alias { to: i64 },
    /// A regular file in the container's filesystem (`vfs.rs`), by path.
    File { path: String, pos: u64, read: bool, write: bool, append: bool },
    Dir { path: String, pos: usize },
    /// A UDP socket: `h` indexes the core's table; the queue lives in the core.
    Udp { h: usize, peer: Option<([u8; 4], u16)>, seen: usize, out_armed: bool },
    /// One end of a `socketpair` (AF_UNIX, SOCK_STREAM), all inside this
    /// process: `peer` is the other end's slot (`None` once it is closed),
    /// `buf` the bytes written to this end and not yet read here (at most
    /// `PAIR_BUF`). Interpreters use one to wake their own event loop
    /// (asyncio's self-pipe).
    Pair { peer: Option<usize>, buf: VecDeque<u8>, seen: bool },
    /// An app that runs its own TCP (`tcp=own`) waits on this: readable
    /// while a message (a frame for one of its ports) waits for it in the
    /// core (`netstack::own_pending`). Its library puts it in its epoll sets
    /// beside the app's own descriptors.
    Own,
}

/// The most bytes one end of a socket pair holds unread.
const PAIR_BUF: usize = 64 * 1024;

struct Fd {
    kind: Kind,
    nonblock: bool,
}

pub struct Fds {
    /// Descriptor `n` (n >= 3) is `table[n - 3]`.
    table: Slots<Fd>,
    next_port: u16,
    /// The container's files: base image plus this run's overlay.
    pub vfs: Vfs,
    /// If set, the only TCP ports this process may bind.
    allowed_ports: Option<Vec<u16>>,
    /// The only destinations it may open TCP connections to (`out=`; as `policy::dest`).
    allowed_out: Vec<u64>,
    /// Its cap on open connections, and how many a listener keeps ready.
    max_streams: usize,
    backlog: usize,
    /// Which process this is: the key under which the machine-wide port table records its ports.
    owner: u8,
    /// An `epoll_wait` that has gone to sleep: its absolute deadline (`u64::MAX` = none).
    waiting: Option<u64>,
    /// Where the next `epoll_wait` starts its scan of the interest list, so
    /// that with more ready descriptors than fit in one call, the ones late
    /// in the list are not passed over every time.
    epoll_next: usize,
    /// Registered UDP rings, by the core's UDP socket handle.
    rings: Vec<RingState>,
}

/// A UDP socket's rings: the verified indices, and the receive buffers the
/// app has posted and no datagram has filled yet (at most `entries`).
struct RingState {
    h: usize,
    r: uring::Ring,
    pending: alloc::collections::VecDeque<(u64, u64, u32)>,
}

// The app's structures are decoded and encoded by the verified `abi.rs`.

fn read_u32(addr: u64) -> Option<u32> {
    abi::read_u32(crate::cur_pm(), addr)
}

fn write_u32(addr: u64, v: u32) -> bool {
    abi::write_u32(crate::cur_pm(), addr, v)
}

/// Write a `sockaddr_in` and its length at the app's `addr`/`lenp`, as
/// accept(2) and getsockname(2) do. Null `addr` means "not wanted".
fn put_sockaddr(addr: u64, lenp: u64, ip: [u8; 4], port: u16) -> bool {
    abi::put_sockaddr(crate::cur_pm(), addr, lenp, ip, port)
}

fn poll_stack(n: &mut NetStack) {
    crate::rt::as_core(|| n.poll());
}

/// A `sockaddr_in` at the app's `addr`: (address, port), or -errno.
fn parse_sockaddr(addr: u64, len: u64) -> Result<([u8; 4], u16), i64> {
    abi::read_sockaddr_in(crate::cur_pm(), addr, len).map_err(|e| e.wrapping_neg())
}

fn poll(net: &mut Option<NetStack>) {
    if let Some(n) = net {
        crate::rt::as_core(|| n.poll());
    }
}

impl Fds {
    pub fn owner(&self) -> u8 {
        self.owner
    }

    /// When a sleeping `epoll_wait` times out (`u64::MAX`: none asleep).
    pub fn wait_deadline(&self) -> u64 {
        self.waiting.unwrap_or(u64::MAX)
    }

    /// The destinations it may open connections to (`out=`).
    pub fn allowed_out(&self) -> &[u64] {
        &self.allowed_out
    }

    pub fn allowed_ports(&self) -> Option<&[u16]> {
        self.allowed_ports.as_deref()
    }

    /// No descriptors and an empty filesystem (a stopped process).
    pub fn stopped(owner: u8) -> Fds {
        Fds { owner, table: Slots::new(MAX_FDS), next_port: 49152, vfs: Vfs::empty(), allowed_ports: None, allowed_out: Vec::new(), max_streams: MAX_STREAMS, backlog: BACKLOG, waiting: None, epoll_next: 0, rings: Vec::new() }
    }

    /// `conns`: its cap on open connections, if not the default; a listener
    /// then keeps half of that ready (4 to 128): a connection arriving when
    /// none is ready is reset.
    pub fn new(_: crate::Held, allowed_ports: Option<Vec<u16>>, allowed_out: Vec<u64>, conns: Option<usize>, owner: u8, tenant: u8, disk_cap: u64) -> Fds {
        let max_streams = conns.unwrap_or(MAX_STREAMS).clamp(1, MAX_CONNS);
        let backlog = if conns.is_some() { (max_streams / 2).clamp(BACKLOG, 128) } else { BACKLOG };
        let mut vfs = Vfs::new(disk_cap, tenant);
        // A persistent volume: /data as it was last synced, whole or not at
        // all. With part of it (its disk limit was made smaller than what is
        // saved) or none (a snapshot this core cannot read), the next syncs
        // would write that over the saved copy.
        if let Some(saved) = crate::vol::load(owner as usize) {
            if !vfs.mount_data(&saved) {
                vfs = Vfs::new(disk_cap, tenant);
                crate::vol::refuse(owner as usize);
                crate::println!("core: process {owner}: its volume's saved /data does not fit in its disk limit or is malformed; it runs without /data, and nothing will be saved over the volume, until its next start");
            }
        }
        Fds { owner, table: Slots::new(MAX_FDS), next_port: 49152, vfs, allowed_ports, allowed_out, max_streams, backlog, waiting: None, epoll_next: 0, rings: Vec::new() }
    }

    /// The table slot descriptor `fd` names, if it names one (verified bounds).
    fn slot_of(&self, fd: i64) -> Option<usize> {
        policy::fd_index(fd.checked_sub(3)?, self.table.len())
    }

    /// Does a call on descriptor `fd` need the network stack (a socket, an
    /// epoll set, or a dup of one)? A file, a directory, an eventfd or a
    /// descriptor that is not open needs none, and its call takes no lock.
    pub fn on_net(&self, fd: i64) -> bool {
        let kind = |fd: i64| self.slot_of(fd).and_then(|i| self.table.get(i)).map(|f| &f.kind);
        fn deref<'a>(kind: &impl Fn(i64) -> Option<&'a Kind>, k: Option<&'a Kind>) -> Option<&'a Kind> {
            match k {
                Some(Kind::Alias { to }) => kind(*to),
                k => k,
            }
        }
        let local = |k: Option<&Kind>| matches!(k, None | Some(Kind::File { .. } | Kind::Dir { .. } | Kind::EventFd { .. } | Kind::Pair { .. } | Kind::Own));
        match deref(&kind, kind(fd)) {
            // An epoll set needs the stack only if it watches a socket (an
            // app that runs its own TCP watches only its own descriptors).
            Some(Kind::Epoll { interest }) => interest.iter().any(|it| !local(deref(&kind, kind(it.fd as i64)))),
            k => !local(k),
        }
    }

    /// A connection the core accepted for this process (a lambda task's):
    /// its socket `h` becomes the next descriptor (3 in a fresh process).
    pub fn adopt_stream(&mut self, h: usize) -> i64 {
        self.alloc(Kind::Stream { h, seen_rq: 0, out_armed: true, hup_seen: false }, false)
    }

    fn alloc(&mut self, kind: Kind, nonblock: bool) -> i64 {
        // The verified table gives the lowest free slot, appends only below
        // its cap and never overwrites a live descriptor.
        match self.table.insert(Fd { kind, nonblock }) {
            // i < MAX_FDS: the descriptor number is small.
            Ok(i) => (i as i64).saturating_add(3),
            Err(_) => -EMFILE,
        }
    }

    fn get(&mut self, fd: i64) -> Option<&mut Fd> {
        let mut fd = fd;
        for _ in 0..2 {
            if let Some(Fd { kind: Kind::Alias { to }, .. }) = self.slot_of(fd).and_then(|i| self.table.get(i)) {
                fd = *to;
            }
        }
        let i = self.slot_of(fd)?;
        self.table.get_mut(i).filter(|f| !matches!(f.kind, Kind::Alias { .. }))
    }

    /// dup(2), F_DUPFD: a second descriptor for the same object.
    pub fn dup(&mut self, fd: i64) -> i64 {
        if !self.has(fd) {
            return -EBADF;
        }
        self.alloc(Kind::Alias { to: fd }, false)
    }

    pub fn has(&self, fd: i64) -> bool {
        self.slot_of(fd).is_some_and(|i| self.table.is_live(i))
    }

    /// The app is gone: give every socket back.
    pub fn close_all(&mut self, net: &mut Option<NetStack>) {
        for fd in 0..self.table.len() {
            self.close(net, (fd as i64).saturating_add(3));
        }
        self.table.clear();
        // Backstop: whatever the descriptor bookkeeping missed, this process holds no port.
        if let Some(n) = net.as_mut() {
            n.release_owner(self.owner);
        }
    }

    // ------------------------------------------------------------ sockets --

    pub fn socket(&mut self, net: &mut Option<NetStack>, domain: u64, ty: u64) -> i64 {
        if domain != 2 {
            return -EAFNOSUPPORT;
        }
        let Some(n) = net.as_mut() else { return -ENETDOWN };
        if ty & 0xf == 1 && !n.has_netd_for(self.owner) {
            return -ENETDOWN; // no TCP server process is running
        }
        if ty & 0xf == 2 {
            let mine = count(self.table.live().filter(|f| matches!(f.kind, Kind::Udp { .. })));
            if !(Budget { cap: MAX_UDP_PER_PROC as u64, used: mine }).take(1) {
                return -EMFILE;
            }
            if !n.tenant_udp_room(self.owner) {
                return -EMFILE; // its tenant's UDP sockets are used up (tenant_udp=)
            }
            let Some(h) = n.udp_open(self.owner) else { return -ENOMEM };
            let fd = self.alloc(Kind::Udp { h, peer: None, seen: 0, out_armed: true }, ty & O_NONBLOCK != 0);
            if fd < 0 {
                n.udp_close(h, self.owner);
            }
            return fd;
        }
        if ty & 0xf != 1 {
            return -EPROTONOSUPPORT;
        }
        self.alloc(Kind::Unbound { port: 0 }, ty & O_NONBLOCK != 0)
    }

    pub fn bind(&mut self, net: &mut Option<NetStack>, fd: i64, addr: u64, len: u64) -> i64 {
        let (ip, port) = match parse_sockaddr(addr, len) {
            Ok(a) => a,
            Err(e) => return e,
        };
        if ip != [0; 4] && ip != OUR_IP {
            return -EADDRNOTAVAIL;
        }
        let Some(n) = net.as_mut() else { return -ENETDOWN };
        if let Some(Kind::Udp { h, .. }) = self.get(fd).map(|f| &f.kind) {
            let h = *h;
            return match n.udp_bind(h, port, self.owner, self.allowed_ports.as_deref()) {
                Grant::Granted => 0,
                Grant::NotAllowed => -EACCES,
                Grant::InUse => -EADDRINUSE,
                Grant::Full => -ENOMEM,
            };
        }
        match self.get(fd).map(|f| &f.kind) {
            Some(Kind::Unbound { port: 0 }) => {}
            Some(Kind::Unbound { .. }) => return -EINVAL, // already bound
            Some(_) => return -EINVAL,
            None => return -EBADF,
        }
        if port != 0 {
            match n.claim_port(port, self.owner, self.allowed_ports.as_deref()) {
                Grant::Granted => {}
                Grant::NotAllowed => return -EACCES, // this process may not use that port
                Grant::InUse => return -EADDRINUSE,
                Grant::Full => return -ENOMEM,
            }
        }
        match self.get(fd) {
            None => -EBADF,
            Some(Fd { kind: Kind::Unbound { port: p }, .. }) => {
                *p = port;
                0
            }
            Some(_) => -EINVAL,
        }
    }

    pub fn listen(&mut self, net: &mut Option<NetStack>, fd: i64) -> i64 {
        let owner = self.owner;
        let Some(n) = net.as_mut() else { return -ENETDOWN };
        let mut port = match self.get(fd) {
            None => return -EBADF,
            Some(Fd { kind: Kind::Unbound { port }, .. }) => *port,
            Some(Fd { kind: Kind::Listener { .. }, .. }) => return 0,
            Some(_) => return -EINVAL,
        };
        let fresh = port == 0;
        if fresh {
            // An ephemeral port nobody holds, and this process may use.
            let mut tries = 0;
            loop {
                port = self.next_port;
                self.next_port = self.next_port.wrapping_add(1).max(49152);
                match n.claim_port(port, self.owner, self.allowed_ports.as_deref()) {
                    Grant::Granted => break,
                    Grant::Full => return -ENOMEM,
                    _ => {}
                }
                tries += 1u32;
                if tries >= 4096 {
                    return -EADDRINUSE; // nothing it may use is free
                }
            }
        }
        let mut backlog = Vec::new();
        for _ in 0..self.backlog {
            let Some(h) = n.tcp_new(self.owner) else {
                for h in backlog {
                    n.discard_for(h, owner);
                }
                if fresh {
                    n.release_port(port, self.owner);
                }
                return -ENOMEM;
            };
            if n.tcp(h, owner).listen(port).is_err() {
                n.discard_for(h, owner);
                for h in backlog {
                    n.discard_for(h, owner);
                }
                if fresh {
                    n.release_port(port, self.owner);
                }
                return -EADDRINUSE;
            }
            backlog.push(h);
        }
        match self.get(fd) {
            Some(f) => {
                f.kind = Kind::Listener { port, backlog, seen: 0 };
                0
            }
            None => {
                // Not reached: `fd` was checked above and nothing closed it.
                for h in backlog {
                    n.discard_for(h, owner);
                }
                if fresh {
                    n.release_port(port, self.owner);
                }
                -EBADF
            }
        }
    }

    pub fn accept(&mut self, net: &mut Option<NetStack>, fd: i64, addr: u64, lenp: u64, flags: u64) -> i64 {
        let owner = self.owner;
        let Some(n) = net.as_mut() else { return -ENETDOWN };
        loop {
            crate::rt::as_core(|| n.poll());
            let nonblock = match self.get(fd) {
                None => return -EBADF,
                Some(f) => f.nonblock,
            };
            let ready = match self.get(fd) {
                Some(Fd { kind: Kind::Listener { backlog, .. }, .. }) => {
                    backlog.iter().position(|&h| matches!(n.tcp_ref(h, owner).state(), State::Established | State::CloseWait))
                }
                _ => return -EINVAL,
            };
            if let Some(i) = ready {
                // Make sure there is room for the reply before taking the connection.
                if addr != 0 && !crate::user_can(addr, 16, true) {
                    return -EFAULT;
                }
                if addr != 0 && !crate::user_can(lenp, 4, true) {
                    return -EFAULT;
                }
                let streams = count(self.table.live().filter(|f| matches!(f.kind, Kind::Stream { .. })));
                if !(Budget { cap: self.max_streams as u64, used: streams }).take(1) {
                    return -EMFILE; // this process's share of the sockets is used up
                }
                if !n.tenant_tcp_room(self.owner) {
                    return -EMFILE; // its tenant's TCP sockets are used up (tenant_tcp=)
                }
                let Some(spare) = n.tcp_new(self.owner) else { return -ENOMEM };
                let h = match self.get(fd).map(|f| &mut f.kind) {
                    Some(Kind::Listener { port, backlog, seen }) => {
                        let (Some(&h), true) = (backlog.get(i), n.tcp(spare, owner).listen(*port).is_ok()) else {
                            n.discard_for(spare, owner);
                            return -ENOMEM;
                        };
                        if let Some(b) = backlog.get_mut(i) {
                            *b = spare;
                        }
                        *seen = count(backlog.iter().filter(|&&b| matches!(n.tcp_ref(b, owner).state(), State::Established | State::CloseWait))) as usize;
                        h
                    }
                    _ => {
                        // Not reached: the listener was found just above.
                        n.discard_for(spare, owner);
                        return -EINVAL;
                    }
                };
                let (rip, rport) = n.tcp_ref(h, owner).remote_endpoint().unwrap_or(([0; 4], 0));
                put_sockaddr(addr, lenp, rip, rport);
                return self.alloc(Kind::Stream { h, seen_rq: 0, out_armed: true, hup_seen: false }, flags & O_NONBLOCK != 0);
            }
            if nonblock {
                return -EAGAIN;
            }
            return crate::linux::YIELD; // not ready: let netd and the others run
        }
    }

    pub fn getsockname(&mut self, net: &mut Option<NetStack>, fd: i64, addr: u64, lenp: u64, peer: bool) -> i64 {
        let owner = self.owner;
        let (ip, port) = match self.get(fd).map(|f| &f.kind) {
            None => return -EBADF,
            Some(Kind::Unbound { port }) | Some(Kind::Listener { port, .. }) if !peer => (OUR_IP, *port),
            Some(Kind::Udp { h, peer: p, .. }) => {
                if peer {
                    match *p {
                        Some((ip, port)) => (ip, port),
                        None => return -ENOTCONN,
                    }
                } else {
                    let Some(n) = net.as_mut() else { return -ENETDOWN };
                    (OUR_IP, n.udp_port(*h, owner))
                }
            }
            Some(Kind::Stream { h, .. }) => {
                let Some(n) = net.as_mut() else { return -ENETDOWN };
                let s = n.tcp_ref(*h, owner);
                let ep = if peer { s.remote_endpoint() } else { s.local_endpoint() };
                match ep {
                    Some((ip, port)) => (ip, port),
                    None => return -ENOTCONN,
                }
            }
            Some(_) => return -ENOTCONN,
        };
        if put_sockaddr(addr, lenp, ip, port) { 0 } else { -EFAULT }
    }

    pub fn shutdown(&mut self, net: &mut Option<NetStack>, fd: i64, how: u64) -> i64 {
        let owner = self.owner;
        match self.get(fd).map(|f| &f.kind) {
            None => -EBADF,
            Some(Kind::Stream { h, .. }) => {
                if let (true, Some(n)) = (how != 0, net.as_mut()) {
                    n.tcp(*h, owner).close();
                }
                poll(net);
                0
            }
            Some(_) => -ENOTCONN,
        }
    }

    /// getsockopt(SO_ERROR) is "no error", or "refused" for an outgoing
    /// connection that never got through; the rest is accepted and ignored.
    pub fn getsockopt(&mut self, net: &mut Option<NetStack>, fd: i64, level: u64, opt: u64, val: u64, lenp: u64) -> i64 {
        let owner = self.owner;
        if !self.has(fd) {
            return -EBADF;
        }
        if level == 1 && opt == 4 && val != 0 {
            let refused = match (self.get(fd).map(|f| &f.kind), net.as_mut()) {
                (Some(Kind::Stream { h, .. }), Some(n)) => n.tcp_ref(*h, owner).refused(),
                _ => false,
            };
            let err: u32 = if refused { ECONNREFUSED as u32 } else { 0 };
            if !(sys::write_user(crate::cur_pm(), val, 4, &err.to_le_bytes()) && sys::write_user(crate::cur_pm(), lenp, 4, &4u32.to_le_bytes())) {
                return -EFAULT;
            }
        }
        0
    }

    // -------------------------------------------------------------- I/O ----

    /// read/recv on one buffer. `nb` forces non-blocking (MSG_DONTWAIT, or a
    /// later vector element).
    pub fn read(&mut self, net: &mut Option<NetStack>, fd: i64, buf: u64, len: u64, nb: bool) -> i64 {
        let owner = self.owner;
        if !self.has(fd) {
            return -EBADF;
        }
        if len == 0 {
            return 0;
        }
        // The whole range must be app memory before any byte is consumed.
        if !crate::user_can(buf, len, true) {
            return -EFAULT;
        }
        let len = len.min(IO_MAX);
        if let Some(r) = self.file_io(fd, buf, len, false, None) {
            return r;
        }
        if let Some(r) = self.udp_recv_into(net, fd, buf, len, nb, 0, 0) {
            return r;
        }
        loop {
            poll(net);
            let Some(f) = self.get(fd) else { return -EBADF };
            let nonblock = nb || f.nonblock;
            match &mut f.kind {
                Kind::Stream { h, seen_rq, .. } => {
                    let Some(n) = net.as_mut() else { return -ENETDOWN };
                    let s = n.tcp(*h, owner);
                    let rq = s.recv_queue();
                    if rq > 0 {
                        let mut v = vec![0u8; rq.min(len as usize)];
                        let k = s.recv_slice(&mut v);
                        *seen_rq = s.recv_queue();
                        // Checked writable above, before anything was consumed.
                        let _ = sys::write_user(crate::cur_pm(), buf, k as u64, v.get(..k).unwrap_or(&v));
                        poll(net); // window update
                        return k as i64;
                    }
                    if !s.may_recv() && !matches!(s.state(), State::SynSent | State::SynReceived) {
                        return 0; // end of stream (a connection still opening is not)
                    }
                    *seen_rq = 0;
                }
                Kind::EventFd { count, seen } => {
                    if len < 8 {
                        return -EINVAL;
                    }
                    if *count > 0 {
                        let c = *count;
                        *count = 0;
                        *seen = false;
                        return if sys::write_user(crate::cur_pm(), buf, 8, &c.to_le_bytes()) { 8 } else { -EFAULT };
                    }
                    return -EAGAIN; // one thread: nothing could ever fill it
                }
                Kind::Pair { peer, buf: q, seen } => {
                    if !q.is_empty() {
                        let k = q.len().min(len as usize);
                        let v: Vec<u8> = q.drain(..k).collect();
                        *seen = false;
                        // Checked writable above, before anything was consumed.
                        let _ = sys::write_user(crate::cur_pm(), buf, k as u64, &v);
                        return k as i64;
                    }
                    if peer.is_none() {
                        return 0; // the other end is closed: end of stream
                    }
                }
                Kind::Unbound { .. } | Kind::Listener { .. } => return -ENOTCONN,
                Kind::Epoll { .. } | Kind::Alias { .. } | Kind::File { .. } | Kind::Dir { .. } | Kind::Udp { .. } | Kind::Own => return -EINVAL,
            }
            if nonblock {
                return -EAGAIN;
            }
            return crate::linux::YIELD; // not ready: let netd and the others run
        }
    }

    pub fn write(&mut self, net: &mut Option<NetStack>, fd: i64, buf: u64, len: u64, nb: bool) -> i64 {
        let owner = self.owner;
        if !self.has(fd) {
            return -EBADF;
        }
        if len == 0 {
            return 0;
        }
        if !crate::user_can(buf, len, false) {
            return -EFAULT;
        }
        let len = len.min(IO_MAX);
        if let Some(r) = self.file_io(fd, buf, len, true, None) {
            return r;
        }
        if let Some(r) = self.udp_send_from(net, fd, buf, len, None) {
            return r;
        }
        loop {
            poll(net);
            let Some(f) = self.get(fd) else { return -EBADF };
            let nonblock = nb || f.nonblock;
            match &mut f.kind {
                Kind::Stream { h, out_armed, .. } => {
                    let Some(n) = net.as_mut() else { return -ENETDOWN };
                    let s = n.tcp(*h, owner);
                    if !s.may_send() {
                        return -EPIPE;
                    }
                    let room = s.send_capacity().saturating_sub(s.send_queue());
                    if room > 0 {
                        let n = (len as usize).min(room);
                        let Some(v) = sys::read_user(crate::cur_pm(), buf, n as u64) else { return -EFAULT };
                        let k = s.send_slice(&v);
                        if (k as u64) < len {
                            *out_armed = true; // buffer full: report writable again when it drains
                        }
                        poll(net);
                        return k as i64;
                    }
                    *out_armed = true;
                }
                Kind::EventFd { count, seen } => {
                    if len != 8 {
                        return -EINVAL;
                    }
                    let Some(b) = sys::read_user(crate::cur_pm(), buf, 8) else { return -EFAULT };
                    let v = abi::rd64(&b, 0);
                    if v == u64::MAX {
                        return -EINVAL;
                    }
                    *count = count.saturating_add(v);
                    *seen = false;
                    return 8;
                }
                Kind::Pair { peer, .. } => {
                    let Some(p) = *peer else { return -EPIPE };
                    let Some(Fd { kind: Kind::Pair { buf: q, seen, .. }, .. }) = self.table.get_mut(p) else { return -EPIPE };
                    let room = PAIR_BUF.saturating_sub(q.len());
                    if room > 0 {
                        let n = (len as usize).min(room);
                        let Some(v) = sys::read_user(crate::cur_pm(), buf, n as u64) else { return -EFAULT };
                        q.extend(v);
                        *seen = false;
                        return n as i64;
                    }
                }
                Kind::Unbound { .. } | Kind::Listener { .. } => return -EPIPE,
                Kind::Epoll { .. } | Kind::Alias { .. } | Kind::File { .. } | Kind::Dir { .. } | Kind::Udp { .. } | Kind::Own => return -EINVAL,
            }
            if nonblock {
                return -EAGAIN;
            }
            return crate::linux::YIELD; // not ready: let netd and the others run
        }
    }

    /// readv/writev/recvmsg/sendmsg: a list of `iovec`s at `iov`.
    pub fn vectored(&mut self, net: &mut Option<NetStack>, fd: i64, iov: u64, cnt: u64, nb: bool, write: bool) -> i64 {
        let v = match abi::read_iovecs(crate::cur_pm(), iov, cnt, 64) {
            Ok(v) => v,
            Err(e) => return e.wrapping_neg(),
        };
        let mut total = 0i64;
        for (base, len) in v {
            let nb = nb || total > 0;
            let r = if write { self.write(net, fd, base, len, nb) } else { self.read(net, fd, base, len, nb) };
            if r < 0 {
                return if total > 0 { total } else { r };
            }
            total = abi::add_total(total, r);
            if (r as u64) < len {
                break;
            }
        }
        total
    }

    /// sendmsg/recvmsg: only the iovec part of `msghdr` is used.
    pub fn msg(&mut self, net: &mut Option<NetStack>, fd: i64, msg: u64, flags: u64, write: bool) -> i64 {
        let Some(h) = abi::read_msghdr(crate::cur_pm(), msg) else { return -EFAULT };
        if matches!(self.get(fd).map(|f| &f.kind), Some(Kind::Udp { .. })) {
            return self.udp_msg(net, fd, msg, &h, flags, write);
        }
        self.vectored(net, fd, h.iov, h.iovlen, flags & 0x40 != 0, write)
    }

    // ---------------------------------------------------------- UDP rings --

    /// ring_setup(fd, area, entries): register submission and completion
    /// rings for UDP socket `fd` at `area` in the app's memory (read-write,
    /// `64 + entries * 64` bytes; `entries` a power of two up to 256).
    pub fn ring_setup(&mut self, fd: i64, area: u64, entries: u64) -> i64 {
        let Some(h) = self.udp_handle(fd) else { return -EBADF };
        if self.rings.iter().any(|r| r.h == h) {
            return -EBUSY;
        }
        if entries > uring::MAX_ENTRIES as u64 {
            return -EINVAL;
        }
        let Some(r) = uring::Ring::new(area, entries as u32) else { return -EINVAL };
        if !sys::clear_user(crate::cur_pm(), area, r.size_bytes()) || !write_u32(r.field(uring::ENTRIES), entries as u32) {
            return -EFAULT;
        }
        self.rings.push(RingState { h, r, pending: alloc::collections::VecDeque::new() });
        0
    }

    /// ring_enter(fd, wait): take the app's new submissions (sends go out at
    /// once, receive buffers wait for datagrams), fill what completions there
    /// is room for, and publish both indices. Returns the completions posted.
    /// With `wait`, a call that would post none and finds none unread waits.
    pub fn ring_enter(&mut self, net: &mut Option<NetStack>, fd: i64, wait: u64) -> i64 {
        let Some(h) = self.udp_handle(fd) else { return -EBADF };
        let Some(ri) = self.rings.iter().position(|r| r.h == h) else { return -EINVAL };
        let owner = self.owner;
        let allowed = self.allowed_ports.clone();
        let Some(n) = net.as_mut() else { return -ENETDOWN };
        poll_stack(n);
        let Some(rs) = self.rings.get_mut(ri) else { return -EINVAL };
        let entries = rs.r.entries as usize;
        // The app's two indices, read once.
        let (Some(sq_tail), Some(cq_head)) = (read_u32(rs.r.field(uring::SQ_TAIL)), read_u32(rs.r.field(uring::CQ_HEAD))) else {
            return -EFAULT;
        };
        if rs.r.sq_ready(sq_tail).is_none() {
            return -EINVAL; // more submissions claimed than the ring holds
        }
        let mut posted = 0i64;
        let post = |rs: &mut RingState, ud: u64, res: i64, flags: u32, ip: [u8; 4], port: u16| -> bool {
            match rs.r.post(cq_head) {
                Some(a) => sys::write_user(crate::cur_pm(), a, uring::CQE, &uring::build_cqe(ud, res as i32, flags, ip, port)),
                None => false,
            }
        };
        // Submissions: each may need a completion at once, so take one only
        // while there is room for it; receive buffers are capped at `entries`.
        while rs.r.cq_room(cq_head) > 0 && rs.pending.len() < entries {
            let Some(a) = rs.r.next_sqe(sq_tail) else { break };
            let Some(b) = sys::read_user(crate::cur_pm(), a, uring::SQE) else { return -EFAULT };
            let ud = abi::rd64(&b, 16);
            let Some(e) = uring::parse_sqe(&b) else {
                post(rs, ud, -EINVAL, 0, [0; 4], 0);
                posted = posted.saturating_add(1);
                continue;
            };
            if e.op == uring::OP_RECV {
                if crate::user_can(e.buf, e.len as u64, true) {
                    rs.pending.push_back((e.user_data, e.buf, e.len));
                } else {
                    post(rs, ud, -EFAULT, 0, [0; 4], 0);
                    posted = posted.saturating_add(1);
                }
                continue;
            }
            let res = match sys::read_user(crate::cur_pm(), e.buf, e.len as u64) {
                None => -EFAULT,
                Some(_) if e.port == 0 => -EDESTADDRREQ,
                Some(data) => {
                    if n.udp_port(h, owner) == 0 {
                        let _ = n.udp_bind(h, 0, owner, allowed.as_deref());
                    }
                    match n.udp_send(h, owner, e.ip, e.port, &data) {
                        Ok(k) => k as i64,
                        Err(e) => e.wrapping_neg(),
                    }
                }
            };
            post(rs, e.user_data, res, 0, e.ip, e.port);
            posted = posted.saturating_add(1);
        }
        // Datagrams into posted receive buffers, oldest first.
        while !rs.pending.is_empty() && rs.r.cq_room(cq_head) > 0 {
            let Some((ud, buf, len)) = rs.pending.front().copied() else { break };
            let Some((ip, port, data)) = n.udp_recv(h, owner) else { break };
            rs.pending.pop_front();
            let k = data.len().min(len as usize);
            let (res, flags) = match data.get(..k) {
                Some(part) if sys::write_user(crate::cur_pm(), buf, k as u64, part) => (k as i64, if k < data.len() { 1 } else { 0 }),
                _ => (-EFAULT, 0),
            };
            post(rs, ud, res, flags, ip, port);
            posted = posted.saturating_add(1);
        }
        if !write_u32(rs.r.field(uring::SQ_HEAD), rs.r.sq_head) || !write_u32(rs.r.field(uring::CQ_TAIL), rs.r.cq_tail) {
            return -EFAULT;
        }
        if posted == 0 && wait != 0 && rs.r.cq_tail == cq_head {
            return crate::linux::YIELD; // nothing to report yet: try again after the others ran
        }
        posted
    }

    // ---------------------------------------------------------------- UDP --

    fn udp_handle(&mut self, fd: i64) -> Option<usize> {
        match self.get(fd).map(|f| &f.kind) {
            Some(Kind::Udp { h, .. }) => Some(*h),
            _ => None,
        }
    }

    /// Send `data` on UDP socket `fd` to `to` (or its connected peer).
    /// `None` if `fd` is not a UDP socket.
    fn udp_transmit(&mut self, net: &mut Option<NetStack>, fd: i64, to: Option<([u8; 4], u16)>, data: &[u8]) -> Option<i64> {
        let h = self.udp_handle(fd)?;
        let peer = match self.get(fd).map(|f| &f.kind) {
            Some(Kind::Udp { peer, .. }) => *peer,
            _ => None,
        };
        let Some((ip, port)) = to.or(peer) else { return Some(-EDESTADDRREQ) };
        let owner = self.owner;
        let allowed = self.allowed_ports.clone();
        let Some(n) = net.as_mut() else { return Some(-ENETDOWN) };
        poll_stack(n);
        if n.udp_port(h, owner) == 0 {
            match n.udp_bind(h, 0, owner, allowed.as_deref()) {
                Grant::Granted => {}
                Grant::NotAllowed => return Some(-EACCES),
                _ => return Some(-EADDRINUSE),
            }
        }
        let r = match n.udp_send(h, owner, ip, port, data) {
            Ok(k) => k as i64,
            Err(e) => e.wrapping_neg(),
        };
        if r == -EAGAIN {
            if let Some(Fd { kind: Kind::Udp { out_armed, .. }, .. }) = self.get(fd) {
                *out_armed = true;
            }
        }
        Some(r)
    }

    fn udp_send_from(&mut self, net: &mut Option<NetStack>, fd: i64, buf: u64, len: u64, to: Option<([u8; 4], u16)>) -> Option<i64> {
        self.udp_handle(fd)?;
        if len > crate::udp::MAX_UDP_PAYLOAD as u64 {
            return Some(-EMSGSIZE);
        }
        let Some(data) = sys::read_user(crate::cur_pm(), buf, len) else { return Some(-EFAULT) };
        self.udp_transmit(net, fd, to, &data)
    }

    /// Receive one datagram into `buf`; the source address goes to `addr`/`lenp`.
    fn udp_recv_into(&mut self, net: &mut Option<NetStack>, fd: i64, buf: u64, len: u64, nb: bool, addr: u64, lenp: u64) -> Option<i64> {
        let owner = self.owner;
        let h = self.udp_handle(fd)?;
        let nonblock = nb || self.get(fd).is_some_and(|f| f.nonblock);
        loop {
            let Some(n) = net.as_mut() else { return Some(-ENETDOWN) };
            poll_stack(n);
            if let Some((ip, port, data)) = n.udp_recv(h, owner) {
                let k = data.len().min(len as usize);
                let part = data.get(..k).unwrap_or(&data);
                if !sys::write_user(crate::cur_pm(), buf, k as u64, part) || !put_sockaddr(addr, lenp, ip, port) {
                    return Some(-EFAULT);
                }
                let q = n.udp_queued(h, owner);
                if let Some(Fd { kind: Kind::Udp { seen, .. }, .. }) = self.get(fd) {
                    *seen = q;
                }
                return Some(k as i64);
            }
            if nonblock {
                return Some(-EAGAIN);
            }
            // Nothing yet: let another process run, then try this call again.
            return Some(crate::linux::YIELD);
        }
    }

    pub fn sendto(&mut self, net: &mut Option<NetStack>, fd: i64, buf: u64, len: u64, flags: u64, addr: u64, alen: u64) -> i64 {
        if self.udp_handle(fd).is_none() {
            return self.write(net, fd, buf, len, flags & 0x40 != 0);
        }
        let to = if addr != 0 {
            match parse_sockaddr(addr, alen) {
                Ok(t) => Some(t),
                Err(e) => return e,
            }
        } else {
            None
        };
        self.udp_send_from(net, fd, buf, len, to).unwrap_or(-EBADF)
    }

    pub fn recvfrom(&mut self, net: &mut Option<NetStack>, fd: i64, buf: u64, len: u64, flags: u64, addr: u64, lenp: u64) -> i64 {
        if self.udp_handle(fd).is_none() {
            return self.read(net, fd, buf, len, flags & 0x40 != 0);
        }
        if len > 0 && !crate::user_can(buf, len, true) {
            return -EFAULT;
        }
        self.udp_recv_into(net, fd, buf, len.min(IO_MAX), flags & 0x40 != 0, addr, lenp).unwrap_or(-EBADF)
    }

    pub fn connect(&mut self, net: &mut Option<NetStack>, fd: i64, addr: u64, alen: u64) -> i64 {
        let to = match parse_sockaddr(addr, alen) {
            Ok(t) => t,
            Err(e) => return e,
        };
        let owner = self.owner;
        let allowed = self.allowed_out.clone();
        let max_streams = self.max_streams;
        let streams = count(self.table.live().filter(|f| matches!(f.kind, Kind::Stream { .. })));
        let Some(f) = self.get(fd) else { return -EBADF };
        let nonblock = f.nonblock;
        match &mut f.kind {
            Kind::Udp { peer, .. } => {
                *peer = Some(to);
                0
            }
            // Outgoing TCP: only to a destination on the process's `out=` list
            // (verified `policy::dest_allowed`), from an ephemeral port
            // (verified `PortTable::claim_ephemeral`).
            Kind::Unbound { port: 0 } => {
                let Some(n) = net.as_mut() else { return -ENETDOWN };
                if !(Budget { cap: max_streams as u64, used: streams }).take(1) {
                    return -EMFILE; // this process's share of the sockets is used up
                }
                if !n.tenant_tcp_room(owner) {
                    return -EMFILE; // its tenant's TCP sockets are used up (tenant_tcp=)
                }
                match n.tcp_connect(owner, to, &allowed) {
                    Ok(h) => {
                        f.kind = Kind::Stream { h, seen_rq: 0, out_armed: true, hup_seen: false };
                        poll(net);
                        if nonblock { -EINPROGRESS } else { crate::linux::YIELD }
                    }
                    Err(e) => e,
                }
            }
            Kind::Unbound { .. } => -EOPNOTSUPP, // bind, then connect: not supported
            // A connect under way (a blocking one is retried here after YIELD).
            Kind::Stream { h, .. } => {
                let h = *h;
                let Some(n) = net.as_mut() else { return -ENETDOWN };
                let s = n.tcp_ref(h, owner);
                if s.refused() {
                    return -ECONNREFUSED;
                }
                match s.state() {
                    State::SynSent | State::SynReceived => if nonblock { -EALREADY } else { crate::linux::YIELD },
                    _ if s.was_connect() && !nonblock => 0,
                    _ => -EISCONN,
                }
            }
            _ => -EOPNOTSUPP,
        }
    }

    /// sendmsg/recvmsg on a UDP socket: a datagram per call, scattered or gathered over the iovecs.
    fn udp_msg(&mut self, net: &mut Option<NetStack>, fd: i64, msg: u64, h: &abi::MsgHdr, flags: u64, write: bool) -> i64 {
        let owner = self.owner;
        let (name, namelen) = (h.name, h.namelen as u64);
        let segs = match abi::read_iovecs(crate::cur_pm(), h.iov, h.iovlen, 64) {
            Ok(v) => v,
            Err(e) => return e.wrapping_neg(),
        };
        if write {
            let to = if name != 0 {
                match parse_sockaddr(name, namelen) {
                    Ok(t) => Some(t),
                    Err(e) => return e,
                }
            } else {
                None
            };
            let mut data = Vec::new();
            for (base, l) in segs {
                // `l` is the app's: compare without adding, so a huge `l` cannot wrap past the check.
                if l > (crate::udp::MAX_UDP_PAYLOAD as u64).saturating_sub(data.len() as u64) {
                    return -EMSGSIZE;
                }
                let Some(b) = sys::read_user(crate::cur_pm(), base, l) else { return -EFAULT };
                data.extend_from_slice(&b);
            }
            return self.udp_transmit(net, fd, to, &data).unwrap_or(-EBADF);
        }
        let Some(hd) = self.udp_handle(fd) else { return -EBADF };
        let nonblock = flags & 0x40 != 0 || self.get(fd).is_some_and(|f| f.nonblock);
        for &(base, l) in &segs {
            if l > 0 && !crate::user_can(base, l, true) {
                return -EFAULT;
            }
        }
        loop {
            let Some(n) = net.as_mut() else { return -ENETDOWN };
            poll_stack(n);
            if let Some((ip, port, data)) = n.udp_recv(hd, owner) {
                // Scatter: each iovec takes the next bytes, as many as fit.
                let mut rest: &[u8] = &data;
                for &(base, l) in &segs {
                    let (part, more) = rest.split_at(rest.len().min(l as usize));
                    if !part.is_empty() && !sys::write_user(crate::cur_pm(), base, part.len() as u64, part) {
                        return -EFAULT;
                    }
                    rest = more;
                }
                let off = data.len().saturating_sub(rest.len());
                let q = n.udp_queued(hd, owner);
                if let Some(Fd { kind: Kind::Udp { seen, .. }, .. }) = self.get(fd) {
                    *seen = q;
                }
                let named = name != 0 && namelen >= 16;
                let mut ok = !named || sys::write_user(crate::cur_pm(), name, 16, &abi::sockaddr(ip, port));
                let trunc: u32 = if off < data.len() { 0x20 } else { 0 };
                ok &= abi::write_msghdr_result(crate::cur_pm(), msg, if named { 16 } else { 0 }, trunc);
                return if ok { off as i64 } else { -EFAULT };
            }
            if nonblock {
                return -EAGAIN;
            }
            return crate::linux::YIELD;
        }
    }

    // --------------------------------------------------------- fcntl etc. --

    pub fn fcntl(&mut self, fd: i64, cmd: u64, arg: u64) -> i64 {
        if cmd == 0 || cmd == 1030 {
            return self.dup(fd); // F_DUPFD, F_DUPFD_CLOEXEC
        }
        let Some(f) = self.get(fd) else { return -EBADF };
        match cmd {
            // F_GETFL: the access mode a descriptor was opened with (a
            // directory's is read-only: runtimes that reopen a directory
            // with its own flags, as rustix's directory reader does, must
            // not ask for write access to it), and its status flags.
            3 => {
                let mode = match &f.kind {
                    Kind::Dir { .. } => vfs::O_DIRECTORY as i64,
                    Kind::File { read, write, append, .. } => {
                        let acc = match (*read, *write) {
                            (true, true) => 2,
                            (false, true) => 1,
                            _ => 0,
                        };
                        acc | if *append { vfs::O_APPEND as i64 } else { 0 }
                    }
                    _ => 2,
                };
                mode | if f.nonblock { O_NONBLOCK as i64 } else { 0 }
            }
            4 => {
                f.nonblock = arg & O_NONBLOCK != 0; // F_SETFL
                0
            }
            _ => 0, // F_GETFD/F_SETFD
        }
    }

    pub fn fionbio(&mut self, fd: i64, arg: u64) -> i64 {
        let Some(b) = sys::read_user(crate::cur_pm(), arg, 4) else { return -EFAULT };
        match self.get(fd) {
            Some(f) => {
                f.nonblock = b.iter().any(|&x| x != 0);
                0
            }
            None => -EBADF,
        }
    }

    pub fn close(&mut self, net: &mut Option<NetStack>, fd: i64) -> i64 {
        let owner = self.owner;
        if fd < 3 {
            return 0;
        }
        let Some(i) = self.slot_of(fd) else { return -EBADF };
        let Some(f) = self.table.remove(i) else { return -EBADF };
        if let Kind::Udp { h, .. } = f.kind {
            self.rings.retain(|r| r.h != h);
        }
        if let Kind::Pair { peer: Some(p), .. } = f.kind {
            if let Some(Fd { kind: Kind::Pair { peer, seen, .. }, .. }) = self.table.get_mut(p) {
                *peer = None; // its reads now end, its writes fail
                *seen = false;
            }
        }
        // A socket exists only on a machine with a network stack.
        let Some(n) = net.as_mut() else { return 0 };
        match f.kind {
            Kind::Stream { h, .. } => n.close_graceful(h, owner),
            Kind::Listener { backlog, port, .. } => {
                for h in backlog {
                    n.discard_for(h, owner);
                }
                n.release_port(port, self.owner);
            }
            Kind::Unbound { port } if port != 0 => n.release_port(port, self.owner),
            Kind::Udp { h, .. } => n.udp_close(h, self.owner),
            _ => {}
        }
        poll(net);
        0
    }

    // ----------------------------------------------- eventfd and epoll ------

    /// socketpair(AF_UNIX, SOCK_STREAM, 0, sv): two connected ends, both
    /// this process's (`Kind::Pair`). Other domains and types are refused.
    pub fn socketpair(&mut self, domain: u64, ty: u64, sv: u64) -> i64 {
        if domain != 1 {
            return -EAFNOSUPPORT;
        }
        if ty & 0xf != 1 {
            return -EPROTONOSUPPORT;
        }
        if !crate::user_can(sv, 8, true) {
            return -EFAULT;
        }
        let nb = ty & O_NONBLOCK != 0;
        let a = self.alloc(Kind::Pair { peer: None, buf: VecDeque::new(), seen: false }, nb);
        if a < 0 {
            return a;
        }
        let b = self.alloc(Kind::Pair { peer: None, buf: VecDeque::new(), seen: false }, nb);
        let (Some(ia), Some(ib)) = (self.slot_of(a), self.slot_of(b)) else {
            let _ = self.table.remove((a - 3) as usize);
            return if b < 0 { b } else { -EMFILE };
        };
        for (i, other) in [(ia, ib), (ib, ia)] {
            if let Some(Fd { kind: Kind::Pair { peer, .. }, .. }) = self.table.get_mut(i) {
                *peer = Some(other);
            }
        }
        let mut out = [0u8; 8];
        out[..4].copy_from_slice(&(a as i32).to_le_bytes());
        out[4..].copy_from_slice(&(b as i32).to_le_bytes());
        // Checked writable above.
        let _ = sys::write_user(crate::cur_pm(), sv, 8, &out);
        0
    }

    pub fn eventfd(&mut self, init: u64, flags: u64) -> i64 {
        self.alloc(Kind::EventFd { count: init & 0xffff_ffff, seen: false }, flags & O_NONBLOCK != 0)
    }

    /// The descriptor an app that runs its own TCP waits on (`Kind::Own`).
    pub fn own_fd(&mut self) -> i64 {
        self.alloc(Kind::Own, true)
    }

    pub fn epoll_create(&mut self) -> i64 {
        self.alloc(Kind::Epoll { interest: Vec::new() }, false)
    }

    pub fn epoll_ctl(&mut self, epfd: i64, op: u64, fd: i64, ev: u64) -> i64 {
        let target_ok = self.has(fd) && fd != epfd;
        let (events, data) = if op == 2 {
            (0, 0)
        } else {
            let Some(e) = abi::read_epoll_event(crate::cur_pm(), ev) else { return -EFAULT };
            e
        };
        if !target_ok {
            return -EBADF;
        }
        // A new or modified registration reports current readiness once.
        match self.get(fd).map(|f| &mut f.kind) {
            Some(Kind::Stream { seen_rq, out_armed, hup_seen, .. }) => {
                *seen_rq = 0;
                *out_armed = true;
                *hup_seen = false;
            }
            Some(Kind::Listener { seen, .. }) => *seen = 0,
            Some(Kind::EventFd { seen, .. }) => *seen = false,
            Some(Kind::Pair { seen, .. }) => *seen = false,
            _ => {}
        }
        let Some(Fd { kind: Kind::Epoll { interest }, .. }) = self.get(epfd) else { return -EINVAL };
        let pos = interest.iter().position(|i| i.fd == fd as i32);
        match (op, pos) {
            (1, Some(_)) => -EEXIST,
            (1, None) => {
                if interest.len() >= MAX_FDS {
                    return -ENOMEM;
                }
                interest.push(Interest { fd: fd as i32, events, data });
                0
            }
            (2, Some(i)) => {
                if i < interest.len() {
                    interest.swap_remove(i);
                }
                0
            }
            (3, Some(i)) => {
                if let Some(x) = interest.get_mut(i) {
                    *x = Interest { fd: fd as i32, events, data };
                }
                0
            }
            (2 | 3, None) => -ENOENT,
            _ => -EINVAL,
        }
    }

    /// Readiness bits to report for one registration.
    fn report(&mut self, net: &mut Option<NetStack>, it: Interest) -> u32 {
        let owner = self.owner;
        let et = it.events & EPOLLET != 0;
        let Some(f) = self.get(it.fd as i64) else { return 0 };
        let mut m = 0u32;
        // A socket exists only on a machine with a network stack.
        let n = net.as_mut();
        match (&mut f.kind, n) {
            (Kind::Stream { h, seen_rq, out_armed, hup_seen }, Some(n)) => {
                let s = n.tcp_ref(*h, owner);
                let rq = s.recv_queue();
                // An outgoing connection still being set up is not at its end of stream yet.
                let opening = matches!(s.state(), State::SynSent | State::SynReceived);
                let eof = !s.may_recv() && !opening;
                let dead = matches!(s.state(), State::Closed | State::TimeWait);
                let can_out = s.may_send() && s.can_send();
                if (rq > 0 || eof) && (!et || rq > *seen_rq || (eof && !*hup_seen)) {
                    m |= EPOLLIN;
                }
                if can_out && (!et || *out_armed) {
                    m |= EPOLLOUT;
                }
                if eof && (!et || !*hup_seen) {
                    m |= EPOLLRDHUP;
                }
                if dead && (!et || !*hup_seen) {
                    m |= EPOLLHUP;
                }
                if et {
                    *seen_rq = rq;
                    if m & EPOLLOUT != 0 {
                        *out_armed = false;
                    }
                    if eof {
                        *hup_seen = true;
                    }
                }
            }
            (Kind::Listener { backlog, seen, .. }, Some(n)) => {
                let ready = count(backlog.iter().filter(|&&b| matches!(n.tcp_ref(b, owner).state(), State::Established | State::CloseWait))) as usize;
                if ready > 0 && (!et || ready > *seen) {
                    m |= EPOLLIN;
                }
                *seen = ready;
            }
            (Kind::Udp { h, seen, out_armed, .. }, Some(n)) => {
                let q = n.udp_queued(*h, owner);
                if q > 0 && (!et || q > *seen) {
                    m |= EPOLLIN;
                }
                *seen = q;
                if !et || *out_armed {
                    m |= EPOLLOUT;
                    *out_armed = false;
                }
            }
            (Kind::Own, _) => {
                if crate::netstack::own_pending(owner) {
                    m |= EPOLLIN;
                }
            }
            (Kind::EventFd { count, seen }, _) => {
                if *count > 0 && (!et || !*seen) {
                    m |= EPOLLIN;
                    *seen = true;
                }
                m |= EPOLLOUT;
            }
            (Kind::Pair { peer, buf, seen }, _) => {
                let closed = peer.is_none();
                if (!buf.is_empty() || closed) && (!et || !*seen) {
                    m |= EPOLLIN;
                    if closed {
                        m |= EPOLLRDHUP | EPOLLHUP;
                    }
                    *seen = true;
                }
                if !closed {
                    m |= EPOLLOUT;
                }
            }
            _ => {}
        }
        m & (it.events | EPOLLHUP)
    }

    pub fn epoll_wait(&mut self, net: &mut Option<NetStack>, epfd: i64, evp: u64, max: u64, timeout_ms: i64) -> i64 {
        if max == 0 || max > i32::MAX as u64 {
            return -EINVAL;
        }
        let max = max.min(256); // fewer than asked for is always allowed
        if !crate::user_can(evp, max.saturating_mul(16), true) {
            return -EFAULT;
        }
        // Asleep already? Keep the deadline from the first call.
        let deadline = match self.waiting {
            Some(d) => d,
            None if timeout_ms >= 0 => abi::deadline(arch::now_us(), (timeout_ms as u64).saturating_mul(1000)),
            None => u64::MAX,
        };
        {
            poll(net);
            let ints = match self.get(epfd) {
                Some(Fd { kind: Kind::Epoll { interest }, .. }) => interest.clone(),
                Some(_) => return -EINVAL,
                None => return -EBADF,
            };
            let mut out: Vec<u8> = Vec::new();
            // Start where the last full call stopped (round robin).
            let start = if ints.is_empty() { 0 } else { self.epoll_next % ints.len() };
            let mut scanned = 0usize;
            for it in ints.iter().skip(start).chain(ints.iter().take(start)) {
                if out.len() as u64 >= max.saturating_mul(16) {
                    break;
                }
                scanned = scanned.saturating_add(1);
                let m = self.report(net, *it);
                if m != 0 {
                    abi::push_epoll_event(&mut out, m, it.data);
                }
            }
            self.epoll_next = start.saturating_add(scanned);
            if !out.is_empty() {
                self.waiting = None;
                return if sys::write_user(crate::cur_pm(), evp, out.len() as u64, &out) { (out.len() / 16) as i64 } else { -EFAULT };
            }
            if timeout_ms == 0 || (deadline != u64::MAX && arch::now_us() >= deadline) {
                self.waiting = None;
                return 0;
            }
            // Nothing yet: sleep. The core runs other processes and retries.
            self.waiting = Some(deadline);
            crate::linux::YIELD
        }
    }
}

// ------------------------------------------------------------------ files --

const AT_REMOVEDIR: u64 = 0x200;
const PATH_MAX: u64 = 255;

/// A NUL-terminated path from app memory, resolved against `/`. The whole
/// read goes through the verified `read_user`.
/// The path at `addr` as the app wrote it (not yet resolved).
fn user_path_raw(addr: u64) -> Result<String, i64> {
    use crate::mmu::{APP_END, APP_START};
    if addr < APP_START || addr >= APP_END {
        return Err(-EFAULT);
    }
    // A page at a time, up to the NUL: a path near the end of mapped
    // memory (an argument at the top of the stack) is not cut off by the
    // unmapped page after it.
    let mut b: Vec<u8> = Vec::new();
    let mut at = addr;
    while !b.contains(&0) {
        if b.len() as u64 >= PATH_MAX || at >= APP_END {
            return Err(-ENAMETOOLONG);
        }
        let n = (4096 - at % 4096).min(APP_END - at).min(PATH_MAX - b.len() as u64);
        b.extend(sys::read_user(crate::cur_pm(), at, n).ok_or(-EFAULT)?);
        at = at.saturating_add(n);
    }
    let name = b.split(|&c| c == 0).next().ok_or(-ENAMETOOLONG)?;
    let s = core::str::from_utf8(name).map_err(|_| -EINVAL)?;
    Ok(String::from(s))
}
const ENAMETOOLONG: i64 = 36;
const EISDIR_: i64 = vfs::EISDIR;

/// `bytes` into `b` from offset `at` (as much as fits).
fn put(b: &mut [u8], at: usize, bytes: &[u8]) {
    for (d, s) in b.iter_mut().skip(at).zip(bytes) {
        *d = *s;
    }
}

/// Count what an iterator yields (saturating, so no overflow check).
fn count<I: Iterator>(it: I) -> u64 {
    it.fold(0u64, |n, _| n.saturating_add(1))
}

fn stat_bytes(dir: bool, size: u64, ino: u64) -> [u8; 128] {
    stat_mode(if dir { 0o040755 } else { 0o100644 }, size, ino)
}

/// A `struct stat` (aarch64) of a file of type and permissions `mode`.
fn stat_mode(mode: u32, size: u64, ino: u64) -> [u8; 128] {
    let mut b = [0u8; 128];
    put(&mut b, 8, &ino.to_le_bytes());
    put(&mut b, 16, &mode.to_le_bytes());
    put(&mut b, 20, &1u32.to_le_bytes());
    put(&mut b, 48, &size.to_le_bytes());
    put(&mut b, 56, &4096u32.to_le_bytes());
    put(&mut b, 64, &size.div_ceil(512).to_le_bytes());
    b
}

fn ino(path: &str) -> u64 {
    path.bytes().fold(0xcbf2_9ce4_8422_2325u64, |h, c| (h ^ c as u64).wrapping_mul(0x100_0000_01b3)) | 1
}

impl Fds {
    /// read/write on a file or directory descriptor; None if `fd` is not one.
    /// `at` is the offset for pread/pwrite (the position is left alone).
    fn file_io(&mut self, fd: i64, buf: u64, len: u64, write: bool, at: Option<u64>) -> Option<i64> {
        let Fds { table, vfs, .. } = self;
        let idx = usize::try_from(fd.checked_sub(3)?).ok()?;
        let mut fd = fd;
        // follow a dup
        if let Some(Fd { kind: Kind::Alias { to }, .. }) = table.get(idx) {
            fd = *to;
        }
        let f = table.get_mut(usize::try_from(fd.checked_sub(3)?).ok()?)?;
        match &mut f.kind {
            Kind::Dir { .. } => Some(-EISDIR_),
            Kind::File { path, pos, read, write: w, append } => {
                if len == 0 {
                    return Some(0);
                }
                // At most IO_CHUNK bytes per call (a short count, which POSIX
                // allows): the copy lives on the core's heap, so its size must
                // not be the app's to choose.
                let len = len.min(IO_CHUNK);
                if write {
                    if !*w {
                        return Some(-EBADF);
                    }
                    let Some(data) = sys::read_user(crate::cur_pm(), buf, len) else { return Some(-EFAULT) };
                    let off = match at {
                        Some(o) => o,
                        None if *append => vfs.stat(path).map_or(0, |s| s.size),
                        None => *pos,
                    };
                    match vfs.write(path, off, &data) {
                        Ok(n) => {
                            if at.is_none() {
                                *pos = off.saturating_add(n as u64);
                            }
                            Some(n as i64)
                        }
                        Err(e) => Some(e.wrapping_neg()),
                    }
                } else {
                    if !*read {
                        return Some(-EBADF);
                    }
                    let off = at.unwrap_or(*pos);
                    let Some(data) = vfs.read(path, off, len as usize) else { return Some(-ENOENT) };
                    if !sys::write_user(crate::cur_pm(), buf, len, &data) {
                        return Some(-EFAULT);
                    }
                    if at.is_none() {
                        *pos = off.saturating_add(data.len() as u64);
                    }
                    Some(data.len() as i64)
                }
            }
            _ => None,
        }
    }

    pub fn pio(&mut self, fd: i64, buf: u64, len: u64, off: u64, write: bool) -> i64 {
        if !crate::user_can(buf, len, !write) {
            return -EFAULT;
        }
        match self.file_io(fd, buf, len.min(IO_MAX), write, Some(off)) {
            Some(r) => r,
            None => -29, // ESPIPE
        }
    }

    /// The path at `path` for an `*at` call: relative to directory
    /// descriptor `dirfd` unless it is absolute or `dirfd` is `AT_FDCWD`
    /// (the working directory is always `/`). Resolved lexically by the
    /// verified `policy::normalize`, so never above the container's root.
    /// (Runtimes that sandbox file access, such as WASI's cap-std, open
    /// every path one directory at a time this way.)
    fn at_path(&self, dirfd: i64, path: u64) -> Result<String, i64> {
        const AT_FDCWD: i64 = -100;
        let raw = user_path_raw(path)?;
        if raw.starts_with('/') || dirfd == AT_FDCWD {
            return Ok(vfs::normalize(&raw));
        }
        let mut fd = dirfd;
        if let Some(Fd { kind: Kind::Alias { to }, .. }) = self.slot_of(fd).and_then(|i| self.table.get(i)) {
            fd = *to;
        }
        match self.slot_of(fd).and_then(|i| self.table.get(i)).map(|f| &f.kind) {
            Some(Kind::Dir { path: d, .. }) if raw.is_empty() => Ok(d.clone()),
            Some(Kind::Dir { path: d, .. }) => Ok(vfs::normalize(&alloc::format!("{d}/{raw}"))),
            Some(_) => Err(-ENOTDIR_),
            None => Err(-EBADF),
        }
    }

    pub fn openat(&mut self, dirfd: i64, path: u64, flags: u64) -> i64 {
        let p = match self.at_path(dirfd, path) {
            Ok(p) => p,
            Err(e) => return e,
        };
        let dir = match self.vfs.open(&p, flags) {
            Ok(d) => d,
            Err(e) => return e.wrapping_neg(),
        };
        let acc = flags & 3;
        let kind = if dir {
            Kind::Dir { path: p, pos: 0 }
        } else {
            Kind::File { path: p, pos: 0, read: acc != O_WRONLY_ONLY, write: acc != 0, append: flags & vfs::O_APPEND != 0 }
        };
        self.alloc(kind, false)
    }

    pub fn lseek(&mut self, fd: i64, off: i64, whence: u64) -> i64 {
        let slot = self.slot_of(fd);
        let Fds { vfs, table, .. } = self;
        let Some(Fd { kind: Kind::File { path, pos, .. }, .. }) = slot.and_then(|i| table.get_mut(i)) else {
            return if self.has(fd) { -29 } else { -EBADF };
        };
        let base = match whence {
            0 => 0,
            1 => *pos as i64,
            2 => vfs.stat(path).map_or(0, |s| s.size) as i64,
            _ => return -EINVAL,
        };
        match base.checked_add(off) {
            Some(n) if n >= 0 => {
                *pos = n as u64;
                n
            }
            _ => -EINVAL,
        }
    }

    pub fn fstat(&mut self, fd: i64, out: u64) -> i64 {
        if (0..=2).contains(&fd) {
            // stdin, stdout, stderr: a character device (the console), as
            // on Linux; not a file, so C libraries and interpreters do not
            // try to seek or size it.
            let st = stat_mode(0o020620, 0, 1 + fd as u64);
            return if sys::write_user(crate::cur_pm(), out, 128, &st) { 0 } else { -EFAULT };
        }
        let (dir, size, p) = match self.slot_of(fd).and_then(|i| self.table.get(i)).map(|f| &f.kind) {
            Some(Kind::File { path, .. }) => (false, self.vfs.stat(path).map_or(0, |s| s.size), path.clone()),
            Some(Kind::Dir { path, .. }) => (true, 0, path.clone()),
            Some(_) => (false, 0, String::from("/dev/socket")),
            None => return -EBADF,
        };
        if sys::write_user(crate::cur_pm(), out, 128, &stat_bytes(dir, size, ino(&p))) { 0 } else { -EFAULT }
    }

    /// newfstatat. `AT_EMPTY_PATH` with an empty path is `fstat(dirfd)`
    /// (musl's `fstat` is that call); any other path is resolved from `/`.
    pub fn statat(&mut self, dirfd: i64, path: u64, out: u64, flags: u64) -> i64 {
        const AT_EMPTY_PATH: u64 = 0x1000;
        if flags & AT_EMPTY_PATH != 0 && sys::read_user(crate::cur_pm(), path, 1).is_some_and(|b| b[0] == 0) {
            return self.fstat(dirfd, out);
        }
        let p = match self.at_path(dirfd, path) {
            Ok(p) => p,
            Err(e) => return e,
        };
        match self.vfs.stat(&p) {
            Some(s) => {
                if sys::write_user(crate::cur_pm(), out, 128, &stat_bytes(s.dir, s.size, ino(&p))) { 0 } else { -EFAULT }
            }
            None => -ENOENT,
        }
    }

    pub fn getdents(&mut self, fd: i64, buf: u64, len: u64) -> i64 {
        if !crate::user_can(buf, len, true) {
            return -EFAULT;
        }
        let Fds { table, vfs, .. } = self;
        let Some(Fd { kind: Kind::Dir { path, pos }, .. }) = fd.checked_sub(3).and_then(|i| usize::try_from(i).ok()).and_then(|i| table.get_mut(i)) else {
            return -ENOTDIR_;
        };
        let mut names: Vec<(String, bool)> = alloc::vec![(String::from("."), true), (String::from(".."), true)];
        names.extend(vfs.list(path));
        let mut out: Vec<u8> = Vec::new();
        while let Some((n, d)) = names.get(*pos) {
            // Names are paths of at most PATH_MAX bytes: no overflow.
            let reclen = (n.len().saturating_add(19 + 1 + 7)) & !7;
            if out.len().saturating_add(reclen) > len as usize {
                break;
            }
            let next = pos.saturating_add(1);
            let mut e = alloc::vec![0u8; reclen];
            put(&mut e, 0, &ino(&alloc::format!("{path}/{n}")).to_le_bytes());
            put(&mut e, 8, &(next as u64).to_le_bytes());
            put(&mut e, 16, &(reclen as u16).to_le_bytes());
            put(&mut e, 18, &[if *d { 4 } else { 8 }]);
            put(&mut e, 19, n.as_bytes());
            out.extend_from_slice(&e);
            *pos = next;
        }
        if out.is_empty() && *pos < names.len() {
            return -EINVAL; // buffer too small for one entry
        }
        if sys::write_user(crate::cur_pm(), buf, out.len() as u64, &out) { out.len() as i64 } else { -EFAULT }
    }

    pub fn unlinkat(&mut self, dirfd: i64, path: u64, flags: u64) -> i64 {
        match self.at_path(dirfd, path) {
            Ok(p) => match self.vfs.remove(&p, flags & AT_REMOVEDIR != 0) {
                Ok(()) => 0,
                Err(e) => e.wrapping_neg(),
            },
            Err(e) => e,
        }
    }

    /// renameat / renameat2 (no flags): rename a file within the filesystem.
    pub fn renameat(&mut self, fromfd: i64, from: u64, tofd: i64, to: u64, flags: u64) -> i64 {
        if flags != 0 {
            return -EINVAL;
        }
        let (f, t) = match (self.at_path(fromfd, from), self.at_path(tofd, to)) {
            (Ok(f), Ok(t)) => (f, t),
            (Err(e), _) | (_, Err(e)) => return e,
        };
        match self.vfs.rename(&f, &t) {
            Ok(()) => 0,
            Err(e) => e.wrapping_neg(),
        }
    }

    /// fsync, fdatasync, sync, syncfs: save `/data` to the process's volume
    /// if it has one (`guest/vol.rs`), and return once the device has it.
    /// Everything else lives in memory and has nothing to sync.
    pub fn sync(&mut self, _: crate::Held) -> i64 {
        let k = self.owner as usize;
        if crate::vol::down(k) {
            // Its volume could not be read, or used whole, at this start,
            // so nothing is saved over it: say so, rather than report a
            // sync that did not happen.
            return -5; // EIO
        }
        if !crate::vol::has(k) {
            return 0;
        }
        // More than the volume holds: refused before anything is built.
        if self.vfs.data_snapshot_len() as u64 > crate::vol::room(k) {
            return -crate::files::ENOSPC;
        }
        // One buffer the size of `/data`, from this process's share of the
        // core's heap; ENOMEM, with nothing written, if the share cannot
        // hold it.
        let Some(snap) = self.vfs.data_snapshot() else { return -crate::linux::ENOMEM };
        match crate::vol::save(k, &snap) {
            Ok(()) => 0,
            Err(e) => e,
        }
    }

    pub fn mkdirat(&mut self, dirfd: i64, path: u64) -> i64 {
        match self.at_path(dirfd, path) {
            Ok(p) => match self.vfs.mkdir(&p) {
                Ok(()) => 0,
                Err(e) => e.wrapping_neg(),
            },
            Err(e) => e,
        }
    }

    pub fn ftruncate(&mut self, fd: i64, len: u64) -> i64 {
        let Some(Fd { kind: Kind::File { path, write: true, .. }, .. }) = self.slot_of(fd).and_then(|i| self.table.get(i)) else {
            return -EINVAL;
        };
        let p = path.clone();
        match self.vfs.truncate(&p, len) {
            Ok(()) => 0,
            Err(e) => e.wrapping_neg(),
        }
    }

    /// readlinkat: the container's files hold no symbolic links, so a path
    /// that exists is not one (`EINVAL`) and any other is not there.
    pub fn readlinkat(&mut self, dirfd: i64, path: u64) -> i64 {
        match self.at_path(dirfd, path) {
            Ok(p) if self.vfs.stat(&p).is_some() => -EINVAL,
            Ok(_) => -ENOENT,
            Err(e) => e,
        }
    }

    pub fn getcwd(&mut self, buf: u64, size: u64) -> i64 {
        if size < 2 {
            return -34; // ERANGE
        }
        if sys::write_user(crate::cur_pm(), buf, 2, b"/\0") { 2 } else { -EFAULT }
    }
}

const ENOTDIR_: i64 = vfs::ENOTDIR;
const O_WRONLY_ONLY: u64 = 1;
