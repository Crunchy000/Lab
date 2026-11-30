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

use alloc::vec;
use alloc::vec::Vec;
use smoltcp::iface::SocketHandle;
use smoltcp::socket::tcp::State;
use smoltcp::wire::IpAddress;

use crate::linux::{EAGAIN, EBADF, EFAULT, EINVAL};
use crate::netstack::{NetStack, OUR_IP};
use crate::{arch, sys};

const EEXIST: i64 = 17;
const EMFILE: i64 = 24;
const EPIPE: i64 = 32;
const EPROTONOSUPPORT: i64 = 93;
const EAFNOSUPPORT: i64 = 97;
const EADDRINUSE: i64 = 98;
const EADDRNOTAVAIL: i64 = 99;
const ENETDOWN: i64 = 100;
const ECONNRESET: i64 = 104;
const ENOTCONN: i64 = 107;
const ENOENT: i64 = 2;
const ENOMEM: i64 = 12;

const EPOLLIN: u32 = 0x1;
const EPOLLOUT: u32 = 0x4;
const EPOLLHUP: u32 = 0x10;
const EPOLLRDHUP: u32 = 0x2000;
const EPOLLET: u32 = 1 << 31;

const O_NONBLOCK: u64 = 0x800;
const MAX_FDS: usize = 64;
const BACKLOG: usize = 4;
const IO_MAX: u64 = 1 << 20;

#[derive(Clone, Copy)]
struct Interest {
    fd: i32,
    events: u32,
    data: u64,
}

enum Kind {
    Unbound { port: u16 },
    Listener { port: u16, backlog: Vec<SocketHandle>, seen: usize },
    Stream { h: SocketHandle, seen_rq: usize, out_armed: bool, hup_seen: bool },
    Epoll { interest: Vec<Interest> },
    EventFd { count: u64, seen: bool },
    /// dup/F_DUPFD of another descriptor (mio clones its epoll fd).
    Alias { to: i64 },
}

struct Fd {
    kind: Kind,
    nonblock: bool,
}

pub struct Fds {
    /// Descriptor `n` (n >= 3) is `table[n - 3]`.
    table: Vec<Option<Fd>>,
    next_port: u16,
}

fn sockaddr(ip: [u8; 4], port: u16) -> [u8; 16] {
    let mut b = [0u8; 16];
    b[..2].copy_from_slice(&2u16.to_le_bytes()); // AF_INET
    b[2..4].copy_from_slice(&port.to_be_bytes());
    b[4..8].copy_from_slice(&ip);
    b
}

fn octets(a: IpAddress) -> [u8; 4] {
    #[allow(irrefutable_let_patterns)]
    if let IpAddress::Ipv4(v) = a {
        v.octets()
    } else {
        [0; 4]
    }
}

/// Write a `sockaddr_in` and its length at the app's `addr`/`lenp`, as
/// accept(2) and getsockname(2) do. Null `addr` means "not wanted".
fn put_sockaddr(addr: u64, lenp: u64, ip: [u8; 4], port: u16) -> bool {
    if addr == 0 {
        return true;
    }
    let Some(l) = sys::read_user(lenp, 4) else { return false };
    let cap = u32::from_le_bytes(l[..4].try_into().unwrap()) as u64;
    let sa = sockaddr(ip, port);
    let n = cap.min(16);
    sys::write_user(addr, n, &sa[..n as usize]) && sys::write_user(lenp, 4, &16u32.to_le_bytes())
}

fn poll(net: &mut Option<NetStack>) {
    if let Some(n) = net {
        n.poll();
    }
}

impl Fds {
    pub fn new() -> Fds {
        Fds { table: Vec::new(), next_port: 49152 }
    }

    fn alloc(&mut self, kind: Kind, nonblock: bool) -> i64 {
        let fd = Some(Fd { kind, nonblock });
        if let Some(i) = self.table.iter().position(|e| e.is_none()) {
            self.table[i] = fd;
            return i as i64 + 3;
        }
        if self.table.len() >= MAX_FDS {
            return -EMFILE;
        }
        self.table.push(fd);
        self.table.len() as i64 + 2
    }

    fn get(&mut self, fd: i64) -> Option<&mut Fd> {
        let mut fd = fd;
        for _ in 0..2 {
            if let Some(Some(Fd { kind: Kind::Alias { to }, .. })) = self.table.get((fd.max(3) - 3) as usize).filter(|_| fd >= 3) {
                fd = *to;
            }
        }
        if fd < 3 {
            return None;
        }
        self.table.get_mut((fd - 3) as usize).and_then(|e| e.as_mut()).filter(|f| !matches!(f.kind, Kind::Alias { .. }))
    }

    /// dup(2), F_DUPFD: a second descriptor for the same object.
    pub fn dup(&mut self, fd: i64) -> i64 {
        if !self.has(fd) {
            return -EBADF;
        }
        self.alloc(Kind::Alias { to: fd }, false)
    }

    pub fn has(&self, fd: i64) -> bool {
        fd >= 3 && self.table.get((fd - 3) as usize).map_or(false, |e| e.is_some())
    }

    /// The app is gone: give every socket back.
    pub fn close_all(&mut self, net: &mut Option<NetStack>) {
        for fd in 0..self.table.len() {
            self.close(net, fd as i64 + 3);
        }
        self.table.clear();
    }

    // ------------------------------------------------------------ sockets --

    pub fn socket(&mut self, net: &mut Option<NetStack>, domain: u64, ty: u64) -> i64 {
        if domain != 2 {
            return -EAFNOSUPPORT;
        }
        if net.is_none() {
            return -ENETDOWN;
        }
        if ty & 0xf != 1 {
            return -EPROTONOSUPPORT; // TCP only for now
        }
        self.alloc(Kind::Unbound { port: 0 }, ty & O_NONBLOCK != 0)
    }

    pub fn bind(&mut self, fd: i64, addr: u64, len: u64) -> i64 {
        if len < 16 {
            return -EINVAL;
        }
        let Some(b) = sys::read_user(addr, 16) else { return -EFAULT };
        if u16::from_le_bytes([b[0], b[1]]) != 2 {
            return -EAFNOSUPPORT;
        }
        let port = u16::from_be_bytes([b[2], b[3]]);
        let ip = [b[4], b[5], b[6], b[7]];
        if ip != [0; 4] && ip != OUR_IP {
            return -EADDRNOTAVAIL;
        }
        if port != 0
            && self.table.iter().flatten().any(|f| matches!(&f.kind, Kind::Listener { port: p, .. } | Kind::Unbound { port: p } if *p == port))
        {
            return -EADDRINUSE;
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
        let Some(n) = net.as_mut() else { return -ENETDOWN };
        let mut port = match self.get(fd) {
            None => return -EBADF,
            Some(Fd { kind: Kind::Unbound { port }, .. }) => *port,
            Some(Fd { kind: Kind::Listener { .. }, .. }) => return 0,
            Some(_) => return -EINVAL,
        };
        if port == 0 {
            port = self.next_port;
            self.next_port = self.next_port.wrapping_add(1).max(49152);
        }
        let mut backlog = Vec::new();
        for _ in 0..BACKLOG {
            let Some(h) = n.tcp_new() else {
                for h in backlog {
                    n.discard(h);
                }
                return -ENOMEM;
            };
            if n.tcp(h).listen(port).is_err() {
                n.discard(h);
                for h in backlog {
                    n.discard(h);
                }
                return -EADDRINUSE;
            }
            backlog.push(h);
        }
        self.get(fd).unwrap().kind = Kind::Listener { port, backlog, seen: 0 };
        0
    }

    pub fn accept(&mut self, net: &mut Option<NetStack>, fd: i64, addr: u64, lenp: u64, flags: u64) -> i64 {
        let Some(n) = net.as_mut() else { return -ENETDOWN };
        loop {
            n.poll();
            let nonblock = match self.get(fd) {
                None => return -EBADF,
                Some(f) => f.nonblock,
            };
            let ready = match self.get(fd) {
                Some(Fd { kind: Kind::Listener { backlog, .. }, .. }) => {
                    backlog.iter().position(|&h| matches!(n.tcp(h).state(), State::Established | State::CloseWait))
                }
                _ => return -EINVAL,
            };
            if let Some(i) = ready {
                // Make sure there is room for the reply before taking the connection.
                if addr != 0 && !sys::user_range(addr, 16) {
                    return -EFAULT;
                }
                if addr != 0 && !sys::user_range(lenp, 4) {
                    return -EFAULT;
                }
                let Some(spare) = n.tcp_new() else { return -ENOMEM };
                let (port, h) = match self.get(fd).map(|f| &mut f.kind) {
                    Some(Kind::Listener { port, backlog, seen }) => {
                        let h = backlog[i];
                        if n.tcp(spare).listen(*port).is_err() {
                            n.discard(spare);
                            return -ENOMEM;
                        }
                        backlog[i] = spare;
                        *seen = backlog.iter().filter(|&&b| matches!(n.tcp(b).state(), State::Established | State::CloseWait)).count();
                        (*port, h)
                    }
                    _ => unreachable!(),
                };
                let _ = port;
                let (rip, rport) = n.tcp(h).remote_endpoint().map_or(([0; 4], 0), |e| (octets(e.addr), e.port));
                put_sockaddr(addr, lenp, rip, rport);
                return self.alloc(Kind::Stream { h, seen_rq: 0, out_armed: true, hup_seen: false }, flags & O_NONBLOCK != 0);
            }
            if nonblock {
                return -EAGAIN;
            }
            core::hint::spin_loop();
        }
    }

    pub fn getsockname(&mut self, net: &mut Option<NetStack>, fd: i64, addr: u64, lenp: u64, peer: bool) -> i64 {
        let (ip, port) = match self.get(fd).map(|f| &f.kind) {
            None => return -EBADF,
            Some(Kind::Unbound { port }) | Some(Kind::Listener { port, .. }) if !peer => (OUR_IP, *port),
            Some(Kind::Stream { h, .. }) => {
                let s = net.as_mut().unwrap().tcp(*h);
                let ep = if peer { s.remote_endpoint() } else { s.local_endpoint() };
                match ep {
                    Some(e) => (octets(e.addr), e.port),
                    None => return -ENOTCONN,
                }
            }
            Some(_) => return -ENOTCONN,
        };
        if put_sockaddr(addr, lenp, ip, port) { 0 } else { -EFAULT }
    }

    pub fn shutdown(&mut self, net: &mut Option<NetStack>, fd: i64, how: u64) -> i64 {
        match self.get(fd).map(|f| &f.kind) {
            None => -EBADF,
            Some(Kind::Stream { h, .. }) => {
                if how != 0 {
                    net.as_mut().unwrap().tcp(*h).close();
                }
                poll(net);
                0
            }
            Some(_) => -ENOTCONN,
        }
    }

    /// getsockopt(SO_ERROR) is always "no error"; the rest is accepted and ignored.
    pub fn getsockopt(&mut self, fd: i64, level: u64, opt: u64, val: u64, lenp: u64) -> i64 {
        if !self.has(fd) {
            return -EBADF;
        }
        if level == 1 && opt == 4 && val != 0 {
            if !(sys::write_user(val, 4, &0u32.to_le_bytes()) && sys::write_user(lenp, 4, &4u32.to_le_bytes())) {
                return -EFAULT;
            }
        }
        0
    }

    // -------------------------------------------------------------- I/O ----

    /// read/recv on one buffer. `nb` forces non-blocking (MSG_DONTWAIT, or a
    /// later vector element).
    pub fn read(&mut self, net: &mut Option<NetStack>, fd: i64, buf: u64, len: u64, nb: bool) -> i64 {
        if !self.has(fd) {
            return -EBADF;
        }
        if len == 0 {
            return 0;
        }
        // The whole range must be app memory before any byte is consumed.
        if !sys::user_range(buf, len) {
            return -EFAULT;
        }
        let len = len.min(IO_MAX);
        loop {
            poll(net);
            let f = self.get(fd).unwrap();
            let nonblock = nb || f.nonblock;
            match &mut f.kind {
                Kind::Stream { h, seen_rq, .. } => {
                    let s = net.as_mut().unwrap().tcp(*h);
                    let rq = s.recv_queue();
                    if rq > 0 {
                        let mut v = vec![0u8; rq.min(len as usize)];
                        let Ok(k) = s.recv_slice(&mut v) else { return -ECONNRESET };
                        *seen_rq = s.recv_queue();
                        let ok = sys::write_user(buf, k as u64, &v[..k]);
                        debug_assert!(ok);
                        poll(net); // window update
                        return k as i64;
                    }
                    if !s.may_recv() {
                        return 0; // end of stream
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
                        return if sys::write_user(buf, 8, &c.to_le_bytes()) { 8 } else { -EFAULT };
                    }
                    return -EAGAIN; // one thread: nothing could ever fill it
                }
                Kind::Unbound { .. } | Kind::Listener { .. } => return -ENOTCONN,
                Kind::Epoll { .. } | Kind::Alias { .. } => return -EINVAL,
            }
            if nonblock {
                return -EAGAIN;
            }
            core::hint::spin_loop();
        }
    }

    pub fn write(&mut self, net: &mut Option<NetStack>, fd: i64, buf: u64, len: u64, nb: bool) -> i64 {
        if !self.has(fd) {
            return -EBADF;
        }
        if len == 0 {
            return 0;
        }
        if !sys::user_range(buf, len) {
            return -EFAULT;
        }
        let len = len.min(IO_MAX);
        loop {
            poll(net);
            let f = self.get(fd).unwrap();
            let nonblock = nb || f.nonblock;
            match &mut f.kind {
                Kind::Stream { h, out_armed, .. } => {
                    let s = net.as_mut().unwrap().tcp(*h);
                    if !s.may_send() {
                        return -EPIPE;
                    }
                    let room = s.send_capacity() - s.send_queue();
                    if room > 0 {
                        let n = (len as usize).min(room);
                        let Some(v) = sys::read_user(buf, n as u64) else { return -EFAULT };
                        let Ok(k) = s.send_slice(&v) else { return -EPIPE };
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
                    let Some(b) = sys::read_user(buf, 8) else { return -EFAULT };
                    let v = u64::from_le_bytes(b[..8].try_into().unwrap());
                    if v == u64::MAX {
                        return -EINVAL;
                    }
                    *count = count.saturating_add(v);
                    *seen = false;
                    return 8;
                }
                Kind::Unbound { .. } | Kind::Listener { .. } => return -EPIPE,
                Kind::Epoll { .. } | Kind::Alias { .. } => return -EINVAL,
            }
            if nonblock {
                return -EAGAIN;
            }
            core::hint::spin_loop();
        }
    }

    /// readv/writev/recvmsg/sendmsg: a list of `iovec`s at `iov`.
    pub fn vectored(&mut self, net: &mut Option<NetStack>, fd: i64, iov: u64, cnt: u64, nb: bool, write: bool) -> i64 {
        if cnt > 64 {
            return -EINVAL;
        }
        let Some(v) = sys::read_user(iov, cnt * 16) else { return -EFAULT };
        let mut total = 0i64;
        for e in v.chunks(16) {
            let base = u64::from_le_bytes(e[..8].try_into().unwrap());
            let len = u64::from_le_bytes(e[8..].try_into().unwrap());
            let nb = nb || total > 0;
            let r = if write { self.write(net, fd, base, len, nb) } else { self.read(net, fd, base, len, nb) };
            if r < 0 {
                return if total > 0 { total } else { r };
            }
            total += r;
            if (r as u64) < len {
                break;
            }
        }
        total
    }

    /// sendmsg/recvmsg: only the iovec part of `msghdr` is used.
    pub fn msg(&mut self, net: &mut Option<NetStack>, fd: i64, msg: u64, flags: u64, write: bool) -> i64 {
        let Some(h) = sys::read_user(msg, 56) else { return -EFAULT };
        let iov = u64::from_le_bytes(h[16..24].try_into().unwrap());
        let cnt = u64::from_le_bytes(h[24..32].try_into().unwrap());
        self.vectored(net, fd, iov, cnt, flags & 0x40 != 0, write)
    }

    // --------------------------------------------------------- fcntl etc. --

    pub fn fcntl(&mut self, fd: i64, cmd: u64, arg: u64) -> i64 {
        if cmd == 0 || cmd == 1030 {
            return self.dup(fd); // F_DUPFD, F_DUPFD_CLOEXEC
        }
        let Some(f) = self.get(fd) else { return -EBADF };
        match cmd {
            3 => 2 | if f.nonblock { O_NONBLOCK as i64 } else { 0 }, // F_GETFL
            4 => {
                f.nonblock = arg & O_NONBLOCK != 0; // F_SETFL
                0
            }
            _ => 0, // F_GETFD/F_SETFD
        }
    }

    pub fn fionbio(&mut self, fd: i64, arg: u64) -> i64 {
        let Some(b) = sys::read_user(arg, 4) else { return -EFAULT };
        match self.get(fd) {
            Some(f) => {
                f.nonblock = b[..4] != [0; 4];
                0
            }
            None => -EBADF,
        }
    }

    pub fn close(&mut self, net: &mut Option<NetStack>, fd: i64) -> i64 {
        if fd < 3 {
            return 0;
        }
        let Some(slot) = self.table.get_mut((fd - 3) as usize) else { return -EBADF };
        let Some(f) = slot.take() else { return -EBADF };
        match f.kind {
            Kind::Stream { h, .. } => net.as_mut().unwrap().close_graceful(h),
            Kind::Listener { backlog, .. } => {
                let n = net.as_mut().unwrap();
                for h in backlog {
                    n.discard(h);
                }
            }
            _ => {}
        }
        poll(net);
        0
    }

    // ----------------------------------------------- eventfd and epoll ------

    pub fn eventfd(&mut self, init: u64, flags: u64) -> i64 {
        self.alloc(Kind::EventFd { count: init & 0xffff_ffff, seen: false }, flags & O_NONBLOCK != 0)
    }

    pub fn epoll_create(&mut self) -> i64 {
        self.alloc(Kind::Epoll { interest: Vec::new() }, false)
    }

    pub fn epoll_ctl(&mut self, epfd: i64, op: u64, fd: i64, ev: u64) -> i64 {
        let target_ok = self.has(fd) && fd != epfd;
        let (events, data) = if op == 2 {
            (0, 0)
        } else {
            let Some(b) = sys::read_user(ev, 16) else { return -EFAULT };
            (u32::from_le_bytes(b[..4].try_into().unwrap()), u64::from_le_bytes(b[8..16].try_into().unwrap()))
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
                interest.swap_remove(i);
                0
            }
            (3, Some(i)) => {
                interest[i] = Interest { fd: fd as i32, events, data };
                0
            }
            (2 | 3, None) => -ENOENT,
            _ => -EINVAL,
        }
    }

    /// Readiness bits to report for one registration.
    fn report(&mut self, net: &mut Option<NetStack>, it: Interest) -> u32 {
        let et = it.events & EPOLLET != 0;
        let Some(f) = self.get(it.fd as i64) else { return 0 };
        let mut m = 0u32;
        match &mut f.kind {
            Kind::Stream { h, seen_rq, out_armed, hup_seen } => {
                let s = net.as_mut().unwrap().tcp(*h);
                let rq = s.recv_queue();
                let eof = !s.may_recv();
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
            Kind::Listener { backlog, seen, .. } => {
                let n = net.as_mut().unwrap();
                let ready = backlog.iter().filter(|&&b| matches!(n.tcp(b).state(), State::Established | State::CloseWait)).count();
                if ready > 0 && (!et || ready > *seen) {
                    m |= EPOLLIN;
                }
                *seen = ready;
            }
            Kind::EventFd { count, seen } => {
                if *count > 0 && (!et || !*seen) {
                    m |= EPOLLIN;
                    *seen = true;
                }
                m |= EPOLLOUT;
            }
            _ => {}
        }
        m & (it.events | EPOLLHUP)
    }

    pub fn epoll_wait(&mut self, net: &mut Option<NetStack>, epfd: i64, evp: u64, max: u64, timeout_ms: i64) -> i64 {
        if max == 0 || max > i32::MAX as u64 {
            return -EINVAL;
        }
        let max = max.min(64); // fewer than asked for is always allowed
        if !sys::user_range(evp, max * 16) {
            return -EFAULT;
        }
        let deadline = (timeout_ms >= 0).then(|| arch::now_us() + timeout_ms as u64 * 1000);
        loop {
            poll(net);
            let ints = match self.get(epfd) {
                Some(Fd { kind: Kind::Epoll { interest }, .. }) => interest.clone(),
                Some(_) => return -EINVAL,
                None => return -EBADF,
            };
            let mut out: Vec<u8> = Vec::new();
            for it in ints {
                if out.len() as u64 >= max * 16 {
                    break;
                }
                let m = self.report(net, it);
                if m != 0 {
                    let mut e = [0u8; 16];
                    e[..4].copy_from_slice(&m.to_le_bytes());
                    e[8..].copy_from_slice(&it.data.to_le_bytes());
                    out.extend_from_slice(&e);
                }
            }
            if !out.is_empty() {
                return if sys::write_user(evp, out.len() as u64, &out) { (out.len() / 16) as i64 } else { -EFAULT };
            }
            if deadline.map_or(false, |d| arch::now_us() >= d) || timeout_ms == 0 {
                return 0;
            }
            core::hint::spin_loop();
        }
    }
}
