//! The picoserve web app, shared by both ways of running it:
//!
//! * `httpd.rs`: one bare-metal program; the app drives the verified
//!   virtio-net driver directly, with full access to the machine.
//! * `app.rs` under `core.rs`: the app runs unprivileged at EL0 and reaches
//!   the network only through the verified core's syscalls.
//!
//! Static IPv4 10.0.2.15/24 (QEMU user networking), port 80. The executor is
//! a busy-polling loop: one interface poll, then one poll of every
//! connection task. Wakers are not needed because everything is re-polled.
//! `GET /big` sends 256 KiB of a fixed pattern. `GET /quit` ends the guest
//! with a success exit status. `/panic`, `/attack`, `/attack-device`,
//! `/attack-syscalls` and `/hang` misbehave on purpose.

use crate::{arch, phy};
use alloc::boxed::Box;
use alloc::format;
use alloc::vec::Vec;
use alloc::string::String;
use alloc::vec;
use core::cell::{Cell, RefCell};
use core::future::{poll_fn, Future};
use core::pin::{pin, Pin};
use core::task::{Context, Poll, Waker};

use picoserve::io::{ErrorKind, ErrorType};
use picoserve::mem::BorrowedBuffer;
use picoserve::routing::get;
use picoserve::time::Duration;
use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::socket::tcp;
use smoltcp::time::Instant;
use smoltcp::wire::{EthernetAddress, IpAddress, IpCidr, Ipv4Address};

const PORT: u16 = 80;
const CONNS: usize = 8;
const BIG: usize = 256 * 1024;
/// The network card's PCI command register on `-M virt,highmem-ecam=off`
/// (ECAM at 0x3f00_0000; the guest tests put it at device 2 of bus 0,
/// after the entropy device): writing 0 cuts it off the bus.
const NET_CMD_REG: usize = 0x3f01_0004;

// ----------------------------------------------------------- network ------

struct Net {
    iface: Interface,
    sockets: SocketSet<'static>,
    dev: phy::Phy,
}

fn now() -> Instant {
    Instant::from_micros(arch::now_us() as i64)
}

impl Net {
    fn poll(&mut self) {
        self.iface.poll(now(), &mut self.dev, &mut self.sockets);
    }

    fn tcp(&mut self, h: SocketHandle) -> &mut tcp::Socket<'static> {
        self.sockets.get_mut::<tcp::Socket>(h)
    }
}

/// State shared by the tasks. Single CPU and no interrupts: `RefCell`
/// borrows never overlap because no borrow is held across an `.await`.
struct Shared {
    net: RefCell<Net>,
    requests: Cell<u64>,
    quit_at: Cell<Option<u64>>,
}

// ------------------------------------------------------- picoserve glue ---

/// The runtime marker for picoserve's `Timer` and `Socket` traits.
struct Rt;

#[derive(Clone, Copy)]
struct Timer;

impl picoserve::Timer<Rt> for Timer {
    async fn delay(&self, d: Duration) {
        let until = arch::now_us() + d.as_millis() * 1000;
        poll_fn(|_| if arch::now_us() >= until { Poll::Ready(()) } else { Poll::Pending }).await
    }
}

#[derive(Debug)]
struct Reset;

impl core::fmt::Display for Reset {
    fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
        f.write_str("connection reset")
    }
}

impl core::error::Error for Reset {}

impl picoserve::io::Error for Reset {
    fn kind(&self) -> ErrorKind {
        ErrorKind::ConnectionReset
    }
}

/// One accepted TCP connection, as picoserve sees it.
#[derive(Clone, Copy)]
struct Conn<'a> {
    s: &'a Shared,
    h: SocketHandle,
}

impl Conn<'_> {
    fn with<R>(&self, f: impl FnOnce(&mut tcp::Socket<'static>) -> R) -> R {
        f(self.s.net.borrow_mut().tcp(self.h))
    }

    /// Wait until the peer has closed its side (or the connection is gone).
    async fn drain(&self) {
        let mut b = [0u8; 128];
        poll_fn(|_| {
            self.with(|t| {
                while t.can_recv() {
                    let _ = t.recv_slice(&mut b);
                }
                if t.may_recv() { Poll::Pending } else { Poll::Ready(()) }
            })
        })
        .await
    }

    /// Wait until everything queued has been sent and the connection is done.
    async fn closed(&self) {
        poll_fn(|_| {
            self.with(|t| match t.state() {
                tcp::State::Closed | tcp::State::TimeWait => Poll::Ready(()),
                _ => Poll::Pending,
            })
        })
        .await
    }
}

impl ErrorType for Conn<'_> {
    type Error = Reset;
}

impl picoserve::io::Read for Conn<'_> {
    async fn read(&mut self, buf: &mut [u8]) -> Result<usize, Reset> {
        poll_fn(|_| {
            self.with(|t| {
                if t.can_recv() {
                    Poll::Ready(t.recv_slice(buf).map_err(|_| Reset))
                } else if !t.may_recv() {
                    Poll::Ready(Ok(0)) // peer closed: end of stream
                } else {
                    Poll::Pending
                }
            })
        })
        .await
    }
}

impl picoserve::io::BaseWrite for Conn<'_> {
    async fn write(&mut self, buf: &[u8]) -> Result<usize, Reset> {
        poll_fn(|_| {
            self.with(|t| {
                if !t.may_send() {
                    Poll::Ready(Err(Reset))
                } else if t.can_send() {
                    Poll::Ready(t.send_slice(buf).map_err(|_| Reset))
                } else {
                    Poll::Pending
                }
            })
        })
        .await
    }

    async fn flush(&mut self) -> Result<(), Reset> {
        poll_fn(|_| {
            self.with(|t| {
                if t.send_queue() == 0 {
                    Poll::Ready(Ok(()))
                } else if !t.may_send() && t.state() == tcp::State::Closed {
                    Poll::Ready(Err(Reset))
                } else {
                    Poll::Pending
                }
            })
        })
        .await
    }
}

impl picoserve::io::Write for Conn<'_> {
    async fn write_with<F: FnOnce(picoserve::mem::BorrowedCursor<'_>) -> R, R>(
        &mut self,
        f: F,
    ) -> Result<R, Reset> {
        let mut f = Some(f);
        poll_fn(|_| {
            self.with(|t| {
                if !t.may_send() {
                    Poll::Ready(Err(Reset))
                } else if t.can_send() {
                    let f = f.take().unwrap();
                    Poll::Ready(
                        t.send(|space| {
                            let mut b = BorrowedBuffer::new(space);
                            let r = f(b.unfilled());
                            (b.len(), r)
                        })
                        .map_err(|_| Reset),
                    )
                } else {
                    Poll::Pending
                }
            })
        })
        .await
    }
}

impl<'a> picoserve::io::Socket<Rt> for Conn<'a> {
    type Error = Reset;
    type ReadHalf<'b> = Conn<'a> where Self: 'b;
    type WriteHalf<'b> = Conn<'a> where Self: 'b;

    fn split(&mut self) -> (Conn<'a>, Conn<'a>) {
        (*self, *self)
    }

    async fn abort<T: picoserve::Timer<Rt>>(
        self,
        timeouts: &picoserve::Timeouts,
        timer: &T,
    ) -> Result<(), picoserve::Error<Reset>> {
        self.with(|t| t.abort());
        let _ = timer.run_with_timeout(timeouts.write, self.closed()).await;
        Ok(())
    }

    async fn shutdown<T: picoserve::Timer<Rt>>(
        self,
        timeouts: &picoserve::Timeouts,
        timer: &T,
    ) -> Result<(), picoserve::Error<Reset>> {
        // Send our FIN after the queued response, then let the client finish.
        self.with(|t| t.close());
        timer.run_with_timeout(timeouts.read_request, self.drain()).await.map_err(picoserve::Error::ReadTimeout)?;
        timer.run_with_timeout(timeouts.write, self.closed()).await.map_err(picoserve::Error::WriteTimeout)?;
        Ok(())
    }
}

// --------------------------------------------------------------- tasks ----

/// Accept connections on one listening socket, one at a time, forever.
async fn conn_task<P: picoserve::routing::PathRouter>(
    s: &Shared,
    h: SocketHandle,
    app: &picoserve::Router<P>,
    config: &picoserve::Config,
) {
    let mut http = vec![0u8; 2048];
    loop {
        s.net.borrow_mut().tcp(h).abort();
        s.net.borrow_mut().tcp(h).listen(PORT).expect("listen");
        // Wait for a client.
        poll_fn(|_| match s.net.borrow_mut().tcp(h).state() {
            tcp::State::Listen | tcp::State::SynReceived => Poll::Pending,
            _ => Poll::Ready(()),
        })
        .await;
        let conn = Conn { s, h };
        match picoserve::Server::custom(app, Timer, config, &mut http).serve(conn).await {
            Ok(_) => {}
            Err(e) => println!("http: connection ended: {e}"),
        }
        // The connection that asked to quit is closed, so the reply is out.
        if s.quit_at.get().is_some() {
            finish(s);
        }
    }
}

fn finish(s: &Shared) -> ! {
    let st = s.net.borrow().dev.stats;
    println!(
        "{}: shutting down after {} requests ({} frames in, {} out, {} device faults)",
        arch::WHO,
        s.requests.get(),
        st.rx_frames,
        st.tx_frames,
        st.device_faults
    );
    arch::exit(0)
}

/// Run every task to completion by polling them all in turn, with an
/// interface poll before each round.
fn run(s: &Shared, mut tasks: Vec<Pin<Box<dyn Future<Output = ()> + '_>>>) -> ! {
    let mut cx = Context::from_waker(Waker::noop());
    loop {
        s.net.borrow_mut().poll();
        for t in tasks.iter_mut() {
            let _ = t.as_mut().poll(&mut cx);
        }
        // Fallback if the client keeps the /quit connection open.
        if s.quit_at.get().is_some_and(|at| arch::now_us() > at) {
            finish(s);
        }
    }
}

// ---------------------------------------------------------------- main ----

/// Serve HTTP forever on `dev` (until `GET /quit`).
pub fn serve(mut dev: phy::Phy) -> ! {
    let mac = EthernetAddress(dev.mac());

    let mut config = Config::new(mac.into());
    config.random_seed = arch::now_us();
    let mut iface = Interface::new(config, &mut dev, now());
    iface.update_ip_addrs(|a| {
        a.push(IpCidr::new(IpAddress::v4(10, 0, 2, 15), 24)).unwrap();
    });
    iface.routes_mut().add_default_ipv4_route(Ipv4Address::new(10, 0, 2, 2)).unwrap();

    let mut sockets = SocketSet::new(vec![]);
    let handles: [SocketHandle; CONNS] = core::array::from_fn(|_| {
        let rx = tcp::SocketBuffer::new(vec![0; 4096]);
        let tx = tcp::SocketBuffer::new(vec![0; 4096]);
        sockets.add(tcp::Socket::new(rx, tx))
    });
    println!("ok    listening on 10.0.2.15:{PORT} ({CONNS} connections at a time)");

    let shared = Shared {
        net: RefCell::new(Net { iface, sockets, dev }),
        requests: Cell::new(0),
        quit_at: Cell::new(None),
    };
    let s = &shared;
    let started = arch::now_us();

    let app = picoserve::Router::new()
        .route(
            "/",
            get(move || async move {
                s.requests.set(s.requests.get() + 1);
                let st = s.net.borrow().dev.stats;
                format!(
                    "Hello from picoserve on a Verus-verified virtio-net driver!\n\
                     arch: {}\n\
                     uptime: {} ms\n\
                     requests: {}\n\
                     frames received: {}\n\
                     frames sent: {}\n\
                     device faults caught: {}\n\
                     {}",
                    if cfg!(target_arch = "x86_64") { "x86_64" } else { "aarch64" },
                    (arch::now_us() - started) / 1000,
                    s.requests.get(),
                    st.rx_frames,
                    st.tx_frames,
                    st.device_faults,
                    s.net.borrow_mut().dev.status(),
                )
            }),
        )
        .route(
            "/big",
            get(move || async move {
                // 256 KiB, many TCP segments: keeps both rings busy and wrapping.
                s.requests.set(s.requests.get() + 1);
                let v: alloc::vec::Vec<u8> = (0..BIG).map(|i| b'a' + (i % 26) as u8).collect();
                v
            }),
        )
        // Misbehaviour on demand, to show what the isolation core contains.
        // Without it (httpd.rs) each of these takes down the whole guest.
        .route("/panic", get(|| async { panic!("GET /panic") }))
        .route(
            "/attack",
            get(|| async {
                // Read the core's code, then scribble on its DMA memory
                // (where the virtio rings live).
                let code = unsafe { core::ptr::read_volatile(0x4008_0000 as *const u32) };
                unsafe { core::ptr::write_volatile(0x4100_0000 as *mut u32, 0xdead_beef) };
                format!("read core memory: {code:#x}, and overwrote the DMA region\n")
            }),
        )
        .route(
            "/attack-device",
            get(|| async {
                // Cut the network card off the bus behind the core's back.
                unsafe { core::ptr::write_volatile(NET_CMD_REG as *mut u32, 0) };
                "reset the network device\n"
            }),
        )
        .route(
            "/attack-privileged",
            get(|| async {
                // Run an instruction that only the core may.
                arch::privileged();
                "ran a privileged instruction\n"
            }),
        )
        .route("/attack-syscalls", get(move || async move { s.net.borrow_mut().dev.attack_syscalls() }))
        .route(
            "/hang",
            get(|| async {
                // Never another call, and in the state least convenient to
                // the core that ring 3 can reach when the timer interrupts.
                arch::before_hang();
                loop {
                    core::hint::spin_loop();
                }
                #[allow(unreachable_code)]
                ""
            }),
        )
        .route(
            "/quit",
            get(move || async move {
                s.requests.set(s.requests.get() + 1);
                // Exit once this connection closes (or in 5 s at the latest).
                s.quit_at.set(Some(arch::now_us() + 5_000_000));
                "bye\n"
            }),
        );
    let config = picoserve::Config::new(picoserve::Timeouts {
        start_read_request: Duration::from_secs(5),
        persistent_start_read_request: Duration::from_secs(1),
        read_request: Duration::from_secs(1),
        write: Duration::from_secs(1),
    })
    .keep_connection_alive();

    let tasks = handles
        .iter()
        .map(|&h| Box::pin(conn_task(s, h, &app, &config)) as Pin<Box<dyn Future<Output = ()> + '_>>)
        .collect();
    run(s, tasks)
}
