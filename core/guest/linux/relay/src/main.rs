//! `relay PORT TENANT...` (Cargo.toml): the shared HTTP gateway, a
//! capability task (`abi=cap`): every system call it can make is one of
//! the capability ABI's. Each request on a balancer's connection is read
//! with the verified strict parser (`h1::parse_head`), sent whole and alone
//! to the tenant its Host names, and answered with the handler's status
//! line and non-framing header lines, framed by the gateway in chunks
//! (`CAPABI.md`, "The shared gateway"). Anything unusual is answered with a
//! status and the connection closed.
//!
//! Every decision about a connection is the verified `gateway::Conn`'s
//! (`src/gateway.rs`): which tenant's link each request opens, which bytes
//! go to it, what the client gets and when the connection ends; once a
//! handler takes a WebSocket handshake, the verified `ws::Session`'s
//! (`src/ws.rs`), on that request's link. This file only moves the bytes
//! their steps name. The balancer's connections are TCP
//! the gateway runs itself (`caprt`'s `net`, on its network descriptor);
//! each request goes to its handler over a link (`caprt::link`); a task per
//! connection (`caprt::exec`) runs `serve`. No `unsafe` here, in `caprt`
//! or in smoltcp (`forbid(unsafe_code)`): all of it is in `capabi`.

#![no_std]
#![forbid(unsafe_code)]
#![no_main]

extern crate alloc;

#[path = "../../../../src/gateway.rs"]
#[allow(dead_code, unused_imports, unused_variables, clippy::all)]
mod gateway;
#[path = "../../../../src/h1.rs"]
#[allow(dead_code, unused_imports, unused_variables, clippy::all)]
mod h1;
#[path = "../../../../src/ws.rs"]
#[allow(dead_code, unused_imports, unused_variables, clippy::all)]
mod ws;

#[macro_use]
extern crate caprt;

caprt::entry!("relay", main);

use alloc::format;
use alloc::rc::Rc;
use core::cell::Cell;
use alloc::string::String;
use alloc::vec::Vec;
use core::future::poll_fn;
use core::task::Poll;

use capabi::nr;

use caprt::link::{Errno, Link};
use caprt::net::{self, Tcp};
use caprt::rt::{self, errno_name, now_us};
use caprt::exec;

/// What a wait saw first.
enum Ev {
    Client(Result<usize, &'static str>),
    Handler(Result<usize, Errno>),
    Timeout,
}

/// One connection from the balancer. Every decision is the verified
/// `gateway::Conn`'s (which link, which bytes to it, what the client gets,
/// when to close); this loop only moves the bytes its steps name, between
/// the connection, the current request's link and the clock. Returns why
/// it ended early, for the log.
async fn serve(tcp: &Tcp, tenants: &[String]) -> Result<(), String> {
    let mut buf = alloc::vec![0u8; 16 * 1024];
    let mut rbuf = alloc::vec![0u8; 16 * 1024];
    let mut c = gateway::Conn::new();
    // The current request's link, and its number (`Conn::gen`).
    let mut link: Option<(Link, u64)> = None;
    let mut why = String::new();
    let mut step = c.next();
    loop {
        if !step.to_handler.is_empty() {
            let Some((hd, gen)) = &link else {
                tcp.abort();
                return Err("bytes for a handler with no link".into());
            };
            let at = now_us().saturating_add(STALL_S * 1_000_000);
            match exec::deadline(at, hd.write_all(&step.to_handler)).await {
                Some(Ok(())) => {}
                Some(Err(e)) => {
                    why = format!("{}: {}", tenant_name(&c), errno_name(e));
                    step = c.link_failed(*gen, failed_code(hd, e));
                    continue;
                }
                None => {
                    why = format!("{}: took no request bytes in {STALL_S} s", tenant_name(&c));
                    step = c.timeout();
                    continue;
                }
            }
        }
        if step.shut_handler {
            if let Some((hd, _)) = &link {
                hd.shutdown();
            }
        }
        if !step.to_client.is_empty() {
            let at = now_us().saturating_add(STALL_S * 1_000_000);
            match exec::deadline(at, tcp.write_all(&step.to_client)).await {
                Some(Ok(())) => {}
                Some(Err(e)) => {
                    tcp.abort();
                    return Err(String::from(e));
                }
                None => {
                    tcp.abort();
                    return Err(format!("the client took nothing in {STALL_S} s"));
                }
            }
        }
        step = match step.then {
            gateway::Then::Reset => {
                tcp.abort();
                return Err(if why.is_empty() { "reset".into() } else { why });
            }
            gateway::Then::Close => {
                tcp.shutdown();
                return if why.is_empty() { Ok(()) } else { Err(why) };
            }
            gateway::Then::Next => {
                link = None;
                c.next()
            }
            gateway::Then::Go => c.next(),
            gateway::Then::Upgrade => {
                // The handler took a WebSocket (its `101` is written): the
                // connection is that request's link's from now on.
                let Some((hd, _)) = link.take() else {
                    tcp.abort();
                    return Err("an upgrade with no link".into());
                };
                let name = tenant_name(&c);
                let (cr, hr) = (c.client_rest().to_vec(), c.handler_rest().to_vec());
                drop(buf);
                drop(rbuf);
                return websocket(tcp, &hd, &cr, &hr).await.map_err(|e| format!("{name}: websocket: {e}"));
            }
            gateway::Then::Open => {
                let gen = c.gen();
                let name = tenant_name(&c);
                match open(&name, tenants).await {
                    Ok(hd) => {
                        link = Some((hd, gen));
                        c.linked(gen)
                    }
                    Err(code) => {
                        why = format!("{name}: no link ({code})");
                        c.link_failed(gen, code)
                    }
                }
            }
            gateway::Then::Wait => {
                let want_client = c.wants_client();
                let want_handler = c.wants_handler();
                let secs = if c.idle() { IDLE_S } else { STALL_S };
                let deadline = now_us().saturating_add(secs * 1_000_000);
                let hd = link.as_ref().map(|(h, _)| h);
                let ev = poll_fn(|cx| {
                    if want_client {
                        if let Poll::Ready(r) = tcp.poll_read(cx, &mut buf) {
                            return Poll::Ready(Ev::Client(r));
                        }
                    }
                    if want_handler {
                        if let Some(hd) = hd {
                            if let Poll::Ready(r) = hd.poll_read(cx, &mut rbuf) {
                                return Poll::Ready(Ev::Handler(r));
                            }
                        }
                    }
                    if now_us() >= deadline {
                        return Poll::Ready(Ev::Timeout);
                    }
                    exec::wait_until(deadline);
                    Poll::Pending
                })
                .await;
                let gen = link.as_ref().map_or(0, |(_, g)| *g);
                match ev {
                    Ev::Client(Ok(0)) => c.client_eof(),
                    Ev::Client(Ok(k)) => c.client(&buf[..k.min(buf.len())]),
                    Ev::Client(Err(e)) => {
                        tcp.abort();
                        return Err(String::from(e));
                    }
                    Ev::Handler(Ok(0)) => c.handler_eof(gen),
                    Ev::Handler(Ok(k)) => c.handler(gen, &rbuf[..k.min(rbuf.len())]),
                    Ev::Handler(Err(e)) => {
                        why = format!("{}: {}", tenant_name(&c), errno_name(e));
                        let code = match &link {
                            Some((hd, _)) => failed_code(hd, e),
                            None => 502,
                        };
                        c.link_failed(gen, code)
                    }
                    Ev::Timeout => {
                        why = format!("{}: no progress in {secs} s", tenant_name(&c));
                        c.timeout()
                    }
                }
            }
        };
    }
}

/// A WebSocket, after the handshake: every decision is the verified
/// `ws::Session`'s (frames to records and back, pings and pongs, the close
/// handshake, the limits); this loop moves the bytes its steps name
/// between the connection and the handshake's own link, and keeps the
/// time: a ping after `PING_S` without a byte from the client (an ALB
/// closes a connection idle for 60 s), the client gone after another
/// without one, and `CLOSE_S` for the client to answer a close.
async fn websocket(tcp: &Tcp, hd: &Link, client_first: &[u8], handler_first: &[u8]) -> Result<(), String> {
    let mut buf = alloc::vec![0u8; 16 * 1024];
    let mut rbuf = alloc::vec![0u8; 16 * 1024];
    let mut s = ws::Session::new();
    // What the handler sent after its `101`, then what the client sent
    // after its handshake.
    let mut step = s.handler(handler_first);
    let mut first = Some(client_first);
    let mut heard = now_us();
    let mut close_at: Option<u64> = None;
    let mut why = String::new();
    loop {
        if !step.to_handler.is_empty() {
            let at = now_us().saturating_add(STALL_S * 1_000_000);
            match exec::deadline(at, hd.write_all(&step.to_handler)).await {
                Some(Ok(())) => {}
                Some(Err(e)) => {
                    why = format!("the handler's link: {}", errno_name(e));
                    step = s.handler_eof();
                    continue;
                }
                None => {
                    why = format!("the handler took nothing in {STALL_S} s");
                    step = s.handler_eof();
                    continue;
                }
            }
        }
        if step.shut_handler {
            hd.shutdown();
        }
        if !step.to_client.is_empty() {
            let at = now_us().saturating_add(STALL_S * 1_000_000);
            match exec::deadline(at, tcp.write_all(&step.to_client)).await {
                Some(Ok(())) => {}
                Some(Err(e)) => {
                    tcp.abort();
                    return Err(String::from(e));
                }
                None => {
                    tcp.abort();
                    return Err(format!("the client took nothing in {STALL_S} s"));
                }
            }
        }
        match step.then {
            gateway::Then::Wait => {}
            gateway::Then::Close => {
                tcp.shutdown();
                return if why.is_empty() { Ok(()) } else { Err(why) };
            }
            _ => {
                tcp.abort();
                return Err(if why.is_empty() { "reset".into() } else { why });
            }
        }
        if let Some(b) = first.take() {
            if !b.is_empty() {
                heard = now_us();
                step = s.client(b);
                continue;
            }
        }
        let deadline = if s.awaiting_close() {
            *close_at.get_or_insert(now_us().saturating_add(CLOSE_S * 1_000_000))
        } else {
            heard.saturating_add(PING_S * 1_000_000)
        };
        let (want_client, want_handler) = (s.wants_client(), s.wants_handler());
        let ev = poll_fn(|cx| {
            if want_client {
                if let Poll::Ready(r) = tcp.poll_read(cx, &mut buf) {
                    return Poll::Ready(Ev::Client(r));
                }
            }
            if want_handler {
                if let Poll::Ready(r) = hd.poll_read(cx, &mut rbuf) {
                    return Poll::Ready(Ev::Handler(r));
                }
            }
            if now_us() >= deadline {
                return Poll::Ready(Ev::Timeout);
            }
            exec::wait_until(deadline);
            Poll::Pending
        })
        .await;
        step = match ev {
            Ev::Client(Ok(0)) => s.client_eof(),
            Ev::Client(Ok(k)) => {
                heard = now_us();
                s.client(&buf[..k.min(buf.len())])
            }
            Ev::Client(Err(e)) => {
                tcp.abort();
                return Err(String::from(e));
            }
            Ev::Handler(Ok(0)) => s.handler_eof(),
            Ev::Handler(Ok(k)) => s.handler(&rbuf[..k.min(rbuf.len())]),
            Ev::Handler(Err(e)) => {
                why = format!("the handler's link: {}", errno_name(e));
                s.handler_eof()
            }
            Ev::Timeout => {
                if s.awaiting_close() {
                    why = format!("no close from the client in {CLOSE_S} s");
                    s.timeout()
                } else {
                    // A ping; with one already out, the client is gone.
                    heard = now_us();
                    s.idle()
                }
            }
        };
    }
}

/// How long a WebSocket may go without a byte from the client before the
/// gateway pings it, and, after a ping, before it is taken for gone: below
/// an ALB's default idle timeout of 60 s, so the balancer always sees
/// traffic on a live socket (and the pongs that answer).
const PING_S: u64 = 30;

/// How long the client has to answer the gateway's close frame.
const CLOSE_S: u64 = 10;

/// The current request's tenant (letters, digits and `-`: `h1`'s
/// `tenant_byte`, lower-cased).
fn tenant_name(c: &gateway::Conn) -> String {
    c.tenant().iter().map(|&b| b as char).collect()
}

/// A link to tenant `name`'s handler, or the status to answer.
async fn open(name: &str, tenants: &[String]) -> Result<Link, u16> {
    // `*` among the tenants: any name, as the core decides (a registry's
    // tenants, `link=@RUNTIME`): one it does not know is refused there.
    if !tenants.iter().any(|t| t == name || t == "*") {
        return Err(404);
    }
    // A tenant whose handler is a template answers each request in a
    // fresh clone; while every clone slot is busy the core queues the
    // link for the next one free, and says EAGAIN only with its queue
    // full. Then wait, a little (BUSY_MS), before answering 503.
    let mut tries = 0u64;
    loop {
        match Link::connect(name) {
            Err(nr::EAGAIN) if tries < BUSY_MS => {
                tries += 1;
                exec::sleep_until(now_us().saturating_add(1000)).await;
            }
            Ok(hd) => return Ok(hd),
            // A name the core lets this gateway reach no tenant by (`*`).
            Err(nr::ENOTCAPABLE) => return Err(404),
            Err(_) => return Err(503),
        }
    }
}

/// The status for a link that failed before any answer: refused (the
/// core queued the request for a run of its tenant, and then the tenant
/// could take none: a layer that failed to build) is the tenant not taking
/// requests, 503; anything else, 502. A failed write is told apart by a
/// read, which on a refused link says so.
fn failed_code(hd: &Link, e: Errno) -> u16 {
    let refused = e == nr::ECONNREFUSED || {
        let mut b = [0u8; 1];
        // Non-blocking (the link's descriptor is): at once, whatever it says.
        hd.read_now(&mut b) == Err(nr::ECONNREFUSED)
    };
    if refused { 503 } else { 502 }
}

/// The most connections one copy serves at once (each holds about 130 KiB:
/// its socket's buffers, its read buffers, a head each way); past it a new
/// one is reset at once, and the balancer tries again.
const MAX_CONNS: usize = 512;

/// How long a request may make no progress (no byte from the client while
/// its body is due, none from its handler while its answer is) before it
/// is answered 408 or 504, or, once its answer has begun, reset. Above an
/// ALB's default idle timeout of 60 s, so the balancer gives up first.
const STALL_S: u64 = 75;

/// How long a request may wait for a free clone of its tenant's handler
/// (about: 1 ms a try) before the gateway answers 503.
const BUSY_MS: u64 = 2000;

/// How long a balancer's connection may wait between requests (above an
/// ALB's default idle timeout of 60 s, so the balancer closes first).
const IDLE_S: u64 = 75;

fn main() {
    // relay PORT TENANT...: HTTP/1.1 on PORT; each request to the listener
    // of the tenant its Host names (one of TENANT...).
    let args = rt::args();
    let Some(port) = args.get(1).and_then(|p| p.parse::<u16>().ok()).filter(|&p| p > 0) else {
        say!("usage: relay PORT TENANT...");
        capabi::proc_exit(2);
    };
    let tenants: Rc<Vec<String>> = Rc::new(args.get(2..).unwrap_or(&[]).iter().filter(|a| !a.contains('=')).cloned().collect());
    // Its own TCP: the network descriptor (`tcp=own`, or `lambda=PORT`),
    // and the port, held in the core.
    let fd = match capabi::net_open() {
        Ok(fd) => fd,
        Err(e) => {
            say!("relay: no network of its own (tcp=own): {}", errno_name(e));
            capabi::proc_exit(1);
        }
    };
    if let Err(e) = capabi::net_claim(fd, port).and_then(|()| net::Stack::start(fd, port)) {
        say!("relay: port {port}: {}", errno_name(e));
        capabi::proc_exit(1);
    }
    say!("relay: HTTP/1.1 on port {port}, each request to the tenant its Host names, of {:?}", tenants);
    let mut ex = exec::Exec::new();
    let mut n: u64 = 0;
    let live: Rc<Cell<usize>> = Rc::new(Cell::new(0));
    exec::run_net(&mut ex, fd, |ex, tcp| {
        if live.get() >= MAX_CONNS {
            tcp.abort();
            return;
        }
        n += 1;
        if n == 1 || n % 100 == 0 {
            say!("relay: {n} connections");
        }
        let tenants = tenants.clone();
        let live = live.clone();
        live.set(live.get() + 1);
        ex.spawn(async move {
            if let Err(e) = serve(&tcp, &tenants).await {
                say!("relay: {e}");
            }
            live.set(live.get() - 1);
        });
    })
}
