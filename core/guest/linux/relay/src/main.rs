//! `relay PORT TENANT...` (Cargo.toml): the shared HTTP gateway, a
//! capability task (`abi=cap`): every system call it can make is one of
//! the capability ABI's. Each request on a balancer's connection is read
//! with the verified strict parser (`h1::parse_head`), sent whole and alone
//! to the tenant its Host names, and answered with the handler's status
//! line and non-framing header lines, framed by the gateway in chunks
//! (`CAPABI.md`, "The shared gateway"). Anything unusual is answered with a
//! status and the connection closed.
//!
//! The balancer's connections are TCP the gateway runs itself (`net.rs`,
//! on its network descriptor); each request goes to its handler over a
//! link (`link.rs`); a task per connection (`exec.rs`) does what follows.

#![no_std]
#![no_main]

extern crate alloc;

#[path = "../../../../src/gateway.rs"]
#[allow(dead_code, unused_imports, unused_variables, clippy::all)]
mod gateway;
#[path = "../../../../src/h1.rs"]
#[allow(dead_code, unused_imports, unused_variables, clippy::all)]
mod h1;

#[macro_use]
mod rt;
mod exec;
mod link;
mod net;

use alloc::format;
use alloc::rc::Rc;
use alloc::string::String;
use alloc::vec::Vec;
use core::future::poll_fn;
use core::task::Poll;

use capabi::nr;

use link::{Errno, Link};
use net::Tcp;
use rt::{errno_name, now_us};

fn reply(code: u16, why: &str) -> Vec<u8> {
    let reason = match code {
        400 => "Bad Request",
        404 => "Not Found",
        408 => "Request Timeout",
        413 => "Content Too Large",
        431 => "Request Header Fields Too Large",
        501 => "Not Implemented",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        505 => "HTTP Version Not Supported",
        _ => "Error",
    };
    let body = format!("{why}\n");
    format!("HTTP/1.1 {code} {reason}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).into_bytes()
}

/// What a select over the client and the handler saw first.
enum Ev {
    Client(Result<usize, &'static str>),
    Handler(Result<usize, Errno>),
}

/// One connection from the balancer: request after request, each to the
/// handler of the tenant its Host names, each response framed here.
/// Returns why it ended early, for the log.
async fn serve(tcp: &Tcp, tenants: &[String]) -> Result<(), String> {
    let mut buf = alloc::vec![0u8; 16 * 1024];
    let mut rbuf = alloc::vec![0u8; 16 * 1024];
    // What the client sent that no handler has had yet.
    let mut inb: Vec<u8> = Vec::new();
    loop {
        // The head: where this request ends, and its tenant.
        let h = loop {
            match h1::parse_head(&inb) {
                h1::Parse::Ok(h) => break h,
                h1::Parse::Bad(code) => {
                    let _ = tcp.write_all(&reply(code, "refused by the gateway (strict HTTP/1.1)")).await;
                    return Err(format!("refused a request: {code}"));
                }
                h1::Parse::More => {
                    let deadline = now_us().saturating_add(IDLE_S * 1_000_000);
                    let k = poll_fn(|cx| {
                        if let Poll::Ready(r) = tcp.poll_read(cx, &mut buf) {
                            return Poll::Ready(Some(r));
                        }
                        if now_us() >= deadline {
                            return Poll::Ready(None);
                        }
                        exec::wait_until(deadline);
                        Poll::Pending
                    })
                    .await;
                    let k = match k {
                        Some(k) => k?,
                        None => return Ok(()),
                    };
                    if k == 0 {
                        return Ok(());
                    }
                    if !gateway::may_hold(inb.len(), k) {
                        let _ = tcp.write_all(&reply(431, "request head over 16 KiB")).await;
                        return Err("head over 16 KiB".into());
                    }
                    inb.extend_from_slice(&buf[..k]);
                }
            }
        };
        let name: String = inb[h.tenant..h.tenant + h.tenant_len].iter().map(|b| b.to_ascii_lowercase() as char).collect();
        // `*` among the tenants: any name, as the core decides (a registry's
        // tenants, `link=@RUNTIME`): one it does not know is refused there.
        if !tenants.iter().any(|t| *t == name || t == "*") {
            let _ = tcp.write_all(&reply(404, "no such tenant")).await;
            return Ok(());
        }
        // A tenant whose handler is a template answers each request in a
        // fresh clone; while every clone slot is busy the core queues the
        // link for the next one free, and says EAGAIN only with its queue
        // full. Then wait, a little (BUSY_MS), before answering 503.
        let mut tries = 0u64;
        let got = loop {
            match Link::connect(&name) {
                Err(nr::EAGAIN) if tries < BUSY_MS => {
                    tries += 1;
                    exec::sleep_until(now_us().saturating_add(1000)).await;
                }
                r => break r,
            }
        };
        let hd = match got {
            Ok(x) => x,
            // A name the core lets this gateway reach no tenant by (`*`).
            Err(nr::ENOTCAPABLE) => {
                let _ = tcp.write_all(&reply(404, "no such tenant")).await;
                return Err(format!("{name}: {}", errno_name(nr::ENOTCAPABLE)));
            }
            Err(e) => {
                let _ = tcp.write_all(&reply(503, "the tenant is not taking requests")).await;
                return Err(format!("{name}: {}", errno_name(e)));
            }
        };

        // The request: exactly its head and body, nothing after.
        let total = h.end + h.body as usize;
        let now = total.min(inb.len());
        let mut left = total - now;
        if let Err(e) = hd.write_all(&inb[..now]).await {
            return Err(refused_or(tcp, &hd, &name, e).await);
        }
        inb.drain(..now);
        let mut phase = gateway::Phase::Request;
        let mut resp: Vec<u8> = Vec::new();
        while left > 0 {
            let ev = poll_fn(|cx| {
                if let Poll::Ready(r) = tcp.poll_read(cx, &mut buf) {
                    return Poll::Ready(Ev::Client(r));
                }
                if phase == gateway::Phase::Request {
                    if let Poll::Ready(r) = hd.poll_read(cx, &mut rbuf) {
                        return Poll::Ready(Ev::Handler(r));
                    }
                }
                Poll::Pending
            })
            .await;
            match ev {
                Ev::Client(k) => {
                    let k = k?;
                    if k == 0 {
                        return Err("the client ended inside a body".into());
                    }
                    let mine = k.min(left);
                    left -= mine;
                    if matches!(gateway::client_dest(&phase), gateway::Dest::Handler) {
                        if let Err(e) = hd.write_all(&buf[..mine]).await {
                            return Err(refused_or(tcp, &hd, &name, e).await);
                        }
                    }
                    if !gateway::may_hold(inb.len(), k - mine) {
                        return Err("more than a head after a body".into());
                    }
                    inb.extend_from_slice(&buf[mine..k]);
                }
                Ev::Handler(k) => {
                    let k = match k {
                        Ok(k) => k,
                        Err(e) => return Err(refused_or(tcp, &hd, &name, e).await),
                    };
                    if k == 0 {
                        let _ = tcp.write_all(&reply(502, "the handler ended without answering")).await;
                        return Err(format!("{name}: no answer"));
                    }
                    resp.extend_from_slice(&rbuf[..k]);
                    phase = gateway::Phase::Response;
                }
            }
        }
        hd.shutdown();

        // The response head: the handler's status line and clean,
        // non-framing header lines; the framing is the gateway's.
        let (end, first, code) = loop {
            match h1::response_head(&resp) {
                h1::Resp::Ok(e, f, c) => break (e, f, c),
                h1::Resp::Bad => {
                    let _ = tcp.write_all(&reply(502, "the handler's response head is not one the gateway passes on")).await;
                    return Err(format!("{name}: bad response head"));
                }
                h1::Resp::More => {
                    let k = match hd.read(&mut rbuf).await {
                        Ok(k) => k,
                        Err(e) if resp.is_empty() => return Err(refused_or(tcp, &hd, &name, e).await),
                        Err(e) => return Err(String::from(errno_name(e))),
                    };
                    if k == 0 {
                        let _ = tcp.write_all(&reply(502, "the handler ended inside its response head")).await;
                        return Err(format!("{name}: short response head"));
                    }
                    resp.extend_from_slice(&rbuf[..k]);
                }
            }
        };
        let bodiless = h.head_method || code == 204 || code == 304;
        let mut out: Vec<u8> = Vec::with_capacity(end + 64);
        out.extend_from_slice(&resp[..first]);
        let mut p = first;
        while p < end - 2 {
            let (keep, next) = h1::resp_field(&resp, end, p);
            match keep {
                h1::Keep::Keep => out.extend_from_slice(&resp[p..next]),
                h1::Keep::Drop => {}
                h1::Keep::Bad => {
                    let _ = tcp.write_all(&reply(502, "a response header the gateway does not pass on")).await;
                    return Err(format!("{name}: bad response header"));
                }
            }
            p = next;
        }
        if !bodiless {
            out.extend_from_slice(b"Transfer-Encoding: chunked\r\n");
        }
        if h.close {
            out.extend_from_slice(gateway::CLOSE);
        }
        out.extend_from_slice(b"\r\n");
        tcp.write_all(&out).await?;

        // The body, in the gateway's chunks, until the handler is done.
        let chunk = |data: &[u8], out: &mut Vec<u8>| {
            if !bodiless && !data.is_empty() {
                out.extend_from_slice(format!("{:x}\r\n", data.len()).as_bytes());
                out.extend_from_slice(data);
                out.extend_from_slice(b"\r\n");
            }
        };
        let mut out: Vec<u8> = Vec::new();
        chunk(&resp[end..], &mut out);
        tcp.write_all(&out).await?;
        let mut client_gone = false;
        loop {
            // What the client sends now is its next request (client_dest:
            // not this handler's), held for the next head.
            let ev = poll_fn(|cx| {
                if let Poll::Ready(r) = hd.poll_read(cx, &mut rbuf) {
                    return Poll::Ready(Ev::Handler(r));
                }
                if !client_gone && inb.len() < gateway::MAX_HOLD {
                    if let Poll::Ready(r) = tcp.poll_read(cx, &mut buf) {
                        return Poll::Ready(Ev::Client(r));
                    }
                }
                Poll::Pending
            })
            .await;
            match ev {
                Ev::Handler(k) => {
                    let k = k.map_err(|e| String::from(errno_name(e)))?;
                    if k == 0 {
                        break;
                    }
                    out.clear();
                    chunk(&rbuf[..k], &mut out);
                    send(tcp, &out, &mut inb, &mut client_gone).await?;
                }
                Ev::Client(k) => match k {
                    Ok(k) if k > 0 && gateway::may_hold(inb.len(), k) => inb.extend_from_slice(&buf[..k]),
                    Ok(0) => client_gone = true,
                    _ => return Err("the client sent too much, or failed, during a response".into()),
                },
            }
        }
        if !bodiless {
            tcp.write_all(b"0\r\n\r\n").await?;
        }
        drop(hd);
        if h.close {
            tcp.shutdown();
            return Ok(());
        }
    }
}

/// The handler's link failed before any response. Refused (the core
/// queued the request for a run of its tenant, and then the tenant could
/// take none: a layer that failed to build) is the tenant not taking
/// requests, 503; any other failure is passed on as it was. A failed write
/// is told apart by a read, which on a refused link says so.
async fn refused_or(tcp: &Tcp, hd: &Link, name: &str, e: Errno) -> String {
    let refused = e == nr::ECONNREFUSED || {
        let mut b = [0u8; 1];
        // Non-blocking (the link's descriptor is): at once, whatever it says.
        hd.read_now(&mut b) == Err(nr::ECONNREFUSED)
    };
    if refused {
        let _ = tcp.write_all(&reply(503, "the tenant is not taking requests")).await;
        return format!("{name}: refused");
    }
    String::from(errno_name(e))
}

/// Write `data` to the client while also reading from it, as the client may
/// send its next request meanwhile (held in `inb` for the next head), or
/// close.
async fn send(tcp: &Tcp, data: &[u8], inb: &mut Vec<u8>, client_gone: &mut bool) -> Result<(), String> {
    let mut off = 0;
    let mut buf = [0u8; 4096];
    while off < data.len() {
        let ev = poll_fn(|cx| {
            if let Poll::Ready(r) = tcp.poll_write(cx, &data[off..]) {
                return Poll::Ready(Ev::Client(r));
            }
            if !*client_gone && inb.len() < gateway::MAX_HOLD {
                if let Poll::Ready(r) = tcp.poll_read(cx, &mut buf) {
                    return Poll::Ready(Ev::Handler(r.map_err(|_| nr::EPIPE)));
                }
            }
            Poll::Pending
        })
        .await;
        match ev {
            // Written.
            Ev::Client(n) => {
                let n = n?;
                if n == 0 {
                    return Err("the client stopped taking the response".into());
                }
                off += n;
            }
            // Read.
            Ev::Handler(k) => match k {
                Ok(k) if k > 0 && gateway::may_hold(inb.len(), k) => inb.extend_from_slice(&buf[..k]),
                Ok(0) => *client_gone = true,
                _ => return Err("the client sent too much, or failed, during a response".into()),
            },
        }
    }
    Ok(())
}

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
    let mut take = true;
    loop {
        // Frames in and out, and the connections set up, each to a task.
        for h in net::with(|st| st.drive(take)) {
            n += 1;
            if n == 1 || n % 100 == 0 {
                say!("relay: {n} connections");
            }
            let tenants = tenants.clone();
            ex.spawn(async move {
                let tcp = Tcp::new(h);
                if let Err(e) = serve(&tcp, &tenants).await {
                    say!("relay: {e}");
                }
            });
        }
        // The tasks woken: what they wrote goes out on the next drive.
        if ex.run() {
            take = false;
            continue;
        }
        let until = net::with(|st| st.next_us());
        take = exec::wait(fd, until);
        // A timer of the stack's own (a retransmission) runs on the drive.
        take |= until <= now_us();
    }
}
