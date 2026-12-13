//! `relay PORT TENANT...` (Cargo.toml): the shared HTTP gateway. Each
//! request on a balancer's connection is read with the verified strict
//! parser (`h1::parse_head`), sent whole and alone to the tenant its Host
//! names, and answered with the handler's status line and non-framing
//! header lines, framed by the gateway in chunks (`CAPABI.md`, "The shared
//! gateway"). Anything unusual is answered with a status and the
//! connection closed.

extern crate alloc;

#[path = "../../../../src/gateway.rs"]
#[allow(dead_code, unused_imports, unused_variables, clippy::all)]
mod gateway;
#[path = "../../../../src/h1.rs"]
#[allow(dead_code, unused_imports, unused_variables, clippy::all)]
mod h1;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::pin::Pin;
use std::task::{ready, Context, Poll};

use std::time::Duration;

use apptcp as _;
use tokio::io::unix::AsyncFd;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream};

/// The core's call that opens a connection to a capability task's listener
/// (the command line's `link=NAME` allows it): a non-blocking descriptor.
const LINK_CONNECT: libc::c_long = 0x1010;

fn link_connect(name: &str) -> io::Result<OwnedFd> {
    let fd = unsafe { libc::syscall(LINK_CONNECT, name.as_ptr(), name.len()) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { OwnedFd::from_raw_fd(fd as i32) })
}

/// One end of a link, for tokio.
struct Link(AsyncFd<OwnedFd>);

impl AsyncRead for Link {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        loop {
            let mut g = ready!(self.0.poll_read_ready(cx))?;
            let dst = buf.initialize_unfilled();
            match g.try_io(|fd| {
                let n = unsafe { libc::read(fd.as_raw_fd(), dst.as_mut_ptr() as *mut _, dst.len()) };
                if n < 0 { Err(io::Error::last_os_error()) } else { Ok(n as usize) }
            }) {
                Ok(Ok(n)) => {
                    buf.advance(n);
                    return Poll::Ready(Ok(()));
                }
                Ok(Err(e)) => return Poll::Ready(Err(e)),
                Err(_would_block) => continue,
            }
        }
    }
}

impl AsyncWrite for Link {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, b: &[u8]) -> Poll<io::Result<usize>> {
        loop {
            let mut g = ready!(self.0.poll_write_ready(cx))?;
            match g.try_io(|fd| {
                let n = unsafe { libc::write(fd.as_raw_fd(), b.as_ptr() as *const _, b.len()) };
                if n < 0 { Err(io::Error::last_os_error()) } else { Ok(n as usize) }
            }) {
                Ok(r) => return Poll::Ready(r),
                Err(_would_block) => continue,
            }
        }
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        unsafe { libc::shutdown(self.0.as_raw_fd(), libc::SHUT_WR) };
        Poll::Ready(Ok(()))
    }
}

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

/// One connection from the balancer: request after request, each to the
/// handler of the tenant its Host names, each response framed here.
/// Returns why it ended early, for the log.
async fn serve(tcp: &mut TcpStream, tenants: &[String]) -> Result<(), String> {
    let mut buf = vec![0u8; 16 * 1024];
    let mut rbuf = vec![0u8; 16 * 1024];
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
                    let k = match tokio::time::timeout(Duration::from_secs(IDLE_S), tcp.read(&mut buf)).await {
                        Ok(k) => k.map_err(|e| e.to_string())?,
                        Err(_) => return Ok(()),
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
            match connect(&name) {
                Err(e) if e.kind() == io::ErrorKind::WouldBlock && tries < BUSY_MS => {
                    tries += 1;
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
                r => break r,
            }
        };
        let mut hd = match got {
            Ok(x) => x,
            // A name the core lets this gateway reach no tenant by (`*`).
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
                let _ = tcp.write_all(&reply(404, "no such tenant")).await;
                return Err(format!("{name}: {e}"));
            }
            Err(e) => {
                let _ = tcp.write_all(&reply(503, "the tenant is not taking requests")).await;
                return Err(format!("{name}: {e}"));
            }
        };

        // The request: exactly its head and body, nothing after.
        let total = h.end + h.body as usize;
        let now = total.min(inb.len());
        let mut left = total - now;
        if let Err(e) = hd.write_all(&inb[..now]).await {
            return Err(refused_or(tcp, &mut hd, &name, e).await);
        }
        inb.drain(..now);
        let mut phase = gateway::Phase::Request;
        let mut resp: Vec<u8> = Vec::new();
        while left > 0 {
            tokio::select! {
                k = tcp.read(&mut buf) => {
                    let k = k.map_err(|e| e.to_string())?;
                    if k == 0 {
                        return Err("the client ended inside a body".into());
                    }
                    let mine = k.min(left);
                    left -= mine;
                    if matches!(gateway::client_dest(&phase), gateway::Dest::Handler) {
                        if let Err(e) = hd.write_all(&buf[..mine]).await {
                            return Err(refused_or(tcp, &mut hd, &name, e).await);
                        }
                    }
                    if !gateway::may_hold(inb.len(), k - mine) {
                        return Err("more than a head after a body".into());
                    }
                    inb.extend_from_slice(&buf[mine..k]);
                }
                k = hd.read(&mut rbuf), if phase == gateway::Phase::Request => {
                    let k = match k {
                        Ok(k) => k,
                        Err(e) => return Err(refused_or(tcp, &mut hd, &name, e).await),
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
        let _ = hd.shutdown().await;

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
                        Err(e) if resp.is_empty() => return Err(refused_or(tcp, &mut hd, &name, e).await),
                        Err(e) => return Err(e.to_string()),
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
        tcp.write_all(&out).await.map_err(|e| e.to_string())?;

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
        tcp.write_all(&out).await.map_err(|e| e.to_string())?;
        let mut client_gone = false;
        loop {
            tokio::select! {
                k = hd.read(&mut rbuf) => {
                    let k = k.map_err(|e| e.to_string())?;
                    if k == 0 {
                        break;
                    }
                    out.clear();
                    chunk(&rbuf[..k], &mut out);
                    send(tcp, &out, &mut inb, &mut client_gone).await?;
                }
                // What the client sends now is its next request
                // (client_dest: not this handler's), held for the next head.
                k = tcp.read(&mut buf), if !client_gone && inb.len() < gateway::MAX_HOLD => {
                    match k {
                        Ok(k) if k > 0 && gateway::may_hold(inb.len(), k) => inb.extend_from_slice(&buf[..k]),
                        Ok(0) => client_gone = true,
                        _ => return Err("the client sent too much, or failed, during a response".into()),
                    }
                }
            }
        }
        if !bodiless {
            tcp.write_all(b"0\r\n\r\n").await.map_err(|e| e.to_string())?;
        }
        drop(hd);
        if h.close {
            let _ = tcp.shutdown().await;
            return Ok(());
        }
    }
}

/// The handler's link failed before any response. Refused (the core
/// queued the request for a run of its tenant, and then the tenant could
/// take none: a layer that failed to build) is the tenant not taking
/// requests, 503; any other failure is passed on as it was. A failed write
/// is told apart by a read, which on a refused link says so.
async fn refused_or(tcp: &mut TcpStream, hd: &mut Link, name: &str, e: io::Error) -> String {
    let refused = e.kind() == io::ErrorKind::ConnectionRefused || {
        let mut b = [0u8; 1];
        // Non-blocking (the link's descriptor is): at once, whatever it says.
        let n = unsafe { libc::read(hd.0.get_ref().as_raw_fd(), b.as_mut_ptr() as *mut _, 1) };
        n < 0 && io::Error::last_os_error().kind() == io::ErrorKind::ConnectionRefused
    };
    if refused {
        let _ = tcp.write_all(&reply(503, "the tenant is not taking requests")).await;
        return format!("{name}: refused");
    }
    e.to_string()
}

/// Write `data` to the client while also reading from it, as the client may
/// send its next request meanwhile (held in `inb` for the next head), or
/// close.
async fn send(tcp: &mut TcpStream, data: &[u8], inb: &mut Vec<u8>, client_gone: &mut bool) -> Result<(), String> {
    let mut off = 0;
    let mut buf = [0u8; 4096];
    let (mut rd, mut wr) = tcp.split();
    while off < data.len() {
        tokio::select! {
            n = wr.write(&data[off..]) => {
                let n = n.map_err(|e| e.to_string())?;
                if n == 0 {
                    return Err("the client stopped taking the response".into());
                }
                off += n;
            }
            k = rd.read(&mut buf), if !*client_gone && inb.len() < gateway::MAX_HOLD => {
                match k {
                    Ok(k) if k > 0 && gateway::may_hold(inb.len(), k) => inb.extend_from_slice(&buf[..k]),
                    Ok(0) => *client_gone = true,
                    _ => return Err("the client sent too much, or failed, during a response".into()),
                }
            }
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

fn connect(name: &str) -> io::Result<Link> {
    let fd = link_connect(name)?;
    // SAFETY: an OwnedFd keeps its descriptor open and the same until the
    // AsyncFd that owns it is dropped.
    Ok(Link(unsafe { AsyncFd::register(fd) }.map_err(io::Error::from)?))
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> io::Result<()> {
    // relay PORT TENANT...: HTTP/1.1 on PORT; each request to the listener
    // of the tenant its Host names (one of TENANT...).
    let args: Vec<String> = std::env::args().collect();
    let Some(port) = args.get(1).and_then(|p| p.parse::<u16>().ok()) else {
        eprintln!("usage: relay PORT TENANT...");
        std::process::exit(2);
    };
    let tenants: std::sync::Arc<Vec<String>> = std::sync::Arc::new(args.get(2..).unwrap_or(&[]).iter().filter(|a| !a.contains('=')).cloned().collect());
    let l = TcpListener::bind(("0.0.0.0", port)).await?;
    println!("relay: HTTP/1.1 on port {port}, each request to the tenant its Host names, of {:?}", tenants);
    {
        {
            let mut n: u64 = 0;
            loop {
                let (mut tcp, _) = l.accept().await?;
                n += 1;
                if n == 1 || n % 100 == 0 {
                    println!("relay: {n} connections");
                }
                let tenants = tenants.clone();
                tokio::spawn(async move {
                    if let Err(e) = serve(&mut tcp, &tenants).await {
                        eprintln!("relay: {e}");
                    }
                });
            }
        }
    }
}
