//! `relay NAME PORT` (Cargo.toml): TCP on PORT to the listener NAME.
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::pin::Pin;
use std::task::{ready, Context, Poll};

use apptcp as _;
use tokio::io::unix::AsyncFd;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpListener;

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

#[tokio::main(flavor = "current_thread")]
async fn main() -> io::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    let (Some(name), Some(port)) = (args.get(1), args.get(2).and_then(|p| p.parse::<u16>().ok())) else {
        eprintln!("usage: relay NAME PORT");
        std::process::exit(2);
    };
    let l = TcpListener::bind(("0.0.0.0", port)).await?;
    println!("relay: TCP port {port} to listener {name}");
    let mut n: u64 = 0;
    loop {
        let (mut tcp, _) = l.accept().await?;
        // SAFETY: an OwnedFd keeps its descriptor open and the same until the
        // AsyncFd that owns it is dropped.
        let link = match link_connect(name).and_then(|fd| unsafe { AsyncFd::register(fd) }.map_err(io::Error::from)) {
            Ok(fd) => Link(fd),
            Err(e) => {
                // Its backlog is full, or it is restarting: say so, and
                // drop the connection.
                eprintln!("relay: no connection to {name}: {e}");
                let _ = tcp.write_all(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 12\r\nConnection: close\r\n\r\nunavailable\n").await;
                continue;
            }
        };
        n += 1;
        if n == 1 || n % 100 == 0 {
            println!("relay: {n} connections relayed");
        }
        tokio::spawn(async move {
            let mut link = link;
            let _ = tokio::io::copy_bidirectional(&mut tcp, &mut link).await;
        });
    }
}
