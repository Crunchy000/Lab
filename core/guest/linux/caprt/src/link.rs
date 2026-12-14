//! A link to a tenant's handler: the connecting end, a descriptor in the
//! core (`link_connect`, as the command line's `link=NAME` allows), always
//! non-blocking. Its bytes go through the core's verified link table.

use core::task::{Context, Poll};

use capabi::nr;

use crate::exec;

pub struct Link(u32);

/// A WASI errno.
pub type Errno = u64;

impl Link {
    /// Open a link to `name`'s listener.
    pub fn connect(name: &str) -> Result<Link, Errno> {
        capabi::link_connect(name.as_bytes()).map(Link)
    }

    /// The next connection waiting on listener `fd` (a task's `listen=`,
    /// which it holds as a descriptor, made non-blocking here); waits for
    /// one.
    pub async fn accept(fd: u32) -> Result<Link, Errno> {
        capabi::fd_set_nonblock(fd)?;
        core::future::poll_fn(|_| match capabi::sock_accept(fd, true) {
            Err(nr::EAGAIN) => {
                exec::wait_fd(fd, false);
                Poll::Pending
            }
            r => Poll::Ready(r.map(Link)),
        })
        .await
    }

    /// Read into `b` now: how many bytes (0: the handler is done), or
    /// `EAGAIN`.
    pub fn read_now(&self, b: &mut [u8]) -> Result<usize, Errno> {
        capabi::fd_read(self.0, b)
    }

    pub fn poll_read(&self, _cx: &mut Context<'_>, b: &mut [u8]) -> Poll<Result<usize, Errno>> {
        match capabi::fd_read(self.0, b) {
            Err(nr::EAGAIN) => {
                exec::wait_fd(self.0, false);
                Poll::Pending
            }
            r => Poll::Ready(r),
        }
    }

    pub fn poll_write(&self, _cx: &mut Context<'_>, b: &[u8]) -> Poll<Result<usize, Errno>> {
        match capabi::fd_write(self.0, b) {
            Err(nr::EAGAIN) | Ok(0) if !b.is_empty() => {
                exec::wait_fd(self.0, true);
                Poll::Pending
            }
            r => Poll::Ready(r),
        }
    }

    pub async fn read(&self, b: &mut [u8]) -> Result<usize, Errno> {
        core::future::poll_fn(|cx| self.poll_read(cx, b)).await
    }

    pub async fn write_all(&self, mut b: &[u8]) -> Result<(), Errno> {
        while !b.is_empty() {
            let n = core::future::poll_fn(|cx| self.poll_write(cx, b)).await?;
            b = &b[n.min(b.len())..];
        }
        Ok(())
    }

    /// The handler gets no more of the request.
    pub fn shutdown(&self) {
        let _ = capabi::sock_shutdown(self.0, nr::SDFLAGS_WR);
    }
}

impl Drop for Link {
    fn drop(&mut self) {
        exec::forget_fd(self.0);
        let _ = capabi::fd_close(self.0);
    }
}
