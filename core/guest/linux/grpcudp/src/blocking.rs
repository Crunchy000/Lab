//! For programs without tokio, such as an event loop on `poll`.
//!
//! A [`Runtime`] runs the QUIC connections on one thread of its own, so they
//! keep answering (acknowledgements, keep-alives) while the program does
//! something else. The program then either waits for a call
//! ([`Runtime::block_on`]) or starts it and goes on ([`Runtime::start`]):
//! results land in an [`Inbox`], whose file descriptor turns readable when
//! one is there, so the program's own `poll` wakes for it.
//!
//! ```ignore
//! let rt = grpcudp::blocking::Runtime::new()?;
//! let ch = rt.block_on(grpcudp::Channel::builder(trust).connect(addr))?;
//! let mut db = ReplicaClient::new(ch);
//! // Wait for one call:
//! let ack = rt.block_on(db.append(batch.clone()))?;
//! // Or start it and pick the result up from the poll loop:
//! let inbox = grpcudp::blocking::Inbox::new()?;      // poll inbox.fd() for POLLIN
//! let mut c = db.clone();
//! rt.start(&inbox, async move { c.append(batch).await });
//! for result in inbox.drain() { ... }
//! ```

use std::collections::VecDeque;
use std::future::Future;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::{Arc, Mutex};

/// A tokio runtime with one worker thread.
pub struct Runtime {
    rt: tokio::runtime::Runtime,
}

impl Runtime {
    pub fn new() -> io::Result<Runtime> {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .thread_name("grpcudp")
            // Small enough for a process on the core with 64 MiB.
            .thread_stack_size(512 * 1024)
            .enable_all()
            .build()?;
        Ok(Runtime { rt })
    }

    /// Run `f` to completion, waiting here.
    pub fn block_on<F: Future>(&self, f: F) -> F::Output {
        self.rt.block_on(f)
    }

    /// Run `f` in the background; its output goes to `inbox`.
    pub fn start<T: Send + 'static>(&self, inbox: &Inbox<T>, f: impl Future<Output = T> + Send + 'static) {
        let inbox = inbox.clone();
        self.rt.spawn(async move {
            let v = f.await;
            inbox.push(v);
        });
    }

    /// Run `f` in the background, for its effects alone (a server).
    pub fn spawn(&self, f: impl Future<Output = ()> + Send + 'static) {
        self.rt.spawn(f);
    }

    /// The runtime's handle, for code that wants tokio directly.
    pub fn handle(&self) -> &tokio::runtime::Handle {
        self.rt.handle()
    }
}

struct InboxInner<T> {
    q: Mutex<VecDeque<T>>,
    fd: OwnedFd,
}

/// Finished calls, for a program's own event loop: [`Inbox::fd`] is an
/// eventfd that is readable while something is waiting.
pub struct Inbox<T> {
    inner: Arc<InboxInner<T>>,
}

impl<T> Clone for Inbox<T> {
    fn clone(&self) -> Self {
        Inbox { inner: self.inner.clone() }
    }
}

impl<T> Inbox<T> {
    pub fn new() -> io::Result<Inbox<T>> {
        let fd = unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Inbox { inner: Arc::new(InboxInner { q: Mutex::new(VecDeque::new()), fd: unsafe { OwnedFd::from_raw_fd(fd) } }) })
    }

    /// Readable (POLLIN) while results are waiting.
    pub fn fd(&self) -> RawFd {
        self.inner.fd.as_raw_fd()
    }

    /// Add a result from any thread (a server's handler passing work to the
    /// program's loop); `start` does this with a call's output.
    pub fn push(&self, v: T) {
        self.inner.q.lock().unwrap().push_back(v);
        let one: u64 = 1;
        unsafe { libc::write(self.fd(), &one as *const u64 as *const libc::c_void, 8) };
    }

    /// Everything waiting, oldest first; the fd is quiet again until the
    /// next result.
    pub fn drain(&self) -> Vec<T> {
        let mut q = self.inner.q.lock().unwrap();
        let mut n: u64 = 0;
        unsafe { libc::read(self.fd(), &mut n as *mut u64 as *mut libc::c_void, 8) };
        q.drain(..).collect()
    }
}
