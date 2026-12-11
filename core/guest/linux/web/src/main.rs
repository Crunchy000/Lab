//! An ordinary tokio + hyper server (current-thread runtime) running at EL0
//! under the isolation core. It speaks HTTP/1.1 and HTTP/2 (cleartext, prior
//! knowledge, `h2c`) on the same port. Nothing here knows about the core: it
//! uses std, tokio and sockets, which reach the core as Linux syscalls on
//! smoltcp.
//!
//! Routes: / and /big (a 256 KiB body), /panic, /attack (reads core memory),
//! /attack-syscalls (bad pointers, each must fail EFAULT), /scratch (a
//! counter in the ephemeral overlay), /poke and /peek (a counter in this
//! process's memory), /bind-other and /bind-self, /attack-other, /hang,
//! /mib/N (N MiB of zeros, at most 16, for throughput), /quit.
//! The port is the first argument (default 8080).

// The libc socket calls answered in this process when the core starts it
// with tcp=own (its own TCP); otherwise the core's sockets, unchanged.
use apptcp as _;
use std::convert::Infallible;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper::{Request, Response, Version};
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto;
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use tokio::sync::Notify;

/// The level a program runs at on this architecture, and its `ret`
/// instruction (for `/exec-data`).
#[cfg(target_arch = "aarch64")]
const LEVEL: &str = "EL0";
#[cfg(target_arch = "aarch64")]
const RET: u32 = 0xd65f_03c0;
#[cfg(target_arch = "x86_64")]
const LEVEL: &str = "ring 3";
#[cfg(target_arch = "x86_64")]
const RET: u32 = 0xc3;

fn raw_syscall_efault() -> String {
    // Each of these asks the core to read or write memory the app may not touch.
    let mut out = String::new();
    let bad: [(&str, *const u8, usize); 4] = [
        ("core code", 0x4008_0000 as *const u8, 64),
        ("device registers", 0x0a00_0000 as *const u8, 64),
        ("dma region", 0x4100_0000 as *const u8, 64),
        ("wrapping length", 0x4800_0000 as *const u8, usize::MAX),
    ];
    for (name, p, len) in bad {
        let r = unsafe { libc::write(1, p as *const libc::c_void, len) };
        let e = std::io::Error::last_os_error().raw_os_error();
        let ok = r < 0 && e == Some(libc::EFAULT);
        out += &format!("{name}: {}\n", if ok { "refused" } else { "ALLOWED" });
    }
    out
}

struct State {
    hits: AtomicU64,
    quit: Notify,
    port: u16,
}

/// A spare spot in this process's memory (the far bottom of its 1 MiB
/// stack, which a request never reaches), and the marker `/plant` leaves there.
const RESIDUE_AT: usize = 0x4bf0_0000;
/// Between the mmap area and the stack: never mapped (the vDSO's page is
/// lower in the same gap, at `vmem::VDSO`).
const UNMAPPED: usize = 0x4be8_0000;

/// The page map from the inside: partial munmap, mprotect, W^X, and the core
/// refusing to touch pages the app itself could not.
///
/// Other threads of this process map and unmap pages while this runs (the
/// tokio workers, the allocator), and a page this function has unmapped is
/// the first one they may be given: the hole in the middle of its three, or
/// any page it unmaps. So it never acts on a page it has given back, except
/// once, in the very next call, to see that it is gone (and it looks again,
/// on a new mapping, if someone had taken it: `write` then succeeds). An
/// mprotect or a munmap of such a page would change another thread's page
/// (a thread then wrote into a read-only page and the core restarted the
/// app; found in CI under KVM, where the threads interleave differently).
/// What the core must refuse as unmapped is checked at `UNMAPPED`, which no
/// thread can have.
fn pagemap_checks() -> String {
    use libc::*;
    let mut out = String::new();
    let mut check = |name: &str, ok: bool| out += &format!("{name}: {}\n", if ok { "ok" } else { "BAD" });
    unsafe {
        let mut p = std::ptr::null_mut::<u8>();
        let (mut mapped, mut zero, mut gone, mut survive) = (false, false, false, false);
        for _ in 0..8 {
            p = mmap(std::ptr::null_mut(), 3 * 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0) as *mut u8;
            mapped = p as isize != -1;
            if !mapped {
                break;
            }
            zero = (0..3 * 4096).all(|i| *p.add(i) == 0);
            for i in 0..3 { *p.add(i * 4096) = 7; }
            let unmapped = munmap(p.add(4096) as *mut c_void, 4096) == 0;
            // The very next call: the page is still ours to find gone.
            gone = unmapped && write(1, p.add(4096) as *const c_void, 16) < 0 && *__errno_location() == EFAULT;
            survive = *p == 7 && *p.add(2 * 4096) == 7;
            if gone {
                break;
            }
            // Someone was given the hole: put back only our own pages and go again.
            munmap(p as *mut c_void, 4096);
            munmap(p.add(2 * 4096) as *mut c_void, 4096);
        }
        check("mmap 3 pages", mapped);
        check("fresh pages read as zero", zero);
        check("munmap the middle page", gone);
        check("the core refuses to read an unmapped page for us", gone);
        check("the pages around it survive", survive);
        check("mprotect read-only", mprotect(p as *mut c_void, 4096, PROT_READ) == 0);
        check("still readable", *p == 7);
        check("the core refuses to write a read-only page for us", getrandom(p as *mut c_void, 16, 0) < 0 && *__errno_location() == EFAULT);
        check("mprotect to write+exec refused (W^X)", mprotect(p as *mut c_void, 4096, PROT_READ | PROT_WRITE | PROT_EXEC) < 0 && *__errno_location() == EACCES);
        let wx = mmap(std::ptr::null_mut(), 4096, PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        check("mmap write+exec refused (W^X)", wx as isize == -1 && *__errno_location() == EACCES);
        check("mprotect an unmapped page refused", mprotect(UNMAPPED as *mut c_void, 4096, PROT_READ) < 0);
        // Our own pages, one at a time: the hole is not ours any more.
        munmap(p as *mut c_void, 4096);
        munmap(p.add(2 * 4096) as *mut c_void, 4096);
        let q = mmap(std::ptr::null_mut(), 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0) as *mut u8;
        check("a reused page reads as zero", q as isize != -1 && *q == 0);
        munmap(q as *mut c_void, 4096);
    }
    out
}
const RESIDUE: u64 = 0x2145_5544_4953_4552; // "RESIDUE!"

/// Lives in this process's own memory: another process has its own copy.
static POKES: AtomicU64 = AtomicU64::new(0);

/// The largest /mib/N.
const MIB_MAX: usize = 16;

async fn route(st: Arc<State>, req: Request<Incoming>) -> Result<Response<Full<Bytes>>, Infallible> {
    let hits = st.hits.fetch_add(1, Ordering::Relaxed) + 1;
    let path = req.uri().path();
    // /mib/N: N MiB (at most 16) of zeros, for throughput: one buffer made
    // at the first request, handed out by reference after that.
    if let Some(n) = path.strip_prefix("/mib/").and_then(|n| n.parse::<usize>().ok()) {
        static BLOB: std::sync::OnceLock<Bytes> = std::sync::OnceLock::new();
        let blob = BLOB.get_or_init(|| Bytes::from(vec![0u8; MIB_MAX << 20]));
        return Ok(Response::new(Full::new(blob.slice(..n.min(MIB_MAX) << 20))));
    }
    let body: Vec<u8> = match path {
        "/" => {
            let v = match req.version() {
                Version::HTTP_2 => "HTTP/2",
                _ => "HTTP/1.1",
            };
            format!("Hello from tokio and hyper at {LEVEL} under the verified core\nprotocol: {v}\nport: {}\nrequests: {hits}\n", st.port).into_bytes()
        }
        "/poke" => format!("pokes: {}\n", POKES.fetch_add(1, Ordering::Relaxed) + 1).into_bytes(),
        "/peek" => format!("pokes: {}\n", POKES.load(Ordering::Relaxed)).into_bytes(),
        // Bind a port: another process's, or our own again.
        "/bind-other" | "/bind-self" => {
            let port = if path == "/bind-self" { st.port } else if st.port == 8080 { 8081 } else { 8080 };
            let r = match std::net::TcpListener::bind(("0.0.0.0", port)) {
                Ok(_) => String::from("bound"),
                Err(e) => format!("refused: errno {}", e.raw_os_error().unwrap_or(0)),
            };
            format!("bind {port}: {r}\n").into_bytes()
        }
        // The physical memory where another process lives is not in our address space.
        "/attack-other" => {
            let v = unsafe { std::ptr::read_volatile(0x4c00_0000 as *const u8) };
            format!("read another process's memory: {v}\n").into_bytes()
        }
        "/scratch" => {
            // Scratch space is the ephemeral overlay: it starts empty on every run.
            let _ = std::fs::create_dir("/tmp");
            let n = std::fs::read_to_string("/tmp/count").ok().and_then(|s| s.trim().parse::<u64>().ok()).unwrap_or(0) + 1;
            let wrote = std::fs::write("/tmp/count", n.to_string()).is_ok();
            let motd = std::fs::read_to_string("/etc/motd").unwrap_or_default();
            format!("scratch count: {n} (written: {wrote})\nbase image says: {motd}").into_bytes()
        }
        // Leave a marker in a spare corner of our own memory (inside our
        // window, above anything the core hands out), then look for it. After
        // a restart the core must have wiped our memory: no marker.
        "/pagemap" => pagemap_checks().into_bytes(),
        // Each of these faults; the core contains it and restarts us.
        "/read-unmapped" => {
            let v = unsafe { std::ptr::read_volatile(UNMAPPED as *const u8) };
            format!("read an unmapped page: {v}\n").into_bytes()
        }
        "/write-ro" => unsafe {
            let p = libc::mmap(std::ptr::null_mut(), 4096, libc::PROT_READ, libc::MAP_PRIVATE | libc::MAP_ANONYMOUS, -1, 0) as *mut u8;
            std::ptr::write_volatile(p, 1);
            b"wrote a read-only page\n".to_vec()
        },
        "/exec-data" => unsafe {
            // A `ret` instruction in a read-write page, then a call into it.
            let p = libc::mmap(std::ptr::null_mut(), 4096, libc::PROT_READ | libc::PROT_WRITE, libc::MAP_PRIVATE | libc::MAP_ANONYMOUS, -1, 0) as *mut u32;
            std::ptr::write_volatile(p, RET);
            let f: extern "C" fn() = std::mem::transmute(p);
            f();
            b"ran code from a writable page\n".to_vec()
        },
        "/plant" => {
            unsafe { std::ptr::write_volatile(RESIDUE_AT as *mut u64, RESIDUE) };
            b"planted\n".to_vec()
        }
        "/residue" => {
            let v = unsafe { std::ptr::read_volatile(RESIDUE_AT as *const u64) };
            format!("residue: {}\n", if v == RESIDUE { "found" } else { "none" }).into_bytes()
        }
        "/big" => (0..256 * 1024).map(|i| (i % 251) as u8).collect(),
        "/attack-syscalls" => raw_syscall_efault().into_bytes(),
        "/attack" => {
            let v = unsafe { std::ptr::read_volatile(0x4008_0000 as *const u8) };
            format!("read core memory: {v}\n").into_bytes()
        }
        "/panic" => panic!("requested panic"),
        "/hang" => loop {
            std::hint::spin_loop();
        },
        "/quit" => {
            st.quit.notify_one();
            b"bye\n".to_vec()
        }
        _ => b"not found\n".to_vec(),
    };
    Ok(Response::new(Full::new(Bytes::from(body))))
}

/// TLS with ALPN (h2, http/1.1). The certificate and key are DER files in the
/// base image; the crypto is pure Rust, so it builds without a C compiler.
fn tls_acceptor() -> Option<TlsAcceptor> {
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};
    let cert = std::fs::read("/etc/tls/cert.der").ok()?;
    let key = std::fs::read("/etc/tls/key.der").ok()?;
    let key = PrivateKeyDer::try_from(key).ok()?;
    let mut cfg = rustls::ServerConfig::builder_with_provider(Arc::new(rustls_rustcrypto::provider()))
        .with_safe_default_protocol_versions()
        .ok()?
        .with_no_client_auth()
        .with_single_cert(vec![CertificateDer::from(cert)], key)
        .map_err(|e| println!("web: tls config: {e}"))
        .ok()?;
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Some(TlsAcceptor::from(Arc::new(cfg)))
}

fn main() {
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    rt.block_on(async {
        let port: u16 = std::env::args().nth(1).and_then(|p| p.parse().ok()).unwrap_or(8080);
        let l = TcpListener::bind(("0.0.0.0", port)).await.unwrap();
        println!("web: tokio+hyper listening on {} (HTTP/1.1 and h2c)", l.local_addr().unwrap());
        let st = Arc::new(State { hits: AtomicU64::new(0), quit: Notify::new(), port });
        // Optional second listener (argv[2]): the same service over TLS.
        let tls_port: Option<u16> = std::env::args().nth(2).and_then(|p| p.parse().ok());
        let tls = match (tls_port, tls_acceptor()) {
            (Some(p), Some(acc)) => {
                let tl = TcpListener::bind(("0.0.0.0", p)).await.unwrap();
                println!("web: TLS listening on {} (ALPN h2, http/1.1)", tl.local_addr().unwrap());
                let st = st.clone();
                tokio::spawn(async move {
                    loop {
                        match tl.accept().await {
                            Ok((s, _)) => {
                                let (st, acc) = (st.clone(), acc.clone());
                                tokio::spawn(async move {
                                    let Ok(t) = acc.accept(s).await else { return };
                                    let svc = service_fn(move |req| route(st.clone(), req));
                                    let _ = auto::Builder::new(TokioExecutor::new())
                                        .serve_connection(TokioIo::new(t), svc)
                                        .await;
                                });
                            }
                            Err(_) => tokio::time::sleep(Duration::from_millis(10)).await,
                        }
                    }
                });
                true
            }
            (Some(_), None) => { println!("web: no usable certificate in /etc/tls"); false }
            _ => false,
        };
        let _ = tls;
        loop {
            tokio::select! {
                _ = st.quit.notified() => {
                    // Let the response out before the process ends.
                    tokio::time::sleep(Duration::from_millis(300)).await;
                    println!("web: quit requested");
                    return;
                }
                r = l.accept() => match r {
                    Ok((s, _)) => {
                        let st = st.clone();
                        tokio::spawn(async move {
                            let svc = service_fn(move |req| route(st.clone(), req));
                            let _ = auto::Builder::new(TokioExecutor::new())
                                .serve_connection(TokioIo::new(s), svc)
                                .await;
                        });
                    }
                    // Out of sockets (the core's cap) or a transient error: back off.
                    Err(_) => tokio::time::sleep(Duration::from_millis(10)).await,
                },
            }
        }
    });
}
