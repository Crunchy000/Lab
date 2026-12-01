//! An ordinary tokio + hyper server (current-thread runtime) running at EL0
//! under the isolation core. It speaks HTTP/1.1 and HTTP/2 (cleartext, prior
//! knowledge, `h2c`) on the same port. Nothing here knows about the core: it
//! uses std, tokio and sockets, which reach the core as Linux syscalls on
//! smoltcp.
//!
//! Routes: / and /big (a 256 KiB body), /panic, /attack (reads core memory),
//! /attack-syscalls (bad pointers, each must fail EFAULT), /scratch (a
//! counter in the ephemeral overlay), /poke and /peek (a counter in this
//! process's memory), /bind-other and /bind-self, /attack-other, /hang, /quit.
//! The port is the first argument (default 8080).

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

/// A spare spot in this process's memory window (between the mmap area and
/// the stack), and the marker `/plant` leaves there.
const RESIDUE_AT: usize = 0x4be8_0000;
const RESIDUE: u64 = 0x2145_5544_4953_4552; // "RESIDUE!"

/// Lives in this process's own memory: another process has its own copy.
static POKES: AtomicU64 = AtomicU64::new(0);

async fn route(st: Arc<State>, req: Request<Incoming>) -> Result<Response<Full<Bytes>>, Infallible> {
    let hits = st.hits.fetch_add(1, Ordering::Relaxed) + 1;
    let path = req.uri().path();
    let body: Vec<u8> = match path {
        "/" => {
            let v = match req.version() {
                Version::HTTP_2 => "HTTP/2",
                _ => "HTTP/1.1",
            };
            format!("Hello from tokio and hyper at EL0 under the verified core\nprotocol: {v}\nport: {}\nrequests: {hits}\n", st.port).into_bytes()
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
