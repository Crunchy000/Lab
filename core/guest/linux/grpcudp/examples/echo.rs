//! The echo service as a program, for trying grpcudp between two machines
//! (or the core and its host, `guest/grpcudp.sh`).
//!
//!   echo serve PORT CERT KEY [HTTP]
//!                                  serve until killed (CERT/KEY: DER or PEM;
//!                                  missing files are created, self-signed);
//!                                  with HTTP, also answer any HTTP/1.1
//!                                  request on that TCP port with the count
//!                                  of calls served
//!   echo call HOST:PORT CERT       run the checks against a server, print
//!                                  `ok` lines and timings, exit 1 on a failure
//!
//! CERT for `call` is the server's certificate, pinned.

#[cfg(all(target_os = "linux", target_env = "musl", any(target_arch = "aarch64", target_arch = "x86_64")))]
use apptcp as _;
use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::process::exit;
use std::time::{Duration, Instant};

use grpcudp::echo::echo_client::EchoClient;
use grpcudp::echo::echo_server::EchoServer;
use grpcudp::echo::{EchoRequest, StreamRequest};
use grpcudp::{Channel, Identity, Router, Server, Trust};
use tonic::Code;

const BIG: usize = 16 << 20;
/// How many checks `call` makes.
const CHECKS: u32 = 9;

fn usage() -> ! {
    eprintln!("usage: echo serve PORT CERT KEY [HTTP_PORT] | echo call HOST:PORT CERT");
    exit(2)
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).thread_stack_size(512 * 1024).enable_all().build().expect("runtime");
    match a.get(1).map(|s| s.as_str()) {
        Some("serve") if a.len() == 5 || a.len() == 6 => {
            let http = a.get(5).map(|p| p.parse().unwrap_or_else(|_| usage()));
            rt.block_on(serve(a[2].parse().unwrap_or_else(|_| usage()), &a[3], &a[4], http))
        }
        Some("call") if a.len() == 4 => {
            let ok = rt.block_on(call(a[2].parse().unwrap_or_else(|_| usage()), &a[3]));
            exit(if ok { 0 } else { 1 })
        }
        _ => usage(),
    }
}

async fn serve(port: u16, cert: &str, key: &str, http: Option<u16>) {
    let id = match Identity::load(cert, key) {
        Ok(id) => id,
        Err(_) => {
            let id = Identity::self_signed(&["localhost"]).expect("certificate");
            std::fs::write(cert, id.cert_der()).expect("write the certificate");
            std::fs::write(key, id.key_der()).expect("write the key");
            id
        }
    };
    let server = Server::builder(id).bind(SocketAddr::from(([0, 0, 0, 0], port))).expect("bind");
    eprintln!("grpcudp echo: serving on UDP {}", server.local_addr().unwrap());
    let echo = grpcudp::echo::Service::default();
    if let Some(p) = http {
        let l = tokio::net::TcpListener::bind(("0.0.0.0", p)).await.expect("listen on the HTTP port");
        eprintln!("grpcudp echo: HTTP on TCP {p}");
        let calls = echo.calls.clone();
        tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            while let Ok((mut s, _)) = l.accept().await {
                let calls = calls.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let _ = s.read(&mut buf).await;
                    let body = format!("grpcudp echo: {} calls answered\n", calls.load(Ordering::Relaxed));
                    let _ = s.write_all(format!("HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}", body.len()).as_bytes()).await;
                });
            }
        });
    }
    let svc = EchoServer::new(echo).max_decoding_message_size(BIG).max_encoding_message_size(BIG);
    server.serve(Router::new().add_service(svc)).await.expect("serve");
}

fn req(p: &[u8]) -> EchoRequest {
    EchoRequest { payload: p.to_vec(), delay_ms: 0, fail_code: 0 }
}

async fn call(addr: SocketAddr, cert: &str) -> bool {
    let cert = std::fs::read(cert).expect("read the server's certificate");
    // The server may still be starting: try for a while.
    let end = Instant::now() + Duration::from_secs(120);
    let ch = loop {
        match Channel::builder(Trust::Pinned(vec![cert.clone()])).connect(addr).await {
            Ok(ch) => break ch,
            Err(e) if Instant::now() > end => {
                println!("FAIL  no QUIC connection to {addr}: {e}");
                return false;
            }
            Err(_) => tokio::time::sleep(Duration::from_millis(500)).await,
        }
    };
    let mut c = EchoClient::new(ch.clone()).max_decoding_message_size(BIG).max_encoding_message_size(BIG);
    let (mut passed, mut failed) = (0, 0);
    let mut check = |cond: bool, what: String| {
        println!("{}  {what}", if cond { "ok  " } else { "FAIL" });
        if cond {
            passed += 1;
        } else {
            failed += 1;
        }
    };

    let r = c.unary(req(b"hello")).await;
    check(matches!(&r, Ok(r) if r.get_ref().payload == b"hello"), format!("unary call answered (server saw the caller as {})", r.as_ref().map(|r| r.get_ref().peer.clone()).unwrap_or_default()));

    let mut times = Vec::new();
    for i in 0..200u32 {
        let t = Instant::now();
        let r = c.unary(req(&i.to_le_bytes())).await;
        times.push(t.elapsed());
        if !matches!(&r, Ok(r) if r.get_ref().payload == i.to_le_bytes()) {
            check(false, format!("unary call {i}: {r:?}"));
            break;
        }
    }
    times.sort();
    check(times.len() == 200, format!("200 unary calls one after another: median {:?}, 99th percentile {:?}", times[times.len() / 2], times[times.len() * 99 / 100]));

    let t = Instant::now();
    let mut tasks = Vec::new();
    for i in 0..100u32 {
        let mut c = c.clone();
        tasks.push(tokio::spawn(async move { c.unary(req(&i.to_le_bytes())).await.map(|r| r.into_inner().payload) }));
    }
    let mut all = true;
    for (i, t) in tasks.into_iter().enumerate() {
        all &= matches!(t.await, Ok(Ok(p)) if p == (i as u32).to_le_bytes());
    }
    check(all, format!("100 calls at once on one connection, all answered in {:?}", t.elapsed()));

    let t = Instant::now();
    let r = c.server_stream(StreamRequest { count: 256, size: 4096 }).await;
    let mut n = 0u32;
    let mut good = r.is_ok();
    if let Ok(r) = r {
        let mut s = r.into_inner();
        while let Ok(Some(m)) = s.message().await {
            good &= m.payload == vec![(n % 251) as u8; 4096];
            n += 1;
        }
    }
    let dt = t.elapsed();
    check(good && n == 256, format!("server streaming: 256 messages of 4 KiB in order ({:?}, {:.1} MB/s)", dt, 1.048576 / dt.as_secs_f64()));

    let msgs: Vec<EchoRequest> = (0..64u32).map(|i| req(&[i as u8; 1000])).collect();
    let r = c.client_stream(futures_util::stream::iter(msgs)).await;
    check(matches!(&r, Ok(r) if r.get_ref().seq == 64 && r.get_ref().payload.len() == 64_000), "client streaming: 64 messages joined".into());

    let (tx, rx) = tokio::sync::mpsc::channel::<EchoRequest>(1);
    let out = futures_util::stream::unfold(rx, |mut rx| async move { rx.recv().await.map(|v| (v, rx)) });
    let mut good = false;
    if let Ok(r) = c.bidi(out).await {
        let mut s = r.into_inner();
        good = true;
        for i in 0..50u32 {
            let _ = tx.send(req(&i.to_le_bytes())).await;
            good &= matches!(s.message().await, Ok(Some(m)) if m.payload == i.to_le_bytes());
        }
    }
    drop(tx);
    check(good, "bidirectional: 50 requests each answered before the next is sent".into());

    let payload: Vec<u8> = (0..4usize << 20).map(|i| (i * 7 % 256) as u8).collect();
    let t = Instant::now();
    let r = c.unary(req(&payload)).await;
    let dt = t.elapsed();
    check(matches!(&r, Ok(r) if r.get_ref().payload == payload), format!("a 4 MiB message there and back byte for byte ({:?}, {:.1} MB/s each way)", dt, 4.194304 / dt.as_secs_f64()));

    let r = c.unary(EchoRequest { payload: vec![], delay_ms: 0, fail_code: Code::NotFound as u32 }).await;
    check(matches!(&r, Err(e) if e.code() == Code::NotFound), "a handler's error arrives as its gRPC status (NOT_FOUND)".into());

    let mut r = tonic::Request::new(EchoRequest { payload: vec![], delay_ms: 5000, fail_code: 0 });
    r.set_timeout(Duration::from_millis(300));
    let t = Instant::now();
    let r = c.unary(r).await;
    check(matches!(&r, Err(e) if e.code() == Code::DeadlineExceeded) && t.elapsed() < Duration::from_secs(2), format!("a 300 ms deadline ends a 5 s call ({:?})", t.elapsed()));

    if let Some(q) = ch.connection().await {
        let s = q.stats();
        println!("info  QUIC: rtt {:?}, {} packets sent, {} lost, {} datagrams received", q.rtt(), s.path.sent_packets, s.path.lost_packets, s.udp_rx.datagrams);
    }
    println!("echo: {passed} checks passed, {failed} failed");
    failed == 0 && passed == CHECKS
}
