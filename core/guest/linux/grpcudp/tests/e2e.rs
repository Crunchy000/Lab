//! Every kind of gRPC call over UDP on this machine, with what goes wrong
//! on a real network: lost packets, a server that restarts, deadlines,
//! certificates that do not match.

use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};

use grpcudp::echo::echo_client::EchoClient;
use grpcudp::echo::echo_server::EchoServer;
use grpcudp::echo::{EchoRequest, StreamRequest};
use grpcudp::socket::{Lossy, Plain, Shared};
use grpcudp::{Channel, ClientAuth, Identity, Router, Server, Trust};
use tonic::Code;

const BIG: usize = 64 << 20;

fn router(svc: grpcudp::echo::Service) -> Router {
    Router::new().add_service(EchoServer::new(svc).max_decoding_message_size(BIG).max_encoding_message_size(BIG))
}

struct Running {
    addr: SocketAddr,
    cert: Vec<u8>,
    svc: grpcudp::echo::Service,
    stop: Option<tokio::sync::oneshot::Sender<()>>,
    done: tokio::task::JoinHandle<()>,
}

impl Running {
    async fn stop(mut self) {
        let _ = self.stop.take().unwrap().send(());
        let _ = self.done.await;
    }
}

async fn start_with(id: Identity, auth: ClientAuth, bind: SocketAddr, sock: Option<Arc<dyn grpcudp::quinn::AsyncUdpSocket>>) -> Running {
    let cert = id.cert_der().to_vec();
    let mut b = Server::builder(id).client_auth(auth);
    if let Some(s) = sock {
        b = b.socket(s);
    }
    let server = b.bind(bind).unwrap();
    let addr = server.local_addr().unwrap();
    let svc = grpcudp::echo::Service::default();
    let (tx, rx) = tokio::sync::oneshot::channel();
    let r = router(svc.clone());
    let done = tokio::spawn(async move {
        server
            .serve_with_shutdown(r, async move {
                let _ = rx.await;
            })
            .await
            .unwrap();
    });
    Running { addr, cert, svc, stop: Some(tx), done }
}

async fn start() -> Running {
    start_with(Identity::self_signed(&["localhost"]).unwrap(), ClientAuth::None, "127.0.0.1:0".parse().unwrap(), None).await
}

fn client(ch: Channel) -> EchoClient<Channel> {
    EchoClient::new(ch).max_decoding_message_size(BIG).max_encoding_message_size(BIG)
}

async fn connect(s: &Running) -> EchoClient<Channel> {
    client(Channel::builder(Trust::Pinned(vec![s.cert.clone()])).connect(s.addr).await.unwrap())
}

fn req(payload: &[u8]) -> EchoRequest {
    EchoRequest { payload: payload.to_vec(), delay_ms: 0, fail_code: 0 }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unary_and_caller_address() {
    let s = start().await;
    let mut c = connect(&s).await;
    let r = c.unary(req(b"hello")).await.unwrap().into_inner();
    assert_eq!(r.payload, b"hello");
    assert!(r.peer.starts_with("127.0.0.1:"), "{}", r.peer);
    // The same connection carries the next call.
    let r = c.unary(req(b"again")).await.unwrap().into_inner();
    assert_eq!((r.payload.as_slice(), r.seq), (&b"again"[..], 1));
    s.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn server_streaming() {
    let s = start().await;
    let mut c = connect(&s).await;
    let mut st = c.server_stream(StreamRequest { count: 1000, size: 1024 }).await.unwrap().into_inner();
    let mut n = 0u64;
    while let Some(m) = st.message().await.unwrap() {
        assert_eq!(m.seq, n);
        assert_eq!(m.payload, vec![(n % 251) as u8; 1024]);
        n += 1;
    }
    assert_eq!(n, 1000);
    s.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn client_streaming() {
    let s = start().await;
    let mut c = connect(&s).await;
    let msgs: Vec<EchoRequest> = (0..200u32).map(|i| req(&i.to_le_bytes())).collect();
    let want: Vec<u8> = msgs.iter().flat_map(|m| m.payload.clone()).collect();
    let r = c.client_stream(futures_util::stream::iter(msgs)).await.unwrap().into_inner();
    assert_eq!(r.seq, 200);
    assert_eq!(r.payload, want);
    s.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bidi_ping_pong() {
    let s = start().await;
    let mut c = connect(&s).await;
    let (tx, rx) = tokio::sync::mpsc::channel::<EchoRequest>(1);
    let out = futures_util::stream::unfold(rx, |mut rx| async move { rx.recv().await.map(|v| (v, rx)) });
    let mut replies = c.bidi(out).await.unwrap().into_inner();
    // Each reply comes before the next request is sent: the two directions
    // really are open at once.
    for i in 0..100u32 {
        tx.send(req(&i.to_le_bytes())).await.unwrap();
        let m = replies.message().await.unwrap().unwrap();
        assert_eq!((m.payload, m.seq), (i.to_le_bytes().to_vec(), i as u64));
    }
    drop(tx);
    assert!(replies.message().await.unwrap().is_none());
    s.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn large_message() {
    let s = start().await;
    let mut c = connect(&s).await;
    let payload: Vec<u8> = (0..32usize << 20).map(|i| (i * 7 % 256) as u8).collect();
    let t = Instant::now();
    let r = c.unary(req(&payload)).await.unwrap().into_inner();
    assert!(r.payload == payload);
    eprintln!("32 MiB there and back in {:?}", t.elapsed());
    s.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn status_codes_and_messages() {
    let s = start().await;
    let mut c = connect(&s).await;
    for code in [Code::NotFound, Code::InvalidArgument, Code::PermissionDenied, Code::Internal] {
        let e = c.unary(EchoRequest { payload: vec![], delay_ms: 0, fail_code: code as u32 }).await.unwrap_err();
        assert_eq!(e.code(), code);
        assert_eq!(e.message(), format!("failed as asked ({})", code as u32));
    }
    // A failure in the middle of a bidirectional stream ends it with that status.
    let msgs = vec![req(b"a"), EchoRequest { payload: vec![], delay_ms: 0, fail_code: Code::Aborted as u32 }, req(b"c")];
    let mut st = c.bidi(futures_util::stream::iter(msgs)).await.unwrap().into_inner();
    assert_eq!(st.message().await.unwrap().unwrap().payload, b"a");
    let e = st.message().await.unwrap_err();
    assert_eq!(e.code(), Code::Aborted, "{e:?}");
    // The channel still works afterwards.
    assert_eq!(c.unary(req(b"ok")).await.unwrap().into_inner().payload, b"ok");
    s.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn deadline() {
    let s = start().await;
    let mut c = connect(&s).await;
    let mut r = tonic::Request::new(EchoRequest { payload: b"slow".to_vec(), delay_ms: 3000, fail_code: 0 });
    r.set_timeout(Duration::from_millis(200));
    let t = Instant::now();
    let e = c.unary(r).await.unwrap_err();
    assert_eq!(e.code(), Code::DeadlineExceeded);
    assert!(t.elapsed() < Duration::from_millis(1500), "{:?}", t.elapsed());
    // A call within its deadline is unaffected.
    let mut r = tonic::Request::new(EchoRequest { payload: b"quick".to_vec(), delay_ms: 10, fail_code: 0 });
    r.set_timeout(Duration::from_secs(5));
    assert_eq!(c.unary(r).await.unwrap().into_inner().payload, b"quick");
    s.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn many_calls_at_once() {
    let s = start().await;
    let c = connect(&s).await;
    let t = Instant::now();
    let mut tasks = Vec::new();
    for i in 0..500u32 {
        let mut c = c.clone();
        tasks.push(tokio::spawn(async move { c.unary(EchoRequest { payload: i.to_le_bytes().to_vec(), delay_ms: 20, fail_code: 0 }).await.map(|r| r.into_inner().payload) }));
    }
    for (i, t) in tasks.into_iter().enumerate() {
        assert_eq!(t.await.unwrap().unwrap(), (i as u32).to_le_bytes());
    }
    // 500 calls of 20 ms each, 256 at a time on one connection: well
    // under the 10 s they would take one after another.
    assert!(t.elapsed() < Duration::from_secs(5), "{:?}", t.elapsed());
    s.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unknown_service() {
    let id = Identity::self_signed(&["localhost"]).unwrap();
    let cert = id.cert_der().to_vec();
    let server = Server::builder(id).bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let addr = server.local_addr().unwrap();
    tokio::spawn(server.serve(Router::new()));
    let mut c = client(Channel::builder(Trust::Pinned(vec![cert])).connect(addr).await.unwrap());
    assert_eq!(c.unary(req(b"x")).await.unwrap_err().code(), Code::Unimplemented);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wrong_certificate_is_refused() {
    let s = start().await;
    let other = Identity::self_signed(&["localhost"]).unwrap();
    let r = Channel::builder(Trust::Pinned(vec![other.cert_der().to_vec()])).connect(s.addr).await;
    assert!(r.is_err());
    // With a CA list instead of a pin, a self-signed certificate that is not
    // in it is refused too.
    let r = Channel::builder(Trust::Roots(vec![other.cert_der().to_vec()])).connect(s.addr).await;
    assert!(r.is_err());
    // And a lazy channel reports it on the call, as UNAVAILABLE.
    let ch = Channel::builder(Trust::Pinned(vec![other.cert_der().to_vec()])).connect_lazy(s.addr).unwrap();
    assert_eq!(client(ch).unary(req(b"x")).await.unwrap_err().code(), Code::Unavailable);
    s.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn client_certificates() {
    let primary = Identity::self_signed(&["primary"]).unwrap();
    let stranger = Identity::self_signed(&["stranger"]).unwrap();
    let s = start_with(Identity::self_signed(&["replica"]).unwrap(), ClientAuth::Pinned(vec![primary.cert_der().to_vec()]), "127.0.0.1:0".parse().unwrap(), None).await;
    let trust = Trust::Pinned(vec![s.cert.clone()]);
    // No certificate, or the wrong one: no call gets through.
    let ch = Channel::builder(trust.clone()).connect_lazy(s.addr).unwrap();
    assert!(client(ch).unary(req(b"x")).await.is_err());
    let ch = Channel::builder(trust.clone()).identity(stranger).connect_lazy(s.addr).unwrap();
    assert!(client(ch).unary(req(b"x")).await.is_err());
    // The pinned client's do.
    let ch = Channel::builder(trust).identity(primary).connect(s.addr).await.unwrap();
    assert_eq!(client(ch).unary(req(b"x")).await.unwrap().into_inner().payload, b"x");
    assert_eq!(s.svc.calls.load(Ordering::Relaxed), 1);
    s.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ten_percent_loss_each_way() {
    let ssock = Arc::new(Lossy::new(Shared(Arc::new(Plain::bind("127.0.0.1:0".parse().unwrap()).unwrap())), 100, 7));
    let s = start_with(Identity::self_signed(&["localhost"]).unwrap(), ClientAuth::None, "127.0.0.1:0".parse().unwrap(), Some(ssock.clone())).await;
    let csock = Arc::new(Lossy::new(Shared(Arc::new(Plain::bind("127.0.0.1:0".parse().unwrap()).unwrap())), 100, 11));
    let ch = Channel::builder(Trust::Pinned(vec![s.cert.clone()])).socket(csock.clone()).connect(s.addr).await.unwrap();
    let mut c = client(ch);
    for i in 0..100u32 {
        assert_eq!(c.unary(req(&i.to_le_bytes())).await.unwrap().into_inner().payload, i.to_le_bytes());
    }
    let payload: Vec<u8> = (0..4usize << 20).map(|i| (i % 253) as u8).collect();
    let t = Instant::now();
    assert!(c.unary(req(&payload)).await.unwrap().into_inner().payload == payload);
    let (cs, cd) = (csock.sent.load(Ordering::Relaxed), csock.dropped.load(Ordering::Relaxed));
    let (ss, sd) = (ssock.sent.load(Ordering::Relaxed), ssock.dropped.load(Ordering::Relaxed));
    eprintln!("client sent {cs} datagrams, {cd} dropped; server sent {ss}, {sd} dropped; 4 MiB both ways in {:?}", t.elapsed());
    assert!(cd > 0 && sd > 100);
    s.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn server_restart() {
    let id = Identity::self_signed(&["localhost"]).unwrap();
    let s = start_with(id.clone(), ClientAuth::None, "127.0.0.1:0".parse().unwrap(), None).await;
    let addr = s.addr;
    let mut c = connect(&s).await;
    assert_eq!(c.unary(req(b"before")).await.unwrap().into_inner().payload, b"before");
    let t = Instant::now();
    s.stop().await;
    eprintln!("stopped in {:?}", t.elapsed());
    // Down: a call fails (and does not hang).
    let mut r = tonic::Request::new(req(b"down"));
    r.set_timeout(Duration::from_secs(2));
    let t = Instant::now();
    assert!(c.unary(r).await.is_err());
    eprintln!("down: failed in {:?}", t.elapsed());
    // Back on the same port, with the same certificate: the channel connects
    // again by itself.
    let s = start_with(id, ClientAuth::None, addr, None).await;
    let mut ok = false;
    for _ in 0..5 {
        let mut r = tonic::Request::new(req(b"after"));
        r.set_timeout(Duration::from_secs(2));
        let t = Instant::now();
        let r = c.unary(r).await;
        eprintln!("after the restart: {:?} in {:?}", r.as_ref().map(|_| ()), t.elapsed());
        if let Ok(r) = r {
            assert_eq!(r.into_inner().payload, b"after");
            ok = true;
            break;
        }
    }
    assert!(ok, "no call got through after the restart");
    let t = Instant::now();
    s.stop().await;
    eprintln!("stopped again in {:?}", t.elapsed());
}

#[test]
fn blocking_with_a_poll_loop() {
    // A server in a runtime of its own, as another program would be.
    let srt = grpcudp::blocking::Runtime::new().unwrap();
    let id = Identity::self_signed(&["localhost"]).unwrap();
    let cert = id.cert_der().to_vec();
    let server = srt.block_on(async { Server::builder(id).bind("127.0.0.1:0".parse().unwrap()) }).unwrap();
    let addr = server.local_addr().unwrap();
    srt.spawn(async move {
        let _ = server.serve(router(grpcudp::echo::Service::default())).await;
    });

    // The program: no async code of its own.
    let rt = grpcudp::blocking::Runtime::new().unwrap();
    let ch = rt.block_on(Channel::builder(Trust::Pinned(vec![cert])).connect(addr)).unwrap();
    let mut c = client(ch);
    assert_eq!(rt.block_on(c.unary(req(b"waited"))).unwrap().into_inner().payload, b"waited");

    let inbox = grpcudp::blocking::Inbox::new().unwrap();
    for i in 0..10u32 {
        let mut c = c.clone();
        rt.start(&inbox, async move { c.unary(EchoRequest { payload: i.to_le_bytes().to_vec(), delay_ms: 50, fail_code: 0 }).await.map(|r| r.into_inner().payload) });
    }
    let mut got = Vec::new();
    let t = Instant::now();
    while got.len() < 10 && t.elapsed() < Duration::from_secs(10) {
        let mut p = libc::pollfd { fd: inbox.fd(), events: libc::POLLIN, revents: 0 };
        let r = unsafe { libc::poll(&mut p, 1, 1000) };
        assert!(r >= 0);
        for v in inbox.drain() {
            got.push(u32::from_le_bytes(v.unwrap().try_into().unwrap()));
        }
    }
    got.sort();
    assert_eq!(got, (0..10).collect::<Vec<_>>());
}
