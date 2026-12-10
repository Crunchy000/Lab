//! The client: a [`Channel`] is one QUIC connection to one server, opened
//! on first use and again whenever it has closed. Every call is a stream of
//! that connection, so calls run side by side without waiting on each
//! other. A `Channel` is what tonic's generated clients take
//! (`EchoClient::new(channel)`), and cloning it shares the connection.

use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use http_body_util::BodyExt;
use quinn::AsyncUdpSocket;
use tonic::Status;

use crate::body::{status_of, RecvBody};
use crate::{deadline, socket, tls, Error, Identity, Transport, Trust};

/// Settings for a [`Channel`].
pub struct ChannelBuilder {
    trust: Trust,
    identity: Option<Identity>,
    server_name: String,
    transport: Transport,
    socket: Option<Arc<dyn AsyncUdpSocket>>,
    local: SocketAddr,
    connect_timeout: Duration,
}

impl ChannelBuilder {
    /// Present this certificate to servers that ask for one.
    pub fn identity(mut self, id: Identity) -> Self {
        self.identity = Some(id);
        self
    }

    /// The name the server's certificate must carry with [`Trust::Roots`]
    /// (default `localhost`). Pinned certificates are taken whatever their
    /// names.
    pub fn server_name(mut self, name: &str) -> Self {
        self.server_name = name.to_string();
        self
    }

    pub fn transport(mut self, t: Transport) -> Self {
        self.transport = t;
        self
    }

    /// Bind the channel's socket to this address (default 0.0.0.0:0, any
    /// free port).
    pub fn local_addr(mut self, a: SocketAddr) -> Self {
        self.local = a;
        self
    }

    /// Use this socket instead of binding one.
    pub fn socket(mut self, s: Arc<dyn AsyncUdpSocket>) -> Self {
        self.socket = Some(s);
        self
    }

    /// How long a QUIC handshake may take (default 5 s).
    pub fn connect_timeout(mut self, d: Duration) -> Self {
        self.connect_timeout = d;
        self
    }

    /// A channel that connects on its first call (inside a tokio runtime).
    pub fn connect_lazy(self, addr: SocketAddr) -> Result<Channel, Error> {
        let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls::client_config(&self.trust, self.identity.as_ref())?)?;
        let mut cfg = quinn::ClientConfig::new(Arc::new(crypto));
        cfg.transport_config(Arc::new(self.transport.quinn()?));
        let sock: Arc<dyn AsyncUdpSocket> = match self.socket {
            Some(s) => s,
            None => Arc::new(socket::Plain::bind(self.local)?),
        };
        let mut endpoint = quinn::Endpoint::new_with_abstract_socket(quinn::EndpointConfig::default(), None, sock, Arc::new(quinn::TokioRuntime))?;
        endpoint.set_default_client_config(cfg);
        let authority = http::uri::Authority::try_from(self.server_name.as_str())?;
        Ok(Channel {
            inner: Arc::new(Inner { endpoint, addr, server_name: self.server_name, authority, live: tokio::sync::Mutex::new(None), connect_timeout: self.connect_timeout }),
        })
    }

    /// A channel, connected now: fails if the server cannot be reached or
    /// is not trusted.
    pub async fn connect(self, addr: SocketAddr) -> Result<Channel, Error> {
        let ch = self.connect_lazy(addr)?;
        ch.inner.live().await.map_err(Box::new)?;
        Ok(ch)
    }
}

#[derive(Clone)]
struct Live {
    quic: quinn::Connection,
    send: h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
}

struct Inner {
    endpoint: quinn::Endpoint,
    addr: SocketAddr,
    server_name: String,
    authority: http::uri::Authority,
    live: tokio::sync::Mutex<Option<Live>>,
    connect_timeout: Duration,
}

/// A connection to one server, for tonic's generated clients.
#[derive(Clone)]
pub struct Channel {
    inner: Arc<Inner>,
}

impl Channel {
    pub fn builder(trust: Trust) -> ChannelBuilder {
        ChannelBuilder {
            trust,
            identity: None,
            server_name: "localhost".into(),
            transport: Transport::default(),
            socket: None,
            local: SocketAddr::from(([0, 0, 0, 0], 0)),
            connect_timeout: Duration::from_secs(5),
        }
    }

    /// The server's address.
    pub fn addr(&self) -> SocketAddr {
        self.inner.addr
    }

    /// The QUIC connection now open, if any (its statistics: round-trip
    /// time, packets lost).
    pub async fn connection(&self) -> Option<quinn::Connection> {
        self.inner.live.lock().await.as_ref().map(|l| l.quic.clone())
    }

    /// Close the connection; the next call opens a new one.
    pub async fn close(&self) {
        if let Some(l) = self.inner.live.lock().await.take() {
            l.quic.close(quinn::VarInt::from_u32(0), b"closed");
        }
    }
}

impl Inner {
    async fn live(&self) -> Result<Live, Status> {
        let mut g = self.live.lock().await;
        if let Some(l) = g.as_ref() {
            if l.quic.close_reason().is_none() {
                return Ok(l.clone());
            }
        }
        *g = None;
        let unavailable = |e: &dyn std::fmt::Display| Status::unavailable(format!("{}: {e}", self.addr));
        let connecting = self.endpoint.connect(self.addr, &self.server_name).map_err(|e| unavailable(&e))?;
        let quic = match tokio::time::timeout(self.connect_timeout, connecting).await {
            Err(_) => return Err(unavailable(&"no answer to the QUIC handshake")),
            Ok(r) => r.map_err(|e| unavailable(&e))?,
        };
        let (mut driver, send) = h3::client::new(h3_quinn::Connection::new(quic.clone())).await.map_err(|e| unavailable(&e))?;
        tokio::spawn(async move {
            let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
        });
        let l = Live { quic, send };
        *g = Some(l.clone());
        Ok(l)
    }

    async fn forget(&self, quic: &quinn::Connection) {
        let mut g = self.live.lock().await;
        if g.as_ref().is_some_and(|l| l.quic.stable_id() == quic.stable_id()) {
            *g = None;
        }
    }

    async fn call(self: Arc<Self>, req: http::Request<tonic::body::Body>) -> Result<http::Response<RecvBody>, Status> {
        let (parts, body) = req.into_parts();
        let pq = parts.uri.path_and_query().cloned().unwrap_or_else(|| http::uri::PathAndQuery::from_static("/"));
        let uri = http::Uri::builder().scheme("https").authority(self.authority.clone()).path_and_query(pq).build().map_err(|e| Status::internal(e.to_string()))?;
        let head = || {
            let mut r = http::Request::new(());
            *r.method_mut() = parts.method.clone();
            *r.uri_mut() = uri.clone();
            *r.headers_mut() = parts.headers.clone();
            r
        };
        // A connection found closed when the call starts is replaced once:
        // nothing of the call has been sent yet.
        let mut stream = None;
        for attempt in 0..2 {
            let l = self.live().await?;
            let mut send = l.send.clone();
            match send.send_request(head()).await {
                Ok(s) => {
                    stream = Some(s);
                    break;
                }
                Err(e) => {
                    self.forget(&l.quic).await;
                    if attempt == 1 {
                        return Err(status_of(e));
                    }
                }
            }
        }
        let (mut tx, mut rx) = stream.expect("set or returned").split();
        // The request body goes out while the response comes in (a
        // bidirectional call needs both at once).
        let pump = tokio::spawn(async move {
            let mut body = body;
            while let Some(f) = body.frame().await {
                match f {
                    Ok(f) => {
                        if let Ok(d) = f.into_data() {
                            if !d.is_empty() && tx.send_data(d).await.is_err() {
                                return;
                            }
                        }
                    }
                    Err(_) => {
                        tx.stop_stream(h3::error::Code::H3_REQUEST_CANCELLED);
                        return;
                    }
                }
            }
            let _ = tx.finish().await;
        });
        let guard = AbortOnDrop(pump.abort_handle());
        let resp = rx.recv_response().await.map_err(status_of)?;
        let (parts, ()) = resp.into_parts();
        Ok(http::Response::from_parts(parts, RecvBody::new(Guarded { rx, _guard: guard })))
    }
}

/// Stops sending the request body once the response body is dropped
/// (the call is over).
struct AbortOnDrop(tokio::task::AbortHandle);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

struct Guarded {
    rx: h3::client::RequestStream<h3_quinn::RecvStream, Bytes>,
    _guard: AbortOnDrop,
}

impl crate::body::Recv for Guarded {
    fn poll_data(&mut self, cx: &mut Context<'_>) -> Poll<Result<Option<Bytes>, h3::error::StreamError>> {
        crate::body::Recv::poll_data(&mut self.rx, cx)
    }
    fn poll_trailers(&mut self, cx: &mut Context<'_>) -> Poll<Result<Option<http::HeaderMap>, h3::error::StreamError>> {
        crate::body::Recv::poll_trailers(&mut self.rx, cx)
    }
}

impl tower::Service<http::Request<tonic::body::Body>> for Channel {
    type Response = http::Response<RecvBody>;
    type Error = Error;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Error>> + Send>>;

    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, req: http::Request<tonic::body::Body>) -> Self::Future {
        let inner = self.inner.clone();
        let wait = deadline::of(req.headers());
        Box::pin(async move {
            let call = inner.call(req);
            let r = match wait {
                Some(d) => tokio::time::timeout(d, call).await.unwrap_or_else(|_| Err(Status::deadline_exceeded("deadline exceeded"))),
                None => call.await,
            };
            r.map_err(|s| Box::new(s) as Error)
        })
    }
}
