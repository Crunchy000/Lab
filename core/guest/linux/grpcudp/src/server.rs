//! The server: QUIC connections in, HTTP/3 requests on each, every request
//! handed to the tonic service its path names.

use std::collections::HashMap;
use std::convert::Infallible;
use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;

use bytes::Bytes;
use http_body_util::BodyExt;
use quinn::AsyncUdpSocket;
use tonic::server::NamedService;
use tower::util::BoxCloneSyncService;
use tower::{Service, ServiceExt};

use crate::body::RecvBody;
use crate::{deadline, socket, tls, ClientAuth, Error, Identity, Transport};

type Svc = BoxCloneSyncService<http::Request<RecvBody>, http::Response<tonic::body::Body>, Infallible>;

/// The services one server offers, by name (`package.Service`).
#[derive(Clone, Default)]
pub struct Router {
    routes: HashMap<&'static str, Svc>,
}

impl Router {
    pub fn new() -> Self {
        Router::default()
    }

    /// Add a tonic-generated service (`FooServer::new(impl)`).
    pub fn add_service<S>(mut self, svc: S) -> Self
    where
        S: Service<http::Request<RecvBody>, Response = http::Response<tonic::body::Body>, Error = Infallible> + NamedService + Clone + Send + Sync + 'static,
        S::Future: Send + 'static,
    {
        self.routes.insert(S::NAME, BoxCloneSyncService::new(svc));
        self
    }

    fn route(&self, path: &str) -> Option<Svc> {
        // "/package.Service/Method"
        let name = path.strip_prefix('/')?.split('/').next()?;
        self.routes.get(name).cloned()
    }
}

/// What a handler can learn about its caller:
/// `req.extensions().get::<grpcudp::ConnInfo>()`.
#[derive(Clone, Debug)]
pub struct ConnInfo {
    /// The caller's address and port, as the packets came.
    pub remote: SocketAddr,
    /// The certificate (DER) the caller presented, if the server asked
    /// for one ([`ClientAuth`]); it has been checked.
    pub peer_cert: Option<Arc<Vec<u8>>>,
}

/// Settings for a [`Server`].
pub struct ServerBuilder {
    identity: Identity,
    client_auth: ClientAuth,
    transport: Transport,
    socket: Option<Arc<dyn AsyncUdpSocket>>,
}

impl ServerBuilder {
    /// Which clients to accept (default: any).
    pub fn client_auth(mut self, a: ClientAuth) -> Self {
        self.client_auth = a;
        self
    }

    pub fn transport(mut self, t: Transport) -> Self {
        self.transport = t;
        self
    }

    /// Use this socket instead of binding one.
    pub fn socket(mut self, s: Arc<dyn AsyncUdpSocket>) -> Self {
        self.socket = Some(s);
        self
    }

    /// Bind the UDP port (inside a tokio runtime).
    pub fn bind(self, addr: SocketAddr) -> Result<Server, Error> {
        let mut t = self.transport.quinn()?;
        // Servers do not need to keep idle clients' connections open.
        t.keep_alive_interval(None);
        let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls::server_config(&self.identity, &self.client_auth)?)?;
        let mut cfg = quinn::ServerConfig::with_crypto(Arc::new(crypto));
        cfg.transport_config(Arc::new(t));
        let sock: Arc<dyn AsyncUdpSocket> = match self.socket {
            Some(s) => s,
            None => Arc::new(socket::Plain::bind(addr)?),
        };
        let endpoint = quinn::Endpoint::new_with_abstract_socket(quinn::EndpointConfig::default(), Some(cfg), sock, Arc::new(quinn::TokioRuntime))?;
        Ok(Server { endpoint })
    }
}

/// A bound server.
pub struct Server {
    endpoint: quinn::Endpoint,
}

impl Server {
    pub fn builder(identity: Identity) -> ServerBuilder {
        ServerBuilder { identity, client_auth: ClientAuth::None, transport: Transport::default(), socket: None }
    }

    pub fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.endpoint.local_addr()
    }

    /// The QUIC endpoint, for its statistics or to close it.
    pub fn endpoint(&self) -> &quinn::Endpoint {
        &self.endpoint
    }

    /// Serve until the endpoint is closed.
    pub async fn serve(self, router: Router) -> Result<(), Error> {
        self.serve_with_shutdown(router, std::future::pending()).await
    }

    /// Serve until `signal` completes, then close every connection.
    pub async fn serve_with_shutdown(self, router: Router, signal: impl Future<Output = ()>) -> Result<(), Error> {
        let router = Arc::new(router);
        tokio::pin!(signal);
        let mut conns = tokio::task::JoinSet::new();
        loop {
            tokio::select! {
                inc = self.endpoint.accept() => match inc {
                    Some(inc) => {
                        conns.spawn(connection(inc, router.clone()));
                    }
                    None => return Ok(()),
                },
                Some(_) = conns.join_next(), if !conns.is_empty() => {}
                _ = &mut signal => {
                    self.endpoint.close(quinn::VarInt::from_u32(0), b"shutdown");
                    // A connection still in its handshake is not closed by
                    // that; dropping it is what ends it.
                    conns.shutdown().await;
                    // Let the closes reach the clients. (A client's handshake
                    // that arrived just before can keep the endpoint busy
                    // until its idle timeout: not waited for.)
                    let _ = tokio::time::timeout(std::time::Duration::from_secs(1), self.endpoint.wait_idle()).await;
                    return Ok(());
                }
            }
        }
    }
}

async fn connection(inc: quinn::Incoming, router: Arc<Router>) {
    // A handshake the client gave up on ends here rather than at the idle
    // timeout.
    let Ok(Ok(conn)) = tokio::time::timeout(std::time::Duration::from_secs(10), inc).await else { return };
    let peer_cert = conn
        .peer_identity()
        .and_then(|a| a.downcast::<Vec<rustls::pki_types::CertificateDer<'static>>>().ok())
        .and_then(|v| v.first().map(|c| Arc::new(c.to_vec())));
    let info = ConnInfo { remote: conn.remote_address(), peer_cert };
    let Ok(mut h3c) = h3::server::Connection::<_, Bytes>::new(h3_quinn::Connection::new(conn)).await else { return };
    loop {
        match h3c.accept().await {
            Ok(Some(r)) => {
                let (router, info) = (router.clone(), info.clone());
                tokio::spawn(async move {
                    let _ = request(r, &router, info).await;
                });
            }
            // Closed by the client, or broken: either way, done.
            Ok(None) | Err(_) => return,
        }
    }
}

async fn request(r: h3::server::RequestResolver<h3_quinn::Connection, Bytes>, router: &Router, info: ConnInfo) -> Result<(), Error> {
    let (req, stream) = r.resolve_request().await?;
    let (mut tx, rx) = stream.split();
    let (parts, ()) = req.into_parts();
    let mut req = http::Request::from_parts(parts, RecvBody::new(rx));
    req.extensions_mut().insert(info);
    let wait = deadline::of(req.headers());
    let resp = match router.route(req.uri().path()) {
        None => tonic::Status::unimplemented(format!("no service for {}", req.uri().path())).into_http(),
        Some(svc) => {
            let call = svc.oneshot(req);
            let r = match wait {
                Some(d) => match tokio::time::timeout(d, call).await {
                    Ok(r) => r,
                    Err(_) => Ok(tonic::Status::deadline_exceeded("deadline exceeded").into_http()),
                },
                None => call.await,
            };
            match r {
                Ok(r) => r,
                Err(never) => match never {},
            }
        }
    };
    let (parts, mut body) = resp.into_parts();
    tx.send_response(http::Response::from_parts(parts, ())).await?;
    while let Some(f) = body.frame().await {
        match f {
            Ok(f) => match f.into_data() {
                Ok(d) => {
                    if !d.is_empty() {
                        tx.send_data(d).await?;
                    }
                }
                Err(f) => {
                    // Trailers end the response, whatever the body would
                    // yield after them.
                    if let Ok(t) = f.into_trailers() {
                        tx.send_trailers(t).await?;
                        break;
                    }
                }
            },
            Err(status) => {
                // tonic puts a failing stream's status in the trailers
                // itself; this is for a body that fails some other way.
                let mut t = http::HeaderMap::new();
                if status.add_header(&mut t).is_ok() {
                    tx.send_trailers(t).await?;
                }
                break;
            }
        }
    }
    tx.finish().await?;
    Ok(())
}
