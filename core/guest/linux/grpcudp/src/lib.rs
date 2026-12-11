//! gRPC over UDP, as a library linked into an app.
//!
//! Real gRPC ([tonic], services generated from `.proto` files) carried by
//! HTTP/3 ([h3]) over QUIC ([quinn]) over plain UDP sockets. QUIC gives each
//! call its own ordered, reliable stream, with loss recovery, congestion and
//! flow control, and TLS 1.3. Nothing here needs the core: on the core the
//! UDP socket is the app's own (`apptcp`, with `tcp=own`), on Linux it is
//! Linux's.
//!
//! ```ignore
//! // Server: any tonic-generated service.
//! let id = grpcudp::Identity::self_signed(&["db-1"])?;
//! let server = grpcudp::Server::builder(id).bind("0.0.0.0:7000".parse()?)?;
//! server.serve(grpcudp::Router::new().add_service(EchoServer::new(MyEcho))).await?;
//!
//! // Client: the generated client over a `Channel`.
//! let ch = grpcudp::Channel::builder(grpcudp::Trust::Pinned(vec![cert_der]))
//!     .connect("10.0.2.2:7000".parse()?).await?;
//! let mut echo = EchoClient::new(ch);
//! let reply = echo.unary(EchoRequest { .. }).await?;
//! ```
//!
//! For a program without tokio (an event loop on `poll`), see [`blocking`].

pub mod blocking;
mod body;
mod client;
mod deadline;
mod server;
pub mod socket;
mod tls;

pub use body::RecvBody;
pub use client::{Channel, ChannelBuilder};
pub use server::{ConnInfo, Router, Server, ServerBuilder};
pub use tls::{ClientAuth, Identity, Trust};

/// The error type of the library's own calls (binding, connecting, TLS).
/// gRPC calls themselves fail with a [`tonic::Status`].
pub type Error = Box<dyn std::error::Error + Send + Sync + 'static>;

/// Re-exported so that apps use the same versions.
pub use {prost, quinn, tonic, tonic_prost};

/// QUIC settings shared by servers and channels.
#[derive(Clone, Debug)]
pub struct Transport {
    /// Close a connection after this long without a packet from the peer.
    pub idle_timeout: std::time::Duration,
    /// Send a keep-alive this often when nothing else is sent (clients), so
    /// that an idle channel stays open. `None`: never.
    pub keep_alive: Option<std::time::Duration>,
    /// Bytes a peer may send on one call's stream before the receiver
    /// reads them (per direction).
    pub stream_window: u32,
    /// Bytes a peer may send on all of a connection's streams together
    /// before the receiver reads them.
    pub conn_window: u32,
    /// Calls the peer may have open on one connection at once.
    pub max_concurrent_calls: u32,
    /// Largest UDP payload to try (path MTU discovery finds what fits up to
    /// this); never below 1200.
    pub max_udp_payload: u16,
}

impl Default for Transport {
    fn default() -> Self {
        Transport {
            idle_timeout: std::time::Duration::from_secs(30),
            keep_alive: Some(std::time::Duration::from_secs(5)),
            stream_window: 1 << 20,
            conn_window: 4 << 20,
            max_concurrent_calls: 256,
            max_udp_payload: 1452,
        }
    }
}

impl Transport {
    pub(crate) fn quinn(&self) -> Result<quinn::TransportConfig, Error> {
        let mut t = quinn::TransportConfig::default();
        t.max_idle_timeout(Some(quinn::IdleTimeout::try_from(self.idle_timeout)?));
        t.keep_alive_interval(self.keep_alive);
        t.stream_receive_window(quinn::VarInt::from_u32(self.stream_window));
        t.receive_window(quinn::VarInt::from_u32(self.conn_window));
        t.send_window(self.conn_window as u64);
        t.max_concurrent_bidi_streams(quinn::VarInt::from_u32(self.max_concurrent_calls));
        // HTTP/3 needs a few unidirectional streams of its own (control, QPACK).
        t.max_concurrent_uni_streams(quinn::VarInt::from_u32(8));
        let mut mtu = quinn::MtuDiscoveryConfig::default();
        mtu.upper_bound(self.max_udp_payload.max(1200));
        t.mtu_discovery_config(Some(mtu));
        Ok(t)
    }
}

/// The example service of `proto/echo.proto` and its implementation
/// (tests and examples).
#[doc(hidden)]
pub mod echo {
    tonic::include_proto!("grpcudp.echo");
    mod service;
    pub use service::Service;
}
