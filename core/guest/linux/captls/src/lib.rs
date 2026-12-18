//! TLS for capability tasks (Cargo.toml): rustls's unbuffered client on
//! ring (`tls`), the client configuration with the Mozilla roots of
//! webpki-roots (`config`), the core's wall clock for certificates' dates
//! (`Now`) and its entropy for ring (getrandom's custom hook, registered
//! here: a task that uses this crate registers none of its own), and a
//! connection to a server, plain or TLS, over caprt's own TCP (`Conn`).

#![no_std]

extern crate alloc;

pub mod tls;

use alloc::sync::Arc;
use alloc::vec::Vec;

use caprt::net::Tcp;
use rustls::pki_types::{CertificateDer, ServerName};

pub use rustls;

/// What failed, in wasi:http's names (as `fetchproto::code`).
pub mod code {
    pub const TLS_PROTOCOL_ERROR: &str = "TLS-protocol-error";
    pub const TLS_CERTIFICATE_ERROR: &str = "TLS-certificate-error";
    pub const TLS_ALERT_RECEIVED: &str = "TLS-alert-received";
    pub const CONNECTION_TERMINATED: &str = "connection-terminated";
}

/// The core's wall clock, for certificates' dates (none until it is set).
#[derive(Debug)]
pub struct Now;

impl rustls::time_provider::TimeProvider for Now {
    fn current_time(&self) -> Option<rustls::pki_types::UnixTime> {
        let us = caprt::rt::wall_us();
        (us > 0).then(|| rustls::pki_types::UnixTime::since_unix_epoch(core::time::Duration::from_micros(us)))
    }
}

fn entropy(b: &mut [u8]) -> Result<(), getrandom::Error> {
    capabi::random_get(b).map_err(|_| getrandom::Error::UNSUPPORTED)
}

getrandom::register_custom_getrandom!(entropy);

/// A client configuration: the Mozilla roots and `extra` (DER), ring's
/// suites and key exchanges (X25519, P-256, P-384), TLS 1.2 and 1.3.
pub fn config(extra: Vec<CertificateDer<'static>>) -> Result<Arc<rustls::ClientConfig>, alloc::string::String> {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    for c in extra {
        roots.add(c).map_err(|e| alloc::format!("a certificate of its own: {e:?}"))?;
    }
    // ring's deprecation note is that it has no post-quantum key exchange.
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let b = rustls::ClientConfig::builder_with_details(provider, Arc::new(Now)).with_safe_default_protocol_versions().map_err(|e| alloc::format!("TLS: {e:?}"))?;
    Ok(Arc::new(b.with_root_certificates(roots).with_no_client_auth()))
}

/// A connection to a server: plain TCP, or TLS over it.
pub enum Conn {
    Plain(Tcp),
    Tls(Tcp, tls::Tls),
}

impl Conn {
    /// TLS to `name` over `tcp` (connected), not yet shaken hands: see
    /// `handshake`.
    pub fn tls(tcp: Tcp, cfg: Arc<rustls::ClientConfig>, name: ServerName<'static>) -> Result<Conn, &'static str> {
        Ok(Conn::Tls(tcp, tls::Tls::new(cfg, name)?))
    }

    pub fn tcp(&self) -> &Tcp {
        match self {
            Conn::Plain(t) | Conn::Tls(t, _) => t,
        }
    }

    async fn flush(tcp: &Tcp, t: &mut tls::Tls) -> Result<(), &'static str> {
        if !t.out.is_empty() {
            tcp.write_all(&t.out).await.map_err(|_| code::CONNECTION_TERMINATED)?;
            t.out.clear();
        }
        Ok(())
    }

    /// TLS bytes from the server; false at its end.
    async fn fill(tcp: &Tcp, t: &mut tls::Tls) -> Result<bool, &'static str> {
        let room = t.room();
        if room.is_empty() {
            return Err(code::TLS_PROTOCOL_ERROR);
        }
        let k = tcp.read(room).await.map_err(|_| code::CONNECTION_TERMINATED)?;
        t.filled(k);
        Ok(k > 0)
    }

    /// The TLS handshake (nothing for a plain connection).
    pub async fn handshake(&mut self) -> Result<(), &'static str> {
        let Conn::Tls(tcp, t) = self else { return Ok(()) };
        loop {
            let need = t.pump()?;
            Self::flush(tcp, t).await?;
            if t.ready {
                return Ok(());
            }
            match need {
                tls::Need::Done => return Err(code::TLS_PROTOCOL_ERROR),
                tls::Need::Input => {
                    if !Self::fill(tcp, t).await? {
                        return Err(code::TLS_PROTOCOL_ERROR);
                    }
                }
            }
        }
    }

    pub async fn write_all(&mut self, b: &[u8]) -> Result<(), &'static str> {
        match self {
            Conn::Plain(tcp) => tcp.write_all(b).await.map_err(|_| code::CONNECTION_TERMINATED),
            Conn::Tls(tcp, t) => {
                t.send(b);
                t.pump()?;
                Self::flush(tcp, t).await
            }
        }
    }

    /// Some of what the server sent into `b`: how many (0: it is done).
    pub async fn read(&mut self, b: &mut [u8]) -> Result<usize, &'static str> {
        match self {
            Conn::Plain(tcp) => tcp.read(b).await.map_err(|_| code::CONNECTION_TERMINATED),
            Conn::Tls(tcp, t) => loop {
                if t.has_plain() {
                    return Ok(t.take_plain(b));
                }
                if t.peer_closed {
                    return Ok(0);
                }
                let need = t.pump()?;
                Self::flush(tcp, t).await?;
                if t.has_plain() {
                    continue;
                }
                if t.peer_closed || matches!(need, tls::Need::Done) {
                    return Ok(0);
                }
                // The server's end without close_notify: the framing says
                // whether the answer was whole.
                if !Self::fill(tcp, t).await? {
                    return Ok(0);
                }
            },
        }
    }

    /// Whether the connection can carry another request: open both ways,
    /// and nothing of an answer unread. (TLS bytes may wait unread: a
    /// TLS 1.3 server sends its session tickets after the handshake,
    /// which the next read takes in.)
    pub fn reusable(&self) -> bool {
        match self {
            Conn::Plain(tcp) => tcp.reusable(),
            Conn::Tls(tcp, t) => tcp.open() && !t.has_plain() && !t.peer_closed,
        }
    }
}
