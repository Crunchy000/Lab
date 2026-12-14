//! TLS to an origin: rustls's unbuffered client, driven over one of the
//! task's own TCP connections. `pump` runs the state machine on what has
//! come in and queues what must go out; the caller moves bytes.

use alloc::sync::Arc;
use alloc::vec::Vec;

use rustls::client::UnbufferedClientConnection;
use rustls::pki_types::ServerName;
use rustls::unbuffered::{ConnectionState, EncodeError, EncryptError, InsufficientSizeError};
use rustls::ClientConfig;

use fetchproto::code;

/// The most TLS bytes held unprocessed: a record is at most 16 KiB and
/// some, so two of them.
const MAX_IN: usize = 40 * 1024;

pub struct Tls {
    conn: UnbufferedClientConnection,
    /// TLS bytes come in and not yet processed: `inc[..n]`.
    inc: Vec<u8>,
    n: usize,
    /// TLS bytes to send.
    pub out: Vec<u8>,
    /// Application bytes received, from `pos` on not yet read.
    plain: Vec<u8>,
    pos: usize,
    /// Application bytes to encrypt once the handshake allows.
    pending: Vec<u8>,
    /// The origin sent close_notify.
    pub peer_closed: bool,
    /// The handshake is done.
    pub ready: bool,
}

pub enum Need {
    /// More from the origin.
    Input,
    /// The connection is closed.
    Done,
}

/// What a rustls error is, as wasi:http names it.
pub fn code_of(e: &rustls::Error) -> &'static str {
    match e {
        rustls::Error::InvalidCertificate(_) | rustls::Error::NoCertificatesPresented | rustls::Error::UnsupportedNameType => code::TLS_CERTIFICATE_ERROR,
        rustls::Error::AlertReceived(_) => code::TLS_ALERT_RECEIVED,
        _ => code::TLS_PROTOCOL_ERROR,
    }
}

impl Tls {
    pub fn new(cfg: Arc<ClientConfig>, name: ServerName<'static>) -> Result<Tls, &'static str> {
        let conn = UnbufferedClientConnection::new(cfg, name).map_err(|e| code_of(&e))?;
        Ok(Tls { conn, inc: alloc::vec![0; 18 * 1024], n: 0, out: Vec::new(), plain: Vec::new(), pos: 0, pending: Vec::new(), peer_closed: false, ready: false })
    }

    /// Application bytes to send (encrypted on the next `pump`).
    pub fn send(&mut self, b: &[u8]) {
        self.pending.extend_from_slice(b);
    }

    pub fn has_plain(&self) -> bool {
        self.pos < self.plain.len()
    }

    /// Take received application bytes into `b`: how many.
    pub fn take_plain(&mut self, b: &mut [u8]) -> usize {
        let k = (self.plain.len() - self.pos).min(b.len());
        b[..k].copy_from_slice(&self.plain[self.pos..self.pos + k]);
        self.pos += k;
        if self.pos == self.plain.len() {
            self.plain.clear();
            self.pos = 0;
        }
        k
    }

    /// Where to read TLS bytes into (empty if `MAX_IN` are held).
    pub fn room(&mut self) -> &mut [u8] {
        if self.inc.len() - self.n < 4096 && self.inc.len() < MAX_IN {
            let grow = (self.inc.len() * 2).min(MAX_IN);
            self.inc.resize(grow, 0);
        }
        &mut self.inc[self.n..]
    }

    /// `k` bytes were read into `room`.
    pub fn filled(&mut self, k: usize) {
        self.n = (self.n + k).min(self.inc.len());
    }

    /// Process what came in and encrypt what is pending, until the
    /// connection needs more from the origin (or is closed). What must be
    /// sent is in `out` after.
    pub fn pump(&mut self) -> Result<Need, &'static str> {
        for _ in 0..10_000 {
            let Tls { conn, inc, n, out, plain, pending, peer_closed, ready, .. } = self;
            let st = conn.process_tls_records(&mut inc[..*n]);
            let discard = st.discard;
            let step: Result<Option<Need>, &'static str> = match st.state {
                Err(e) => Err(code_of(&e)),
                Ok(ConnectionState::ReadTraffic(mut r)) => {
                    let mut res = Ok(None);
                    while let Some(rec) = r.next_record() {
                        match rec {
                            Ok(rec) => plain.extend_from_slice(rec.payload),
                            Err(e) => {
                                res = Err(code_of(&e));
                                break;
                            }
                        }
                    }
                    res
                }
                Ok(ConnectionState::PeerClosed) => {
                    *peer_closed = true;
                    Ok(None)
                }
                Ok(ConnectionState::Closed) => {
                    *peer_closed = true;
                    Ok(Some(Need::Done))
                }
                Ok(ConnectionState::EncodeTlsData(mut e)) => {
                    let at = out.len();
                    let mut want = 4096;
                    loop {
                        out.resize(at + want, 0);
                        match e.encode(&mut out[at..]) {
                            Ok(k) => {
                                out.truncate(at + k);
                                break Ok(None);
                            }
                            Err(EncodeError::InsufficientSize(InsufficientSizeError { required_size })) if required_size > want => want = required_size,
                            Err(_) => {
                                out.truncate(at);
                                break Err(code::TLS_PROTOCOL_ERROR);
                            }
                        }
                    }
                }
                Ok(ConnectionState::TransmitTlsData(t)) => {
                    // What `out` holds goes before anything encoded later,
                    // and before the next read from the origin.
                    t.done();
                    Ok(None)
                }
                Ok(ConnectionState::BlockedHandshake) => Ok(Some(Need::Input)),
                Ok(ConnectionState::WriteTraffic(mut w)) => {
                    *ready = true;
                    if pending.is_empty() {
                        Ok(Some(Need::Input))
                    } else {
                        let at = out.len();
                        let mut want = pending.len() + 1024;
                        loop {
                            out.resize(at + want, 0);
                            match w.encrypt(pending, &mut out[at..]) {
                                Ok(k) => {
                                    out.truncate(at + k);
                                    pending.clear();
                                    break Ok(None);
                                }
                                Err(EncryptError::InsufficientSize(InsufficientSizeError { required_size })) if required_size > want => want = required_size,
                                Err(_) => {
                                    out.truncate(at);
                                    break Err(code::TLS_PROTOCOL_ERROR);
                                }
                            }
                        }
                    }
                }
                Ok(_) => Ok(Some(Need::Input)),
            };
            if discard > 0 {
                let d = discard.min(*n);
                inc.copy_within(d..*n, 0);
                *n -= d;
            }
            match step {
                Err(c) => return Err(c),
                Ok(Some(need)) => return Ok(need),
                Ok(None) => {}
            }
        }
        Err(code::TLS_PROTOCOL_ERROR)
    }
}
