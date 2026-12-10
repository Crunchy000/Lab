//! Who a side is ([`Identity`]) and whom it accepts ([`Trust`],
//! [`ClientAuth`]). QUIC always runs TLS 1.3; here it uses rustls with the
//! `ring` provider.
//!
//! Inside one deployment the simplest choice is pinning: each server has a
//! certificate (self-signed is fine), and a client accepts exactly the
//! certificates it was given, whatever names they carry. With a private CA
//! instead, [`Trust::Roots`] checks the chain and the server's name.

use std::sync::Arc;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{verify_tls12_signature, verify_tls13_signature, CryptoProvider};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{DigitallySignedStruct, DistinguishedName, SignatureScheme};
use sha2::{Digest, Sha256};

use crate::Error;

pub(crate) const ALPN: &[u8] = b"h3";

/// rustls's `ring` provider: the one that builds for the core (plain C and
/// assembly). rustls marks it deprecated for lacking post-quantum key
/// exchange; aws-lc-rs has that, but needs CMake and a larger C build.
#[allow(deprecated)]
pub(crate) fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// A certificate and its private key.
pub struct Identity {
    cert: CertificateDer<'static>,
    chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
}

impl Clone for Identity {
    fn clone(&self) -> Self {
        Identity { cert: self.cert.clone(), chain: self.chain.clone(), key: self.key.clone_key() }
    }
}

impl std::fmt::Debug for Identity {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "Identity({})", hex(&self.fingerprint()))
    }
}

impl Identity {
    /// A new self-signed certificate (ECDSA P-256) for `names` (DNS names or
    /// IP addresses), with a fresh key.
    pub fn self_signed(names: &[&str]) -> Result<Identity, Error> {
        let names: Vec<String> = names.iter().map(|s| s.to_string()).collect();
        let ck = rcgen::generate_simple_self_signed(names)?;
        Ok(Identity {
            cert: ck.cert.der().clone(),
            chain: vec![],
            key: PrivateKeyDer::try_from(ck.key_pair.serialize_der()).map_err(|e| format!("key: {e}"))?,
        })
    }

    /// A certificate and a PKCS#8, SEC1 or PKCS#1 key, both DER.
    pub fn from_der(cert: Vec<u8>, key: Vec<u8>) -> Result<Identity, Error> {
        Ok(Identity { cert: CertificateDer::from(cert), chain: vec![], key: PrivateKeyDer::try_from(key).map_err(|e| format!("key: {e}"))? })
    }

    /// PEM text: the certificate first (then any intermediates), and the key.
    pub fn from_pem(cert: &[u8], key: &[u8]) -> Result<Identity, Error> {
        let mut certs = CertificateDer::pem_slice_iter(cert).collect::<Result<Vec<_>, _>>().map_err(|e| format!("certificate: {e:?}"))?;
        if certs.is_empty() {
            return Err("no certificate in the PEM".into());
        }
        let cert = certs.remove(0);
        let key = PrivateKeyDer::from_pem_slice(key).map_err(|e| format!("key: {e:?}"))?;
        Ok(Identity { cert, chain: certs, key })
    }

    /// Read the certificate and key from files, PEM or DER (by content).
    pub fn load(cert_path: &str, key_path: &str) -> Result<Identity, Error> {
        let (c, k) = (std::fs::read(cert_path)?, std::fs::read(key_path)?);
        if c.starts_with(b"-----") {
            Identity::from_pem(&c, &k)
        } else {
            Identity::from_der(c, k)
        }
    }

    /// The certificate, DER: what a peer pins.
    pub fn cert_der(&self) -> &[u8] {
        &self.cert
    }

    /// The private key, DER (to store it next to the certificate).
    pub fn key_der(&self) -> &[u8] {
        self.key.secret_der()
    }

    /// SHA-256 of the certificate.
    pub fn fingerprint(&self) -> [u8; 32] {
        Sha256::digest(&self.cert).into()
    }

    fn chain(&self) -> Vec<CertificateDer<'static>> {
        let mut v = vec![self.cert.clone()];
        v.extend(self.chain.iter().cloned());
        v
    }
}

/// Which servers a client accepts.
#[derive(Clone, Debug)]
pub enum Trust {
    /// Exactly these certificates (DER), whatever their names and dates.
    Pinned(Vec<Vec<u8>>),
    /// Certificates issued by these CAs (DER), for the server name the
    /// channel connects to ([`crate::ChannelBuilder::server_name`]).
    Roots(Vec<Vec<u8>>),
}

/// Which clients a server accepts.
#[derive(Clone, Debug, Default)]
pub enum ClientAuth {
    /// Any client (the server still proves who it is).
    #[default]
    None,
    /// Only clients presenting one of these certificates (DER).
    Pinned(Vec<Vec<u8>>),
    /// Only clients with a certificate from one of these CAs (DER).
    Roots(Vec<Vec<u8>>),
}

#[derive(Debug)]
struct Pinned {
    certs: Vec<Vec<u8>>,
    provider: Arc<CryptoProvider>,
}

impl Pinned {
    fn check(&self, end_entity: &CertificateDer<'_>) -> Result<(), rustls::Error> {
        if self.certs.iter().any(|c| c.as_slice() == end_entity.as_ref()) {
            Ok(())
        } else {
            Err(rustls::Error::InvalidCertificate(rustls::CertificateError::UnknownIssuer))
        }
    }
}

impl ServerCertVerifier for Pinned {
    fn verify_server_cert(&self, end_entity: &CertificateDer<'_>, _: &[CertificateDer<'_>], _: &ServerName<'_>, _: &[u8], _: UnixTime) -> Result<ServerCertVerified, rustls::Error> {
        self.check(end_entity).map(|_| ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(&self, m: &[u8], c: &CertificateDer<'_>, d: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(m, c, d, &self.provider.signature_verification_algorithms)
    }
    fn verify_tls13_signature(&self, m: &[u8], c: &CertificateDer<'_>, d: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(m, c, d, &self.provider.signature_verification_algorithms)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider.signature_verification_algorithms.supported_schemes()
    }
}

impl ClientCertVerifier for Pinned {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }
    fn verify_client_cert(&self, end_entity: &CertificateDer<'_>, _: &[CertificateDer<'_>], _: UnixTime) -> Result<ClientCertVerified, rustls::Error> {
        self.check(end_entity).map(|_| ClientCertVerified::assertion())
    }
    fn verify_tls12_signature(&self, m: &[u8], c: &CertificateDer<'_>, d: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(m, c, d, &self.provider.signature_verification_algorithms)
    }
    fn verify_tls13_signature(&self, m: &[u8], c: &CertificateDer<'_>, d: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(m, c, d, &self.provider.signature_verification_algorithms)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider.signature_verification_algorithms.supported_schemes()
    }
}

fn roots(certs: &[Vec<u8>]) -> Result<rustls::RootCertStore, Error> {
    let mut r = rustls::RootCertStore::empty();
    for c in certs {
        r.add(CertificateDer::from(c.clone()))?;
    }
    Ok(r)
}

pub(crate) fn server_config(id: &Identity, auth: &ClientAuth) -> Result<rustls::ServerConfig, Error> {
    let p = provider();
    let b = rustls::ServerConfig::builder_with_provider(p.clone()).with_protocol_versions(&[&rustls::version::TLS13])?;
    let b = match auth {
        ClientAuth::None => b.with_no_client_auth(),
        ClientAuth::Pinned(certs) => b.with_client_cert_verifier(Arc::new(Pinned { certs: certs.clone(), provider: p.clone() })),
        ClientAuth::Roots(certs) => {
            let v = rustls::server::WebPkiClientVerifier::builder_with_provider(Arc::new(roots(certs)?), p.clone()).build()?;
            b.with_client_cert_verifier(v)
        }
    };
    let mut c = b.with_single_cert(id.chain(), id.key.clone_key())?;
    c.alpn_protocols = vec![ALPN.to_vec()];
    c.max_early_data_size = 0;
    Ok(c)
}

pub(crate) fn client_config(trust: &Trust, id: Option<&Identity>) -> Result<rustls::ClientConfig, Error> {
    let p = provider();
    let b = rustls::ClientConfig::builder_with_provider(p.clone()).with_protocol_versions(&[&rustls::version::TLS13])?;
    let b = match trust {
        Trust::Pinned(certs) => b.dangerous().with_custom_certificate_verifier(Arc::new(Pinned { certs: certs.clone(), provider: p.clone() })),
        Trust::Roots(certs) => b.with_root_certificates(roots(certs)?),
    };
    let mut c = match id {
        Some(id) => b.with_client_auth_cert(id.chain(), id.key.clone_key())?,
        None => b.with_no_client_auth(),
    };
    c.alpn_protocols = vec![ALPN.to_vec()];
    Ok(c)
}

pub(crate) fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}
