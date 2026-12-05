//! TLS 1.3 for pinned Blossom validators.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::Arc;

use rustls::crypto::{WebPkiSupportedAlgorithms, aws_lc_rs};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, pem::PemObject};
use rustls::server::WebPkiClientVerifier;
use rustls::{ClientConfig, RootCertStore, ServerConfig, SignatureScheme};
use sha2::{Digest, Sha256};
use tokio::net::TcpStream;
use tokio_rustls::{TlsAcceptor, TlsConnector};

use crate::address_book::Service;
use crate::{BlossomError, PubKey, Result};

const ALPN: &[u8] = b"blossom-validator/2";

/// A certificate's DNS/IP name and pinned SHA-256 digest of its DER encoding.
#[derive(Clone)]
pub struct PeerCertificate {
    pub server_name: String,
    pub sha256: [u8; 32],
}

/// Mutual TLS configuration shared by the validator listener and both peer clients.
pub struct PeerTls {
    server: TlsAcceptor,
    client: TlsConnector,
    peers: BTreeMap<PubKey, PeerCertificate>,
    allowed_certs: BTreeSet<[u8; 32]>,
}

impl PeerTls {
    pub fn from_pem_files(
        self_key: PubKey,
        roots: &Path,
        certificate: &Path,
        private_key: &Path,
        peers: BTreeMap<PubKey, PeerCertificate>,
    ) -> Result<Self> {
        let mut trust = RootCertStore::empty();
        for cert in CertificateDer::pem_file_iter(roots).map_err(config_error)? {
            trust
                .add(cert.map_err(config_error)?)
                .map_err(config_error)?;
        }
        let certs = CertificateDer::pem_file_iter(certificate)
            .map_err(config_error)?
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(config_error)?;
        let private_key = PrivateKeyDer::from_pem_file(private_key).map_err(config_error)?;
        let leaf = certs
            .first()
            .ok_or_else(|| config_error("empty local certificate chain"))?;
        if peers.get(&self_key).map(|pin| pin.sha256) != Some(fingerprint(leaf)) {
            return Err(config_error(
                "local certificate does not match the validator pin",
            ));
        }
        let allowed_certs: BTreeSet<_> = peers.values().map(|peer| peer.sha256).collect();
        if allowed_certs.len() != peers.len() {
            return Err(config_error(
                "certificate pins must identify distinct validators",
            ));
        }
        for peer in peers.values() {
            ServerName::try_from(peer.server_name.as_str()).map_err(config_error)?;
        }

        let mut provider = aws_lc_rs::default_provider();
        provider.kx_groups = vec![aws_lc_rs::kx_group::MLKEM768];
        let schemes = provider.signature_verification_algorithms.mapping;
        let scheme = schemes
            .iter()
            .find(|(scheme, _)| *scheme == SignatureScheme::ML_DSA_65)
            .ok_or_else(|| config_error("AWS-LC does not provide ML-DSA-65 TLS verification"))?;
        provider.signature_verification_algorithms = WebPkiSupportedAlgorithms {
            all: scheme.1,
            mapping: std::slice::from_ref(scheme),
        };
        let provider = Arc::new(provider);
        let verifier =
            WebPkiClientVerifier::builder_with_provider(Arc::new(trust.clone()), provider.clone())
                .build()
                .map_err(config_error)?;
        let mut server = ServerConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(config_error)?
            .with_client_cert_verifier(verifier)
            .with_single_cert(certs.clone(), private_key.clone_key())
            .map_err(config_error)?;
        server.alpn_protocols = vec![ALPN.to_vec()];
        server.send_tls13_tickets = 0;
        let mut client = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(config_error)?
            .with_root_certificates(trust)
            .with_client_auth_cert(certs, private_key)
            .map_err(config_error)?;
        client.alpn_protocols = vec![ALPN.to_vec()];
        client.resumption = rustls::client::Resumption::disabled();
        Ok(Self {
            server: TlsAcceptor::from(Arc::new(server)),
            client: TlsConnector::from(Arc::new(client)),
            peers,
            allowed_certs,
        })
    }

    pub(crate) async fn accept(
        &self,
        socket: TcpStream,
    ) -> Result<tokio_rustls::server::TlsStream<TcpStream>> {
        let stream = self.server.accept(socket).await.map_err(transport_error)?;
        let session = stream.get_ref().1;
        let leaf = session.peer_certificates().and_then(|certs| certs.first());
        if session.alpn_protocol() != Some(ALPN)
            || !leaf.is_some_and(|cert| self.allowed_certs.contains(&fingerprint(cert)))
        {
            return Err(transport_error(
                "validator certificate or protocol pin did not match",
            ));
        }
        Ok(stream)
    }

    pub(crate) async fn connect(
        &self,
        service: &Service,
        socket: TcpStream,
    ) -> Result<tokio_rustls::client::TlsStream<TcpStream>> {
        let peer = self
            .peers
            .get(&service.public_key)
            .ok_or_else(|| transport_error("no certificate is pinned for this validator"))?;
        let server_name = ServerName::try_from(peer.server_name.clone()).map_err(config_error)?;
        let stream = self
            .client
            .connect(server_name, socket)
            .await
            .map_err(transport_error)?;
        let session = stream.get_ref().1;
        let leaf = session.peer_certificates().and_then(|certs| certs.first());
        if session.alpn_protocol() != Some(ALPN) || leaf.map(fingerprint) != Some(peer.sha256) {
            return Err(transport_error(
                "validator certificate or protocol pin did not match",
            ));
        }
        Ok(stream)
    }
}

fn fingerprint(cert: &CertificateDer<'_>) -> [u8; 32] {
    Sha256::digest(cert.as_ref()).into()
}

fn config_error(error: impl std::fmt::Display) -> BlossomError {
    BlossomError::InvalidConfiguration(format!("validator TLS: {error}"))
}

fn transport_error(error: impl std::fmt::Display) -> BlossomError {
    BlossomError::Io(format!("validator TLS: {error}"))
}
