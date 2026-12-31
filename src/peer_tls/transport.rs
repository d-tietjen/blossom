//! Bind live rustls sessions to the exact group on every exchange.

use std::sync::atomic::{AtomicBool, Ordering};

use rustls::client::ResolvesClientCert;
use rustls::sign::CertifiedKey;
use rustls::{HandshakeKind, ProtocolVersion, SignatureScheme};
use sha2::{Digest, Sha256};
use tokio::net::TcpStream;
use tokio_rustls::{TlsConnector, client};

use super::*;
use crate::tcp::TcpMultiGroupNode;
use crate::wire::{
    EncodedFrame, GroupRoute, WireResponse, read_wire_response, write_encoded_frame,
    write_wire_response,
};

/// Observe the selection for this handshake only. Possession of a local
/// identity does not prove that this server requested it.
#[derive(Debug)]
struct ClientIdentity {
    inner: Arc<dyn ResolvesClientCert>,
    selected: AtomicBool,
}

impl ResolvesClientCert for ClientIdentity {
    fn resolve(&self, hints: &[&[u8]], schemes: &[SignatureScheme]) -> Option<Arc<CertifiedKey>> {
        let key = self.inner.resolve(hints, schemes)?;
        if key.cert.is_empty() || key.key.choose_scheme(schemes).is_none() {
            return None;
        }
        self.selected.store(true, Ordering::Release);
        Some(key)
    }

    fn has_certs(&self) -> bool {
        self.inner.has_certs()
    }
}

fn authenticated_leaf(session: &CommonState) -> Result<[u8; 32]> {
    if session.protocol_version() != Some(ProtocolVersion::TLSv1_3)
        || !matches!(
            session.handshake_kind(),
            Some(HandshakeKind::Full | HandshakeKind::FullWithHelloRetryRequest)
        )
        || session.alpn_protocol() != Some(ALPN)
    {
        return Err(denied());
    }
    let leaf = session
        .peer_certificates()
        .and_then(|chain| chain.first())
        .ok_or_else(denied)?;
    Ok(Sha256::digest(leaf.as_ref()).into())
}

impl PeerTls {
    pub(crate) async fn dial(&self, address: &str, admission: &Admission) -> Result<PeerStream> {
        let socket = TcpStream::connect(address)
            .await
            .map_err(|err| BlossomError::Io(err.to_string()))?;
        crate::tcp::configure_tcp_stream(&socket)?;
        let mut config = self.client.clone();
        let identity = Arc::new(ClientIdentity {
            inner: config.client_auth_cert_resolver.clone(),
            selected: AtomicBool::new(false),
        });
        config.client_auth_cert_resolver = identity.clone();
        let connector = TlsConnector::from(Arc::new(config));
        let stream = connector
            .connect(admission.name.clone(), socket)
            .await
            .map_err(|_| denied())?;
        let (_, session) = stream.get_ref();
        if !identity.selected.load(Ordering::Acquire)
            || authenticated_leaf(session)? != admission.session.leaf_sha256
        {
            return Err(denied());
        }
        admission.check()?;
        (self.authorize)(&admission.session, session)?;
        Ok(PeerStream(Some(Box::new(stream))))
    }

    pub(crate) async fn serve(&self, node: &TcpMultiGroupNode, socket: TcpStream) -> Result<()> {
        // Capture the table before accepting. A later publication cannot
        // retroactively authorize a socket that was already waiting for a frame.
        let (mut stream, admission, first) =
            tokio::time::timeout(node.services.request_timeout(), async {
                let groups = self.snapshot()?;
                let mut stream = self.server.accept(socket).await.map_err(|_| denied())?;
                let leaf = authenticated_leaf(stream.get_ref().1)?;
                if !groups.values().any(|group| group.pins.contains_key(&leaf)) {
                    return Err(denied());
                }
                let route = GroupRoute::read(&mut stream).await?.ok_or_else(denied)?;
                let id = route.group_id;
                let group = groups.get(&id).ok_or_else(denied)?;
                let peer = *group.pins.get(&leaf).ok_or_else(denied)?;
                let admission = group.admit(id, peer, PeerDirection::Inbound)?;
                (self.authorize)(&admission.session, stream.get_ref().1)?;
                let first = admission.while_current(route.request(&mut stream)).await?;
                Ok((stream, admission, first))
            })
            .await
            .map_err(|_| {
                BlossomError::Io("group peer handshake or first frame timed out".into())
            })??;

        admission
            .while_current(async {
                let mut request = first;
                loop {
                    admission.check()?;
                    let response = match node.handle_request(request).await {
                        Ok(response) => response,
                        Err(err) => WireResponse::Error(err.to_string()),
                    };
                    admission.check()?;
                    write_wire_response(&mut stream, &response).await?;
                    let Some(route) = GroupRoute::read(&mut stream).await? else {
                        return Ok(());
                    };
                    if route.group_id != admission.session.group_id {
                        return Err(denied());
                    }
                    admission.check()?;
                    request = route.request(&mut stream).await?;
                }
            })
            .await
    }
}

/// As with the ordinary framed transport, a cancelled future drops the
/// in-flight socket. Only a complete response returns it to the pool.
pub(crate) struct PeerStream(Option<Box<client::TlsStream<TcpStream>>>);

impl PeerStream {
    pub(crate) fn interrupted(&self) -> bool {
        self.0.is_none()
    }

    pub(crate) async fn request(&mut self, frame: &EncodedFrame) -> Result<WireResponse> {
        let mut stream = self
            .0
            .take()
            .ok_or_else(|| BlossomError::Io("interrupted group exchange".into()))?;
        write_encoded_frame(&mut stream, frame).await?;
        let response = read_wire_response(&mut stream).await?;
        self.0 = Some(stream);
        Ok(response)
    }
}
