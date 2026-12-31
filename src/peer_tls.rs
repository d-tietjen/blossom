//! Opt-in mutual TLS for explicitly routed groups sharing one TCP listener.
//!
//! The embedding service owns certificate verification, the TLS provider and
//! the approved peer roster. Consensus keys, frames and stored state do not
//! change. A connection is scoped to one group and one trust generation.

use std::collections::BTreeMap;
use std::future::Future;
use std::sync::{Arc, RwLock};

use rustls::pki_types::ServerName;
use rustls::{ClientConfig, CommonState, ServerConfig};
use tokio::sync::watch;
use tokio_rustls::TlsAcceptor;

use crate::{BlossomError, ConsensusGroupId, PubKey, Result};

mod transport;
pub(crate) use transport::PeerStream;

const ALPN: &[u8] = b"blossom-groups/1";

/// An approved peer's exact DER leaf digest and the name to verify when dialing.
/// Use the assigned DNS or IP identity even if the transport address changes.
#[derive(Clone, Debug)]
pub struct PeerCertificate {
    pub sha256: [u8; 32],
    pub server_name: ServerName<'static>,
}

/// The local side of a mutually authenticated connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PeerDirection {
    Inbound,
    Outbound,
}

/// The remote transport identity within one group. It does not replace
/// message-level signatures or authorize an application operation by itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeerSession {
    pub direction: PeerDirection,
    pub group_id: ConsensusGroupId,
    pub generation: u64,
    pub peer: PubKey,
    pub leaf_sha256: [u8; 32],
}

type Authorizer = dyn Fn(&PeerSession, &CommonState) -> Result<()> + Send + Sync;
type Groups = BTreeMap<ConsensusGroupId, Arc<Group>>;

/// TLS policy for one client pool and the associated multi-group listener.
/// Install it with [`crate::TcpServiceClient::with_peer_tls`]. Clones and
/// group-specific clients share the same publications and revocations.
pub struct PeerTls {
    client: ClientConfig,
    server: TlsAcceptor,
    groups: RwLock<Arc<Groups>>,
    authorize: Arc<Authorizer>,
}

impl PeerTls {
    /// Supply a rustls client with a client identity and a server configured
    /// to verify client certificates. Preserve the caller's trust, algorithm
    /// and name checks. Require full TLS 1.3 handshakes and a dedicated ALPN.
    pub fn new(mut client: ClientConfig, mut server: ServerConfig) -> Result<Self> {
        if !client.client_auth_cert_resolver.has_certs() {
            return Err(invalid("a client certificate is required"));
        }
        client.alpn_protocols = vec![ALPN.to_vec()];
        client.enable_early_data = false;
        client.resumption = rustls::client::Resumption::disabled();
        server.alpn_protocols = vec![ALPN.to_vec()];
        server.max_early_data_size = 0;
        server.send_tls13_tickets = 0;
        server.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
        Ok(Self {
            client,
            server: Arc::new(server).into(),
            groups: RwLock::new(Arc::default()),
            authorize: Arc::new(|_, _| Ok(())),
        })
    }

    /// Apply additional handshake policy to the verified session before
    /// admitting the connection. Called once per connection, with no registry
    /// lock held. The callback must complete synchronously.
    #[must_use]
    pub fn with_authorizer(
        mut self,
        authorize: impl Fn(&PeerSession, &CommonState) -> Result<()> + Send + Sync + 'static,
    ) -> Self {
        self.authorize = Arc::new(authorize);
        self
    }

    fn snapshot(&self) -> Result<Arc<Groups>> {
        self.groups
            .read()
            .map(|groups| Arc::clone(&groups))
            .map_err(|_| denied())
    }

    /// The pool owner evicts idle connections under its own lock at the same
    /// publication boundary. In-flight server and client tasks observe the
    /// signal even if they still hold an older snapshot.
    pub(crate) fn publish(&self, id: ConsensusGroupId, next: Group) -> Result<()> {
        let mut groups = self.groups.write().map_err(|_| denied())?;
        if let Some(old) = groups.get(&id) {
            if next.generation <= old.generation {
                return Err(invalid("peer trust generation must advance"));
            }
            old.live.send_replace(false);
        }
        Arc::make_mut(&mut groups).insert(id, Arc::new(next));
        Ok(())
    }

    pub(crate) fn outbound(&self, id: ConsensusGroupId, peer: PubKey) -> Result<Admission> {
        let snapshot = self.snapshot()?;
        let group = snapshot.get(&id).ok_or_else(denied)?;
        group.admit(id, peer, PeerDirection::Outbound)
    }
}

/// An empty publication is a tombstone. Keep the generation across withdrawal.
pub(crate) struct Group {
    generation: u64,
    peers: BTreeMap<PubKey, PeerCertificate>,
    pins: BTreeMap<[u8; 32], PubKey>,
    live: watch::Sender<bool>,
}

impl Group {
    pub(crate) fn retired(generation: u64) -> Result<Self> {
        if generation == 0 {
            return Err(invalid("peer trust generation must be positive"));
        }
        Ok(Self {
            generation,
            peers: BTreeMap::new(),
            pins: BTreeMap::new(),
            live: watch::channel(true).0,
        })
    }

    pub(crate) fn approved(
        generation: u64,
        peers: impl IntoIterator<Item = (PubKey, PeerCertificate)>,
    ) -> Result<Self> {
        let mut group = Self::retired(generation)?;
        for (key, cert) in peers {
            if key.0 == [0; 32]
                || cert.sha256 == [0; 32]
                || group.pins.insert(cert.sha256, key).is_some()
                || group.peers.insert(key, cert).is_some()
            {
                return Err(invalid(
                    "peer keys and certificate pins must be nonzero and unique within the group",
                ));
            }
        }
        if group.peers.is_empty() {
            return Err(invalid("empty peer roster requires explicit retirement"));
        }
        Ok(group)
    }

    fn admit(
        &self,
        group_id: ConsensusGroupId,
        peer: PubKey,
        direction: PeerDirection,
    ) -> Result<Admission> {
        let cert = self.peers.get(&peer).ok_or_else(denied)?;
        let admission = Admission {
            session: PeerSession {
                direction,
                group_id,
                generation: self.generation,
                peer,
                leaf_sha256: cert.sha256,
            },
            name: cert.server_name.clone(),
            live: self.live.subscribe(),
        };
        admission.check()?;
        Ok(admission)
    }
}

/// One immutable binding, with a cancellation signal independent of traffic.
pub(crate) struct Admission {
    pub(crate) session: PeerSession,
    name: ServerName<'static>,
    live: watch::Receiver<bool>,
}

impl Admission {
    pub(crate) fn check(&self) -> Result<()> {
        if !*self.live.borrow() || self.live.has_changed().is_err() {
            return Err(denied());
        }
        Ok(())
    }

    pub(crate) async fn while_current<T>(
        &self,
        action: impl Future<Output = Result<T>>,
    ) -> Result<T> {
        let mut live = self.live.clone();
        tokio::select! {
            biased;
            _ = live.wait_for(|valid| !*valid) => Err(denied()),
            result = action => {
                self.check()?;
                result
            }
        }
    }
}

fn denied() -> BlossomError {
    BlossomError::WireProtocol("group peer authentication required".into())
}

fn invalid(message: &str) -> BlossomError {
    BlossomError::InvalidConfiguration(message.into())
}
