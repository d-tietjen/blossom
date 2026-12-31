//! Bind the existing bounded service pool to group-specific peer credentials.

use super::*;
use crate::PubKey;
use crate::peer_tls::{Group, PeerCertificate};
use crate::wire::GroupRoute;

impl TcpServiceClient {
    /// Start an authenticated pool with the current capacity and deadline.
    /// Preexisting clones retain their own pool. Install the group rosters
    /// before serving and use [`Self::for_group`] on each outbound client.
    #[must_use]
    pub fn with_peer_tls(mut self, tls: PeerTls) -> Self {
        let mut pool = TcpServicePool::new(self.max_connections());
        pool.tls = Some(tls);
        self.pool = Arc::new(pool);
        self
    }

    /// Publish a complete, nonempty roster. The generation must strictly
    /// increase. Retire older sessions before allowing fresh handshakes.
    pub async fn replace_peer_group(
        &self,
        group_id: ConsensusGroupId,
        generation: u64,
        peers: impl IntoIterator<Item = (PubKey, PeerCertificate)>,
    ) -> Result<()> {
        self.publish_group(group_id, Group::approved(generation, peers)?)
            .await
    }

    /// Withdraw one group. Re-enabling it requires a newer generation.
    pub async fn retire_peer_group(
        &self,
        group_id: ConsensusGroupId,
        generation: u64,
    ) -> Result<()> {
        self.publish_group(group_id, Group::retired(generation)?)
            .await
    }

    async fn publish_group(&self, id: ConsensusGroupId, next: Group) -> Result<()> {
        let policy = self.peer_tls().ok_or_else(|| {
            BlossomError::InvalidConfiguration("client has no peer TLS policy".into())
        })?;
        let mut connections = self.pool.connections.lock().await;
        policy.publish(id, next)?;
        connections.retain(|key, _| !matches!(key.binding, Some((group, ..)) if group == id));
        Ok(())
    }

    pub(crate) fn peer_tls(&self) -> Option<&PeerTls> {
        self.pool.tls.as_ref()
    }

    pub(super) fn admission(&self, service: &Service) -> Result<Option<Admission>> {
        let Some(policy) = self.peer_tls() else {
            return Ok(None);
        };
        let group_id = self.group_id.ok_or_else(|| {
            BlossomError::InvalidConfiguration(
                "authenticated requests need an explicit group".into(),
            )
        })?;
        policy.outbound(group_id, service.public_key).map(Some)
    }

    /// A caller can supply an arbitrary pre-encoded frame. Reject an implicit
    /// or different destination before any bytes leave the client. Typed
    /// requests already acquire this envelope in `encode_request_frame`.
    pub(super) fn check_frame_group(&self, frame: &EncodedFrame) -> Result<()> {
        if Some(GroupRoute::destination(frame)?) != self.group_id {
            return Err(BlossomError::WireProtocol(
                "authenticated frame does not match client group".into(),
            ));
        }
        Ok(())
    }
}

impl PooledTcpConnection {
    /// A cancelled exchange took ownership of its socket. Eviction permits
    /// the next independent request to start a new handshake.
    pub(super) fn interrupted(&self) -> bool {
        self.connection
            .try_lock()
            .is_ok_and(|connection| matches!(&*connection, ServiceSocket::Authenticated(socket) if socket.interrupted()))
    }
}
