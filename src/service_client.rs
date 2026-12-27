//! Typed client operations over Blossom's bounded TCP wire surface.

use std::collections::BTreeMap;
use std::num::NonZeroUsize;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::sync::{Mutex, OwnedSemaphorePermit, Semaphore, TryAcquireError};

use crate::address_book::Service;
#[cfg(feature = "availability-gossip")]
use crate::availability::{
    AvailabilityGossip, AvailabilityReceipt, FilteredPayloadBatchDelivery,
    FilteredPayloadBatchFetch, FilteredPayloadDelivery, FilteredPayloadFetch,
};
use crate::block::Block;
use crate::error::{BlossomError, Result};
use crate::group::ConsensusGroupId;
use crate::nonce::Nonce;
use crate::tcp::{DEFAULT_TCP_REQUEST_TIMEOUT, TcpConnection};
use crate::wire::{
    ApplicationRequest, ApplicationResponse, EncodedFrame, NodePing, NodePong, WireRequest,
    WireResponse,
};

#[cfg(feature = "peer-tls")]
use crate::peer_tls::{Admission, PeerStream, PeerTls};
#[cfg(feature = "peer-tls")]
mod authenticated;

const CONNECT_ATTEMPTS: usize = 4;
const CONNECT_RETRY_DELAY: Duration = Duration::from_millis(10);
// Covers Blossom's default six-member committee without eviction while the
// tested 36-node in-process topology stays below a 1,024-descriptor limit.
const DEFAULT_MAX_POOLED_CONNECTIONS: usize = 6;

/// Plain sockets retain their address-only key. An authenticated socket
/// also belongs to exactly one approved peer and publication.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
struct PoolKey {
    address: String,
    #[cfg(feature = "peer-tls")]
    binding: Option<(ConsensusGroupId, u64, crate::PubKey)>,
}

struct Destination {
    key: PoolKey,
    #[cfg(feature = "peer-tls")]
    admission: Option<Admission>,
}

enum ServiceSocket {
    Plain(TcpConnection),
    #[cfg(feature = "peer-tls")]
    Authenticated(PeerStream),
}

impl ServiceSocket {
    async fn request_frame(&mut self, frame: &EncodedFrame) -> Result<WireResponse> {
        match self {
            Self::Plain(socket) => socket.request_frame(frame).await,
            #[cfg(feature = "peer-tls")]
            Self::Authenticated(socket) => socket.request(frame).await,
        }
    }
}

struct PooledTcpConnection {
    connection: Mutex<ServiceSocket>,
    _slot: OwnedSemaphorePermit,
}

struct TcpServicePool {
    connections: Mutex<BTreeMap<PoolKey, Arc<PooledTcpConnection>>>,
    #[cfg(feature = "peer-tls")]
    tls: Option<PeerTls>,
    slots: Arc<Semaphore>,
    max_connections: usize,
}

impl TcpServicePool {
    fn new(max_connections: usize) -> Self {
        Self {
            connections: Mutex::new(BTreeMap::new()),
            slots: Arc::new(Semaphore::new(max_connections)),
            max_connections,
            #[cfg(feature = "peer-tls")]
            tls: None,
        }
    }
}

#[derive(Clone)]
pub struct TcpServiceClient {
    pool: Arc<TcpServicePool>,
    group_id: Option<ConsensusGroupId>,
    /// Total budget including pool wait, connection and identical-frame retries.
    request_timeout: Duration,
}

#[derive(Clone, Debug)]
pub struct TimedNodePong {
    pub pong: NodePong,
    pub rtt: Duration,
}

impl TcpServiceClient {
    /// Creates a client with Blossom's bounded default persistent pool.
    pub fn new() -> Self {
        Self::with_max_connections(
            NonZeroUsize::new(DEFAULT_MAX_POOLED_CONNECTIONS)
                .expect("the default TCP pool size is non-zero"),
        )
    }

    /// Creates a client with an explicit maximum number of live connections.
    ///
    /// Idle connections are evicted when the pool is full. If every pooled
    /// connection is active, new destinations wait for a slot instead of
    /// exhausting the process file-descriptor limit.
    /// The request deadline includes this wait. Quorum fanouts must admit
    /// enough slots for their validator set and concurrent rounds: otherwise
    /// stalled peers can consume the budget before healthy peers get a slot.
    pub fn with_max_connections(max_connections: NonZeroUsize) -> Self {
        let max_connections = max_connections.get();
        Self {
            pool: Arc::new(TcpServicePool::new(max_connections)),
            group_id: None,
            request_timeout: DEFAULT_TCP_REQUEST_TIMEOUT,
        }
    }

    /// Set a nonzero total RPC budget, including pool/connect/write/read/retry.
    ///
    /// Timeout is an unknown remote outcome, never proof that a mutation did
    /// not run. Retrying callers must retain their operation/frame identity.
    /// Cancelling a request closes its in-flight socket before pool reuse.
    pub fn with_request_timeout(mut self, timeout: Duration) -> Result<Self> {
        if timeout.is_zero() {
            return Err(BlossomError::InvalidConfiguration(
                "TCP request timeout must be nonzero".into(),
            ));
        }
        self.request_timeout = timeout;
        Ok(self)
    }

    /// Return this client's total per-request budget.
    pub fn request_timeout(&self) -> Duration {
        self.request_timeout
    }

    /// Scopes requests encoded by this client to one group on a shared listener.
    /// Scoped requests carry an explicit group envelope, including dispatches.
    pub fn for_group(mut self, group_id: ConsensusGroupId) -> Self {
        self.group_id = Some(group_id);
        self
    }

    /// Returns the maximum number of persistent connections owned by this pool.
    pub fn max_connections(&self) -> usize {
        self.pool.max_connections
    }

    pub async fn request(&self, service: &Service, request: &WireRequest) -> Result<WireResponse> {
        let frame = self.encode_request_frame(request)?;
        self.timed_exchange(service, &frame).await
    }

    pub(crate) fn encode_request_frame(&self, request: &WireRequest) -> Result<EncodedFrame> {
        let Some(group_id) = self.group_id else {
            return EncodedFrame::encode_wire_request(request);
        };
        if matches!(request, WireRequest::Group { .. }) {
            return Err(BlossomError::WireProtocol(
                "a group-routed TCP client cannot wrap an already grouped request".to_string(),
            ));
        }
        EncodedFrame::encode(&WireRequest::Group {
            group_id,
            request: Box::new(request.clone()),
        })
    }

    pub async fn request_frame(
        &self,
        service: &Service,
        frame: &EncodedFrame,
    ) -> Result<WireResponse> {
        #[cfg(feature = "peer-tls")]
        if self.peer_tls().is_some() {
            self.check_frame_group(frame)?;
        }
        self.timed_exchange(service, frame).await
    }

    async fn timed_exchange(
        &self,
        service: &Service,
        frame: &EncodedFrame,
    ) -> Result<WireResponse> {
        tokio::time::timeout(
            self.request_timeout,
            self.request_frame_inner(service, frame),
        )
        .await
        .map_err(|_| {
            BlossomError::Io("TCP request deadline elapsed; remote outcome may be unknown".into())
        })?
    }

    /// Resolve the trust generation once, before waiting for a slot or a
    /// possible handshake. Never change policy during an exchange.
    async fn request_frame_inner(
        &self,
        service: &Service,
        frame: &EncodedFrame,
    ) -> Result<WireResponse> {
        #[cfg(feature = "peer-tls")]
        let admission = self.admission(service)?;
        let destination = Destination {
            key: PoolKey {
                address: service.socket_addr(),
                #[cfg(feature = "peer-tls")]
                binding: admission
                    .as_ref()
                    .map(|a| (a.session.group_id, a.session.generation, a.session.peer)),
            },
            #[cfg(feature = "peer-tls")]
            admission,
        };
        #[cfg(feature = "peer-tls")]
        if let Some(admission) = &destination.admission {
            return admission
                .while_current(self.exchange(&destination, frame))
                .await;
        }
        self.exchange(&destination, frame).await
    }

    async fn exchange(
        &self,
        destination: &Destination,
        frame: &EncodedFrame,
    ) -> Result<WireResponse> {
        let connection = self.connection(destination).await?;
        let response = {
            let mut connection = connection.connection.lock().await;
            #[cfg(feature = "peer-tls")]
            if let Some(admission) = &destination.admission {
                admission.check()?;
            }
            connection.request_frame(frame).await
        };
        match response {
            Ok(response) => Ok(response),
            Err(first_error) => {
                self.remove_connection(&destination.key, &connection).await;
                // A failed authenticated exchange can have an unknown
                // application outcome. Never send it a second time.
                #[cfg(feature = "peer-tls")]
                if destination.admission.is_some() {
                    return Err(first_error);
                }
                drop(connection);
                let replacement = self.connection(destination).await?;
                let mut replacement = replacement.connection.lock().await;
                replacement.request_frame(frame).await.map_err(|second_error| {
                    BlossomError::ExternalService(format!("persistent request failed ({first_error}); reconnect failed ({second_error})"))
                })
            }
        }
    }

    async fn connection(&self, destination: &Destination) -> Result<Arc<PooledTcpConnection>> {
        let key = &destination.key;
        let address = &key.address;
        let mut last_error = None;
        for attempt in 0..CONNECT_ATTEMPTS {
            let permit = loop {
                let mut connections = self.pool.connections.lock().await;
                if let Some(connection) = connections.get(key).cloned() {
                    #[cfg(feature = "peer-tls")]
                    if connection.interrupted() {
                        connections.remove(key);
                        continue;
                    }
                    return Ok(connection);
                }
                match self.pool.slots.clone().try_acquire_owned() {
                    Ok(permit) => break permit,
                    Err(TryAcquireError::Closed) => {
                        return Err(BlossomError::Io(
                            "TCP service connection pool is closed".to_string(),
                        ));
                    }
                    Err(TryAcquireError::NoPermits) => {
                        let idle = connections.iter().find_map(|(address, connection)| {
                            (Arc::strong_count(connection) == 1).then(|| address.clone())
                        });
                        if let Some(idle) = idle {
                            connections.remove(&idle);
                            continue;
                        }
                    }
                }
                drop(connections);
                tokio::time::sleep(Duration::from_millis(1)).await;
            };
            match self.dial(destination).await {
                Ok(connection) => {
                    let connection = Arc::new(PooledTcpConnection {
                        connection: Mutex::new(connection),
                        _slot: permit,
                    });
                    let mut connections = self.pool.connections.lock().await;
                    #[cfg(feature = "peer-tls")]
                    if let Some(admission) = &destination.admission {
                        admission.check()?;
                    }
                    return Ok(connections
                        .entry(key.clone())
                        .or_insert_with(|| connection.clone())
                        .clone());
                }
                #[cfg(feature = "peer-tls")]
                Err(error) if destination.admission.is_some() => return Err(error),
                Err(error) => last_error = Some(error),
            }
            if attempt + 1 < CONNECT_ATTEMPTS {
                let multiplier = u32::try_from(attempt + 1).unwrap_or(u32::MAX);
                tokio::time::sleep(CONNECT_RETRY_DELAY.saturating_mul(multiplier)).await;
            }
        }
        Err(last_error.unwrap_or_else(|| {
            BlossomError::Io(format!(
                "failed to connect to {address} after {CONNECT_ATTEMPTS} attempts"
            ))
        }))
    }

    async fn dial(&self, destination: &Destination) -> Result<ServiceSocket> {
        let address = &destination.key.address;
        #[cfg(feature = "peer-tls")]
        if let Some(tls) = self.peer_tls() {
            let admission = destination
                .admission
                .as_ref()
                .ok_or(BlossomError::UnknownSender)?;
            return tls
                .dial(address, admission)
                .await
                .map(ServiceSocket::Authenticated);
        }
        TcpConnection::connect(address)
            .await
            .map(ServiceSocket::Plain)
    }

    async fn remove_connection(&self, key: &PoolKey, failed: &Arc<PooledTcpConnection>) {
        let mut connections = self.pool.connections.lock().await;
        if connections
            .get(key)
            .is_some_and(|current| Arc::ptr_eq(current, failed))
        {
            connections.remove(key);
        }
    }

    pub async fn send_nonce(&self, service: &Service, nonce: Nonce) -> Result<()> {
        expect_ok(self.send(service, WireRequest::SendNonce(nonce)).await?)
    }

    pub async fn ping(&self, service: &Service, ping: NodePing) -> Result<NodePong> {
        match self.send(service, WireRequest::Ping(ping)).await? {
            WireResponse::Pong(pong) => Ok(pong),
            WireResponse::Error(message) => Err(BlossomError::ExternalService(message)),
            response => Err(BlossomError::WireProtocol(format!(
                "expected pong response, got {}",
                response.kind()
            ))),
        }
    }

    pub async fn timed_ping(&self, service: &Service, ping: NodePing) -> Result<TimedNodePong> {
        let started = Instant::now();
        let pong = self.ping(service, ping).await?;
        Ok(TimedNodePong {
            pong,
            rtt: started.elapsed(),
        })
    }

    pub async fn application(
        &self,
        service: &Service,
        request: ApplicationRequest,
    ) -> Result<ApplicationResponse> {
        match self
            .send(service, WireRequest::Application(request))
            .await?
        {
            WireResponse::Application(response) => Ok(response),
            WireResponse::Error(message) => Err(BlossomError::ExternalService(message)),
            response => Err(BlossomError::WireProtocol(format!(
                "expected application response, got {}",
                response.kind()
            ))),
        }
    }

    pub async fn address_book(&self, service: &Service) -> Result<Vec<Service>> {
        match self.send(service, WireRequest::AddressBook).await? {
            WireResponse::AddressBook(services) => Ok(services),
            WireResponse::Error(message) => Err(BlossomError::ExternalService(message)),
            response => Err(BlossomError::WireProtocol(format!(
                "expected address book response, got {}",
                response.kind()
            ))),
        }
    }

    #[cfg(feature = "availability-gossip")]
    pub async fn send_availability_gossip(
        &self,
        service: &Service,
        gossip: AvailabilityGossip,
    ) -> Result<AvailabilityReceipt> {
        match self
            .send(service, WireRequest::AvailabilityGossip(gossip))
            .await?
        {
            WireResponse::AvailabilityReceipt(receipt) => Ok(receipt),
            WireResponse::Error(message) => Err(BlossomError::ExternalService(message)),
            response => Err(BlossomError::WireProtocol(format!(
                "expected availability receipt response, got {}",
                response.kind()
            ))),
        }
    }

    #[cfg(feature = "availability-gossip")]
    pub async fn fetch_filtered_payload(
        &self,
        service: &Service,
        fetch: FilteredPayloadFetch,
    ) -> Result<Option<FilteredPayloadDelivery>> {
        match self
            .send(service, WireRequest::GetFilteredPayload(fetch))
            .await?
        {
            WireResponse::FilteredPayload(delivery) => Ok(Some(delivery)),
            WireResponse::FilteredPayloadMissing(_) => Ok(None),
            WireResponse::Error(message) => Err(BlossomError::ExternalService(message)),
            response => Err(BlossomError::WireProtocol(format!(
                "expected filtered payload response, got {}",
                response.kind()
            ))),
        }
    }

    #[cfg(feature = "availability-gossip")]
    pub async fn fetch_filtered_payload_batch(
        &self,
        service: &Service,
        fetch: FilteredPayloadBatchFetch,
    ) -> Result<FilteredPayloadBatchDelivery> {
        match self
            .send(service, WireRequest::GetFilteredPayloadBatch(fetch))
            .await?
        {
            WireResponse::FilteredPayloadBatch(delivery) => Ok(delivery),
            WireResponse::Error(message) => Err(BlossomError::ExternalService(message)),
            response => Err(BlossomError::WireProtocol(format!(
                "expected filtered payload batch response, got {}",
                response.kind()
            ))),
        }
    }

    #[cfg(feature = "availability-gossip")]
    pub async fn store_filtered_payload(
        &self,
        service: &Service,
        delivery: FilteredPayloadDelivery,
    ) -> Result<AvailabilityReceipt> {
        match self
            .send(service, WireRequest::StoreFilteredPayload(delivery))
            .await?
        {
            WireResponse::AvailabilityReceipt(receipt) => Ok(receipt),
            WireResponse::Error(message) => Err(BlossomError::ExternalService(message)),
            response => Err(BlossomError::WireProtocol(format!(
                "expected availability receipt response, got {}",
                response.kind()
            ))),
        }
    }

    #[cfg(feature = "availability-gossip")]
    pub async fn store_filtered_payload_batch(
        &self,
        service: &Service,
        delivery: FilteredPayloadBatchDelivery,
    ) -> Result<AvailabilityReceipt> {
        match self
            .send(service, WireRequest::StoreFilteredPayloadBatch(delivery))
            .await?
        {
            WireResponse::AvailabilityReceipt(receipt) => Ok(receipt),
            WireResponse::Error(message) => Err(BlossomError::ExternalService(message)),
            response => Err(BlossomError::WireProtocol(format!(
                "expected availability receipt response, got {}",
                response.kind()
            ))),
        }
    }

    pub async fn block_nonce(&self, service: &Service, nonce: Nonce) -> Result<()> {
        expect_ok(self.send(service, WireRequest::BlockNonce(nonce)).await?)
    }

    pub async fn get_block(&self, service: &Service, nonce: Nonce) -> Result<Block> {
        match self.send(service, WireRequest::GetBlock(nonce)).await? {
            WireResponse::Block(block) => Ok(block),
            WireResponse::Error(message) => Err(BlossomError::ExternalService(message)),
            response => Err(BlossomError::WireProtocol(format!(
                "expected block response, got {}",
                response.kind()
            ))),
        }
    }

    pub async fn send_block(&self, service: &Service, block: &Block) -> Result<()> {
        expect_ok(
            self.send(service, WireRequest::SendBlock(block.clone()))
                .await?,
        )
    }

    async fn send(&self, service: &Service, request: WireRequest) -> Result<WireResponse> {
        self.request(service, &request)
            .await
            .map_err(|err| BlossomError::ExternalService(err.to_string()))
    }
}

impl Default for TcpServiceClient {
    fn default() -> Self {
        Self::new()
    }
}

fn expect_ok(response: WireResponse) -> Result<()> {
    match response {
        WireResponse::Ok => Ok(()),
        WireResponse::Error(message) => Err(BlossomError::ExternalService(message)),
        response => Err(BlossomError::WireProtocol(format!(
            "expected ok response, got {}",
            response.kind()
        ))),
    }
}
