//! Topology-aware message fan-out without consensus epoch ownership.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, RwLock};

use crate::address_book::{AddressBook, Service, ServiceKind};
use crate::algorithm::{QuorumSize, select_quorums_with_size};
use crate::crypto::PubKey;
use crate::error::{BlossomError, Result};
use crate::group::ConsensusGroupId;
use crate::hash::HashType;
use crate::messages::Msg;
use crate::node::NodeIdentity;
use crate::runtime::{EpochTarget, RuntimeConfig, RuntimeMode};
use crate::service_client::TcpServiceClient;
use crate::tcp::send_wire_frame;
use crate::telemetry::{EpochTraceEvent, EpochTraceStage, PeerIoTrace, TelemetryHandle};
use crate::verified_view::envelope::ViewEnvelope;
use crate::wire::{EncodedFrame, WireRequest, WireResponse};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FanOutStrategy {
    All,
    Direct(Vec<PubKey>),
    Topology {
        seed: HashType,
        round: Option<usize>,
        shuffle: bool,
    },
}

impl FanOutStrategy {
    pub fn all() -> Self {
        Self::All
    }

    pub fn direct(targets: impl IntoIterator<Item = PubKey>) -> Self {
        Self::Direct(targets.into_iter().collect())
    }

    pub fn topology(seed: HashType) -> Self {
        Self::Topology {
            seed,
            round: None,
            shuffle: true,
        }
    }

    pub fn topology_round(seed: HashType, round: usize) -> Self {
        Self::Topology {
            seed,
            round: Some(round),
            shuffle: true,
        }
    }

    pub fn unshuffled_topology(seed: HashType) -> Self {
        Self::Topology {
            seed,
            round: None,
            shuffle: false,
        }
    }
}

#[derive(Debug, Clone)]
pub struct BroadcastReport {
    pub receipts: Vec<BroadcastReceipt>,
}

impl BroadcastReport {
    pub fn attempted(&self) -> usize {
        self.receipts.len()
    }

    pub fn accepted(&self) -> usize {
        self.receipts
            .iter()
            .filter(|receipt| receipt.accepted())
            .count()
    }

    pub fn failed(&self) -> usize {
        self.receipts
            .iter()
            .filter(|receipt| !receipt.accepted())
            .count()
    }
}

#[derive(Debug, Clone)]
pub struct BroadcastReceipt {
    pub target: PubKey,
    pub service: Service,
    pub response: Result<WireResponse>,
}

impl BroadcastReceipt {
    pub fn accepted(&self) -> bool {
        match &self.response {
            Ok(WireResponse::MessageReceipt(receipt)) => receipt.accepted,
            Ok(WireResponse::Error(_)) | Err(_) => false,
            Ok(_) => true,
        }
    }
}

#[derive(Clone)]
pub struct OverlayRuntime {
    inner: Arc<OverlayInner>,
}

struct OverlayInner {
    self_node: NodeIdentity,
    address_book: RwLock<AddressBook>,
    quorum_size: QuorumSize,
}

impl OverlayRuntime {
    pub fn new(self_node: NodeIdentity) -> Self {
        Self::from_config(RuntimeConfig::overlay(self_node))
    }

    pub fn from_config(mut config: RuntimeConfig) -> Self {
        config.mode = RuntimeMode::Overlay;
        add_self_consensus_service(&mut config.address_book, &config.self_node);

        Self {
            inner: Arc::new(OverlayInner {
                self_node: config.self_node,
                address_book: RwLock::new(config.address_book),
                quorum_size: config.quorum_size,
            }),
        }
    }

    pub fn self_node(&self) -> NodeIdentity {
        self.inner.self_node.clone()
    }

    pub fn address_book(&self) -> Vec<Service> {
        self.inner
            .address_book
            .read()
            .expect("address book lock poisoned")
            .clone()
            .into_services()
    }

    /// Registers or replaces a local service endpoint for overlay fan-out.
    ///
    /// Overlay registration does not create consensus state or verifier
    /// membership; it only makes the endpoint selectable by fan-out strategy.
    pub fn register_service(&self, service: Service) -> Option<Service> {
        self.inner
            .address_book
            .write()
            .expect("address book lock poisoned")
            .add(service)
    }

    pub fn fanout_targets(&self, strategy: &FanOutStrategy) -> Vec<Service> {
        let address_book = self
            .inner
            .address_book
            .read()
            .expect("address book lock poisoned");
        select_fanout_targets_with_size(
            &self.inner.self_node,
            &address_book,
            strategy,
            self.inner.quorum_size,
        )
    }

    pub async fn broadcast(&self, msg: Msg, strategy: FanOutStrategy) -> Result<BroadcastReport> {
        self.broadcast_request(WireRequest::Message(msg), strategy)
            .await
    }

    pub async fn broadcast_request(
        &self,
        request: WireRequest,
        strategy: FanOutStrategy,
    ) -> Result<BroadcastReport> {
        let targets = self.fanout_targets(&strategy);
        broadcast_wire_request(request, targets).await
    }
}

pub(crate) fn add_self_consensus_service(address_book: &mut AddressBook, self_node: &NodeIdentity) {
    address_book.add(Service::new(
        ServiceKind::Consensus,
        self_node.public_key(),
        self_node.protocol.clone(),
        self_node.host.clone(),
        self_node.port,
    ));
}

#[allow(dead_code)]
pub(crate) fn select_fanout_targets(
    self_node: &NodeIdentity,
    address_book: &AddressBook,
    strategy: &FanOutStrategy,
) -> Vec<Service> {
    select_fanout_targets_with_size(self_node, address_book, strategy, QuorumSize::DEFAULT)
}

pub(crate) fn select_fanout_targets_with_size(
    self_node: &NodeIdentity,
    address_book: &AddressBook,
    strategy: &FanOutStrategy,
    quorum_size: QuorumSize,
) -> Vec<Service> {
    let self_key = self_node.public_key();
    let services = address_book
        .services_for_kind(ServiceKind::Consensus)
        .cloned()
        .map(|service| (service.public_key, service))
        .collect::<BTreeMap<_, _>>();

    let selected = match strategy {
        FanOutStrategy::All => services.keys().copied().collect::<BTreeSet<_>>(),
        FanOutStrategy::Direct(targets) => targets.iter().copied().collect::<BTreeSet<_>>(),
        FanOutStrategy::Topology {
            seed,
            round,
            shuffle,
        } => {
            let mut keys = services.keys().copied().collect::<BTreeSet<_>>();
            keys.insert(self_key);
            let quorums = select_quorums_with_size(keys, &self_key, *seed, *shuffle, quorum_size);
            match round {
                Some(round) => quorums
                    .get(*round)
                    .into_iter()
                    .flatten()
                    .copied()
                    .collect::<BTreeSet<_>>(),
                None => quorums.into_iter().flatten().collect::<BTreeSet<_>>(),
            }
        }
    };

    selected
        .into_iter()
        .filter(|target| *target != self_key)
        .filter_map(|target| services.get(&target).cloned())
        .collect()
}

pub(crate) async fn broadcast_wire_request(
    request: WireRequest,
    targets: Vec<Service>,
) -> Result<BroadcastReport> {
    const TRANSPORT_ATTEMPTS: usize = 3;

    let frame = EncodedFrame::encode_wire_request(&request)?;
    let requests = targets.into_iter().map(|service| {
        let frame = frame.clone();
        async move {
            let response = async {
                let mut last_error = BlossomError::Io("transport attempts exhausted".to_owned());
                for attempt in 0..TRANSPORT_ATTEMPTS {
                    match send_wire_frame(service.socket_addr(), &frame).await {
                        Ok(response) => return Ok(response),
                        Err(error) => {
                            last_error = error;
                            if attempt + 1 < TRANSPORT_ATTEMPTS {
                                tokio::task::yield_now().await;
                            }
                        }
                    }
                }
                Err(last_error)
            }
            .await;
            BroadcastReceipt {
                target: service.public_key,
                service,
                response,
            }
        }
    });
    // Own every exchange; cancellation leaves no detached transport tasks.
    let receipts = futures_util::future::join_all(requests).await;

    Ok(BroadcastReport { receipts })
}

pub(crate) async fn broadcast_wire_request_pooled(
    request: WireRequest,
    targets: Vec<Service>,
    client: &TcpServiceClient,
) -> Result<BroadcastReport> {
    broadcast_wire_request_pooled_traced(request, targets, client, None).await
}

pub(crate) async fn broadcast_wire_request_pooled_traced(
    request: WireRequest,
    targets: Vec<Service>,
    client: &TcpServiceClient,
    telemetry: Option<(&TelemetryHandle, ConsensusGroupId)>,
) -> Result<BroadcastReport> {
    let packet = PooledFanoutFrame::encode(&request, telemetry)?;
    let sink = telemetry.map(|(sink, _)| sink);
    let started = sink.and_then(TelemetryHandle::epoch_trace_start);
    let count = targets.len();
    let receipts = futures_util::future::join_all(
        targets
            .into_iter()
            .map(|service| packet.send(service, client, sink)),
    )
    .await;
    let report = BroadcastReport { receipts };
    if let (Some(sink), Some(trace)) = (sink, &packet.trace) {
        sink.trace_epoch(&trace.target, EpochTraceStage::FanoutComplete, |event| {
            trace.fields(event);
            event.started_at = started;
            event.received = Some(report.accepted());
            event.required = Some(count);
        });
    }
    Ok(report)
}

/// A framed request shared by every recipient, with only small trace metadata
/// retained alongside the encoded bytes.
pub(crate) struct PooledFanoutFrame {
    frame: EncodedFrame,
    trace: Option<FanoutTrace>,
    bundled: Vec<FanoutTrace>,
}

impl PooledFanoutFrame {
    pub(crate) fn encode(
        request: &WireRequest,
        telemetry: Option<(&TelemetryHandle, ConsensusGroupId)>,
    ) -> Result<Self> {
        let trace = telemetry.and_then(|(sink, group)| {
            sink.epoch_trace_enabled()
                .then(|| FanoutTrace::new(request, group))
                .flatten()
        });
        let bundled = match request {
            WireRequest::VerifiedViews(envelopes) if trace.is_some() && envelopes.len() > 1 => {
                envelopes.iter().map(FanoutTrace::verified_view).collect()
            }
            _ => Vec::new(),
        };
        let frame = EncodedFrame::encode_wire_request(request)?;
        Ok(Self {
            frame,
            trace,
            bundled,
        })
    }

    pub(crate) async fn send(
        &self,
        service: Service,
        client: &TcpServiceClient,
        sink: Option<&TelemetryHandle>,
    ) -> BroadcastReceipt {
        let trace = sink.zip(self.trace.as_ref());
        let request_started = trace.and_then(|(sink, _)| sink.epoch_trace_start());
        let response = if let Some((sink, trace)) = trace {
            let record = |stage, attempt, started_at, outcome| {
                let sending = stage == EpochTraceStage::PeerSend;
                let stage = if sending && trace.writer_blocks.is_some() {
                    EpochTraceStage::WriterDispatch
                } else {
                    stage
                };
                sink.trace_epoch(&trace.target, stage, |event| {
                    trace.fields(event);
                    event.started_at = started_at;
                    event.peer = Some(service.public_key);
                    event.bytes = Some(self.frame.framed_len());
                    event.received = if sending { trace.writer_blocks } else { None };
                    event.attempt = Some(attempt);
                    event.outcome = outcome;
                });
                if sending {
                    for message in &self.bundled {
                        sink.trace_epoch(&message.target, EpochTraceStage::PeerMessage, |event| {
                            message.fields(event);
                            event.peer = Some(service.public_key);
                            event.attempt = Some(attempt);
                        });
                    }
                }
            };
            client
                .request_frame_observed(&service, &self.frame, PeerIoTrace(Some(&record)))
                .await
        } else {
            client.request_frame(&service, &self.frame).await
        };
        let receipt = BroadcastReceipt {
            target: service.public_key,
            service,
            response,
        };
        if let Some((sink, trace)) = trace {
            sink.trace_epoch(&trace.target, EpochTraceStage::PeerRequest, |event| {
                trace.fields(event);
                event.started_at = request_started;
                event.peer = Some(receipt.target);
                event.bytes = Some(self.frame.framed_len());
                event.outcome = Some(if receipt.response.is_err() {
                    "transport_error"
                } else if receipt.accepted() {
                    "accepted"
                } else {
                    "rejected"
                });
            });
        }
        receipt
    }
}

struct FanoutTrace {
    target: EpochTarget,
    round: Option<u8>,
    view: Option<u64>,
    candidate: Option<HashType>,
    message: &'static str,
    digest: Option<HashType>,
    writer_blocks: Option<usize>,
}

impl FanoutTrace {
    fn new(request: &WireRequest, group_id: ConsensusGroupId) -> Option<Self> {
        let (header, message, digest, writer_blocks) = match request {
            WireRequest::PrefillDispatch(dispatch)
            | WireRequest::Message(Msg::Dispatch(dispatch)) => (
                &dispatch.header,
                if matches!(request, WireRequest::PrefillDispatch(_)) {
                    "prefill_dispatch"
                } else {
                    "round_dispatch"
                },
                Some(dispatch.body.blocks_hash),
                Some(dispatch.body.blocks.len()),
            ),
            WireRequest::Message(Msg::EpochStarted(started)) => {
                (&started.header, "epoch_started", None, None)
            }
            WireRequest::VerifiedViews(envelopes) => {
                return envelopes.first().map(Self::verified_view);
            }
            _ => return None,
        };
        Some(Self {
            target: EpochTarget {
                group_id,
                last_epoch: header.last_epoch,
                nonce: header.nonce,
            },
            round: Some(header.round),
            view: None,
            message,
            candidate: None,
            digest,
            writer_blocks,
        })
    }

    fn verified_view(envelope: &ViewEnvelope) -> Self {
        let (message, candidate) = match envelope {
            ViewEnvelope::ViewChange { .. } => ("view_change", None),
            ViewEnvelope::Proposal(proposal) => ("view_proposal", Some(proposal.vote.candidate)),
            ViewEnvelope::Prepare { vote, .. } => ("view_prepare", Some(vote.candidate)),
            ViewEnvelope::Commit { vote, .. } => ("view_commit", Some(vote.candidate)),
            ViewEnvelope::Decision { proof, .. } => ("view_decision", Some(proof.vote.candidate)),
            ViewEnvelope::Portable { commit, .. } => ("view_portable", commit.body.epoch_hash),
        };
        let (round, view) = match envelope {
            ViewEnvelope::Portable { commit, .. } => (Some(commit.header.round), None),
            _ => (None, Some(envelope.view())),
        };
        Self {
            target: envelope.epoch().clone(),
            round,
            view,
            message,
            candidate,
            digest: None,
            writer_blocks: None,
        }
    }

    fn fields(&self, event: &mut EpochTraceEvent) {
        event.topology_round = self.round;
        event.view = self.view;
        event.candidate = self.candidate;
        event.message = Some(self.message);
        event.message_digest = self.digest;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::blossom::{Commit, CommitBody, EpochStarted, EpochStartedBody, Header};
    use crate::crypto::Keypair;
    use crate::nonce::Nonce;
    use crate::telemetry::EpochTraceSink;
    use crate::verified_view::{ViewQuorum, ViewVote};
    use crate::wire::{read_wire_request_frame_optional, write_wire_response};
    use std::sync::Mutex;
    use tokio::net::TcpListener;

    fn identity(index: u8, port: u16) -> NodeIdentity {
        NodeIdentity::new(PubKey([index; 32]), None, "tcp", "127.0.0.1", port, false)
    }

    #[derive(Default)]
    struct TraceEvents(Mutex<Vec<EpochTraceEvent>>);

    impl EpochTraceSink for TraceEvents {
        fn record(&self, event: EpochTraceEvent) {
            self.0.lock().unwrap().push(event);
        }
    }

    fn epoch_started(nonce: u64) -> WireRequest {
        WireRequest::Message(Msg::EpochStarted(EpochStarted {
            header: Header {
                nonce: Nonce::new(nonce),
                round: 1,
                ..Header::default()
            },
            body: EpochStartedBody {},
        }))
    }

    #[tokio::test]
    async fn traced_fanout_records_transport_phases_and_reuses_connection() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let peer = Service::new(
            ServiceKind::Consensus,
            Keypair::generate().public,
            "tcp",
            "127.0.0.1",
            listener.local_addr().unwrap().port(),
        );
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            for _ in 0..3 {
                assert!(
                    read_wire_request_frame_optional(&mut stream)
                        .await
                        .unwrap()
                        .is_some()
                );
                write_wire_response(&mut stream, &WireResponse::Ok)
                    .await
                    .unwrap();
            }
        });
        let recorder = Arc::new(TraceEvents::default());
        let telemetry = TelemetryHandle::default().with_epoch_trace_sink(recorder.clone());
        let group = ConsensusGroupId::default();
        let client = TcpServiceClient::new();
        for (nonce, traced) in [(2, true), (3, false), (4, true)] {
            let report = broadcast_wire_request_pooled_traced(
                epoch_started(nonce),
                vec![peer.clone()],
                &client,
                traced.then_some((&telemetry, group)),
            )
            .await
            .unwrap();
            assert_eq!(report.accepted(), 1);
        }
        server.await.unwrap();

        let events = recorder.0.lock().unwrap();
        assert!(
            events
                .iter()
                .all(|event| event.target.nonce != Nonce::new(3))
        );
        for (nonce, connects) in [(2, 1), (4, 0)] {
            let stages: Vec<_> = events
                .iter()
                .filter(|event| {
                    event.target.nonce == Nonce::new(nonce) && event.peer == Some(peer.public_key)
                })
                .collect();
            assert_eq!(
                stages
                    .iter()
                    .filter(|event| event.stage == EpochTraceStage::PeerConnect)
                    .count(),
                connects
            );
            for stage in [
                EpochTraceStage::PeerPoolWait,
                EpochTraceStage::PeerSocketWait,
                EpochTraceStage::PeerWrite,
                EpochTraceStage::PeerRead,
            ] {
                let phase = stages.iter().find(|event| event.stage == stage).unwrap();
                assert_eq!(phase.message, Some("epoch_started"));
                assert_eq!(phase.topology_round, Some(1));
                assert_eq!(phase.attempt, Some(1));
                assert_eq!(phase.outcome, Some("ok"));
                assert!(phase.at >= phase.started_at.unwrap());
            }
            assert_eq!(
                stages
                    .iter()
                    .filter(|event| event.stage == EpochTraceStage::PeerRequest)
                    .count(),
                1
            );
        }
    }

    #[tokio::test]
    async fn traced_fanout_records_interrupted_response_phase() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let peer = Service::new(
            ServiceKind::Consensus,
            Keypair::generate().public,
            "tcp",
            "127.0.0.1",
            listener.local_addr().unwrap().port(),
        );
        let (read, received) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            assert!(
                read_wire_request_frame_optional(&mut stream)
                    .await
                    .unwrap()
                    .is_some()
            );
            read.send(()).unwrap();
            // Cancelling the exchange must close its in-flight connection.
            assert!(
                read_wire_request_frame_optional(&mut stream)
                    .await
                    .unwrap()
                    .is_none()
            );
        });
        let recorder = Arc::new(TraceEvents::default());
        let telemetry = TelemetryHandle::default().with_epoch_trace_sink(recorder.clone());
        let client = TcpServiceClient::new();
        tokio::select! {
            result = broadcast_wire_request_pooled_traced(
                epoch_started(2), vec![peer.clone()], &client,
                Some((&telemetry, ConsensusGroupId::default())),
            ) => panic!("server did not answer: {result:?}"),
            result = received => result.unwrap(),
        }
        server.await.unwrap();
        let events = recorder.0.lock().unwrap();
        assert!(events.iter().any(|event| {
            event.stage == EpochTraceStage::PeerRead
                && event.peer == Some(peer.public_key)
                && event.outcome == Some("interrupted")
                && event.started_at.is_some()
        }));
    }

    #[tokio::test]
    async fn traced_fanout_accounts_for_both_messages_in_one_transport_frame() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let peer = Service::new(
            ServiceKind::Consensus,
            Keypair::generate().public,
            "tcp",
            "127.0.0.1",
            listener.local_addr().unwrap().port(),
        );
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let frame = read_wire_request_frame_optional(&mut stream).await.unwrap();
            assert!(matches!(
                frame,
                Some(crate::wire::WireRequestFrame::Request(WireRequest::VerifiedViews(envelopes)))
                if matches!(envelopes.as_slice(), [ViewEnvelope::Decision { .. }, ViewEnvelope::Portable { .. }])
            ));
            write_wire_response(&mut stream, &WireResponse::Ok)
                .await
                .unwrap();
        });
        let target = EpochTarget {
            group_id: ConsensusGroupId::default(),
            last_epoch: HashType::default(),
            nonce: Nonce::new(2),
        };
        let candidate = HashType::hash(b"candidate");
        let request = WireRequest::VerifiedViews(vec![
            ViewEnvelope::Decision {
                proof: ViewQuorum {
                    vote: ViewVote {
                        epoch: target.clone(),
                        view: 3,
                        candidate,
                    },
                    signatures: BTreeMap::new(),
                },
                blocks: BTreeMap::new(),
            },
            ViewEnvelope::Portable {
                epoch: target.clone(),
                commit: Commit {
                    header: Header {
                        nonce: target.nonce,
                        round: 1,
                        ..Header::default()
                    },
                    body: CommitBody {
                        epoch_hash: Some(candidate),
                        ..CommitBody::default()
                    },
                },
            },
        ]);
        let recorder = Arc::new(TraceEvents::default());
        let telemetry = TelemetryHandle::default().with_epoch_trace_sink(recorder.clone());
        let client = TcpServiceClient::new();
        let report = broadcast_wire_request_pooled_traced(
            request,
            vec![peer.clone()],
            &client,
            Some((&telemetry, target.group_id)),
        )
        .await
        .unwrap();
        assert_eq!(report.accepted(), 1);
        server.await.unwrap();
        let events = recorder.0.lock().unwrap();
        let messages: Vec<_> = events
            .iter()
            .filter(|event| event.stage == EpochTraceStage::PeerMessage)
            .collect();
        assert_eq!(messages.len(), 2);
        assert_eq!(messages[0].message, Some("view_decision"));
        assert_eq!(messages[0].view, Some(3));
        assert_eq!(messages[1].message, Some("view_portable"));
        assert_eq!(messages[1].topology_round, Some(1));
        assert!(messages.iter().all(|event| event.target == target
            && event.peer == Some(peer.public_key)
            && event.attempt == Some(1)
            && event.candidate == Some(candidate)
            && event.started_at.is_none()
            && event.bytes.is_none()));
        for stage in [
            EpochTraceStage::PeerRequest,
            EpochTraceStage::PeerWrite,
            EpochTraceStage::PeerRead,
        ] {
            assert_eq!(
                events.iter().filter(|event| event.stage == stage).count(),
                1
            );
        }
    }

    #[test]
    fn overlay_runtime_selects_topology_fanout_without_epoch_state() {
        let self_node = identity(0, 8000);
        let overlay = OverlayRuntime::new(self_node);
        for index in 1..6 {
            overlay.register_service(Service::new(
                ServiceKind::Consensus,
                PubKey([index; 32]),
                "tcp",
                "127.0.0.1",
                8000 + index as u16,
            ));
        }

        let targets =
            overlay.fanout_targets(&FanOutStrategy::unshuffled_topology(HashType::default()));

        assert_eq!(targets.len(), 5);
        assert!(
            targets
                .iter()
                .all(|service| service.public_key != PubKey([0; 32]))
        );
    }

    #[test]
    fn direct_fanout_ignores_unknown_targets_and_self() {
        let keypair = Keypair::generate();
        let self_node = NodeIdentity::new(
            keypair.public,
            Some(keypair.secret.clone()),
            "tcp",
            "127.0.0.1",
            8000,
            false,
        );
        let peer = PubKey([7; 32]);
        let overlay = OverlayRuntime::new(self_node.clone());
        overlay.register_service(Service::new(
            ServiceKind::Consensus,
            peer,
            "tcp",
            "127.0.0.1",
            8001,
        ));

        let targets = overlay.fanout_targets(&FanOutStrategy::direct([
            self_node.public_key(),
            PubKey([9; 32]),
            peer,
        ]));

        assert_eq!(targets.len(), 1);
        assert_eq!(targets[0].public_key, peer);
    }
}
