//! Bounded TCP node service, request routing, and consensus drivers.

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use fast_telemetry::Counter;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore};

use crate::address_book::{Service, ServiceKind};
#[cfg(feature = "availability-gossip")]
use crate::availability::FilteredPayloadMissing;
use crate::error::{BlossomError, Result};
use crate::group::ConsensusGroupId;
use crate::hash::HashType;
use crate::messages::Msg;
use crate::overlay::{
    BroadcastReceipt, BroadcastReport, PooledFanoutFrame, broadcast_wire_request_pooled_traced,
};
use crate::runtime::{EpochTarget, MultiGroupRuntime, NodeRuntime};
use crate::service_client::TcpServiceClient;
use crate::telemetry::{EpochTraceStage, PeerIoSpan, PeerIoTrace};
use crate::verified_view::envelope::ViewEnvelope;
use crate::wire::{
    AddressBookUpdate, ApplicationRequest, ApplicationResponse, EncodedFrame, FRAME_PREFIX_BYTES,
    NodeHealth, NodePong, WireRequest, WireRequestFrame, WireResponse, configured_max_frame_size,
    read_encoded_frame, read_wire_request_frame_optional, read_wire_response,
    wire_request_framed_len, write_encoded_frame, write_wire_request, write_wire_response,
};

pub type ApplicationHandler =
    Arc<dyn Fn(ApplicationRequest) -> ApplicationHandlerFuture + Send + Sync>;
pub type ApplicationHandlerFuture =
    Pin<Box<dyn Future<Output = Result<ApplicationResponse>> + Send>>;
pub type MultiGroupApplicationHandler =
    Arc<dyn Fn(ConsensusGroupId, ApplicationRequest) -> ApplicationHandlerFuture + Send + Sync>;

static CERTIFIED_SUFFIX_READS: OnceLock<Arc<Semaphore>> = OnceLock::new();

type CertifiedSuffixPermit = Arc<OwnedSemaphorePermit>;

async fn certified_suffix_capacity(request: &WireRequest) -> Result<Option<CertifiedSuffixPermit>> {
    let mut request = request;
    while let WireRequest::Group { request: inner, .. } = request {
        request = inner;
    }
    if !matches!(request, WireRequest::CertifiedEpochSuffix { .. }) {
        return Ok(None);
    }
    let capacity = CERTIFIED_SUFFIX_READS
        .get_or_init(|| Arc::new(Semaphore::new(4)))
        .clone();
    capacity
        .acquire_owned()
        .await
        .map(|permit| Some(Arc::new(permit)))
        .map_err(|error| {
            BlossomError::Io(format!("certified epoch suffix capacity closed: {error}"))
        })
}

async fn certified_suffix_frame_capacity(
    request: &WireRequestFrame,
) -> Result<Option<CertifiedSuffixPermit>> {
    match request {
        WireRequestFrame::Request(request) => certified_suffix_capacity(request).await,
        WireRequestFrame::HotDispatch(_) => Ok(None),
    }
}

#[derive(Clone)]
pub struct TcpNode {
    pub runtime: NodeRuntime,
    pub services: TcpServiceClient,
    metrics: Option<TcpNodeMetrics>,
    application_handler: Option<ApplicationHandler>,
    driver_notify: Arc<Notify>,
    verified_dispatch_grace: Option<Arc<VerifiedDispatchGrace>>,
    verified_decision_delivery: Arc<Mutex<Option<VerifiedDecisionDelivery>>>,
    verified_fanout: Option<Arc<VerifiedFanout>>,
}

#[derive(Default)]
struct VerifiedFanout {
    announcement: FanoutLane,
    prefill: FanoutLane,
    dispatch: FanoutLane,
    views: FanoutLane,
}

#[derive(PartialEq, Eq)]
struct FanoutTarget {
    epoch: EpochTarget,
    view: u64,
    stage: u8,
}

impl FanoutTarget {
    fn at_stage(epoch: &EpochTarget, stage: u8) -> Self {
        Self {
            epoch: epoch.clone(),
            view: 0,
            stage,
        }
    }

    fn for_views(epoch: &EpochTarget, requests: &[WireRequest]) -> Self {
        let mut target = Self::at_stage(epoch, 0);
        for request in requests {
            if let WireRequest::VerifiedViews(envelopes) = request {
                for envelope in envelopes {
                    target.view = target.view.max(envelope.view());
                    target.stage |= match envelope {
                        ViewEnvelope::ViewChange { .. } => 1,
                        ViewEnvelope::Proposal(_) => 2,
                        ViewEnvelope::Prepare { .. } => 4,
                        ViewEnvelope::Commit { .. } => 8,
                        ViewEnvelope::Decision { .. } => 16,
                        ViewEnvelope::Portable { .. } => 32,
                    };
                }
            }
        }
        target
    }
}

/// A single bounded send slot. A newer message cancels a superseded send, and
/// the next send takes ownership only when the previous task has released it.
#[derive(Default)]
struct FanoutLane(Mutex<Option<(FanoutTarget, tokio::task::JoinHandle<()>)>>);

impl FanoutLane {
    fn start<F>(
        &self,
        target: FanoutTarget,
        prepare: impl FnOnce() -> Result<Option<F>>,
    ) -> Result<bool>
    where
        F: Future<Output = Result<()>> + Send + 'static,
    {
        let mut lane = self.0.lock().expect("verified fanout lane lock poisoned");
        if let Some((active, task)) = lane.as_ref() {
            if active != &target {
                task.abort();
            }
            if !task.is_finished() {
                return Ok(false);
            }
            *lane = None;
        }
        let Some(send) = prepare()? else {
            return Ok(false);
        };
        *lane = Some((
            target,
            tokio::spawn(async move {
                if let Err(error) = send.await {
                    log::warn!("verified consensus transport failed: {error}");
                }
            }),
        ));
        Ok(true)
    }
}

impl Drop for FanoutLane {
    fn drop(&mut self) {
        if let Ok(Some((_, task))) = self.0.get_mut() {
            task.abort();
        }
    }
}

struct VerifiedDecisionDelivery {
    key: (EpochTarget, HashType),
    acknowledged: BTreeMap<crate::crypto::PubKey, Service>,
}

#[derive(PartialEq, Eq)]
enum ViewDelivery {
    Acknowledged,
    Rejected,
    Unavailable,
}

struct VerifiedDispatchGrace {
    delay: Duration,
    waiting: Mutex<Option<(EpochTarget, Instant)>>,
}

impl VerifiedDispatchGrace {
    fn elapsed(&self, target: &EpochTarget) -> Result<bool> {
        let mut waiting = self
            .waiting
            .lock()
            .map_err(|_| BlossomError::Io("verified dispatch grace lock poisoned".into()))?;
        if let Some((current, started)) = waiting.as_ref()
            && current == target
        {
            return Ok(started.elapsed() >= self.delay);
        }
        *waiting = Some((target.clone(), Instant::now()));
        Ok(false)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsensusDriverConfig {
    pub interval: Duration,
    /// Wake the driver immediately when a state-changing protocol message is
    /// received. Request-driven deployments should combine this with
    /// `require_local_pending_block` so notifications cannot create idle
    /// epochs.
    pub event_driven: bool,
    pub max_round: u8,
    /// Enables proactive block prefill before hierarchical consensus rounds.
    ///
    /// Verified consensus with more than one round always enables prefill,
    /// even when this compatibility flag is `false`, because every validator
    /// must derive the same epoch hash before issuing a global certificate
    /// share. Trusted consensus may still opt out.
    pub drive_prefill: bool,
    pub drive_dispatch: bool,
    /// Do not initiate an epoch without local work, peer protocol work, or a
    /// recoverable verified-view candidate for that target.
    ///
    /// This is useful for request-driven deployments and benchmarks that must
    /// not create empty epochs while idle. The compatibility default remains
    /// `false`.
    pub require_local_pending_block: bool,
    /// Keep serving and retry the next driver tick after a transient error.
    ///
    /// Production callers retain fail-fast behavior by default. Controlled
    /// benchmark clusters enable retries so one connection race cannot tear
    /// down the node's TCP listener.
    pub continue_after_error: bool,
}

impl Default for ConsensusDriverConfig {
    fn default() -> Self {
        Self {
            interval: Duration::from_millis(25),
            event_driven: false,
            max_round: 0,
            drive_prefill: false,
            drive_dispatch: true,
            require_local_pending_block: false,
            continue_after_error: false,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct ConsensusDriverTick {
    pub prefill_broadcasts: usize,
    pub dispatch_broadcasts: usize,
    pub trusted_acknowledgement_broadcasts: usize,
    pub verification_broadcasts: usize,
    pub proposal_broadcasts: usize,
    pub commit_broadcasts: usize,
    pub epoch_started_broadcasts: usize,
    pub echo_redispatch_responses: usize,
    pub manifest_repair_fetches: usize,
    pub catch_up_updates: usize,
}

impl ConsensusDriverTick {
    pub fn broadcasts(&self) -> usize {
        self.prefill_broadcasts
            + self.dispatch_broadcasts
            + self.trusted_acknowledgement_broadcasts
            + self.verification_broadcasts
            + self.proposal_broadcasts
            + self.commit_broadcasts
            + self.epoch_started_broadcasts
            + self.echo_redispatch_responses
    }
}

impl TcpNode {
    pub fn new(runtime: NodeRuntime) -> Self {
        Self {
            runtime,
            services: TcpServiceClient::new(),
            metrics: None,
            application_handler: None,
            driver_notify: Arc::new(Notify::new()),
            verified_dispatch_grace: None,
            verified_decision_delivery: Default::default(),
            verified_fanout: None,
        }
    }

    pub fn with_services(runtime: NodeRuntime, services: TcpServiceClient) -> Self {
        Self {
            runtime,
            services,
            metrics: None,
            application_handler: None,
            driver_notify: Arc::new(Notify::new()),
            verified_dispatch_grace: None,
            verified_decision_delivery: Default::default(),
            verified_fanout: None,
        }
    }

    pub fn with_metrics(runtime: NodeRuntime, metrics: TcpNodeMetrics) -> Self {
        Self {
            runtime,
            services: TcpServiceClient::new(),
            metrics: Some(metrics),
            application_handler: None,
            driver_notify: Arc::new(Notify::new()),
            verified_dispatch_grace: None,
            verified_decision_delivery: Default::default(),
            verified_fanout: None,
        }
    }

    pub fn with_application_handler(
        runtime: NodeRuntime,
        handler: impl Fn(ApplicationRequest) -> ApplicationHandlerFuture + Send + Sync + 'static,
    ) -> Self {
        Self {
            runtime,
            services: TcpServiceClient::new(),
            metrics: None,
            application_handler: Some(Arc::new(handler)),
            driver_notify: Arc::new(Notify::new()),
            verified_dispatch_grace: None,
            verified_decision_delivery: Default::default(),
            verified_fanout: None,
        }
    }

    /// Lets a single-round verified quorum try to certify the block set it
    /// shares after waiting for missing dispatches. Requires the verified vote
    /// log. All signed verification, proposal, and certificate checks apply.
    pub fn with_verified_dispatch_grace(mut self, delay: Duration) -> Self {
        self.verified_dispatch_grace = Some(Arc::new(VerifiedDispatchGrace {
            delay,
            waiting: Mutex::new(None),
        }));
        self
    }

    /// Drive verified views while the bounded transport sends are in flight.
    pub fn with_concurrent_verified_fanout(mut self) -> Self {
        self.verified_fanout = Some(Arc::new(VerifiedFanout::default()));
        self
    }

    fn fanout_sender(&self) -> Self {
        let mut sender = self.clone();
        // The task must not own the slot that owns its cancellation handle.
        sender.verified_fanout = None;
        sender
    }

    pub fn metrics(&self) -> Option<TcpNodeMetricsSnapshot> {
        self.metrics.as_ref().map(TcpNodeMetrics::snapshot)
    }

    pub async fn serve(self, listener: TcpListener) -> Result<()> {
        loop {
            let (stream, _) = listener
                .accept()
                .await
                .map_err(|err| BlossomError::Io(err.to_string()))?;
            let node = self.clone();
            if let Some(metrics) = &node.metrics {
                metrics.record_connection();
            }
            tokio::spawn(async move {
                if let Err(err) = node.handle_connection(stream).await {
                    node.runtime.emit_telemetry_failure(
                        "transport",
                        "connection_failed",
                        &err,
                        None,
                    );
                    log::error!("connection failed: {err}");
                }
            });
        }
    }

    /// Serves validator traffic after mutual authentication and pin validation.
    #[cfg(feature = "post-quantum")]
    pub async fn serve_with_peer_tls(
        self,
        listener: TcpListener,
        tls: Arc<crate::peer_tls::PeerTls>,
    ) -> Result<()> {
        let capacity = Arc::new(tokio::sync::Semaphore::new(128));
        loop {
            let (stream, _) = listener
                .accept()
                .await
                .map_err(|error| BlossomError::Io(error.to_string()))?;
            let Ok(permit) = capacity.clone().try_acquire_owned() else {
                continue;
            };
            let node = self.clone();
            let tls = tls.clone();
            tokio::spawn(async move {
                let _permit = permit;
                let result = async {
                    configure_tcp_stream(&stream)?;
                    let stream = tokio::time::timeout(Duration::from_secs(5), tls.accept(stream))
                        .await
                        .map_err(|_| {
                            BlossomError::Io("validator TLS handshake timed out".into())
                        })??;
                    node.serve_stream(stream, Some(Duration::from_secs(60)))
                        .await
                }
                .await;
                if let Err(error) = result {
                    log::debug!("validator TLS connection ended: {error}");
                }
            });
        }
    }

    pub async fn serve_with_consensus_driver(
        self,
        listener: TcpListener,
        config: ConsensusDriverConfig,
    ) -> Result<()> {
        let serving = self.clone().serve(listener);
        let driving = self.run_consensus_driver(config);
        tokio::pin!(serving);
        tokio::pin!(driving);

        tokio::select! {
            result = &mut serving => result,
            result = &mut driving => result,
        }
    }

    pub async fn run_consensus_driver(self, config: ConsensusDriverConfig) -> Result<()> {
        let mut interval = tokio::time::interval(config.interval);
        let mut active_target = None;
        interval.tick().await;
        loop {
            if config.event_driven {
                tokio::select! {
                    _ = interval.tick() => {}
                    _ = self.wait_for_consensus_work() => {}
                }
            } else {
                interval.tick().await;
            }
            let result = if config.require_local_pending_block {
                async {
                    let status = self.runtime.status()?;
                    let observed_target = EpochTarget {
                        group_id: status.group_id,
                        last_epoch: status.last_epoch,
                        nonce: status.next_nonce,
                    };
                    if active_target.as_ref() != Some(&observed_target) {
                        let has_work = status.pending_blocks != 0
                            || self
                                .runtime
                                .has_peer_consensus_work_for_target(&observed_target)?
                            || self
                                .runtime
                                .has_verified_view_work_for_target(&observed_target)?;
                        active_target = has_work.then_some(observed_target);
                    }
                    match &active_target {
                        Some(target) => self.drive_consensus_once_for_target(&config, target).await,
                        None => self.drive_epoch_dissemination_once().await,
                    }
                }
                .await
            } else {
                self.drive_consensus_once(&config).await
            };
            if let Err(error) = result {
                if config.continue_after_error {
                    self.runtime.emit_telemetry_failure(
                        "service",
                        "consensus_driver_retry",
                        &error,
                        None,
                    );
                    log::warn!("consensus driver tick failed and will be retried: {error}");
                } else {
                    return Err(error);
                }
            }
        }
    }

    /// Waits for a coalesced notification that a peer supplied consensus work.
    ///
    /// A custom driver should have a single consumer and keep a timer for
    /// deadline checks and transport retry. The wait is cancellation safe.
    pub async fn wait_for_consensus_work(&self) {
        self.driver_notify.notified().await;
    }

    pub async fn drive_consensus_once(
        &self,
        config: &ConsensusDriverConfig,
    ) -> Result<ConsensusDriverTick> {
        let drive_target = self.runtime.next_epoch_target()?;
        self.drive_consensus_once_for_target(config, &drive_target)
            .await
    }

    /// Runs one consensus tick for the target used to prepare a local block.
    pub async fn drive_consensus_for_target(
        &self,
        config: &ConsensusDriverConfig,
        target: &EpochTarget,
    ) -> Result<ConsensusDriverTick> {
        self.drive_consensus_once_for_target(config, target).await
    }

    /// Drives one consensus tick only for the target selected by the caller.
    ///
    /// Autonomous and manually scheduled drivers bind their pending-work
    /// authority before yielding so a delayed tick cannot resume on a later
    /// epoch that has not crossed its application admission barrier.
    pub async fn drive_consensus_once_for_target(
        &self,
        config: &ConsensusDriverConfig,
        drive_target: &EpochTarget,
    ) -> Result<ConsensusDriverTick> {
        let mut tick = ConsensusDriverTick::default();
        if self.runtime.next_epoch_target()? != *drive_target {
            return Ok(tick);
        }
        self.runtime.retry_verified_epoch_publication()?;
        if self.runtime.next_epoch_target()? != *drive_target {
            return Ok(tick);
        }
        let fanout = self
            .verified_fanout
            .as_ref()
            .filter(|_| self.runtime.uses_verified_views());
        let catch_up_peers = self.runtime.epoch_started_catch_up_services()?;
        if !catch_up_peers.is_empty() {
            tick.catch_up_updates = self
                .catch_up_from_epoch_started_peers(&catch_up_peers)
                .await?;
            if tick.catch_up_updates != 0 {
                return Ok(tick);
            }
        }
        if !self.runtime.trust_mode().is_trusted() {
            if let Some(fanout) = fanout {
                let queued =
                    fanout
                        .announcement
                        .start(FanoutTarget::at_stage(drive_target, 0), || {
                            let message = self.runtime.try_produce_epoch_started()?;
                            let sender = self.fanout_sender();
                            Ok(message.map(|message| async move {
                                sender.send_epoch_started(message).await
                            }))
                        })?;
                tick.epoch_started_broadcasts += usize::from(queued);
            } else if let Some(epoch_started) = self.runtime.try_produce_epoch_started()? {
                self.send_epoch_started(epoch_started).await?;
                tick.epoch_started_broadcasts += 1;
            }
        }
        if !self.runtime.can_sign_epoch_target(drive_target)? {
            return Ok(tick);
        }
        let drive_prefill = config.drive_prefill
            || (!self.runtime.trust_mode().is_trusted() && config.max_round > 0);
        if drive_prefill && config.max_round > 0 {
            if let Some(fanout) = fanout {
                let queued =
                    fanout
                        .prefill
                        .start(FanoutTarget::at_stage(drive_target, 0), || {
                            if self.runtime.prefill_dispatch_complete(drive_target) {
                                return Ok(None);
                            }
                            let runtime = self.runtime.clone();
                            let target = drive_target.clone();
                            Ok(Some(async move {
                                runtime
                                    .try_broadcast_prefill_dispatch_for_target(&target)
                                    .await?;
                                Ok(())
                            }))
                        })?;
                tick.prefill_broadcasts += usize::from(queued);
            } else if self
                .runtime
                .try_broadcast_prefill_dispatch_for_target(drive_target)
                .await?
                .is_some()
            {
                tick.prefill_broadcasts += 1;
            }
        }

        if self.runtime.next_epoch_target()? != *drive_target {
            return Ok(tick);
        }
        if drive_prefill
            && config.max_round > 0
            && !self.runtime.activate_prefill_round(fanout.is_some())?
        {
            return Ok(tick);
        }
        if self.runtime.next_epoch_target()? != *drive_target {
            return Ok(tick);
        }

        let round = self.runtime.current_consensus_round()?;
        if round > config.max_round {
            return Err(crate::BlossomError::WireProtocol(format!(
                "consensus advanced to round {round}, beyond configured maximum {}",
                config.max_round
            )));
        }
        let grace = match &self.verified_dispatch_grace {
            Some(grace)
                if self.runtime.trust_mode() == crate::TrustMode::Verified
                    && round == 0
                    && self.runtime.is_final_consensus_round(round)? =>
            {
                Some(grace)
            }
            _ => None,
        };
        let allow_omissions = grace
            .map(|grace| grace.elapsed(drive_target))
            .transpose()?
            .unwrap_or(false);
        for message in self.runtime.drain_buffered_current_round_messages()? {
            self.runtime.receive_message(message)?;
        }
        if config.drive_dispatch {
            if let Some(fanout) = fanout {
                let queued =
                    fanout
                        .dispatch
                        .start(FanoutTarget::at_stage(drive_target, round), || {
                            let dispatch = self
                                .runtime
                                .try_produce_dispatch_for_target(round, Some(drive_target))?;
                            let sender = self.fanout_sender();
                            let target = drive_target.clone();
                            Ok(dispatch.map(|dispatch| async move {
                                let blocks_hash = dispatch.body.blocks_hash;
                                let report = sender
                                    .broadcast_round_message(round, Msg::Dispatch(dispatch))
                                    .await?;
                                if report.failed() != 0 {
                                    sender.runtime.schedule_dispatch_retry_for_target(
                                        &target,
                                        round,
                                        blocks_hash,
                                    )?;
                                }
                                Ok(())
                            }))
                        })?;
                tick.dispatch_broadcasts += usize::from(queued);
            } else if let Some(dispatch) = self
                .runtime
                .try_produce_dispatch_for_target(round, Some(drive_target))?
            {
                let blocks_hash = dispatch.body.blocks_hash;
                let report = self
                    .broadcast_round_message(round, Msg::Dispatch(dispatch))
                    .await?;
                if report.failed() != 0 {
                    self.runtime.schedule_dispatch_retry(round, blocks_hash)?;
                    if grace.is_none() && !self.runtime.uses_verified_views() {
                        tick.dispatch_broadcasts += 1;
                        return Ok(tick);
                    }
                }
                tick.dispatch_broadcasts += 1;
            }
        }
        if self.runtime.next_epoch_target()? != *drive_target {
            return Ok(tick);
        }
        if self.runtime.uses_verified_views() {
            // Dispatch remains scoped to the topology. The view protocol
            // needs every eligible signer in the epoch certificate roster.
            let targets = self.runtime.verified_view_services(drive_target)?;
            let requests = self.runtime.tick_verified_views_for_target(drive_target)?;
            if let Some(fanout) = fanout {
                let send_target = FanoutTarget::for_views(drive_target, &requests);
                fanout.views.start(send_target, || {
                    let sender = self.fanout_sender();
                    Ok((!requests.is_empty()).then_some(async move {
                        sender.broadcast_verified_views(targets, requests).await
                    }))
                })?;
            } else {
                self.broadcast_verified_views(targets, requests).await?;
            }
            return Ok(tick);
        }
        if self.runtime.trust_mode().is_trusted()
            && let Some(acknowledgement) =
                self.runtime.try_produce_trusted_acknowledgement(round)?
        {
            let blocks_hash = acknowledgement.body.blocks_hash;
            let report = self
                .broadcast_round_message(round, Msg::TrustedAcknowledgement(acknowledgement))
                .await?;
            if report.failed() != 0 {
                self.runtime
                    .schedule_trusted_acknowledgement_retry(round, blocks_hash)?;
            }
            tick.trusted_acknowledgement_broadcasts += 1;
        }
        if self.runtime.next_epoch_target()? != *drive_target {
            return Ok(tick);
        }
        if let Some(verification) = self
            .runtime
            .try_produce_verification_after_dispatch(round, allow_omissions)?
        {
            let blocks_hash = verification.body.blocks_hash;
            let report = self
                .broadcast_round_message(round, Msg::Verification(verification))
                .await?;
            if report.failed() != 0 {
                if self.runtime.trust_mode().is_trusted() {
                    self.runtime
                        .schedule_trusted_confirmation_retry(round, blocks_hash)?;
                } else {
                    self.runtime
                        .schedule_verification_retry(round, blocks_hash)?;
                }
            }
            tick.verification_broadcasts += 1;
            if self.runtime.trust_mode().is_trusted() {
                self.runtime
                    .complete_trusted_verification(round, blocks_hash)?;
            }
        }
        if self.runtime.next_epoch_target()? != *drive_target {
            return Ok(tick);
        }
        if self.runtime.trust_mode().is_trusted() {
            self.runtime.try_complete_trusted_verification(round)?;
            if let Some(epoch_started) = self.runtime.try_produce_epoch_started()? {
                let report = self.broadcast_epoch_started(epoch_started.clone()).await?;
                self.runtime.complete_epoch_started_broadcast(
                    &epoch_started,
                    report
                        .receipts
                        .iter()
                        .filter(|receipt| receipt.accepted())
                        .map(|receipt| receipt.target),
                );
                self.runtime.record_epoch_started_broadcast_failures(
                    &epoch_started,
                    report.receipts.iter().filter_map(epoch_started_failure),
                );
                tick.epoch_started_broadcasts += 1;
            }
            return Ok(tick);
        }
        if let Some(proposal) = self.runtime.try_produce_proposal(round)? {
            let signature = proposal.header.signature.owned_signature();
            let report = self
                .broadcast_round_message(round, Msg::Proposal(proposal))
                .await?;
            if report.failed() != 0 {
                self.runtime.schedule_proposal_retry(round, signature)?;
            }
            tick.proposal_broadcasts += 1;
        }
        if self.runtime.next_epoch_target()? != *drive_target {
            return Ok(tick);
        }
        if let Some(proposal) = self.runtime.try_produce_false_proposal(round)? {
            let signature = proposal.header.signature.owned_signature();
            let report = self
                .broadcast_round_message(round, Msg::Proposal(proposal))
                .await?;
            if report.failed() != 0 {
                self.runtime.schedule_proposal_retry(round, signature)?;
            }
            tick.proposal_broadcasts += 1;
        }
        if self.runtime.next_epoch_target()? != *drive_target {
            return Ok(tick);
        }
        let finality_collectors = if self.runtime.is_final_consensus_round(round)? {
            Some(self.runtime.finality_collector_services()?)
        } else {
            None
        };
        let commit = match self.runtime.try_produce_commit(round)? {
            Some(commit) => Some(commit),
            None if finality_collectors.is_some() => self.runtime.retry_final_commit(round)?,
            None => None,
        };
        if let Some(commit) = commit {
            if let Some(collectors) = finality_collectors {
                self.broadcast_message_to(collectors, Msg::Commit(commit))
                    .await?;
            } else {
                self.broadcast_round_message(round, Msg::Commit(commit))
                    .await?;
            }
            tick.commit_broadcasts += 1;
        }
        Ok(tick)
    }

    /// Drives only certified epoch announcement and catch-up work.
    ///
    /// Manual protocol harnesses use this after a node has finalized their
    /// requested epoch so it can disseminate the certificate without starting
    /// another epoch.
    pub async fn drive_epoch_dissemination_once(&self) -> Result<ConsensusDriverTick> {
        self.runtime.retry_verified_epoch_publication()?;
        let mut tick = ConsensusDriverTick::default();
        let catch_up_peers = self.runtime.epoch_started_catch_up_services()?;
        if !catch_up_peers.is_empty() {
            tick.catch_up_updates = self
                .catch_up_from_epoch_started_peers(&catch_up_peers)
                .await?;
            if tick.catch_up_updates != 0 {
                return Ok(tick);
            }
        }
        if !self.runtime.trust_mode().is_trusted()
            && let Some(epoch_started) = self.runtime.try_produce_epoch_started()?
        {
            let report = self.broadcast_epoch_started(epoch_started.clone()).await?;
            self.runtime.complete_epoch_started_broadcast(
                &epoch_started,
                report
                    .receipts
                    .iter()
                    .filter(|receipt| receipt.accepted())
                    .map(|receipt| receipt.target),
            );
            self.runtime.record_epoch_started_broadcast_failures(
                &epoch_started,
                report.receipts.iter().filter_map(epoch_started_failure),
            );
            tick.epoch_started_broadcasts += 1;
        }
        Ok(tick)
    }

    /// Drives only verified v2 prefill and its activation barrier.
    ///
    /// Manual protocol harnesses use this before ordinary round dispatch so a
    /// writer's queued block cannot be consumed twice.
    pub async fn drive_prefill_stage_once(&self, max_round: u8) -> Result<ConsensusDriverTick> {
        let drive_target = self.runtime.next_epoch_target()?;
        self.drive_prefill_stage_once_for_target(max_round, &drive_target)
            .await
    }

    /// Drives verified v2 prefill only for the target selected by the caller.
    ///
    /// Cluster-wide manual drivers bind the target before spawning work so a
    /// delayed task cannot emit an empty prefill for the following epoch.
    pub async fn drive_prefill_stage_once_for_target(
        &self,
        max_round: u8,
        drive_target: &EpochTarget,
    ) -> Result<ConsensusDriverTick> {
        let mut tick = ConsensusDriverTick::default();
        if self.runtime.trust_mode().is_trusted() || max_round == 0 {
            return Ok(tick);
        }
        if self
            .runtime
            .try_broadcast_prefill_dispatch_for_target(drive_target)
            .await?
            .is_some()
        {
            tick.prefill_broadcasts = 1;
        }
        if self.runtime.next_epoch_target()? != *drive_target {
            return Ok(tick);
        }
        self.runtime.try_activate_prefill_round()?;
        Ok(tick)
    }

    /// Drives only the Dispatch stage for the current round.
    ///
    /// Deterministic protocol harnesses use this to establish an all-writer
    /// admission barrier before allowing acknowledgement or confirmation
    /// production. Normal autonomous operation continues to use
    /// [`Self::drive_consensus_once`].
    pub async fn drive_dispatch_stage_once(&self, max_round: u8) -> Result<ConsensusDriverTick> {
        let drive_target = self.runtime.next_epoch_target()?;
        let round = self.runtime.current_consensus_round()?;
        if round > max_round {
            return Err(crate::BlossomError::WireProtocol(format!(
                "consensus advanced to round {round}, beyond configured maximum {max_round}"
            )));
        }
        for message in self.runtime.drain_buffered_current_round_messages()? {
            self.runtime.receive_message(message)?;
        }
        let mut tick = ConsensusDriverTick::default();
        if self.runtime.next_epoch_target()? != drive_target {
            return Ok(tick);
        }
        if let Some(dispatch) = self
            .runtime
            .try_produce_dispatch_for_target(round, Some(&drive_target))?
        {
            let blocks_hash = dispatch.body.blocks_hash;
            let report = self
                .broadcast_round_message(round, Msg::Dispatch(dispatch))
                .await?;
            if report.failed() != 0 {
                self.runtime.schedule_dispatch_retry(round, blocks_hash)?;
            }
            tick.dispatch_broadcasts = 1;
        }
        Ok(tick)
    }

    pub async fn repair_manifest_from_holders(
        &self,
        manifest: &crate::round_skip::DataDisseminationManifest,
    ) -> Result<usize> {
        let plan = self.runtime.manifest_repair_plan(manifest)?;
        if plan.missing_blocks.is_empty() {
            return Ok(0);
        }
        let services = self.runtime.address_book();
        let mut fetched = std::collections::BTreeMap::new();
        for (holder, hashes) in plan.requests_by_holder {
            let Some(service) = services.iter().find(|service| {
                service.kind == ServiceKind::Consensus && service.public_key == holder
            }) else {
                continue;
            };
            match self
                .services
                .request(service, &WireRequest::GetBlocksByHash { hashes })
                .await?
            {
                WireResponse::BlocksByHash(blocks) => {
                    fetched.extend(blocks);
                }
                WireResponse::Error(message) => {
                    return Err(BlossomError::ExternalService(message));
                }
                response => {
                    return Err(BlossomError::WireProtocol(format!(
                        "expected blocks_by_hash response from manifest holder, got {}",
                        response.kind()
                    )));
                }
            }
        }
        let receipt = self.runtime.repair_manifest_blocks(manifest, fetched)?;
        if !receipt.missing_blocks.is_empty() {
            return Err(BlossomError::WireProtocol(format!(
                "manifest repair still missing {} carried blocks",
                receipt.missing_blocks.len()
            )));
        }
        Ok(receipt.inserted_blocks)
    }

    pub async fn catch_up_from_epoch_started_peers(&self, peers: &[Service]) -> Result<usize> {
        self.catch_up_certified_pages(peers, 4096).await
    }

    /// Pulls one bounded page of certified history from the supplied peers.
    /// Returns after the first accepted extension or after checking each peer.
    pub async fn catch_up_certified_pages(
        &self,
        peers: &[Service],
        max_epochs: u32,
    ) -> Result<usize> {
        let mut updates = 0usize;
        let mut successful_responses = 0usize;
        let mut last_error = None;
        for service in peers {
            let local_tip = self.runtime.status()?;
            let request = if self.runtime.trust_mode().is_trusted() {
                WireRequest::EpochChain
            } else {
                let available = self.runtime.certified_epoch_ingress_capacity()?;
                if max_epochs != 0 && available == 0 {
                    return Err(BlossomError::VerifiedArchiveBackpressure {
                        available,
                        requested: max_epochs as usize,
                    });
                }
                WireRequest::CertifiedEpochSuffix {
                    anchor_hash: local_tip.last_epoch,
                    anchor_nonce: local_tip.last_epoch_nonce,
                    max_epochs: max_epochs.min(available as u32),
                }
            };
            match self.services.request(service, &request).await {
                Ok(WireResponse::CertifiedEpochSuffix(suffix)) => {
                    successful_responses += 1;
                    match self.runtime.catch_up_certified_suffix(suffix) {
                        Ok(true) => {
                            updates += 1;
                            break;
                        }
                        Ok(false) | Err(BlossomError::InvalidEpochNonce)
                            if self.runtime.status()?.last_epoch_nonce
                                > local_tip.last_epoch_nonce =>
                        {
                            break;
                        }
                        Ok(false) => {}
                        Err(error) => return Err(error),
                    }
                }
                Ok(WireResponse::EpochChain(chain)) => {
                    successful_responses += 1;
                    if self.runtime.catch_up_from_epoch_started(chain)? {
                        updates += 1;
                        break;
                    }
                }
                Ok(WireResponse::Error(message)) => {
                    last_error = Some(BlossomError::ExternalService(message));
                }
                Ok(response) => {
                    last_error = Some(BlossomError::WireProtocol(format!(
                        "expected epoch_chain response during catch-up, got {}",
                        response.kind()
                    )));
                }
                Err(error) => {
                    last_error = Some(error);
                }
            }
        }
        if successful_responses == 0
            && let Some(error) = last_error
        {
            return Err(error);
        }
        Ok(updates)
    }

    async fn broadcast_round_message(&self, round: u8, msg: Msg) -> Result<BroadcastReport> {
        let targets = self.runtime.round_consensus_services(round)?;
        self.broadcast_message_to(targets, msg).await
    }

    async fn broadcast_epoch_started(
        &self,
        message: crate::EpochStarted,
    ) -> Result<BroadcastReport> {
        let targets = self.runtime.epoch_started_retry_services(&message);
        self.broadcast_message_to(targets, Msg::EpochStarted(message))
            .await
    }

    async fn send_epoch_started(&self, message: crate::EpochStarted) -> Result<()> {
        let report = self.broadcast_epoch_started(message.clone()).await?;
        self.runtime.complete_epoch_started_broadcast(
            &message,
            report
                .receipts
                .iter()
                .filter(|receipt| receipt.accepted())
                .map(|receipt| receipt.target),
        );
        self.runtime.record_epoch_started_broadcast_failures(
            &message,
            report.receipts.iter().filter_map(epoch_started_failure),
        );
        Ok(())
    }

    async fn broadcast_message_to(
        &self,
        targets: Vec<Service>,
        msg: Msg,
    ) -> Result<BroadcastReport> {
        self.broadcast_request_to(targets, WireRequest::Message(msg))
            .await
    }

    async fn broadcast_verified_views(
        &self,
        targets: Vec<Service>,
        requests: Vec<WireRequest>,
    ) -> Result<()> {
        let retry = {
            let mut messages = requests.iter().flat_map(|request| match request {
                WireRequest::VerifiedViews(messages) => messages.as_slice(),
                _ => &[],
            });
            match (messages.next(), messages.next(), messages.next()) {
                (
                    Some(ViewEnvelope::Decision { proof, .. }),
                    Some(portable @ ViewEnvelope::Portable { epoch, commit }),
                    None,
                ) if proof.vote.epoch == *epoch
                    && commit.body.epoch_hash == Some(proof.vote.candidate)
                    && requests
                        .iter()
                        .all(|request| matches!(request, WireRequest::VerifiedViews(_))) =>
                {
                    Some((
                        (epoch.clone(), proof.vote.candidate),
                        ViewEnvelope::Decision {
                            proof: proof.clone(),
                            blocks: BTreeMap::new(),
                        },
                        portable.clone(),
                    ))
                }
                _ => None,
            }
        };
        let Some((key, compact, portable)) = retry else {
            if requests.len() <= 1 {
                if let Some(request) = requests.into_iter().next() {
                    self.broadcast_request_to(targets, request).await?;
                }
            } else {
                let telemetry = self.runtime.telemetry();
                let frames = self.encode_view_frames(&requests, &telemetry)?;
                futures_util::future::join_all(
                    targets
                        .into_iter()
                        .map(|service| self.send_view_frames(service, &frames, &telemetry, false)),
                )
                .await;
            }
            return Ok(());
        };

        let (portable_targets, full_targets): (Vec<Service>, Vec<Service>) = {
            let mut delivery = self
                .verified_decision_delivery
                .lock()
                .map_err(|_| BlossomError::Io("verified decision delivery lock poisoned".into()))?;
            if delivery
                .as_ref()
                .is_some_and(|delivery| delivery.key != key)
            {
                *delivery = None;
            }
            let delivery = delivery.get_or_insert_with(|| VerifiedDecisionDelivery {
                key: key.clone(),
                acknowledged: BTreeMap::new(),
            });
            targets.into_iter().partition(|service| {
                delivery.acknowledged.get(&service.public_key) == Some(service)
            })
        };

        // A Decision acknowledgement means the receiver sealed that decision
        // before replying. If it rejects a later portable retry, send both again.
        let (decision_acks, portable_acks) = if full_targets.is_empty()
            && !portable_targets.is_empty()
            && self.runtime.next_epoch_target()? == key.0
        {
            let Some(receipts) = self
                .retry_acknowledged_portable(&key, portable_targets, portable)
                .await?
            else {
                return Ok(());
            };
            (Vec::new(), receipts)
        } else {
            tokio::try_join!(
                self.broadcast_verified_view_decision(
                    full_targets,
                    compact,
                    portable.clone(),
                    requests
                ),
                self.broadcast_verified_view_frames(
                    portable_targets,
                    [WireRequest::VerifiedViews(vec![portable])]
                ),
            )?
        };
        let mut delivery = self
            .verified_decision_delivery
            .lock()
            .map_err(|_| BlossomError::Io("verified decision delivery lock poisoned".into()))?;
        if let Some(delivery) = delivery.as_mut().filter(|delivery| delivery.key == key) {
            delivery.acknowledged = decision_acks
                .into_iter()
                .chain(portable_acks)
                .map(|service| (service.public_key, service))
                .collect();
        }
        Ok(())
    }

    async fn retry_acknowledged_portable(
        &self,
        (target, candidate): &(EpochTarget, HashType),
        peers: Vec<Service>,
        portable: ViewEnvelope,
    ) -> Result<Option<Vec<Service>>> {
        let mut quorum = self.runtime.subscribe_verified_portable_quorum()?;
        let mut head = self.runtime.subscribe_epoch_commits();
        let resend = self
            .broadcast_verified_view_frames(peers, [WireRequest::VerifiedViews(vec![portable])]);
        tokio::pin!(resend);
        loop {
            let installed = self
                .runtime
                .try_finish_verified_portable(target, *candidate);
            if matches!(&installed, Ok(true)) || self.runtime.next_epoch_target()? != *target {
                // Every peer already acknowledged this exact decision and share.
                // The durable head can advance even if publication fails. Drop
                // the redundant retry and report that error so the driver can retry publication.
                return installed.map(|_| None);
            }
            if let Err(error) = installed {
                // The head is still live. Leave the in-flight retry on its normal deadline.
                let _ = resend.await;
                return Err(error);
            }
            let closed = tokio::select! {
                receipts = &mut resend => return receipts.map(Some),
                changed = quorum.changed() => changed.is_err(),
                changed = head.changed() => changed.is_err(),
            };
            if closed {
                return resend.await.map(Some);
            }
        }
    }

    async fn broadcast_verified_view_decision(
        &self,
        targets: Vec<Service>,
        compact: ViewEnvelope,
        portable: ViewEnvelope,
        full: Vec<WireRequest>,
    ) -> Result<Vec<Service>> {
        if targets.is_empty() {
            return Ok(Vec::new());
        }
        let combined = WireRequest::VerifiedViews(vec![compact.clone(), portable.clone()]);
        let limit = configured_max_frame_size().min(u32::MAX as usize);
        let compact = if wire_request_framed_len(&combined)? - FRAME_PREFIX_BYTES <= limit {
            vec![combined]
        } else {
            vec![
                WireRequest::VerifiedViews(vec![compact]),
                WireRequest::VerifiedViews(vec![portable]),
            ]
        };
        let telemetry = self.runtime.telemetry();
        let compact = self.encode_view_frames(&compact, &telemetry)?;
        let full_frames = OnceLock::new();
        let receipts = futures_util::future::try_join_all(targets.into_iter().map(|service| {
            let (compact, full, full_frames, telemetry) =
                (&compact, &full, &full_frames, &telemetry);
            async move {
                let mut delivery = self
                    .send_view_frames(service.clone(), compact, telemetry, true)
                    .await;
                // Only the peer that lacks the candidate needs the original frames.
                // Its fallback begins without waiting for any other peer.
                if delivery == ViewDelivery::Rejected {
                    let frames = full_frames
                        .get_or_init(|| self.encode_view_frames(full, telemetry))
                        .as_ref()
                        .map_err(Clone::clone)?;
                    delivery = self
                        .send_view_frames(service.clone(), frames, telemetry, true)
                        .await;
                }
                Ok((delivery == ViewDelivery::Acknowledged).then_some(service))
            }
        }))
        .await?;
        Ok(receipts.into_iter().flatten().collect())
    }

    async fn broadcast_verified_view_frames(
        &self,
        targets: Vec<Service>,
        requests: impl IntoIterator<Item = WireRequest>,
    ) -> Result<Vec<Service>> {
        if targets.is_empty() {
            return Ok(Vec::new());
        }
        let telemetry = self.runtime.telemetry();
        let requests: Vec<_> = requests.into_iter().collect();
        let frames = self.encode_view_frames(&requests, &telemetry)?;
        let receipts = futures_util::future::join_all(targets.into_iter().map(|service| {
            let (frames, telemetry) = (&frames, &telemetry);
            async move {
                let result = self
                    .send_view_frames(service.clone(), frames, telemetry, true)
                    .await;
                (service, result)
            }
        }))
        .await;
        Ok(receipts
            .into_iter()
            .filter_map(|(service, result)| {
                (result == ViewDelivery::Acknowledged).then_some(service)
            })
            .collect())
    }

    fn encode_view_frames(
        &self,
        requests: &[WireRequest],
        telemetry: &crate::telemetry::TelemetryHandle,
    ) -> Result<Vec<PooledFanoutFrame>> {
        let trace = Some((telemetry, self.runtime.group_id()));
        requests
            .iter()
            .map(|request| PooledFanoutFrame::encode(request, trace))
            .collect()
    }

    async fn send_view_frames(
        &self,
        service: Service,
        frames: &[PooledFanoutFrame],
        telemetry: &crate::telemetry::TelemetryHandle,
        require_ack: bool,
    ) -> ViewDelivery {
        let mut delivery = ViewDelivery::Acknowledged;
        for frame in frames {
            delivery = match frame
                .send(service.clone(), &self.services, Some(telemetry))
                .await
                .response
            {
                Ok(WireResponse::Ok) => ViewDelivery::Acknowledged,
                Ok(_) => ViewDelivery::Rejected,
                Err(_) => ViewDelivery::Unavailable,
            };
            // A Portable share follows the corresponding Decision for this peer.
            if require_ack && delivery != ViewDelivery::Acknowledged {
                break;
            }
        }
        delivery
    }

    async fn broadcast_request_to(
        &self,
        targets: Vec<Service>,
        request: WireRequest,
    ) -> Result<BroadcastReport> {
        // Own every future in this call. Cancellation closes in-flight sockets
        // instead of detaching spawned requests; input receipt order is stable.
        broadcast_wire_request_pooled_traced(
            request,
            targets,
            &self.services,
            Some((&self.runtime.telemetry(), self.runtime.group_id())),
        )
        .await
    }

    pub async fn handle_connection(&self, stream: TcpStream) -> Result<()> {
        configure_tcp_stream(&stream)?;
        self.serve_stream(stream, None).await
    }

    async fn serve_stream(
        &self,
        mut stream: impl AsyncRead + AsyncWrite + Unpin,
        deadline: Option<Duration>,
    ) -> Result<()> {
        while let Some(request) =
            with_stream_deadline(deadline, read_wire_request_frame_optional(&mut stream)).await?
        {
            let permit = certified_suffix_frame_capacity(&request).await?;
            let started = Instant::now();
            let result = self
                .handle_request_frame_admitted(request, permit.as_ref())
                .await;
            if let Some(metrics) = &self.metrics {
                metrics.record_request(started.elapsed().as_nanos(), result.is_ok());
            }
            let response = match result {
                Ok(response) => response,
                Err(err) => WireResponse::Error(err.to_string()),
            };
            let write_deadline =
                deadline.or_else(|| permit.as_ref().map(|_| Duration::from_secs(60)));
            with_stream_deadline(write_deadline, write_wire_response(&mut stream, &response))
                .await?;
            drop(permit);
        }
        Ok(())
    }

    pub async fn handle_request_frame(&self, request: WireRequestFrame) -> Result<WireResponse> {
        let permit = certified_suffix_frame_capacity(&request).await?;
        self.handle_request_frame_admitted(request, permit.as_ref())
            .await
    }

    async fn handle_request_frame_admitted(
        &self,
        request: WireRequestFrame,
        permit: Option<&CertifiedSuffixPermit>,
    ) -> Result<WireResponse> {
        match request {
            WireRequestFrame::Request(request) => {
                let drives_consensus =
                    request_drives_consensus(&request, self.runtime.uses_verified_views());
                let response = self.handle_request_admitted(request, permit).await;
                if drives_consensus && response.is_ok() {
                    self.driver_notify.notify_one();
                }
                response
            }
            WireRequestFrame::HotDispatch(dispatch) => {
                let response = self.runtime.receive_hot_dispatch(dispatch)?;
                if response.kind != "dispatch_replay" {
                    self.driver_notify.notify_one();
                }
                Ok(WireResponse::MessageReceipt(response))
            }
        }
    }

    pub async fn handle_request(&self, request: WireRequest) -> Result<WireResponse> {
        let permit = certified_suffix_capacity(&request).await?;
        self.handle_request_admitted(request, permit.as_ref()).await
    }

    async fn handle_request_admitted(
        &self,
        request: WireRequest,
        permit: Option<&CertifiedSuffixPermit>,
    ) -> Result<WireResponse> {
        match request {
            WireRequest::Application(request) => {
                let handler = self.application_handler.as_ref().ok_or_else(|| {
                    BlossomError::WireProtocol(
                        "application requests are not configured on this node".to_string(),
                    )
                })?;
                Ok(WireResponse::Application(handler(request).await?))
            }
            WireRequest::Group { group_id, request } => {
                if group_id != self.runtime.group_id() {
                    return Err(unknown_group(group_id));
                }
                handle_runtime_request(
                    &self.runtime,
                    &self.services,
                    *request,
                    permit,
                    Some(&self.driver_notify),
                )
                .await
            }
            request => {
                handle_runtime_request(
                    &self.runtime,
                    &self.services,
                    request,
                    permit,
                    Some(&self.driver_notify),
                )
                .await
            }
        }
    }
}

fn epoch_started_failure(receipt: &BroadcastReceipt) -> Option<(crate::PubKey, String)> {
    if receipt.accepted() {
        return None;
    }
    let error = match &receipt.response {
        Ok(WireResponse::Error(message)) => message.clone(),
        Ok(response) => format!("unexpected {} response", response.kind()),
        Err(error) => error.to_string(),
    };
    Some((receipt.target, error))
}

fn request_drives_consensus(request: &WireRequest, verified_views: bool) -> bool {
    match request {
        WireRequest::Group { request, .. } => request_drives_consensus(request, verified_views),
        WireRequest::SubmitBlock(_) | WireRequest::SendBlock(_) => true,
        WireRequest::RegisterService(_) | WireRequest::Message(_) => !verified_views,
        _ => false,
    }
}

#[derive(Clone, Default)]
pub struct TcpNodeMetrics {
    inner: Arc<TcpNodeMetricsInner>,
}

struct TcpNodeMetricsInner {
    connections: Counter,
    requests: Counter,
    responses: Counter,
    errors: Counter,
    handler_nanos: Counter,
}

impl Default for TcpNodeMetricsInner {
    fn default() -> Self {
        Self {
            connections: Counter::new(64),
            requests: Counter::new(64),
            responses: Counter::new(64),
            errors: Counter::new(64),
            handler_nanos: Counter::new(64),
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TcpNodeMetricsSnapshot {
    pub connections: u64,
    pub requests: u64,
    pub responses: u64,
    pub errors: u64,
    pub handler_nanos: u64,
}

impl TcpNodeMetrics {
    pub fn snapshot(&self) -> TcpNodeMetricsSnapshot {
        TcpNodeMetricsSnapshot {
            connections: counter_sum_u64(&self.inner.connections),
            requests: counter_sum_u64(&self.inner.requests),
            responses: counter_sum_u64(&self.inner.responses),
            errors: counter_sum_u64(&self.inner.errors),
            handler_nanos: counter_sum_u64(&self.inner.handler_nanos),
        }
    }

    fn record_connection(&self) {
        self.inner.connections.inc();
    }

    fn record_request(&self, nanos: u128, success: bool) {
        self.inner.requests.inc();
        match success {
            true => self.inner.responses.inc(),
            false => self.inner.errors.inc(),
        };
        counter_add_u128(&self.inner.handler_nanos, nanos);
    }
}

fn counter_sum_u64(counter: &Counter) -> u64 {
    u64::try_from(counter.sum()).unwrap_or_default()
}

fn counter_add_u128(counter: &Counter, value: u128) {
    counter.add(isize::try_from(value).unwrap_or(isize::MAX));
}

#[derive(Clone)]
pub struct TcpMultiGroupNode {
    pub runtime: MultiGroupRuntime,
    pub services: TcpServiceClient,
    application_handler: Option<MultiGroupApplicationHandler>,
}

impl TcpMultiGroupNode {
    pub fn new(runtime: MultiGroupRuntime) -> Self {
        Self {
            runtime,
            services: TcpServiceClient::new(),
            application_handler: None,
        }
    }

    pub fn with_services(runtime: MultiGroupRuntime, services: TcpServiceClient) -> Self {
        Self {
            runtime,
            services,
            application_handler: None,
        }
    }

    pub fn with_application_handler(
        runtime: MultiGroupRuntime,
        handler: impl Fn(ConsensusGroupId, ApplicationRequest) -> ApplicationHandlerFuture
        + Send
        + Sync
        + 'static,
    ) -> Self {
        Self {
            runtime,
            services: TcpServiceClient::new(),
            application_handler: Some(Arc::new(handler)),
        }
    }

    pub fn with_services_and_application_handler(
        runtime: MultiGroupRuntime,
        services: TcpServiceClient,
        handler: impl Fn(ConsensusGroupId, ApplicationRequest) -> ApplicationHandlerFuture
        + Send
        + Sync
        + 'static,
    ) -> Self {
        Self {
            runtime,
            services,
            application_handler: Some(Arc::new(handler)),
        }
    }

    pub async fn serve(self, listener: TcpListener) -> Result<()> {
        loop {
            let (stream, _) = listener
                .accept()
                .await
                .map_err(|err| BlossomError::Io(err.to_string()))?;
            let node = self.clone();
            tokio::spawn(async move {
                if let Err(err) = node.handle_connection(stream).await {
                    node.runtime.root_runtime().emit_telemetry_failure(
                        "transport",
                        "multi_group_connection_failed",
                        &err,
                        None,
                    );
                    log::error!("connection failed: {err}");
                }
            });
        }
    }

    pub async fn handle_connection(&self, mut stream: TcpStream) -> Result<()> {
        configure_tcp_stream(&stream)?;
        while let Some(request) = read_wire_request_frame_optional(&mut stream).await? {
            let permit = certified_suffix_frame_capacity(&request).await?;
            let response = match self
                .handle_request_frame_admitted(request, permit.as_ref())
                .await
            {
                Ok(response) => response,
                Err(err) => WireResponse::Error(err.to_string()),
            };
            with_stream_deadline(
                permit.as_ref().map(|_| Duration::from_secs(60)),
                write_wire_response(&mut stream, &response),
            )
            .await?;
            drop(permit);
        }
        Ok(())
    }

    pub async fn handle_request_frame(&self, request: WireRequestFrame) -> Result<WireResponse> {
        let permit = certified_suffix_frame_capacity(&request).await?;
        self.handle_request_frame_admitted(request, permit.as_ref())
            .await
    }

    async fn handle_request_frame_admitted(
        &self,
        request: WireRequestFrame,
        permit: Option<&CertifiedSuffixPermit>,
    ) -> Result<WireResponse> {
        match request {
            WireRequestFrame::Request(request) => {
                self.handle_request_admitted(request, permit).await
            }
            WireRequestFrame::HotDispatch(dispatch) => {
                let runtime = self
                    .runtime
                    .group_for_epoch(&dispatch.header.last_epoch)
                    .ok_or_else(|| unknown_epoch_group(dispatch.header.last_epoch))?;
                Ok(WireResponse::MessageReceipt(
                    runtime.receive_hot_dispatch(dispatch)?,
                ))
            }
        }
    }

    pub async fn handle_request(&self, request: WireRequest) -> Result<WireResponse> {
        let permit = certified_suffix_capacity(&request).await?;
        self.handle_request_admitted(request, permit.as_ref()).await
    }

    async fn handle_request_admitted(
        &self,
        request: WireRequest,
        permit: Option<&CertifiedSuffixPermit>,
    ) -> Result<WireResponse> {
        match request {
            WireRequest::Group { group_id, request } => {
                let runtime = self
                    .runtime
                    .group(&group_id)
                    .ok_or_else(|| unknown_group(group_id))?;
                match *request {
                    WireRequest::Application(request) => {
                        let handler = self.application_handler.as_ref().ok_or_else(|| {
                            BlossomError::WireProtocol(
                                "application requests are not configured on this multi-group node"
                                    .to_string(),
                            )
                        })?;
                        Ok(WireResponse::Application(handler(group_id, request).await?))
                    }
                    request => {
                        handle_runtime_request(&runtime, &self.services, request, permit, None)
                            .await
                    }
                }
            }
            WireRequest::Application(request) => {
                let group_id = self.runtime.root_group();
                let handler = self.application_handler.as_ref().ok_or_else(|| {
                    BlossomError::WireProtocol(
                        "application requests are not configured on this multi-group node"
                            .to_string(),
                    )
                })?;
                Ok(WireResponse::Application(handler(group_id, request).await?))
            }
            request => {
                let runtime = self.runtime.root_runtime();
                handle_runtime_request(&runtime, &self.services, request, permit, None).await
            }
        }
    }
}

async fn handle_runtime_request(
    runtime: &NodeRuntime,
    services: &TcpServiceClient,
    request: WireRequest,
    permit: Option<&CertifiedSuffixPermit>,
    progress: Option<&Notify>,
) -> Result<WireResponse> {
    match request {
        WireRequest::Health => Ok(WireResponse::Health(NodeHealth::new(
            "ok",
            runtime.self_node().public_key(),
        ))),
        WireRequest::Ping(ping) => Ok(WireResponse::Pong(NodePong::new_with_consensus_parameters(
            runtime.group_id(),
            runtime.self_node().public_key(),
            runtime.consensus_parameters(),
            ping.nonce,
            ping.payload,
        ))),
        WireRequest::Application(_) => Err(BlossomError::WireProtocol(
            "application requests require an application handler".to_string(),
        )),
        #[cfg(feature = "availability-gossip")]
        WireRequest::AvailabilityGossip(gossip) => Ok(WireResponse::AvailabilityReceipt(
            runtime.receive_availability_gossip(gossip)?,
        )),
        #[cfg(feature = "availability-gossip")]
        WireRequest::GetFilteredPayload(fetch) => {
            let missing = FilteredPayloadMissing {
                scope: fetch.body.scope,
                holder: runtime.self_node().public_key(),
                slot_hash: fetch.body.slot_hash,
                payload_commitment: fetch.body.payload_commitment,
            };
            match runtime.serve_filtered_payload_fetch(fetch)? {
                Some(delivery) => Ok(WireResponse::FilteredPayload(delivery)),
                None => Ok(WireResponse::FilteredPayloadMissing(missing)),
            }
        }
        #[cfg(feature = "availability-gossip")]
        WireRequest::GetFilteredPayloadBatch(fetch) => Ok(WireResponse::FilteredPayloadBatch(
            runtime.serve_filtered_payload_batch_fetch(fetch)?,
        )),
        #[cfg(feature = "availability-gossip")]
        WireRequest::StoreFilteredPayload(delivery) => Ok(WireResponse::AvailabilityReceipt(
            runtime.receive_filtered_payload(delivery)?,
        )),
        #[cfg(feature = "availability-gossip")]
        WireRequest::StoreFilteredPayloadBatch(delivery) => Ok(WireResponse::AvailabilityReceipt(
            runtime.receive_filtered_payload_batch(delivery)?,
        )),
        WireRequest::State => Ok(WireResponse::State(runtime.status()?)),
        WireRequest::EpochChain => Ok(WireResponse::EpochChain(runtime.epochchain_for_transfer()?)),
        WireRequest::CertifiedEpochSuffix {
            anchor_hash,
            anchor_nonce,
            max_epochs,
        } => {
            let permit = permit.cloned().ok_or_else(|| {
                BlossomError::Io("certified epoch suffix capacity was not acquired".into())
            })?;
            let runtime = runtime.clone();
            let suffix = tokio::task::spawn_blocking(move || {
                let _permit = permit;
                runtime.certified_epoch_suffix(anchor_hash, anchor_nonce, max_epochs as usize)
            })
            .await
            .map_err(|error| BlossomError::Io(format!("certified epoch suffix task: {error}")))??;
            Ok(WireResponse::CertifiedEpochSuffix(suffix))
        }
        WireRequest::AddressBook => Ok(WireResponse::AddressBook(runtime.address_book())),
        WireRequest::RegisterService(registration) => {
            let (service, admission, signed_record) = registration.into_parts();
            let previous = match signed_record {
                Some(record) => runtime.register_signed_service(record)?,
                None => {
                    let admission = admission.as_ref().ok_or_else(|| {
                        BlossomError::InvalidConfiguration(
                            "service registration has no authentication evidence".to_string(),
                        )
                    })?;
                    admission.verify()?;
                    runtime.register_service(service.clone())
                }
            };
            let admitted_node = match admission {
                Some(admission) => runtime.stage_node_admission(admission)?,
                None => None,
            };
            let nonce_announced = if service.kind == ServiceKind::Block {
                let target = runtime.next_epoch_target()?;
                services.send_nonce(&service, target.nonce).await?;
                Some(target.nonce)
            } else {
                None
            };
            Ok(WireResponse::AddressBookUpdated(AddressBookUpdate {
                service,
                previous,
                nonce_announced,
                admitted_node,
            }))
        }
        WireRequest::NextNonce => Ok(WireResponse::NextNonce(runtime.next_epoch_target()?)),
        WireRequest::SubmitBlock(block) => {
            Ok(WireResponse::BlockAccepted(runtime.submit_block(block)?))
        }
        WireRequest::Dispatch { round } => {
            Ok(WireResponse::Dispatch(runtime.dispatch_local_block(round)?))
        }
        WireRequest::PrefillDispatch(dispatch) => {
            let (receipt, advanced) = runtime.receive_prefill_dispatch_with_progress(dispatch)?;
            if advanced && let Some(progress) = progress {
                progress.notify_one();
            }
            Ok(WireResponse::MessageReceipt(receipt))
        }
        WireRequest::Message(message) => match message {
            Msg::EchoRequest(request) => {
                let redispatch = runtime.respond_to_echo_request(&request)?;
                runtime.receive_message(Msg::EchoRequest(request))?;
                Ok(WireResponse::EchoReDispatch(redispatch))
            }
            message => Ok(WireResponse::MessageReceipt(
                runtime.receive_message(message)?,
            )),
        },
        WireRequest::VerifiedViews(messages) => {
            if runtime.receive_verified_views(messages)?
                && let Some(progress) = progress
            {
                progress.notify_one();
            }
            Ok(WireResponse::Ok)
        }
        WireRequest::SendNonce(_) | WireRequest::BlockNonce(_) => Ok(WireResponse::Ok),
        WireRequest::GetBlock(nonce) => match runtime.durable_block_by_nonce(nonce)? {
            Some(block) => Ok(WireResponse::Block(block)),
            None => Err(BlossomError::WireProtocol(
                "this node does not have a durable block for the requested nonce".to_string(),
            )),
        },
        WireRequest::GetBlocksByHash { hashes } => Ok(WireResponse::BlocksByHash(
            runtime.durable_blocks_by_hash(hashes)?,
        )),
        WireRequest::SendBlock(block) => {
            runtime.submit_block(block)?;
            Ok(WireResponse::Ok)
        }
        WireRequest::Group { group_id, .. } => Err(BlossomError::WireProtocol(format!(
            "nested grouped request for group {group_id} is not allowed"
        ))),
    }
}

fn unknown_group(group_id: ConsensusGroupId) -> BlossomError {
    BlossomError::WireProtocol(format!("unknown consensus group {group_id}"))
}

fn unknown_epoch_group(last_epoch: HashType) -> BlossomError {
    BlossomError::WireProtocol(format!("no consensus group is tracking epoch {last_epoch}"))
}

async fn with_stream_deadline<T>(
    deadline: Option<Duration>,
    operation: impl Future<Output = Result<T>>,
) -> Result<T> {
    match deadline {
        Some(deadline) => tokio::time::timeout(deadline, operation)
            .await
            .map_err(|_| BlossomError::Io("validator stream timed out".into()))?,
        None => operation.await,
    }
}

trait PeerStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> PeerStream for T {}

/// Default whole-request budget for service clients and one-shot TCP helpers.
pub const DEFAULT_TCP_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// A framed TCP connection whose in-flight exchange owns the socket.
/// Cancellation or a transport error permanently closes that socket; a caller
/// must reconnect rather than reuse a partial or late response.
pub struct TcpConnection {
    /// Present only between successful, fully framed request/response exchanges.
    stream: Option<Box<dyn PeerStream>>,
}

impl TcpConnection {
    pub async fn connect(addr: impl AsRef<str>) -> Result<Self> {
        let stream = TcpStream::connect(addr.as_ref())
            .await
            .map_err(|err| BlossomError::Io(err.to_string()))?;
        configure_tcp_stream(&stream)?;
        Ok(Self {
            stream: Some(Box::new(stream)),
        })
    }

    #[cfg(feature = "post-quantum")]
    pub(crate) async fn connect_peer(
        service: &Service,
        tls: &crate::peer_tls::PeerTls,
    ) -> Result<Self> {
        let socket = TcpStream::connect(service.socket_addr())
            .await
            .map_err(|error| BlossomError::Io(error.to_string()))?;
        configure_tcp_stream(&socket)?;
        let stream = tls.connect(service, socket).await?;
        Ok(Self {
            stream: Some(Box::new(stream)),
        })
    }

    pub async fn request(&mut self, request: &WireRequest) -> Result<WireResponse> {
        let frame = EncodedFrame::encode_wire_request(request)?;
        self.request_frame(&frame).await
    }

    pub async fn request_frame(&mut self, frame: &EncodedFrame) -> Result<WireResponse> {
        self.request_frame_traced(frame, PeerIoTrace::default(), 1)
            .await
    }

    pub(crate) async fn request_frame_traced(
        &mut self,
        frame: &EncodedFrame,
        trace: PeerIoTrace<'_>,
        attempt: usize,
    ) -> Result<WireResponse> {
        let mut stream = self.take_stream()?;
        let result = async {
            let writing = trace.start(EpochTraceStage::PeerWrite, attempt);
            let written = write_encoded_frame(&mut stream, frame).await;
            PeerIoSpan::finish(writing, written.is_ok());
            written?;

            let reading = trace.start(EpochTraceStage::PeerRead, attempt);
            let response = read_wire_response(&mut stream).await;
            PeerIoSpan::finish(reading, response.is_ok());
            response
        }
        .await;
        if result.is_ok() {
            self.stream = Some(stream);
        }
        result
    }

    pub async fn request_raw_response(&mut self, request: &WireRequest) -> Result<EncodedFrame> {
        let mut stream = self.take_stream()?;
        let result = async {
            write_wire_request(&mut stream, request).await?;
            read_encoded_frame(&mut stream).await
        }
        .await;
        if result.is_ok() {
            self.stream = Some(stream);
        }
        result
    }

    /// Move ownership into the request future so dropping it closes the socket.
    fn take_stream(&mut self) -> Result<Box<dyn PeerStream>> {
        self.stream.take().ok_or_else(|| {
            BlossomError::Io(
                "TCP connection closed after an interrupted exchange; reconnect required".into(),
            )
        })
    }
}

fn configure_tcp_stream(stream: &TcpStream) -> Result<()> {
    stream
        .set_nodelay(true)
        .map_err(|err| BlossomError::Io(err.to_string()))
}

pub async fn send_wire_request(
    addr: impl AsRef<str>,
    request: WireRequest,
) -> Result<WireResponse> {
    tokio::time::timeout(DEFAULT_TCP_REQUEST_TIMEOUT, async {
        let mut connection = TcpConnection::connect(addr).await?;
        connection.request(&request).await
    })
    .await
    .map_err(|_| {
        BlossomError::Io("TCP request deadline elapsed; remote outcome may be unknown".into())
    })?
}

pub async fn send_wire_frame(addr: impl AsRef<str>, frame: &EncodedFrame) -> Result<WireResponse> {
    tokio::time::timeout(DEFAULT_TCP_REQUEST_TIMEOUT, async {
        let mut connection = TcpConnection::connect(addr).await?;
        connection.request_frame(frame).await
    })
    .await
    .map_err(|_| {
        BlossomError::Io("TCP frame deadline elapsed; remote outcome may be unknown".into())
    })?
}

pub async fn send_wire_request_raw_response(
    addr: impl AsRef<str>,
    request: WireRequest,
) -> Result<EncodedFrame> {
    tokio::time::timeout(DEFAULT_TCP_REQUEST_TIMEOUT, async {
        let mut connection = TcpConnection::connect(addr).await?;
        connection.request_raw_response(&request).await
    })
    .await
    .map_err(|_| {
        BlossomError::Io("TCP raw-response deadline elapsed; remote outcome may be unknown".into())
    })?
}

#[cfg(test)]
mod tests;
