//! Durable snapshots, certified epoch catch-up, and block/manifest repair.

use super::*;
use crate::telemetry::EpochTraceStage;

impl NodeRuntime {
    /// Returns a clone of the complete locally retained epoch chain.
    /// With bounded verified history this is the resident suffix, while
    /// [`Self::epoch_by_nonce`] reads evicted epochs fallibly.
    pub fn epochchain(&self) -> EpochChain {
        self.inner
            .state
            .read()
            .expect("state lock poisoned")
            .epochchain
            .clone()
    }

    /// Returns a bounded raw epoch range for diagnostics or trusted-mode transfer.
    ///
    /// Verified-mode catch-up must use [`Self::certified_epoch_suffix`] so every
    /// installed epoch remains certificate-checked against its predecessor.
    /// Bounded verified history exposes only its resident portion here; use
    /// [`Self::try_epochchain_range`] to read an archived range.
    pub fn epochchain_range(&self, from_nonce: Nonce, max_epochs: usize) -> EpochChain {
        let max_epochs = max_epochs.min(4096);
        let state = self.inner.state.read().expect("state lock poisoned");
        EpochChain {
            epochchain: state
                .epochchain
                .epochchain
                .iter()
                .filter(|epoch| epoch.body.nonce.value() >= from_nonce.value())
                .take(max_epochs)
                .cloned()
                .collect(),
        }
    }

    /// Offloads a bounded prefix of locally durable certified epochs.
    ///
    /// Keep at least `keep_local` recent records on disk. Each object is read
    /// back before local reclamation. Call from a background storage worker
    /// since the storage provider may perform blocking network I/O.
    pub fn offload_verified_epochs(
        &self,
        keep_local: NonZeroUsize,
        limit: NonZeroUsize,
    ) -> Result<usize> {
        let log = self.inner.verified_epoch_log.as_ref().ok_or_else(|| {
            BlossomError::Io("cold epoch offload requires a durable verified archive".into())
        })?;
        let (plan, prefix_publication) = {
            let log = log
                .lock()
                .map_err(|_| BlossomError::Io("verified epoch log lock poisoned".into()))?;
            (
                log.offload_plan(keep_local, limit)?,
                log.prefix_publication(),
            )
        };
        let offloaded = plan.offload()?;
        if let Some(publication) = prefix_publication {
            let signer = self
                .inner
                .signer
                .as_ref()
                .ok_or(BlossomError::MissingSecretKey)?;
            publication.refresh(log, signer)?;
        }
        Ok(offloaded)
    }

    /// Returns one owned epoch, authenticating an evicted record against its
    /// digest before decoding it. Returns `None` only above the installed head.
    pub fn epoch_by_nonce(&self, nonce: Nonce) -> Result<Option<Epoch>> {
        let (resident_start, head_nonce) = {
            let state = self.inner.state.read().expect("state lock poisoned");
            let chain = &state.epochchain.epochchain;
            let first = chain.first().ok_or(BlossomError::EmptyEpochChain)?;
            let head = chain.last().ok_or(BlossomError::EmptyEpochChain)?;
            if let Some(epoch) = resident_epoch(chain, nonce) {
                return Ok(Some(epoch.clone()));
            }
            (first.body.nonce, head.body.nonce)
        };
        if nonce > head_nonce {
            return Ok(None);
        }
        if nonce >= resident_start {
            return Err(BlossomError::InvalidEpochNonce);
        }
        let log = self
            .inner
            .verified_epoch_log
            .as_ref()
            .ok_or_else(|| BlossomError::Io("evicted epoch has no durable archive".into()))?;
        let detached = {
            let log = log
                .lock()
                .map_err(|_| BlossomError::Io("verified epoch log lock poisoned".into()))?;
            let index =
                usize::try_from(nonce.value()).map_err(|_| BlossomError::InvalidEpochNonce)?;
            let detached = log.detached_range(index, 1, usize::MAX)?;
            if detached.len() != 1 {
                return Err(BlossomError::Io(
                    "evicted epoch has no durable record".into(),
                ));
            }
            detached
        };
        Ok(detached.read()?.pop())
    }

    /// Reads up to 4096 consecutive epochs, including authenticated archived
    /// records, within one configured wire-frame byte budget.
    pub fn try_epochchain_range(&self, from_nonce: Nonce, max_epochs: usize) -> Result<EpochChain> {
        let mut epochs = Vec::new();
        let mut remaining = crate::wire::configured_max_frame_size()
            .min(u32::MAX as usize)
            .saturating_sub(std::mem::size_of::<u32>());
        let mut nonce = from_nonce;
        for _ in 0..max_epochs.min(MAX_CERTIFIED_EPOCH_SUFFIX) {
            let Some(epoch) = self.epoch_by_nonce(nonce)? else {
                break;
            };
            let encoded_len = borsh::object_length(&epoch)
                .map_err(|error| BlossomError::WireProtocol(error.to_string()))?;
            if encoded_len > remaining {
                if epochs.is_empty() {
                    return Err(BlossomError::InvalidFrameSize(encoded_len));
                }
                break;
            }
            remaining -= encoded_len;
            epochs.push(epoch);
            let Some(next) = nonce.value().checked_add(1) else {
                break;
            };
            nonce = Nonce::new(next);
        }
        Ok(EpochChain { epochchain: epochs })
    }

    pub(crate) fn epochchain_for_transfer(&self) -> Result<EpochChain> {
        if self.inner.bounded_verified_history.is_some() {
            return Err(BlossomError::InvalidConfiguration(
                "full epoch-chain transfer is unavailable with bounded verified history; use certified suffix pages".into(),
            ));
        }
        Ok(self.epochchain())
    }

    fn complete_epochchain_for_snapshot(&self, resident: EpochChain) -> Result<EpochChain> {
        if self.inner.bounded_verified_history.is_none() {
            return Ok(resident);
        }
        let first_nonce = resident
            .epochchain
            .first()
            .ok_or(BlossomError::EmptyEpochChain)?
            .body
            .nonce;
        let mut epochs = Vec::new();
        for value in 0..first_nonce.value() {
            epochs.push(self.epoch_by_nonce(Nonce::new(value))?.ok_or_else(|| {
                BlossomError::Io("installed epoch disappeared while building snapshot".into())
            })?);
        }
        epochs.extend(resident.epochchain);
        Ok(EpochChain { epochchain: epochs })
    }

    /// Returns a bounded certified suffix after an exact local anchor.
    pub fn certified_epoch_suffix(
        &self,
        anchor_hash: HashType,
        anchor_nonce: Nonce,
        max_epochs: usize,
    ) -> Result<CertifiedEpochSuffix> {
        if self.inner.trust_mode != TrustMode::Verified {
            return Err(BlossomError::InvalidConfiguration(
                "certified epoch suffixes require verified consensus mode".to_string(),
            ));
        }
        if self.inner.background_verified_storage.is_some() {
            return self.background_certified_epoch_suffix(anchor_hash, anchor_nonce, max_epochs);
        }
        let state = self.inner.state.read().expect("state lock poisoned");
        let anchor_index = state
            .epochchain
            .epochchain
            .iter()
            .position(|epoch| epoch.hash == anchor_hash && epoch.body.nonce == anchor_nonce)
            .ok_or(BlossomError::InvalidEpochNonce)?;
        Ok(CertifiedEpochSuffix {
            version: CERTIFIED_EPOCH_SUFFIX_VERSION,
            group_id: self.inner.group_id,
            anchor_hash,
            anchor_nonce,
            epochs: state.epochchain.epochchain[anchor_index + 1..]
                .iter()
                .take(max_epochs.min(MAX_CERTIFIED_EPOCH_SUFFIX))
                .cloned()
                .collect(),
        })
    }

    fn background_certified_epoch_suffix(
        &self,
        anchor_hash: HashType,
        anchor_nonce: Nonce,
        max_epochs: usize,
    ) -> Result<CertifiedEpochSuffix> {
        let anchor_index =
            usize::try_from(anchor_nonce.value()).map_err(|_| BlossomError::InvalidEpochNonce)?;
        let first_index = anchor_index
            .checked_add(1)
            .ok_or(BlossomError::InvalidEpochNonce)?;
        let (limit, state_end, resident_start) = {
            let state = self.inner.state.read().expect("state lock poisoned");
            let chain = &state.epochchain.epochchain;
            let first = chain.first().ok_or(BlossomError::EmptyEpochChain)?;
            let head = chain.last().ok_or(BlossomError::EmptyEpochChain)?;
            if anchor_nonce > head.body.nonce {
                return Err(BlossomError::InvalidEpochNonce);
            }
            if anchor_nonce >= first.body.nonce
                && resident_epoch(chain, anchor_nonce)
                    .is_none_or(|anchor| anchor.hash != anchor_hash)
            {
                return Err(BlossomError::InvalidEpochNonce);
            }
            let available = head.body.nonce.value() - anchor_nonce.value();
            (
                max_epochs
                    .min(MAX_CERTIFIED_EPOCH_SUFFIX)
                    .min(usize::try_from(available).unwrap_or(usize::MAX)),
                usize::try_from(head.body.nonce.value())
                    .ok()
                    .and_then(|index| index.checked_add(1))
                    .ok_or(BlossomError::InvalidEpochNonce)?,
                first.body.nonce,
            )
        };
        let log = self.inner.verified_epoch_log.as_ref().ok_or_else(|| {
            BlossomError::InvalidConfiguration(
                "background verified storage requires an epoch archive".into(),
            )
        })?;
        if anchor_nonce < resident_start {
            let anchor_record = {
                let log = log
                    .lock()
                    .map_err(|_| BlossomError::Io("verified epoch log lock poisoned".into()))?;
                if log.hash_at(anchor_nonce) != Some(anchor_hash) {
                    return Err(BlossomError::InvalidEpochNonce);
                }
                log.detached_range(anchor_index, 1, usize::MAX)?
            };
            if anchor_record
                .read()?
                .first()
                .is_none_or(|epoch| epoch.hash != anchor_hash)
            {
                return Err(BlossomError::InvalidEpochNonce);
            }
        }
        let empty = CertifiedEpochSuffix {
            version: CERTIFIED_EPOCH_SUFFIX_VERSION,
            group_id: self.inner.group_id,
            anchor_hash,
            anchor_nonce,
            epochs: Vec::new(),
        };
        if limit == 0 {
            return Ok(empty);
        }
        let frame_limit = crate::wire::configured_max_frame_size().min(u32::MAX as usize);
        let empty_framed_len = crate::wire::wire_response_framed_len(
            &crate::wire::WireResponse::CertifiedEpochSuffix(empty.clone()),
        )?;
        let empty_payload_len = empty_framed_len - crate::wire::FRAME_PREFIX_BYTES;
        let mut remaining = frame_limit
            .checked_sub(empty_payload_len)
            .ok_or(BlossomError::InvalidFrameSize(empty_payload_len))?;
        let (detached, tail) = {
            let log = log
                .lock()
                .map_err(|_| BlossomError::Io("verified epoch log lock poisoned".into()))?;
            let durable_count = log.count();
            let detached = log.detached_range(first_index, limit, remaining)?;
            remaining -= detached.wire_len();
            let next_index = first_index + detached.len();
            let mut tail = Vec::new();
            if next_index >= durable_count && next_index < state_end && detached.len() < limit {
                let state = self.inner.state.read().expect("state lock poisoned");
                let chain = &state.epochchain.epochchain;
                let current_start = chain
                    .first()
                    .ok_or(BlossomError::EmptyEpochChain)?
                    .body
                    .nonce
                    .value() as usize;
                let start = next_index.checked_sub(current_start).ok_or_else(|| {
                    BlossomError::Io("resident history moved beyond the archive boundary".into())
                })?;
                let end = state_end
                    .checked_sub(current_start)
                    .ok_or(BlossomError::InvalidEpochNonce)?;
                for epoch in chain[start..end].iter().take(limit - detached.len()) {
                    let encoded_len = borsh::object_length(epoch)
                        .map_err(|error| BlossomError::WireProtocol(error.to_string()))?;
                    if encoded_len > remaining {
                        if next_index == first_index && tail.is_empty() {
                            return Err(BlossomError::InvalidFrameSize(
                                empty_payload_len.saturating_add(encoded_len),
                            ));
                        }
                        break;
                    }
                    remaining -= encoded_len;
                    tail.push(epoch.clone());
                }
            }
            (detached, tail)
        };
        let mut suffix = empty;
        suffix.epochs = detached.read()?;
        suffix.epochs.extend(tail);
        Ok(suffix)
    }

    /// Validates and atomically installs a certified verified-mode suffix.
    ///
    /// Returns `true` when at least one new epoch was installed.
    pub fn catch_up_certified_suffix(&self, suffix: CertifiedEpochSuffix) -> Result<bool> {
        self.install_certified_suffix(suffix, false)
    }

    /// Imports the next certified epoch from an operator-managed archive.
    ///
    /// The runtime must have a durable verified epoch log. The archive uses the
    /// same numbered records as that log. Returns `false` when the next record
    /// is absent or the local chain advances before the epoch can be installed.
    pub fn catch_up_archived_epoch(&self, directory: &Path) -> Result<bool> {
        if self.inner.verified_epoch_log.is_none() {
            return Err(BlossomError::InvalidConfiguration(
                "archived epoch catch-up requires a durable verified epoch log".into(),
            ));
        }
        let (anchor_hash, anchor_nonce) = {
            let state = self.inner.state.read().expect("state lock poisoned");
            let anchor = state
                .epochchain
                .epochchain
                .last()
                .ok_or(BlossomError::EmptyEpochChain)?;
            (anchor.hash, anchor.body.nonce)
        };
        let next_nonce = anchor_nonce
            .value()
            .checked_add(1)
            .map(Nonce::new)
            .ok_or(BlossomError::InvalidEpochNonce)?;
        let Some(epoch) = verified_epochs::read_archived_epoch(
            directory,
            next_nonce,
            self.inner.verified_epoch_size_limits.archive,
        )?
        else {
            return Ok(false);
        };
        self.install_certified_suffix(
            CertifiedEpochSuffix {
                version: CERTIFIED_EPOCH_SUFFIX_VERSION,
                group_id: self.inner.group_id,
                anchor_hash,
                anchor_nonce,
                epochs: vec![epoch],
            },
            true,
        )
    }

    fn install_certified_suffix(
        &self,
        suffix: CertifiedEpochSuffix,
        skip_expired_anchor: bool,
    ) -> Result<bool> {
        if self.inner.trust_mode != TrustMode::Verified {
            return Err(BlossomError::InvalidConfiguration(
                "certified epoch catch-up requires verified consensus mode".to_string(),
            ));
        }
        let mut state = self.inner.state.write().expect("state lock poisoned");
        let local_tip = state
            .epochchain
            .epochchain
            .last()
            .ok_or(BlossomError::EmptyEpochChain)?;
        if suffix.anchor_hash != local_tip.hash || suffix.anchor_nonce != local_tip.body.nonce {
            if skip_expired_anchor && local_tip.body.nonce > suffix.anchor_nonce {
                return Ok(false);
            }
            return Err(BlossomError::InvalidEpochNonce);
        }
        suffix.validate_from(local_tip, self.inner.consensus_node_removal_policy)?;
        if suffix.epochs.is_empty() {
            return Ok(false);
        }
        if self.inner.verified_epoch_log.is_some() {
            for epoch in &suffix.epochs {
                verified_epochs::checked_record_length(
                    epoch,
                    self.inner.verified_epoch_size_limits.archive,
                    0,
                )?;
                for block in epoch.body.blocks.values() {
                    self.check_scheduled_view_writer_limits(block)?;
                }
            }
        }
        self.prepare_bounded_epoch_ingress(&mut state, suffix.epochs.len())?;
        self.append_verified_epochs(&state.epochchain, &suffix.epochs)?;
        let first_installed = state.epochchain.epochchain.len();
        state.epochchain.epochchain.extend(suffix.epochs);
        if self.inner.telemetry.epoch_trace_enabled() {
            let source = if skip_expired_anchor {
                "archive_catch_up"
            } else {
                "peer_catch_up"
            };
            for epoch in &state.epochchain.epochchain[first_installed..] {
                self.trace_certificate_installed(epoch, source, None);
            }
        }
        drop(state);
        self.finish_certified_epoch_install()
    }

    pub(super) fn trace_certificate_installed(
        &self,
        epoch: &Epoch,
        source: &'static str,
        view: Option<u64>,
    ) {
        if !self.inner.telemetry.epoch_trace_enabled() {
            return;
        }
        let target = EpochTarget {
            group_id: epoch.body.group_id,
            last_epoch: epoch.body.last_epoch,
            nonce: epoch.body.nonce,
        };
        self.inner
            .telemetry
            .trace_epoch(&target, EpochTraceStage::CertificateInstalled, |event| {
                event.view = view;
                event.candidate = Some(epoch.hash);
                event.received = Some(epoch.signatures.len());
                event.message = Some(source);
                event.outcome = Some("installed");
            });
    }

    pub(super) fn finish_certified_epoch_install(&self) -> Result<bool> {
        {
            let mut state = self.inner.state.write().expect("state lock poisoned");
            let committed_nonce = state
                .epochchain
                .epochchain
                .last()
                .ok_or(BlossomError::EmptyEpochChain)?
                .body
                .nonce
                .value();
            // Match LocalState's epoch-install retention for both transient maps.
            // The prior target may still carry round evidence; older targets
            // cannot contribute to the installed head or its next round.
            let oldest_target = committed_nonce.saturating_sub(1);
            state
                .consensus
                .retain(|crate::state::EpochNonce(_, nonce), _| nonce.value() >= oldest_target);
            state
                .prefill_dispatches
                .retain(|crate::state::EpochNonce(_, nonce), _| nonce.value() >= oldest_target);
        }
        self.persist_snapshot()?;
        self.publish_epoch_commit()?;
        let mut state = self.inner.state.write().expect("state lock poisoned");
        let head = state
            .epochchain
            .epochchain
            .last()
            .ok_or(BlossomError::EmptyEpochChain)?;
        let (head_hash, next_nonce) = (head.hash, head.body.nonce.new_next());
        let self_key = state.self_node.public_key();
        state
            .get_mut_quorum(&head_hash, next_nonce, 0)
            .epoch_started_senders
            .insert(self_key);
        drop(state);
        self.prune_epoch_started_hints();
        Ok(true)
    }

    /// Returns validators that authenticated a newer committed epoch head.
    ///
    /// The announcement is only a bounded catch-up hint. Callers must fetch a
    /// [`CertifiedEpochSuffix`] from one of these services and let
    /// [`Self::catch_up_certified_suffix`] validate it before changing local
    /// committed state.
    pub fn epoch_started_catch_up_services(&self) -> Result<Vec<Service>> {
        if self.inner.trust_mode != TrustMode::Verified {
            return Ok(Vec::new());
        }
        let local_target = self.next_epoch_target()?;
        let senders = self
            .inner
            .epoch_started_hints
            .read()
            .expect("epoch-start hint lock poisoned")
            .iter()
            .filter_map(|(sender, target)| {
                (target.nonce > local_target.nonce && target.last_epoch != local_target.last_epoch)
                    .then_some(*sender)
            })
            .collect::<BTreeSet<_>>();
        let address_book = self
            .inner
            .address_book
            .read()
            .expect("address book lock poisoned");
        Ok(senders
            .into_iter()
            .filter_map(|sender| {
                address_book
                    .service_for(ServiceKind::Consensus, &sender)
                    .cloned()
            })
            .collect())
    }

    /// Returns authenticated catch-up hints and outstanding announcement peers.
    pub fn epoch_dissemination_status(&self) -> Result<EpochDisseminationStatus> {
        let local_target = self.next_epoch_target()?;
        let catch_up_hints = self
            .inner
            .epoch_started_hints
            .read()
            .expect("epoch-start hint lock poisoned")
            .clone();
        let (pending_validators, last_failures) = self
            .inner
            .epoch_started_retry
            .read()
            .expect("epoch-start retry lock poisoned")
            .as_ref()
            .filter(|retry| {
                retry.message.header.last_epoch == local_target.last_epoch
                    && retry.message.header.nonce == local_target.nonce
            })
            .map(|retry| {
                (
                    retry.pending_validators.clone(),
                    retry.last_failures.clone(),
                )
            })
            .unwrap_or_default();
        Ok(EpochDisseminationStatus {
            local_target,
            catch_up_hints,
            pending_validators,
            last_failures,
        })
    }

    fn prune_epoch_started_hints(&self) {
        let Ok(local_target) = self.next_epoch_target() else {
            return;
        };
        self.inner
            .epoch_started_hints
            .write()
            .expect("epoch-start hint lock poisoned")
            .retain(|_, target| {
                target.nonce > local_target.nonce
                    || (target.nonce == local_target.nonce
                        && target.last_epoch != local_target.last_epoch)
            });
    }

    /// Builds a validated public-only snapshot of the runtime.
    /// Bounded verified history materializes its archived prefix for this
    /// explicit export; archive I/O occurs after releasing the runtime state.
    pub fn snapshot(&self) -> Result<RuntimeSnapshotV1> {
        let (
            resident,
            self_public_key,
            address_book,
            signed_service_records,
            membership_lease_watermark_hashes,
            membership_lease_watermark_expiries,
        ) = {
            let state = self.inner.state.read().expect("state lock poisoned");
            let resident = state.epochchain.clone();
            let self_public_key = state.self_node.public_key();
            let now_unix_millis = service_unix_time_millis();
            let book = self
                .inner
                .address_book
                .read()
                .expect("address book lock poisoned");
            let address_book = book.clone().into_services();
            let signed_service_records = book
                .signed_records()
                .filter(|record| record.body.expires_at_unix_millis > now_unix_millis)
                .cloned()
                .collect();
            drop(book);
            let mut watermarks = self
                .inner
                .membership_lease_watermarks
                .lock()
                .expect("membership lease watermark lock poisoned");
            watermarks.retain(|_, watermark| watermark.expires_at_unix_millis > now_unix_millis);
            let watermark_hashes = watermarks
                .iter()
                .map(|(challenge, watermark)| (*challenge, watermark.statement_hash))
                .collect();
            let watermark_expiries = watermarks
                .iter()
                .map(|(challenge, watermark)| (*challenge, watermark.expires_at_unix_millis))
                .collect();
            (
                resident,
                self_public_key,
                address_book,
                signed_service_records,
                watermark_hashes,
                watermark_expiries,
            )
        };
        let epochchain = self.complete_epochchain_for_snapshot(resident)?;
        let snapshot = RuntimeSnapshotV1 {
            version: RuntimeSnapshotV1::VERSION,
            group_id: self.inner.group_id,
            self_public_key,
            epochchain,
            address_book,
            signed_service_records,
            block_cap: self.inner.block_cap,
            consensus_parameters: self.inner.consensus_parameters,
            trust_mode: self.inner.trust_mode,
            mode: self.inner.mode,
            consensus_node_removal_policy: self.inner.consensus_node_removal_policy,
            membership_lease_watermarks: membership_lease_watermark_hashes,
            membership_lease_watermark_expiries,
        };
        snapshot.validate()?;
        Ok(snapshot)
    }

    /// Writes a fresh runtime snapshot atomically to `path`.
    pub fn write_snapshot(&self, path: impl AsRef<Path>) -> Result<()> {
        let _write = self
            .inner
            .snapshot_write_lock
            .lock()
            .map_err(|_| BlossomError::Io("runtime snapshot lock poisoned".into()))?;
        self.snapshot()?.write_validated_json_atomic(path.as_ref())
    }

    /// Persists the configured snapshot and any synchronously stored epochs.
    /// Applications using background verified storage drive its archive separately.
    pub fn persist_snapshot(&self) -> Result<()> {
        if self.inner.verified_epoch_log.is_some()
            && self.inner.background_verified_storage.is_none()
        {
            let state = self.inner.state.read().expect("state lock poisoned");
            self.append_verified_epochs(&state.epochchain, &[])?;
        }
        if let Some(path) = &self.inner.snapshot_path {
            self.write_snapshot(path)?;
        }
        Ok(())
    }

    /// Writes the next installed epoch to the background verified archive.
    ///
    /// This blocking operation processes at most one epoch and returns whether
    /// the durable prefix advanced. It releases the runtime state before I/O.
    pub fn flush_verified_epoch_archive(&self) -> Result<bool> {
        let Some(archive) = &self.inner.verified_epoch_archive_tx else {
            return Ok(false);
        };
        let log = self.inner.verified_epoch_log.as_ref().ok_or_else(|| {
            BlossomError::InvalidConfiguration(
                "background verified storage requires an epoch archive".into(),
            )
        })?;
        let mut log = log
            .lock()
            .map_err(|_| BlossomError::Io("verified epoch log lock poisoned".into()))?;
        let Some(nonce) = log.append_next_installed_epoch(&self.inner.state)? else {
            return Ok(false);
        };
        archive.send_replace(nonce);
        if let Some(limit) = self.inner.bounded_verified_history {
            let mut state = self.inner.state.write().expect("state lock poisoned");
            let resident = &mut state.epochchain.epochchain;
            let evictable = resident
                .iter()
                .take_while(|epoch| epoch.body.nonce < nonce)
                .count();
            let excess = resident.len().saturating_sub(limit.get() - 1);
            resident.drain(..excess.min(evictable));
        }
        Ok(true)
    }

    /// Maximum number of certified epochs that can be installed atomically
    /// before the background archive must advance.
    pub fn certified_epoch_ingress_capacity(&self) -> Result<usize> {
        let state = self.inner.state.read().expect("state lock poisoned");
        self.bounded_epoch_ingress_capacity(&state)
    }

    fn bounded_epoch_ingress_capacity(&self, state: &LocalState) -> Result<usize> {
        let Some(limit) = self.inner.bounded_verified_history else {
            return Ok(MAX_CERTIFIED_EPOCH_SUFFIX);
        };
        let archived = self.verified_epoch_archive_nonce().ok_or_else(|| {
            BlossomError::InvalidConfiguration(
                "bounded verified history requires a durable archive watermark".into(),
            )
        })?;
        let resident = &state.epochchain.epochchain;
        let evictable = resident
            .iter()
            .take_while(|epoch| epoch.body.nonce < archived)
            .count();
        Ok(limit
            .get()
            .saturating_sub(resident.len() - evictable)
            .min(MAX_CERTIFIED_EPOCH_SUFFIX))
    }

    pub(super) fn prepare_bounded_epoch_ingress(
        &self,
        state: &mut LocalState,
        incoming: usize,
    ) -> Result<()> {
        let Some(limit) = self.inner.bounded_verified_history else {
            return Ok(());
        };
        let available = self.bounded_epoch_ingress_capacity(state)?;
        if incoming > available {
            return Err(BlossomError::VerifiedArchiveBackpressure {
                available,
                requested: incoming,
            });
        }
        let archived = self.verified_epoch_archive_nonce().ok_or_else(|| {
            BlossomError::InvalidConfiguration(
                "bounded verified history requires a durable archive watermark".into(),
            )
        })?;
        let resident = &mut state.epochchain.epochchain;
        let evictable = resident
            .iter()
            .take_while(|epoch| epoch.body.nonce < archived)
            .count();
        let excess = resident
            .len()
            .saturating_add(incoming)
            .saturating_sub(limit.get());
        resident.drain(..excess.min(evictable));
        Ok(())
    }

    pub(super) fn append_verified_epochs(
        &self,
        chain: &EpochChain,
        suffix: &[Epoch],
    ) -> Result<()> {
        if self.inner.background_verified_storage.is_some() {
            return Ok(());
        }
        if let Some(log) = &self.inner.verified_epoch_log {
            log.lock()
                .map_err(|_| BlossomError::Io("verified epoch log lock poisoned".into()))?
                .append_missing(
                    &chain.epochchain,
                    suffix,
                    self.inner.consensus_node_removal_policy,
                )?;
        }
        Ok(())
    }

    /// Fetches the first durable block for `nonce`, when a block store is configured.
    pub fn durable_block_by_nonce(&self, nonce: Nonce) -> Result<Option<Block>> {
        match self.inner.durable_block_store.as_ref() {
            Some(store) => store.get_first_by_nonce(nonce),
            None => Ok(None),
        }
    }

    /// Fetches every requested block currently present in durable storage.
    pub fn durable_blocks_by_hash(
        &self,
        hashes: impl IntoIterator<Item = HashType>,
    ) -> Result<BTreeMap<HashType, Block>> {
        let mut blocks = BTreeMap::new();
        let Some(store) = self.inner.durable_block_store.as_ref() else {
            return Ok(blocks);
        };
        for hash in hashes {
            if let Some(block) = store.get_by_hash(hash)? {
                blocks.insert(hash, block);
            }
        }
        Ok(blocks)
    }

    /// Finds a block in verified round state before consulting durable storage.
    pub fn verified_or_durable_block_by_hash(&self, hash: HashType) -> Result<Option<Block>> {
        {
            let state = self.inner.state.read().expect("state lock poisoned");
            for consensus in state.consensus.values() {
                for quorum in consensus.quorum.values() {
                    if let Some(block) = quorum.canonical_verified_blocks().get(&hash) {
                        return Ok(Some(block.clone()));
                    }
                }
            }
        }
        Ok(self.durable_blocks_by_hash([hash])?.remove(&hash))
    }

    /// Determines which manifest blocks are missing and which peers can supply them.
    pub fn manifest_repair_plan(
        &self,
        manifest: &DataDisseminationManifest,
    ) -> Result<ManifestRepairPlan> {
        self.validate_manifest_for_current_epoch(manifest)?;
        let mut missing_blocks = BTreeSet::new();
        for hash in &manifest.carried_blocks {
            if self.verified_or_durable_block_by_hash(*hash)?.is_none() {
                missing_blocks.insert(*hash);
            }
        }

        let address_book = self
            .inner
            .address_book
            .read()
            .expect("address book lock poisoned");
        let mut requests_by_holder = BTreeMap::<PubKey, Vec<HashType>>::new();
        for hash in &missing_blocks {
            if let Some(holders) = manifest.replica_holders.get(hash) {
                for holder in holders {
                    if address_book
                        .service_for(ServiceKind::Consensus, holder)
                        .is_some()
                    {
                        requests_by_holder.entry(*holder).or_default().push(*hash);
                    }
                }
            }
        }

        Ok(ManifestRepairPlan {
            manifest_hash: manifest.hash(),
            missing_blocks,
            requests_by_holder,
        })
    }

    /// Validates and installs blocks returned by a manifest-repair operation.
    pub fn repair_manifest_blocks(
        &self,
        manifest: &DataDisseminationManifest,
        blocks: BTreeMap<HashType, Block>,
    ) -> Result<ManifestRepairReceipt> {
        self.validate_manifest_for_current_epoch(manifest)?;
        let target = self.next_epoch_target()?;
        let mut inserted_blocks = 0usize;
        self.verify_redispatched_blocks(&blocks)?;
        self.persist_blocks_if_configured(blocks.values())?;
        {
            let mut state = self.inner.state.write().expect("state lock poisoned");
            for (hash, block) in blocks {
                if !manifest.carried_blocks.contains(&hash) {
                    return Err(BlossomError::WireProtocol(
                        "manifest repair block is not listed in the carried manifest".to_string(),
                    ));
                }
                if block.body.last_epoch != target.last_epoch || block.body.nonce != target.nonce {
                    return Err(BlossomError::WireProtocol(
                        "manifest repair block targets the wrong epoch or nonce".to_string(),
                    ));
                }
                let validator_is_current =
                    state.epochchain.epochchain.last().is_some_and(|epoch| {
                        epoch.body.verifiers.contains_key(&block.body.validator)
                    });
                if !validator_is_current {
                    return Err(BlossomError::WireProtocol(
                        "manifest repair block validator is not a current validator".to_string(),
                    ));
                }
                let quorum = state.get_mut_quorum(&target.last_epoch, target.nonce, 0);
                inserted_blocks += usize::from(quorum.record_verified_block(hash, block));
            }
            let quorum = state.get_mut_quorum(&target.last_epoch, target.nonce, 0);
            quorum.verified_blocks_hash = Some(quorum.verified_blocks_hash());
        }

        let plan = self.manifest_repair_plan(manifest)?;
        Ok(ManifestRepairReceipt {
            manifest_hash: manifest.hash(),
            inserted_blocks,
            missing_blocks: plan.missing_blocks,
        })
    }

    /// Builds a redispatch containing every locally available requested block.
    pub fn respond_to_echo_request(&self, request: &EchoRequest) -> Result<Option<EchoReDispatch>> {
        self.verify_message_signature(
            &request.header,
            MSGKey::EchoRequest,
            &request.requested_blocks,
        )?;
        {
            let mut state = self.inner.state.write().expect("state lock poisoned");
            if request.header.verify_header(&mut state) == Some(false) {
                return Err(BlossomError::UnknownSender);
            }
        }
        let mut redispatched_blocks = BTreeMap::new();
        for hash in request.requested_blocks.keys() {
            if let Some(block) = self.verified_or_durable_block_by_hash(*hash)?
                && block.body.last_epoch == request.header.last_epoch
                && block.body.nonce == request.header.nonce
            {
                redispatched_blocks.insert(*hash, block);
            }
        }
        if redispatched_blocks.is_empty() {
            return Ok(None);
        }
        let self_node = self.self_node();
        let header = Header {
            sender: self_node.public_key(),
            last_epoch: request.header.last_epoch,
            nonce: request.header.nonce,
            round: request.header.round,
            signature: self.sign_body(
                &self_node,
                MSGKey::EchoReDispatch,
                request.header.last_epoch,
                request.header.nonce,
                request.header.round,
                &redispatched_blocks,
            )?,
        };
        Ok(Some(EchoReDispatch {
            header,
            redispatched_blocks,
        }))
    }

    /// Evaluates, records, and optionally emits a certified round-skip assist.
    pub fn try_round_skip_assist(
        &self,
        from_round: u8,
        to_round: u8,
        manifest: DataDisseminationManifest,
    ) -> Result<RoundSkipAssistOutcome> {
        self.ensure_consensus_mode("produce round-skip assist")?;
        let target = self.next_epoch_target()?;
        if manifest.last_epoch != target.last_epoch || manifest.nonce != target.nonce {
            return Err(BlossomError::InvalidEpochNonce);
        }
        self.validate_manifest_for_current_epoch(&manifest)?;
        let manifest_hash = manifest.hash();
        let self_node = self.self_node();
        let self_key = self_node.public_key();
        let local_block_in_candidate = {
            let state = self.inner.state.read().expect("state lock poisoned");
            state
                .consensus
                .get(&crate::state::EpochNonce(target.last_epoch, target.nonce))
                .into_iter()
                .flat_map(|consensus| consensus.quorum.values())
                .flat_map(|quorum| quorum.canonical_verified_blocks().into_values())
                .any(|block| {
                    block.body.validator == self_key
                        && manifest.carried_blocks.contains(&block.hash)
                })
        };
        let local_block_replicated = !local_block_in_candidate
            || manifest
                .replica_holders
                .values()
                .any(|holders| holders.contains(&self_key));
        let parent_data_repairable = manifest.can_reconstruct_from(&manifest.source_nodes);
        let decision = crate::round_skip::future_round_assist_decision(FutureRoundAssistInput {
            kind: FutureRoundAssistKind::RoundChangeSkip,
            last_certified_round: manifest.last_certified_round.map(usize::from),
            target_round: usize::from(to_round),
            skip_certificates: usize::from(to_round.saturating_sub(from_round)),
            first_fanout_completed: manifest.first_fanout_completed(),
            local_block_in_candidate,
            local_block_replicated,
            parent_data_replicated: manifest.every_carried_block_has_replica(),
            parent_data_repairable,
            holds_unreplicated_parent_data: local_block_in_candidate && !local_block_replicated,
            future_body_validated: true,
        });
        if !matches!(
            decision,
            FutureRoundAssistDecision::Assist | FutureRoundAssistDecision::AssistDroppingLocalBlock
        ) {
            return Ok(RoundSkipAssistOutcome {
                decision,
                message: None,
            });
        }

        {
            let state = self.inner.state.read().expect("state lock poisoned");
            let consensus = state
                .consensus
                .get(&crate::state::EpochNonce(target.last_epoch, target.nonce));
            let key = RoundSkipKey::new(from_round, to_round, manifest_hash);
            if consensus
                .and_then(|consensus| consensus.round_skip_votes.get(&key))
                .is_some_and(|votes| votes.contains_key(&self_key))
            {
                return Ok(RoundSkipAssistOutcome {
                    decision,
                    message: None,
                });
            }
        }

        let signer = self
            .inner
            .signer
            .as_ref()
            .ok_or(BlossomError::MissingSecretKey)?;
        let vote = RoundSkipVote::sign_with(
            self_key,
            signer,
            target.last_epoch,
            target.nonce,
            from_round,
            to_round,
            manifest_hash,
        );
        let body = RoundSkipVoteBody { vote, manifest };
        let message = RoundSkipVoteMessage {
            header: self.signed_header_for_body(
                &self_node,
                &target,
                from_round,
                MSGKey::RoundSkipVote,
                &body,
            )?,
            body,
        };
        {
            let mut state = self.inner.state.write().expect("state lock poisoned");
            let consensus = state.get_mut_consensus(&target.last_epoch, target.nonce);
            let key = RoundSkipKey::new(from_round, to_round, manifest_hash);
            consensus
                .round_skip_manifests
                .insert(manifest_hash, message.body.manifest.clone());
            consensus
                .round_skip_votes
                .entry(key)
                .or_default()
                .insert(self_key, message.body.vote.clone());
        }
        Ok(RoundSkipAssistOutcome {
            decision,
            message: Some(message),
        })
    }

    /// Classifies whether the round should wait, recover, or prove failure.
    pub fn recovery_wait_assessment(&self, round: u8) -> Result<RecoveryWaitAssessment> {
        let target = self.next_epoch_target()?;
        // Assessment is also the first recovery operation on an otherwise
        // idle driver tick. Materialize the deterministic round state instead
        // of treating its absence as evidence from an unknown sender.
        let mut state = self.inner.state.write().expect("state lock poisoned");
        let quorum = state.get_mut_quorum(&target.last_epoch, target.nonce, round);
        let required_nodes = supermajority_count(quorum.msg_matrix.quorum_nodes.len());
        let passed_nodes = quorum
            .msg_matrix
            .node_status
            .iter()
            .filter(|status| matches!(status, crate::register::Status::NodePassed))
            .count();
        let pending_nodes = quorum
            .msg_matrix
            .node_status
            .iter()
            .filter(|status| matches!(status, crate::register::Status::NodePending))
            .count();
        let status = if quorum.msg_matrix.status() {
            RecoveryEvidenceStatus::Healthy
        } else if passed_nodes + pending_nodes >= required_nodes {
            RecoveryEvidenceStatus::DelayedOrMissing
        } else if !quorum.received_dispatches.is_empty() || !quorum.commit_senders.is_empty() {
            RecoveryEvidenceStatus::Unrecoverable
        } else {
            RecoveryEvidenceStatus::DelayedOrMissing
        };
        Ok(RecoveryWaitAssessment {
            round,
            status,
            passed_nodes,
            pending_nodes,
            required_nodes,
        })
    }

    /// Produces a negative proposal only when progress is provably unrecoverable.
    pub fn try_produce_false_proposal(&self, round: u8) -> Result<Option<Proposal>> {
        self.ensure_consensus_mode("produce false proposal")?;
        if self.inner.trust_mode.is_trusted() {
            return Err(BlossomError::InvalidConfiguration(
                "trusted mode uses confirmation quorum finality, not proposals".to_string(),
            ));
        }
        if self.recovery_wait_assessment(round)?.status != RecoveryEvidenceStatus::Unrecoverable {
            return Ok(None);
        }
        let target = self.next_epoch_target()?;
        let self_node = self.self_node();
        let body = ProposalBody {
            consensus: false,
            approved_blocks: None,
            approved_hash: None,
            verif: None,
            signature_tree: None,
            signature_tree_hash: None,
        };
        let message = Proposal {
            header: self.signed_header_for_body(
                &self_node,
                &target,
                round,
                MSGKey::Proposal,
                &body,
            )?,
            body,
        };
        let mut state = self.inner.state.write().expect("state lock poisoned");
        let quorum = state.get_mut_quorum(&target.last_epoch, target.nonce, round);
        if quorum.proposal_sent
            || quorum.proposals.consensus() == Some(true)
            || quorum.verifications.consensus_is_still_possible()
        {
            return Ok(None);
        }
        quorum.proposal_sent = true;
        quorum.proposals.record(message.clone());
        Ok(Some(message))
    }

    /// Applies a raw epoch range only in trusted mode.
    ///
    /// Verified callers receive an error directing them to certified suffix
    /// catch-up.
    pub fn catch_up_from_epoch_started(&self, remote_chain: EpochChain) -> Result<bool> {
        if self.inner.trust_mode.is_trusted() {
            return self.catch_up_trusted_epoch_range(remote_chain);
        }
        Err(BlossomError::InvalidConfiguration(
            "verified catch-up requires (anchor hash, anchor nonce, certified suffix)".to_string(),
        ))
    }

    pub(super) fn catch_up_trusted_epoch_range(&self, remote_chain: EpochChain) -> Result<bool> {
        let _trusted_transition = self.inner.trusted_epoch_log.as_ref().map(|_| {
            self.inner
                .trusted_transition_lock
                .lock()
                .expect("trusted transition lock poisoned")
        });
        if remote_chain.epochchain.is_empty() {
            return Ok(false);
        }
        let local_tip = self
            .inner
            .state
            .read()
            .expect("state lock poisoned")
            .epochchain
            .epochchain
            .last()
            .cloned()
            .ok_or(BlossomError::EmptyEpochChain)?;
        let suffix = if let Some(local_tip_index) = remote_chain
            .epochchain
            .iter()
            .position(|epoch| epoch.hash == local_tip.hash)
        {
            remote_chain.epochchain[local_tip_index + 1..].to_vec()
        } else {
            remote_chain.epochchain
        };
        if suffix.is_empty() {
            return Ok(false);
        }
        let mut previous = &local_tip;
        for epoch in &suffix {
            validate_trusted_extension(previous, epoch, self.inner.consensus_node_removal_policy)?;
            previous = epoch;
        }

        let durable_pending_block = if let Some(store) = self.inner.trusted_epoch_log.as_ref() {
            store.append_suffix(&suffix)?;
            store.pending_local_block()?
        } else {
            None
        };
        if self.inner.trusted_epoch_log.is_some() {
            self.inner
                .local_blocks
                .write()
                .expect("block lock poisoned")
                .reconcile_durable_pending_block(durable_pending_block)?;
        }
        let original_chain = {
            let mut state = self.inner.state.write().expect("state lock poisoned");
            let current_tip = state
                .epochchain
                .epochchain
                .last()
                .ok_or(BlossomError::EmptyEpochChain)?;
            if current_tip.hash != local_tip.hash {
                return Err(BlossomError::InvalidConfiguration(
                    "trusted catch-up raced with local epoch advancement".to_string(),
                ));
            }
            let original = state.epochchain.clone();
            state.epochchain.epochchain.extend(suffix);
            original
        };
        if self.inner.trusted_epoch_log.is_none()
            && let Err(error) = self.persist_snapshot()
        {
            self.inner
                .state
                .write()
                .expect("state lock poisoned")
                .epochchain = original_chain;
            return Err(error);
        }
        self.publish_epoch_commit()?;
        Ok(true)
    }

    pub(super) fn persist_block_if_configured(&self, block: &Block) -> Result<()> {
        if let Some(store) = self.inner.durable_block_store.as_ref() {
            store.put(block)?;
        }
        Ok(())
    }

    pub(super) fn persist_blocks_if_configured<'a>(
        &self,
        blocks: impl IntoIterator<Item = &'a Block>,
    ) -> Result<()> {
        for block in blocks {
            self.persist_block_if_configured(block)?;
        }
        Ok(())
    }

    pub(super) fn validate_manifest_for_current_epoch(
        &self,
        manifest: &DataDisseminationManifest,
    ) -> Result<()> {
        let target = self.next_epoch_target()?;
        if manifest.last_epoch != target.last_epoch || manifest.nonce != target.nonce {
            return Err(BlossomError::InvalidEpochNonce);
        }
        let state = self.inner.state.read().expect("state lock poisoned");
        let latest = state
            .epochchain
            .epochchain
            .last()
            .ok_or(BlossomError::EmptyEpochChain)?;
        let current_validators = latest.body.verifiers.keys().copied().collect::<Vec<_>>();
        let min_replicas = DataDisseminationManifest::byzantine_safe_replica_threshold(
            byzantine_fault_bound(current_validators.len()),
        );
        manifest.validate_availability(&current_validators, min_replicas)?;
        Ok(())
    }

    /// Returns current verifier identities with signing material stripped.
    pub fn current_verifiers(&self) -> Vec<NodeIdentity> {
        let state = self.inner.state.read().expect("state lock poisoned");
        state
            .epochchain
            .epochchain
            .last()
            .map(|epoch| {
                epoch
                    .body
                    .verifiers
                    .values()
                    .map(|node| node.public_only())
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Registers or replaces a local service endpoint in this node's address book.
    ///
    /// This is reachability metadata only. It does not admit `service.public_key`
    /// into the epoch verifier set or bypass consensus-message membership checks.
    pub fn register_service(&self, service: Service) -> Option<Service> {
        self.inner
            .address_book
            .write()
            .expect("address book lock poisoned")
            .add(service)
    }

    /// Validates and applies a signed, monotonic, expiring service record.
    pub fn register_signed_service(&self, record: SignedServiceRecord) -> Result<Option<Service>> {
        let members = self
            .inner
            .state
            .read()
            .expect("state lock poisoned")
            .epochchain
            .epochchain
            .last()
            .ok_or(BlossomError::EmptyEpochChain)?
            .body
            .members
            .clone();
        let previous = self
            .inner
            .address_book
            .write()
            .expect("address book lock poisoned")
            .apply_signed_record(
                record,
                self.inner.group_id,
                &members,
                service_unix_time_millis(),
            )?;
        self.republish_fresh_membership_relays(&members);
        Ok(previous)
    }

    pub(super) fn verified_relay_set(
        &self,
        members: &crate::membership::MemberSet,
        now_unix_millis: u64,
    ) -> (RelaySet, Option<u64>) {
        let address_book = self
            .inner
            .address_book
            .read()
            .expect("address book lock poisoned");
        let records = address_book
            .active_signed_records(self.inner.group_id, now_unix_millis)
            .filter(|record| {
                record.body.service_kind == ServiceKind::Relay
                    && members.get(&record.body.owner).is_some_and(|member| {
                        member.is_active_with(crate::membership::MemberCapability::Relay)
                    })
            })
            .collect::<Vec<_>>();
        let earliest_expiry = records
            .iter()
            .map(|record| record.body.expires_at_unix_millis)
            .min();
        let relays = records
            .into_iter()
            .map(|record| (record.body.owner, record.body.service()))
            .collect();
        (relays, earliest_expiry)
    }

    pub(super) fn republish_fresh_membership_relays(&self, members: &crate::membership::MemberSet) {
        let current = self.inner.verified_membership_tx.borrow().clone();
        let current_epoch_hash = self
            .inner
            .state
            .read()
            .expect("state lock poisoned")
            .epochchain
            .epochchain
            .last()
            .map(|epoch| epoch.hash);
        if !current.is_fresh() || Some(current.epoch_hash) != current_epoch_hash {
            return;
        }
        let now_unix_millis = service_unix_time_millis();
        let (relays, earliest_relay_expiry) = self.verified_relay_set(members, now_unix_millis);
        let now = std::time::Instant::now();
        let mut valid_until = current.valid_until;
        if let Some(relay_expiry) = earliest_relay_expiry {
            valid_until = valid_until.min(
                now + std::time::Duration::from_millis(
                    relay_expiry.saturating_sub(now_unix_millis),
                ),
            );
        }
        self.inner
            .verified_membership_tx
            .send_replace(Arc::new(VerifiedMembershipView {
                group_id: current.group_id,
                epoch_hash: current.epoch_hash,
                epoch_nonce: current.epoch_nonce,
                lease_expires_at_unix_millis: current.lease_expires_at_unix_millis,
                valid_until,
                members: Arc::new(members.clone()),
                relays: Arc::new(relays),
            }));
    }

    /// Stages a signed public-node admission into this node's next local block.
    ///
    /// The admission enters verifier membership only if that block is committed
    /// into the next epoch by consensus.
    pub fn stage_node_admission(&self, admission: NodeAdmission) -> Result<Option<NodeIdentity>> {
        self.ensure_consensus_mode("stage node admission")?;
        admission.verify()?;
        let target = self.next_epoch_target()?;
        if admission.body.last_epoch != target.last_epoch || admission.body.nonce != target.nonce {
            return Err(BlossomError::InvalidEpochNonce);
        }
        let node = admission.body.node.clone();
        if self.is_current_verifier(&node.public_key()) {
            return Ok(None);
        }
        self.inner
            .local_blocks
            .write()
            .expect("block lock poisoned")
            .add_node_admission(admission)?;
        Ok(Some(node))
    }

    /// Signs a vote that binds a reconnecting candidate to the current head.
    pub fn sign_reconnect_vote(&self, admission: &NodeAdmission) -> Result<ReconnectVote> {
        self.ensure_consensus_mode("sign reconnect vote")?;
        admission.verify()?;
        let signer = self
            .inner
            .signer
            .as_ref()
            .ok_or(BlossomError::MissingSecretKey)?;
        let state = self.inner.state.read().expect("state lock poisoned");
        let latest = state
            .epochchain
            .epochchain
            .last()
            .ok_or(BlossomError::EmptyEpochChain)?;
        if !latest.body.verifiers.contains_key(&signer.public_key()) {
            return Err(BlossomError::UnknownSender);
        }
        if admission.body.last_epoch != latest.hash
            || admission.body.nonce != latest.body.nonce.new_next()
        {
            return Err(BlossomError::InvalidEpochNonce);
        }
        ReconnectVote::signed_for_admission(admission, latest.hash, latest.body.nonce, signer)
    }

    /// Validates reconnect evidence against the current verifier set and head.
    pub fn evaluate_reconnect_admission(
        &self,
        evidence: &ReconnectAdmissionEvidence,
    ) -> Result<ReconnectAdmissionDecision> {
        self.ensure_consensus_mode("evaluate reconnect admission")?;
        evidence.admission.verify()?;
        let state = self.inner.state.read().expect("state lock poisoned");
        let latest = state
            .epochchain
            .epochchain
            .last()
            .ok_or(BlossomError::EmptyEpochChain)?;
        let candidate = evidence.admission.body.node.public_key();
        let required_votes = supermajority_count(latest.body.verifiers.len());

        if evidence.admission.body.last_epoch != latest.hash
            || evidence.admission.body.nonce != latest.body.nonce.new_next()
        {
            return Ok(ReconnectAdmissionDecision {
                accepted: false,
                reason: "stale admission target".to_string(),
                distinct_votes: 0,
                required_votes,
                candidate,
            });
        }
        if latest.body.verifiers.contains_key(&candidate) {
            return Ok(ReconnectAdmissionDecision {
                accepted: false,
                reason: "candidate is already an active verifier".to_string(),
                distinct_votes: 0,
                required_votes,
                candidate,
            });
        }

        let admission_hash = evidence.admission.body.hash();
        let mut voters = BTreeSet::new();
        for vote in &evidence.votes {
            vote.verify()?;
            if vote.body.candidate != candidate
                || vote.body.admission_hash != admission_hash
                || vote.body.catchup_epoch != latest.hash
                || vote.body.catchup_nonce != latest.body.nonce
            {
                continue;
            }
            if latest.body.verifiers.contains_key(&vote.body.voter) {
                voters.insert(vote.body.voter);
            }
        }
        let distinct_votes = voters.len();
        let accepted = distinct_votes >= required_votes;
        Ok(ReconnectAdmissionDecision {
            accepted,
            reason: if accepted {
                "accepted".to_string()
            } else {
                "insufficient active-validator reconnect votes".to_string()
            },
            distinct_votes,
            required_votes,
            candidate,
        })
    }

    /// Stages an admission only when its reconnect evidence reaches quorum.
    pub fn stage_reconnect_admission(
        &self,
        evidence: ReconnectAdmissionEvidence,
    ) -> Result<ReconnectAdmissionDecision> {
        let decision = self.evaluate_reconnect_admission(&evidence)?;
        if decision.accepted {
            self.stage_node_admission(evidence.admission)?;
        }
        Ok(decision)
    }

    /// Stages an explicit capability-registry mutation in the next local block.
    pub fn stage_member_operation(&self, operation: MemberOperation) -> Result<HashType> {
        self.ensure_consensus_mode("stage member operation")?;
        let state = self.inner.state.read().expect("state lock poisoned");
        let head = state
            .epochchain
            .epochchain
            .last()
            .ok_or(BlossomError::EmptyEpochChain)?;
        if !head
            .body
            .verifiers
            .contains_key(&state.self_node.public_key())
        {
            return Err(BlossomError::UnknownSender);
        }
        head.body.members.validate_operation(&operation)?;
        let transaction = CommittedMemberOperation {
            group_id: self.inner.group_id,
            parent_epoch_hash: head.hash,
            operation,
        }
        .to_transaction()?;
        drop(state);
        Ok(self
            .inner
            .local_blocks
            .write()
            .expect("block lock poisoned")
            .add_transaction(transaction))
    }
}

fn resident_epoch(chain: &[Epoch], nonce: Nonce) -> Option<&Epoch> {
    let first = chain.first()?.body.nonce.value();
    let offset = nonce.value().checked_sub(first)?;
    usize::try_from(offset)
        .ok()
        .and_then(|index| chain.get(index))
        .filter(|epoch| epoch.body.nonce == nonce)
}
