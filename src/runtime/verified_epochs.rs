//! Append-only durable storage for certified verified epochs.

use std::io::{ErrorKind, Read};

use super::*;
use verified_view_commit::CertifiedViewEpoch;

const RECORD_VERSION: u16 = 1;
const MAX_RECORD_BYTES: usize = 64 * 1024 * 1024;

pub(super) struct VerifiedEpochLog {
    directory: PathBuf,
    count: usize,
    tip: Option<HashType>,
    _exclusive: File,
}

enum EpochToAppend<'a> {
    Unchecked(&'a Epoch),
    CertifiedView(&'a CertifiedViewEpoch),
}

impl<'a> EpochToAppend<'a> {
    fn epoch(&self) -> &'a Epoch {
        match self {
            Self::Unchecked(epoch) => epoch,
            Self::CertifiedView(certified) => certified.epoch(),
        }
    }
}

impl VerifiedEpochLog {
    pub(super) fn open(
        directory: PathBuf,
        genesis: &Epoch,
        snapshot: Option<EpochChain>,
        removal_policy: ConsensusNodeRemovalPolicy,
    ) -> Result<(Self, EpochChain)> {
        validate_genesis_anchor(genesis, genesis.body.group_id)?;
        let expected_genesis = encode_record(genesis)?;
        let directory = create_directory(directory)?;
        let exclusive = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(directory.join(".lock"))
            .map_err(storage_error)?;
        exclusive.try_lock().map_err(storage_error)?;
        let mut paths = Vec::new();
        for entry in fs::read_dir(&directory).map_err(storage_error)? {
            let entry = entry.map_err(storage_error)?;
            let path = entry.path();
            if !path.extension().is_some_and(|suffix| suffix == "epoch") {
                continue;
            }
            if !entry.file_type().map_err(storage_error)?.is_file() {
                return Err(storage_error("epoch record is not a regular file"));
            }
            paths.push(path);
        }
        paths.sort_unstable();

        let mut recovered: Vec<Epoch> = Vec::with_capacity(paths.len());
        for (index, path) in paths.into_iter().enumerate() {
            let nonce = Nonce::new(index as u64);
            if path != record_path(&directory, nonce) {
                return Err(storage_error("epoch records are not contiguous"));
            }
            let file = File::open(path).map_err(storage_error)?;
            let bytes = read_record(&file)?;
            let epoch = decode_record(&bytes, nonce)?;
            match recovered.last() {
                Some(previous) => validate_certified_extension(previous, &epoch, removal_policy)?,
                None if bytes != expected_genesis => {
                    return Err(storage_error(
                        "epoch log does not match the configured genesis",
                    ));
                }
                None => {}
            }
            recovered.push(epoch);
        }
        if !recovered.is_empty() {
            // An earlier append can fail after rename but before directory sync.
            sync_directory(&directory)?;
        }
        let mut log = Self {
            directory,
            count: recovered.len(),
            tip: recovered.last().map(|epoch| epoch.hash),
            _exclusive: exclusive,
        };
        if let Some(snapshot) = snapshot {
            let first = snapshot
                .epochchain
                .first()
                .ok_or(BlossomError::EmptyEpochChain)?;
            if encode_record(first)? != expected_genesis {
                return Err(storage_error(
                    "snapshot does not match the configured genesis",
                ));
            }
            for pair in snapshot.epochchain.windows(2) {
                validate_certified_extension(&pair[0], &pair[1], removal_policy)?;
            }
            for (stored, candidate) in recovered.iter().zip(&snapshot.epochchain) {
                if stored.hash != candidate.hash {
                    return Err(storage_error(format!(
                        "epoch log and snapshot diverge at epoch {}",
                        stored.body.nonce
                    )));
                }
            }
            if snapshot.epochchain.len() > recovered.len() {
                recovered.extend(snapshot.epochchain.into_iter().skip(log.count));
            }
        } else if recovered.is_empty() {
            recovered.push(genesis.clone());
        }
        log.append_missing(&recovered, &[], removal_policy)?;
        Ok((
            log,
            EpochChain {
                epochchain: recovered,
            },
        ))
    }

    pub(super) fn append_missing(
        &mut self,
        chain: &[Epoch],
        suffix: &[Epoch],
        removal_policy: ConsensusNodeRemovalPolicy,
    ) -> Result<()> {
        self.append_entries(
            chain.iter().chain(suffix).map(EpochToAppend::Unchecked),
            removal_policy,
        )
    }

    pub(super) fn append_certified_view(
        &mut self,
        chain: &[Epoch],
        certified: &CertifiedViewEpoch,
        removal_policy: ConsensusNodeRemovalPolicy,
    ) -> Result<()> {
        self.append_entries(
            chain
                .iter()
                .map(EpochToAppend::Unchecked)
                .chain(std::iter::once(EpochToAppend::CertifiedView(certified))),
            removal_policy,
        )
    }

    /// Archives one epoch already authenticated and installed by verified views
    /// or certified catch-up. The runtime state is append-only in this mode.
    pub(super) fn append_next_installed_epoch(
        &mut self,
        state: &RwLock<LocalState>,
    ) -> Result<Option<Nonce>> {
        let epoch = {
            let state = state.read().expect("state lock poisoned");
            let installed = &state.epochchain.epochchain;
            let parent_index = self
                .count
                .checked_sub(1)
                .ok_or_else(|| storage_error("epoch archive is missing genesis"))?;
            let parent = installed
                .get(parent_index)
                .ok_or_else(|| storage_error("installed history ends before the durable epoch"))?;
            if Some(parent.hash) != self.tip || parent.body.nonce.value() != parent_index as u64 {
                return Err(storage_error(
                    "installed history conflicts with the durable epoch",
                ));
            }
            let Some(next) = installed.get(self.count) else {
                return Ok(None);
            };
            if next.body.group_id != parent.body.group_id
                || next.body.last_epoch != parent.hash
                || next.body.previous_nonce != Some(parent.body.nonce)
                || next.body.nonce.value() != self.count as u64
            {
                return Err(storage_error(
                    "installed epoch does not extend the durable epoch",
                ));
            }
            next.clone()
        };
        self.append_record(&epoch)?;
        Ok(Some(epoch.body.nonce))
    }

    fn append_entries<'a>(
        &mut self,
        mut epochs: impl Iterator<Item = EpochToAppend<'a>>,
        removal_policy: ConsensusNodeRemovalPolicy,
    ) -> Result<()> {
        let mut previous = match self.tip {
            Some(tip) => {
                let previous = epochs
                    .nth(self.count - 1)
                    .ok_or_else(|| {
                        storage_error("candidate history ends before the durable epoch")
                    })?
                    .epoch();
                if previous.hash != tip {
                    return Err(storage_error(
                        "candidate history conflicts with the durable epoch",
                    ));
                }
                Some(previous)
            }
            None => None,
        };
        for entry in epochs {
            let epoch = entry.epoch();
            match entry {
                EpochToAppend::Unchecked(_) => {
                    if let Some(parent) = previous {
                        validate_certified_extension(parent, epoch, removal_policy)?;
                    }
                }
                EpochToAppend::CertifiedView(certified) => {
                    let parent = previous.ok_or(BlossomError::InvalidEpochNonce)?;
                    certified.check_parent(parent, removal_policy)?;
                }
            }
            self.append_record(epoch)?;
            previous = Some(epoch);
        }
        Ok(())
    }

    fn append_record(&mut self, epoch: &Epoch) -> Result<()> {
        self.write_epoch(epoch)?;
        self.tip = Some(epoch.hash);
        self.count += 1;
        Ok(())
    }

    fn write_epoch(&self, epoch: &Epoch) -> Result<()> {
        let path = record_path(&self.directory, epoch.body.nonce);
        match fs::symlink_metadata(&path) {
            Ok(metadata) if metadata.is_file() => {
                // A previous rename may have succeeded before a directory sync failed.
                let file = File::open(&path).map_err(storage_error)?;
                if read_record(&file)? != encode_record(epoch)? {
                    return Err(storage_error(
                        "existing epoch record has different contents",
                    ));
                }
                file.sync_all().map_err(storage_error)?;
                sync_directory(&self.directory)
            }
            Ok(_) => Err(storage_error("epoch record is not a regular file")),
            Err(error) if error.kind() == ErrorKind::NotFound => {
                let record = (RECORD_VERSION, epoch);
                if borsh::object_length(&record).map_err(storage_error)? > MAX_RECORD_BYTES {
                    return Err(storage_error("epoch record exceeds the length limit"));
                }
                snapshot::write_runtime_file_atomic(&path, |writer| {
                    BorshSerialize::serialize(&record, writer).map_err(storage_error)
                })
            }
            Err(error) => Err(storage_error(error)),
        }
    }
}

fn create_directory(directory: PathBuf) -> Result<PathBuf> {
    let directory = std::path::absolute(directory).map_err(storage_error)?;
    let mut sync = Vec::new();
    for parent in directory.ancestors().skip(1) {
        sync.push(parent);
        if parent.try_exists().map_err(storage_error)? {
            break;
        }
    }
    fs::create_dir_all(&directory).map_err(storage_error)?;
    for parent in sync.into_iter().rev() {
        sync_directory(parent)?;
    }
    Ok(directory)
}

fn sync_directory(path: &Path) -> Result<()> {
    File::open(path)
        .and_then(|dir| dir.sync_all())
        .map_err(storage_error)
}

fn record_path(directory: &Path, nonce: Nonce) -> PathBuf {
    directory.join(format!("{:020}.epoch", nonce.value()))
}

pub(super) fn read_archived_epoch(directory: &Path, nonce: Nonce) -> Result<Option<Epoch>> {
    let path = record_path(directory, nonce);
    match fs::symlink_metadata(&path) {
        Ok(metadata) if metadata.is_file() => {}
        Ok(_) => return Err(storage_error("epoch record is not a regular file")),
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(storage_error(error)),
    }
    let file = match File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(storage_error(error)),
    };
    let bytes = read_record(&file)?;
    decode_record(&bytes, nonce).map(Some)
}

fn decode_record(bytes: &[u8], nonce: Nonce) -> Result<Epoch> {
    let (version, epoch) = <(u16, Epoch)>::try_from_slice(bytes).map_err(storage_error)?;
    if version != RECORD_VERSION || epoch.body.nonce != nonce {
        return Err(storage_error(
            "epoch record has an invalid version or nonce",
        ));
    }
    Ok(epoch)
}

fn encode_record(epoch: &Epoch) -> Result<Vec<u8>> {
    let bytes = borsh::to_vec(&(RECORD_VERSION, epoch)).map_err(storage_error)?;
    if bytes.len() > MAX_RECORD_BYTES {
        return Err(storage_error("epoch record exceeds the length limit"));
    }
    Ok(bytes)
}

fn read_record(file: &File) -> Result<Vec<u8>> {
    let metadata = file.metadata().map_err(storage_error)?;
    if !metadata.is_file() {
        return Err(storage_error("epoch record is not a regular file"));
    }
    if metadata.len() > MAX_RECORD_BYTES as u64 {
        return Err(storage_error("epoch record exceeds the length limit"));
    }
    let mut bytes = Vec::new();
    file.take(MAX_RECORD_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(storage_error)?;
    if bytes.len() > MAX_RECORD_BYTES {
        return Err(storage_error("epoch record exceeds the length limit"));
    }
    Ok(bytes)
}

fn storage_error(error: impl std::fmt::Display) -> BlossomError {
    BlossomError::Io(format!("verified epoch log: {error}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn prepare_commit(runtime: &NodeRuntime, payload: &[u8]) -> Nonce {
        let target = runtime.next_epoch_target().unwrap();
        let mut block = Block::empty_with_nonce(target.nonce);
        block.body.last_epoch = target.last_epoch;
        block.body.txs.push(crate::Transaction::new(payload));
        runtime.submit_local_block(block).unwrap();
        assert!(runtime.try_produce_dispatch(0).unwrap().is_some());
        assert!(runtime.try_produce_verification(0).unwrap().is_some());
        assert!(runtime.try_produce_proposal(0).unwrap().is_some());
        target.nonce
    }

    fn commit(runtime: &NodeRuntime, payload: &[u8]) -> Nonce {
        let nonce = prepare_commit(runtime, payload);
        assert!(runtime.try_produce_commit(0).unwrap().is_some());
        assert_eq!(runtime.status().unwrap().last_epoch_nonce, nonce);
        nonce
    }

    #[test]
    fn archived_epoch_catch_up_is_durable_and_releases_the_live_signer_fence() {
        let temp = tempfile::tempdir().unwrap();
        let archive = temp.path().join("archive");
        let epochs = temp.path().join("epochs");
        let marker = temp.path().join("activation");
        let identity = NodeIdentity::generate("tcp", "127.0.0.1", 8080);
        let source = NodeRuntime::try_new(
            RuntimeConfig::new(identity.clone()).with_verified_epoch_log_path(&archive),
        )
        .unwrap();
        let nonce = commit(&source, b"certified while the replica was offline");
        let hash = source.status().unwrap().last_epoch;
        drop(source);

        let config = |initialize| {
            RuntimeConfig::new(identity.clone())
                .with_verified_epoch_log_path(&epochs)
                .with_confirmed_only_signing(
                    &marker,
                    std::time::Duration::from_secs(60),
                    initialize,
                )
        };
        drop(NodeRuntime::try_new(config(true)).unwrap());
        let runtime = NodeRuntime::try_new(config(false)).unwrap();
        let blocked = runtime.next_epoch_target().unwrap();
        assert_eq!(blocked.nonce, nonce);
        assert!(!runtime.can_sign_epoch_target(&blocked).unwrap());
        let mut commits = runtime.subscribe_epoch_commits();

        assert!(runtime.catch_up_archived_epoch(&archive).unwrap());
        assert_eq!(runtime.status().unwrap().last_epoch, hash);
        assert_eq!(*commits.borrow_and_update(), nonce);
        assert_eq!(
            fs::read(record_path(&epochs, nonce)).unwrap(),
            fs::read(record_path(&archive, nonce)).unwrap()
        );
        let next = runtime.next_epoch_target().unwrap();
        assert!(runtime.can_sign_epoch_target(&next).unwrap());
        assert!(!runtime.catch_up_archived_epoch(&archive).unwrap());
        assert!(!commits.has_changed().unwrap());
        drop(runtime);

        let reopened = NodeRuntime::try_new(config(false)).unwrap();
        assert_eq!(reopened.status().unwrap().last_epoch, hash);
        assert_eq!(reopened.next_epoch_target().unwrap(), next);
    }

    #[test]
    fn archived_epoch_catch_up_rejects_invalid_records_without_advancing() {
        let temp = tempfile::tempdir().unwrap();
        let archive = temp.path().join("archive");
        let epochs = temp.path().join("epochs");
        let identity = NodeIdentity::generate("tcp", "127.0.0.1", 8080);
        let runtime = NodeRuntime::try_new(
            RuntimeConfig::new(identity.clone()).with_verified_epoch_log_path(&epochs),
        )
        .unwrap();
        let initial = runtime.next_epoch_target().unwrap();
        let next = record_path(&archive, initial.nonce);
        assert!(!runtime.catch_up_archived_epoch(&archive).unwrap());
        fs::create_dir(&archive).unwrap();

        fs::create_dir(&next).unwrap();
        assert!(matches!(
            runtime.catch_up_archived_epoch(&archive),
            Err(BlossomError::Io(message)) if message.contains("not a regular file")
        ));
        fs::remove_dir(&next).unwrap();
        fs::write(&next, b"malformed").unwrap();
        assert!(runtime.catch_up_archived_epoch(&archive).is_err());

        File::create(&next)
            .unwrap()
            .set_len(MAX_RECORD_BYTES as u64 + 1)
            .unwrap();
        assert!(matches!(
            runtime.catch_up_archived_epoch(&archive),
            Err(BlossomError::Io(message)) if message.contains("exceeds the length limit")
        ));

        let genesis = runtime.epochchain().epochchain.pop().unwrap();
        fs::write(&next, encode_record(&genesis).unwrap()).unwrap();
        assert!(matches!(
            runtime.catch_up_archived_epoch(&archive),
            Err(BlossomError::Io(message)) if message.contains("invalid version or nonce")
        ));

        let other = NodeRuntime::new(RuntimeConfig::for_group(
            identity,
            ConsensusGroupId::named("unrelated archive"),
        ));
        assert_eq!(commit(&other, b"certified in another group"), initial.nonce);
        let wrong_group = other.epochchain().epochchain.pop().unwrap();
        fs::write(&next, encode_record(&wrong_group).unwrap()).unwrap();
        assert_eq!(
            runtime.catch_up_archived_epoch(&archive).unwrap_err(),
            BlossomError::InvalidEpochNonce
        );
        assert_eq!(runtime.next_epoch_target().unwrap(), initial);
        assert!(!record_path(&epochs, initial.nonce).exists());
    }

    #[test]
    fn verified_epoch_log_migrates_recovers_and_catches_up() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path().join("data").join("epochs");
        let local = NodeIdentity::generate("tcp", "127.0.0.1", 8080);
        let source = NodeRuntime::new(RuntimeConfig::new(local.clone()));
        let first = commit(&source, b"before migrating");
        let snapshot_path = temp.path().join("old.json");
        source.write_snapshot(&snapshot_path).unwrap();
        let snapshot = RuntimeSnapshotV1::read_json(&snapshot_path).unwrap();

        let config = || {
            RuntimeConfig::from_snapshot(snapshot.clone(), local.clone())
                .unwrap()
                .with_verified_epoch_log_path(&dir)
        };
        let runtime = NodeRuntime::try_new(config()).unwrap();
        assert_eq!(runtime.status().unwrap().last_epoch_nonce, first);
        assert!(NodeRuntime::try_new(config()).is_err());
        let first_path = record_path(&dir, first);
        let first_bytes = fs::read(&first_path).unwrap();
        let first_modified = fs::metadata(&first_path).unwrap().modified().unwrap();
        let mut commits = runtime.subscribe_epoch_commits();
        let second = commit(&runtime, b"after migrating");
        assert_eq!(*commits.borrow_and_update(), second);
        assert!(record_path(&dir, second).is_file());
        let second_hash = runtime.status().unwrap().last_epoch;
        assert_eq!(fs::read(&first_path).unwrap(), first_bytes);
        assert_eq!(
            fs::metadata(first_path).unwrap().modified().unwrap(),
            first_modified
        );
        drop(runtime);

        let restored = NodeRuntime::try_new(config()).unwrap();
        assert_eq!(restored.status().unwrap().last_epoch, second_hash);
        assert_eq!(*restored.subscribe_epoch_commits().borrow(), second);
        assert_eq!(commit(&restored, b"after restart"), second.new_next());

        let destination_dir = temp.path().join("replica-epochs");
        let destination = NodeRuntime::try_new(
            RuntimeConfig::from_snapshot(snapshot, local.clone())
                .unwrap()
                .with_verified_epoch_log_path(&destination_dir),
        )
        .unwrap();
        let first_hash = destination.status().unwrap().last_epoch;
        let suffix = restored
            .certified_epoch_suffix(first_hash, first, 2)
            .unwrap();
        assert!(destination.catch_up_certified_suffix(suffix).unwrap());
        let final_nonce = second.new_next();
        assert!(record_path(&destination_dir, final_nonce).is_file());
        assert_eq!(*destination.subscribe_epoch_commits().borrow(), final_nonce);
        let final_hash = destination.status().unwrap().last_epoch;
        drop(destination);
        let recovered = NodeRuntime::try_new(
            RuntimeConfig::new(local).with_verified_epoch_log_path(&destination_dir),
        )
        .unwrap();
        assert_eq!(recovered.status().unwrap().last_epoch, final_hash);
    }

    #[test]
    fn verified_epoch_log_rejects_a_different_snapshot_history() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path().join("epochs");
        let local = NodeIdentity::generate("tcp", "127.0.0.1", 8080);
        let runtime = NodeRuntime::try_new(
            RuntimeConfig::new(local.clone()).with_verified_epoch_log_path(&dir),
        )
        .unwrap();
        let stored = commit(&runtime, b"stored record");
        let stored_bytes = fs::read(record_path(&dir, stored)).unwrap();
        let stored_hash = runtime.status().unwrap().last_epoch;
        drop(runtime);

        let other = NodeRuntime::new(RuntimeConfig::new(local.clone()));
        commit(&other, b"separate test history");
        let config = RuntimeConfig::from_snapshot(other.snapshot().unwrap(), local.clone())
            .unwrap()
            .with_verified_epoch_log_path(&dir);
        assert!(matches!(
            NodeRuntime::try_new(config),
            Err(BlossomError::Io(message)) if message.contains("snapshot diverge")
        ));
        assert_eq!(fs::read(record_path(&dir, stored)).unwrap(), stored_bytes);
        let recovered =
            NodeRuntime::try_new(RuntimeConfig::new(local).with_verified_epoch_log_path(&dir))
                .unwrap();
        assert_eq!(recovered.status().unwrap().last_epoch, stored_hash);
    }

    #[tokio::test]
    async fn verified_epoch_log_withholds_notification_when_persistence_fails() -> Result<()> {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path().join("epochs");
        let local = NodeIdentity::generate("tcp", "127.0.0.1", 8080);
        let runtime =
            NodeRuntime::try_new(RuntimeConfig::new(local).with_verified_epoch_log_path(&dir))
                .unwrap();
        let commits = runtime.subscribe_epoch_commits();
        let next = prepare_commit(&runtime, b"waiting for durable commit");
        let path = record_path(&dir, next);
        fs::create_dir(&path).unwrap();
        assert!(runtime.try_produce_commit(0).is_err());
        assert_eq!(*commits.borrow(), Nonce::default());
        assert!(
            runtime
                .wait_for_committed_epoch(next, std::time::Duration::from_millis(10))
                .await
                .is_err()
        );
        fs::remove_dir(path).unwrap();
        runtime.retry_verified_epoch_publication()?;
        assert_eq!(*commits.borrow(), next);
        assert!(record_path(&dir, next).is_file());
        Ok(())
    }
}
