//! Runtime construction, shared accessors, status, and telemetry plumbing.

use std::io::{ErrorKind, Read};
use std::num::NonZeroU64;

use super::*;

const BACKGROUND_SIGNER_GUARD: &str = ".background-signing";

#[derive(PartialEq, Eq, BorshSerialize, BorshDeserialize)]
struct ConfirmedOnlyIdentity {
    group: ConsensusGroupId,
    genesis: HashType,
    voter: PubKey,
}

#[derive(Clone, Copy)]
enum ConfirmedOnlyMarker {
    Synchronous,
    Reserved(ConfirmedSigningWindowStatus),
}

struct ConfirmedOnlyActivation {
    path: PathBuf,
    identity: ConfirmedOnlyIdentity,
    marker: Option<ConfirmedOnlyMarker>,
    window: Option<NonZeroU64>,
    epoch_directory: PathBuf,
    exclusive: File,
}

pub(super) struct ConfirmedSigningReservation {
    path: PathBuf,
    identity: ConfirmedOnlyIdentity,
    window: NonZeroU64,
    reserved_through: AtomicU64,
    writer: Mutex<ConfirmedSigningWriter>,
}

struct ConfirmedSigningWriter {
    current: ConfirmedSigningWindowStatus,
    pending: Option<ConfirmedSigningWindowStatus>,
}

impl ConfirmedSigningReservation {
    fn stored_status(&self) -> Result<ConfirmedSigningWindowStatus> {
        match read_confirmed_only_marker(&self.path, &self.identity)? {
            Some(ConfirmedOnlyMarker::Reserved(stored)) => Ok(stored),
            _ => Err(activation_error("signing reservation marker is missing")),
        }
    }

    // The writer lock serializes marker replacement, publication, and ceilings.
    fn persist_status(
        &self,
        writer: &mut ConfirmedSigningWriter,
        status: ConfirmedSigningWindowStatus,
    ) -> Result<()> {
        writer.pending = Some(status);
        write_confirmed_only_marker(
            &self.path,
            &self.identity,
            ConfirmedOnlyMarker::Reserved(status),
        )?;
        writer.current = status;
        writer.pending = None;
        self.reserved_through
            .store(status.reserved_through.value(), Ordering::Release);
        Ok(())
    }
}

impl ConfirmedSigningMaintenance {
    fn operation_id(self) -> HashType {
        match self {
            Self::Frozen { operation_id } | Self::Draining { operation_id, .. } => operation_id,
        }
    }
}

impl ConfirmedOnlyActivation {
    fn open(
        path: &Path,
        epoch_directory: &Path,
        identity: ConfirmedOnlyIdentity,
        allow_initialize: bool,
        window: Option<NonZeroU64>,
    ) -> Result<Self> {
        let path = std::path::absolute(path).map_err(activation_error)?;
        let parent = path
            .parent()
            .ok_or_else(|| activation_error("missing parent directory"))?;
        let name = path
            .file_name()
            .ok_or_else(|| activation_error("missing marker name"))?;
        fs::create_dir_all(parent).map_err(activation_error)?;
        let mut lock_name = std::ffi::OsString::from(".");
        lock_name.push(name);
        lock_name.push(".lock");
        let exclusive = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(parent.join(lock_name))
            .map_err(activation_error)?;
        exclusive.try_lock().map_err(activation_error)?;

        let marker = read_confirmed_only_marker(&path, &identity)?;
        let initialize = marker.is_none();
        if initialize && !allow_initialize {
            return Err(activation_error(
                "first use requires explicit initialization",
            ));
        }
        if matches!(marker, Some(ConfirmedOnlyMarker::Reserved(_))) && window.is_none() {
            return Err(activation_error(
                "a reserved signer requires background verified storage",
            ));
        }
        let mut has_epoch = false;
        match fs::read_dir(epoch_directory) {
            Ok(files) => {
                for file in files {
                    if file
                        .map_err(activation_error)?
                        .path()
                        .extension()
                        .is_some_and(|ext| ext == "epoch")
                    {
                        has_epoch = true;
                        break;
                    }
                }
            }
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Err(error) => return Err(activation_error(error)),
        }
        if initialize && has_epoch {
            return Err(activation_error(
                "initialization requires a fresh certified epoch directory",
            ));
        }
        if !initialize && !has_epoch {
            return Err(activation_error(
                "activated signer is missing its certified epoch history",
            ));
        }
        Ok(Self {
            path,
            identity,
            marker,
            window,
            epoch_directory: std::path::absolute(epoch_directory).map_err(activation_error)?,
            exclusive,
        })
    }

    fn finish(self, committed_nonce: Nonce) -> Result<ConfirmedOnlySigner> {
        // The epoch log's exclusive lock is held by the constructing runtime.
        let new_archive_guard = check_background_signer_guard(
            &self.epoch_directory,
            &self.path,
            &self.identity,
            matches!(self.marker, Some(ConfirmedOnlyMarker::Reserved(_))),
            self.window.is_some(),
        )?;
        let blocked_through = match self.marker {
            None => {
                if committed_nonce != Nonce::new(0) {
                    return Err(activation_error("initialization requires the genesis head"));
                }
                None
            }
            Some(ConfirmedOnlyMarker::Synchronous) => {
                Some(extend_signing_nonce(committed_nonce, 1)?)
            }
            Some(ConfirmedOnlyMarker::Reserved(status)) => Some(status.reserved_through),
        };
        let reservation = if let Some(window) = self.window {
            // A V1 restart may have signed one epoch beyond its archive. Keep
            // that fence on disk before a catch-up can release this signer.
            let reserved_through = match blocked_through {
                Some(blocked) => blocked,
                None => extend_signing_nonce(committed_nonce, window.get())?,
            };
            if let Some((path, guard)) = new_archive_guard {
                snapshot::write_runtime_file_atomic(&path, |writer| {
                    writer.write_all(&guard).map_err(activation_error)
                })?;
            }
            let status = match self.marker {
                Some(ConfirmedOnlyMarker::Reserved(status)) => status,
                _ => ConfirmedSigningWindowStatus {
                    reserved_through,
                    maintenance: None,
                },
            };
            // Reopen can observe a replacement whose directory sync failed.
            // Publish the same fence and hold only after its durable rewrite.
            write_confirmed_only_marker(
                &self.path,
                &self.identity,
                ConfirmedOnlyMarker::Reserved(status),
            )?;
            Some(ConfirmedSigningReservation {
                path: self.path.clone(),
                identity: self.identity,
                window,
                reserved_through: AtomicU64::new(reserved_through.value()),
                writer: Mutex::new(ConfirmedSigningWriter {
                    current: status,
                    pending: None,
                }),
            })
        } else {
            if self.marker.is_none() {
                write_confirmed_only_marker(
                    &self.path,
                    &self.identity,
                    ConfirmedOnlyMarker::Synchronous,
                )?;
            }
            None
        };
        if self.marker.is_none() {
            // The marker and any newly created ancestor must survive before
            // this initial process can release its first signature.
            for directory in self.path.ancestors().skip(2) {
                File::open(directory)
                    .and_then(|file| file.sync_all())
                    .map_err(activation_error)?;
            }
        }
        Ok(ConfirmedOnlySigner {
            blocked_through,
            reservation,
            _exclusive: self.exclusive,
        })
    }
}

fn reject_background_signer_guard(epoch_directory: &Path) -> Result<()> {
    match fs::symlink_metadata(epoch_directory.join(BACKGROUND_SIGNER_GUARD)) {
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
        Err(error) => Err(activation_error(error)),
        Ok(_) => Err(activation_error(
            "the certified archive is bound to a background signing reservation",
        )),
    }
}

fn check_background_signer_guard(
    epoch_directory: &Path,
    marker_path: &Path,
    identity: &ConfirmedOnlyIdentity,
    marker_reserved: bool,
    background: bool,
) -> Result<Option<(PathBuf, Vec<u8>)>> {
    if !background {
        reject_background_signer_guard(epoch_directory)?;
        return Ok(None);
    }
    let path = std::path::absolute(epoch_directory)
        .map_err(activation_error)?
        .join(BACKGROUND_SIGNER_GUARD);
    let marker_path_hash = HashType::hash(marker_path.as_os_str().as_encoded_bytes());
    let expected = borsh::to_vec(&(1u16, identity, marker_path_hash)).map_err(activation_error)?;
    match fs::symlink_metadata(&path) {
        Ok(metadata) if metadata.is_file() && marker_reserved => {
            let mut stored = Vec::new();
            File::open(&path)
                .map_err(activation_error)?
                .take(expected.len() as u64 + 1)
                .read_to_end(&mut stored)
                .map_err(activation_error)?;
            if stored != expected {
                return Err(activation_error(
                    "background archive guard does not match the signer marker",
                ));
            }
            Ok(None)
        }
        Ok(_) => Err(activation_error(
            "background archive guard requires its original signing reservation",
        )),
        Err(error) if error.kind() == ErrorKind::NotFound && !marker_reserved => {
            Ok(Some((path, expected)))
        }
        Err(error) if error.kind() == ErrorKind::NotFound => {
            Err(activation_error("background archive guard is missing"))
        }
        Err(error) => Err(activation_error(error)),
    }
}

fn read_confirmed_only_marker(
    path: &Path,
    identity: &ConfirmedOnlyIdentity,
) -> Result<Option<ConfirmedOnlyMarker>> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_file() => {}
        Ok(_) => return Err(activation_error("marker is not a regular file")),
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(activation_error(error)),
    }
    let mut file = File::open(path).map_err(activation_error)?;
    let version = u16::deserialize_reader(&mut file).map_err(activation_error)?;
    let stored = ConfirmedOnlyIdentity::deserialize_reader(&mut file).map_err(activation_error)?;
    if stored != *identity {
        return Err(activation_error(
            "marker does not match chain, genesis, and signer",
        ));
    }
    let marker = match version {
        1 => ConfirmedOnlyMarker::Synchronous,
        2 | 3 => {
            let reserved = Nonce::deserialize_reader(&mut file).map_err(activation_error)?;
            if reserved.value() == 0 {
                return Err(activation_error("signing reservation is empty"));
            }
            let maintenance = if version == 3 {
                Some(
                    ConfirmedSigningMaintenance::deserialize_reader(&mut file)
                        .map_err(activation_error)?,
                )
            } else {
                None
            };
            if matches!(maintenance, Some(ConfirmedSigningMaintenance::Draining { through, .. }) if through < reserved)
            {
                return Err(activation_error(
                    "drain ceiling precedes the durable reservation",
                ));
            }
            ConfirmedOnlyMarker::Reserved(ConfirmedSigningWindowStatus {
                reserved_through: reserved,
                maintenance,
            })
        }
        _ => return Err(activation_error("unknown marker version")),
    };
    if file.read(&mut [0]).map_err(activation_error)? != 0 {
        return Err(activation_error("unexpected marker contents"));
    }
    Ok(Some(marker))
}

fn write_confirmed_only_marker(
    path: &Path,
    identity: &ConfirmedOnlyIdentity,
    marker: ConfirmedOnlyMarker,
) -> Result<()> {
    snapshot::write_runtime_file_atomic(path, |writer| {
        match marker {
            ConfirmedOnlyMarker::Synchronous => {
                BorshSerialize::serialize(&(1u16, identity), writer)
            }
            ConfirmedOnlyMarker::Reserved(status) => match status.maintenance {
                Some(maintenance) => BorshSerialize::serialize(
                    &(3u16, identity, status.reserved_through, maintenance),
                    writer,
                ),
                None => {
                    BorshSerialize::serialize(&(2u16, identity, status.reserved_through), writer)
                }
            },
        }
        .map_err(activation_error)
    })
}

fn extend_signing_nonce(nonce: Nonce, extension: u64) -> Result<Nonce> {
    nonce
        .value()
        .checked_add(extension)
        .map(Nonce::new)
        .ok_or_else(|| activation_error("signing reservation exceeds the epoch nonce range"))
}

fn activation_error(error: impl std::fmt::Display) -> BlossomError {
    BlossomError::InvalidConfiguration(format!("confirmed-only signer activation: {error}"))
}

#[cfg(test)]
#[test]
fn confirmed_only_restart_resumes_after_a_durable_certificate() {
    let directory = tempfile::tempdir().unwrap();
    let identity = NodeIdentity::generate("tcp", "127.0.0.1", 8080);
    let marker = directory.path().join("signer");
    let epochs = directory.path().join("epochs");
    let configure = |initialize| {
        RuntimeConfig::new(identity.clone())
            .with_verified_epoch_log_path(&epochs)
            .with_confirmed_only_signing(&marker, std::time::Duration::from_secs(60), initialize)
    };

    assert!(NodeRuntime::try_new(configure(false)).is_err());
    let runtime = NodeRuntime::try_new(configure(true)).unwrap();
    let target = runtime.next_epoch_target().unwrap();
    assert!(runtime.can_sign_epoch_target(&target).unwrap());
    assert!(NodeRuntime::try_new(configure(true)).is_err());
    drop(runtime);

    let runtime = NodeRuntime::try_new(configure(true)).unwrap();
    assert!(!runtime.can_sign_epoch_target(&target).unwrap());
    assert!(
        runtime
            .submit_local_block(Block::empty_with_nonce(target.nonce))
            .is_err()
    );
    assert!(runtime.try_produce_dispatch(0).unwrap().is_none());
    assert!(runtime.dispatch_local_block(0).is_err());
    assert!(runtime.tick_verified_views().unwrap().is_empty());

    let parent = runtime.epochchain().epochchain.pop().unwrap();
    let mut confirmed = crate::state::build_verified_epoch(
        &parent,
        BTreeMap::new(),
        ConsensusNodeRemovalPolicy::disabled(),
    );
    confirmed.set_hash();
    let rank = parent
        .body
        .verifiers
        .get_index_from_key(&identity.public_key())
        .unwrap();
    confirmed.signatures.insert(
        rank,
        identity.signer().unwrap().sign(confirmed.hash.as_ref()),
    );
    assert!(
        runtime
            .catch_up_certified_suffix(CertifiedEpochSuffix {
                version: crate::state::CERTIFIED_EPOCH_SUFFIX_VERSION,
                group_id: target.group_id,
                anchor_hash: target.last_epoch,
                anchor_nonce: parent.body.nonce,
                epochs: vec![confirmed],
            })
            .unwrap()
    );
    let next = runtime.next_epoch_target().unwrap();
    assert!(runtime.can_sign_epoch_target(&next).unwrap());
    assert!(!runtime.can_sign_epoch_target(&target).unwrap());
    drop(runtime);

    fs::rename(&epochs, directory.path().join("retained-epochs")).unwrap();
    assert!(NodeRuntime::try_new(configure(true)).is_err());
    assert!(!epochs.exists());
}

#[cfg(test)]
#[test]
fn confirmed_overlay_reservation_fences_every_round_after_restart() {
    let directory = tempfile::tempdir().unwrap();
    let marker = directory.path().join("signer");
    let epochs = directory.path().join("epochs");
    let group = ConsensusGroupId::named("confirmed-overlay-restart");
    let identities: Vec<_> = (0..12)
        .map(|index| NodeIdentity::generate("tcp", "127.0.0.1", 18000 + index))
        .collect();
    let genesis = genesis_epoch_for_group(group, identities.iter().map(NodeIdentity::public_only));
    let configure = |initialize| {
        let mut config = RuntimeConfig::for_group(identities[0].clone(), group)
            .with_verified_epoch_log_path(&epochs)
            .with_confirmed_only_signing(&marker, std::time::Duration::from_secs(2), initialize)
            .with_background_verified_storage(NonZeroU64::new(4).unwrap());
        config.genesis = Some(genesis.clone());
        config
    };

    let runtime = NodeRuntime::try_new(configure(true)).unwrap();
    assert_eq!(runtime.quorum_round_count().unwrap(), 2);
    assert!(runtime.uses_verified_views());
    let target = runtime.next_epoch_target().unwrap();
    assert!(runtime.can_sign_epoch_target(&target).unwrap());
    runtime.dispatch_local_block(0).unwrap();
    drop(runtime);

    let reopened = NodeRuntime::try_new(configure(false)).unwrap();
    for round in 0..2 {
        assert!(reopened.try_produce_dispatch(round).unwrap().is_none());
        assert!(reopened.try_produce_verification(round).unwrap().is_none());
        assert!(reopened.try_produce_proposal(round).unwrap().is_none());
        assert!(reopened.try_produce_commit(round).unwrap().is_none());
    }
    assert!(!reopened.can_sign_epoch_target(&target).unwrap());
    let anchor = reopened.epochchain().epochchain.pop().unwrap();
    let mut certified = Vec::new();
    for _ in 0..4 {
        let parent = certified.last().unwrap_or(&anchor);
        let mut epoch = crate::state::build_verified_epoch(
            parent,
            BTreeMap::new(),
            ConsensusNodeRemovalPolicy::disabled(),
        );
        epoch.set_hash();
        for identity in &identities {
            let rank = parent
                .body
                .verifiers
                .get_index_from_key(&identity.public_key())
                .unwrap();
            epoch
                .signatures
                .insert(rank, identity.signer().unwrap().sign(epoch.hash.as_ref()));
        }
        certified.push(epoch);
    }
    assert!(
        reopened
            .catch_up_certified_suffix(CertifiedEpochSuffix {
                version: CERTIFIED_EPOCH_SUFFIX_VERSION,
                group_id: group,
                anchor_hash: anchor.hash,
                anchor_nonce: anchor.body.nonce,
                epochs: certified,
            })
            .unwrap()
    );
    while reopened.flush_verified_epoch_archive().unwrap() {}
    assert!(reopened.refresh_confirmed_signing_window().unwrap());
    let next = reopened.next_epoch_target().unwrap();
    assert_eq!(next.nonce, Nonce::new(5));
    assert!(reopened.can_sign_epoch_target(&next).unwrap());
}

#[cfg(test)]
fn advance_confirmed_fixture(runtime: &NodeRuntime, identity: &NodeIdentity, through: u64) {
    let anchor = runtime.epochchain().epochchain.pop().unwrap();
    let signer = identity.signer().unwrap();
    let mut epochs = Vec::new();
    for _ in anchor.body.nonce.value()..through {
        let parent = epochs.last().unwrap_or(&anchor);
        let mut epoch = crate::state::build_verified_epoch(
            parent,
            BTreeMap::new(),
            ConsensusNodeRemovalPolicy::disabled(),
        );
        epoch.set_hash();
        let rank = parent
            .body
            .verifiers
            .get_index_from_key(&signer.public_key())
            .unwrap();
        epoch
            .signatures
            .insert(rank, signer.sign(epoch.hash.as_ref()));
        epochs.push(epoch);
    }
    assert!(
        runtime
            .catch_up_certified_suffix(CertifiedEpochSuffix {
                version: CERTIFIED_EPOCH_SUFFIX_VERSION,
                group_id: anchor.body.group_id,
                anchor_hash: anchor.hash,
                anchor_nonce: anchor.body.nonce,
                epochs,
            })
            .unwrap()
    );
}

#[cfg(test)]
#[test]
fn background_signer_reopens_fenced_with_a_lagging_archive() {
    let directory = tempfile::tempdir().unwrap();
    let identity = NodeIdentity::generate("tcp", "127.0.0.1", 8081);
    let marker = directory.path().join("signer");
    let epochs = directory.path().join("epochs");
    let configure = |initialize| {
        RuntimeConfig::new(identity.clone())
            .with_verified_epoch_log_path(&epochs)
            .with_confirmed_only_signing(&marker, std::time::Duration::from_secs(60), initialize)
            .with_background_verified_storage(NonZeroU64::new(4).unwrap())
    };

    let runtime = NodeRuntime::try_new(configure(true)).unwrap();
    let target = runtime.next_epoch_target().unwrap();
    assert!(runtime.can_sign_epoch_target(&target).unwrap());
    advance_confirmed_fixture(&runtime, &identity, 3);
    assert_eq!(runtime.verified_epoch_archive_nonce(), Some(Nonce::new(0)));
    assert!(!runtime.refresh_confirmed_signing_window().unwrap());
    drop(runtime);

    let runtime = NodeRuntime::try_new(configure(false)).unwrap();
    assert!(!runtime.can_sign_epoch_target(&target).unwrap());
    advance_confirmed_fixture(&runtime, &identity, 3);
    let before_fence = runtime.next_epoch_target().unwrap();
    assert_eq!(before_fence.nonce, Nonce::new(4));
    assert!(!runtime.can_sign_epoch_target(&before_fence).unwrap());
    while runtime.flush_verified_epoch_archive().unwrap() {}
    assert_eq!(runtime.verified_epoch_archive_nonce(), Some(Nonce::new(3)));
    assert!(!runtime.refresh_confirmed_signing_window().unwrap());

    advance_confirmed_fixture(&runtime, &identity, 4);
    let after_fence = runtime.next_epoch_target().unwrap();
    assert_eq!(after_fence.nonce, Nonce::new(5));
    assert!(!runtime.can_sign_epoch_target(&after_fence).unwrap());
    assert!(runtime.refresh_confirmed_signing_window().unwrap());
    assert!(runtime.can_sign_epoch_target(&after_fence).unwrap());
    let mut beyond_archive_window = after_fence.clone();
    beyond_archive_window.nonce = Nonce::new(8);
    assert!(!runtime.epoch_signing_permitted(&beyond_archive_window));
    drop(runtime);

    let reopened = NodeRuntime::try_new(configure(false)).unwrap();
    advance_confirmed_fixture(&reopened, &identity, 6);
    assert_eq!(reopened.next_epoch_target().unwrap().nonce, Nonce::new(7));
    assert!(!reopened.refresh_confirmed_signing_window().unwrap());
    assert!(
        !reopened
            .can_sign_epoch_target(&reopened.next_epoch_target().unwrap())
            .unwrap()
    );
}

#[cfg(test)]
#[test]
fn background_signer_migrates_v1_without_releasing_or_downgrading_the_fence() {
    let directory = tempfile::tempdir().unwrap();
    let identity = NodeIdentity::generate("tcp", "127.0.0.1", 8082);
    let marker = directory.path().join("signer");
    let epochs = directory.path().join("epochs");
    let configure = |initialize| {
        RuntimeConfig::new(identity.clone())
            .with_verified_epoch_log_path(&epochs)
            .with_confirmed_only_signing(&marker, std::time::Duration::from_secs(60), initialize)
    };
    let background =
        || configure(false).with_background_verified_storage(NonZeroU64::new(4).unwrap());

    let synchronous = NodeRuntime::try_new(configure(true)).unwrap();
    let target = synchronous.next_epoch_target().unwrap();
    let operation = HashType::hash(b"legacy maintenance");
    assert!(synchronous.confirmed_signing_window_status().is_err());
    assert!(
        synchronous
            .freeze_confirmed_signing_window(operation)
            .is_err()
    );
    assert!(
        synchronous
            .drain_confirmed_signing_window_through(operation, target.nonce)
            .is_err()
    );
    assert!(
        synchronous
            .resume_confirmed_signing_window(operation)
            .is_err()
    );
    let original = borsh::to_vec(&(
        1u16,
        target.group_id,
        target.last_epoch,
        identity.public_key(),
    ))
    .unwrap();
    assert_eq!(fs::read(&marker).unwrap(), original);
    drop(synchronous);

    let migrating = NodeRuntime::try_new(background()).unwrap();
    assert!(!migrating.can_sign_epoch_target(&target).unwrap());
    assert!(!migrating.refresh_confirmed_signing_window().unwrap());
    drop(migrating);
    assert!(NodeRuntime::try_new(configure(false)).is_err());
    assert!(
        NodeRuntime::try_new(
            RuntimeConfig::new(identity.clone()).with_verified_epoch_log_path(&epochs)
        )
        .is_err()
    );

    let migrated = NodeRuntime::try_new(background()).unwrap();
    assert!(!migrated.can_sign_epoch_target(&target).unwrap());
    advance_confirmed_fixture(&migrated, &identity, 1);
    let next = migrated.next_epoch_target().unwrap();
    assert!(!migrated.can_sign_epoch_target(&next).unwrap());
    assert!(migrated.refresh_confirmed_signing_window().unwrap());
    assert!(migrated.can_sign_epoch_target(&next).unwrap());
    drop(migrated);
    fs::write(&marker, original).unwrap();
    assert!(NodeRuntime::try_new(background()).is_err());
}

#[cfg(test)]
#[test]
fn background_signer_retains_its_ceiling_when_reservation_update_cannot_persist() {
    let directory = tempfile::tempdir().unwrap();
    let identity = NodeIdentity::generate("tcp", "127.0.0.1", 8083);
    let marker = directory.path().join("signer");
    let epochs = directory.path().join("epochs");
    let runtime = NodeRuntime::try_new(
        RuntimeConfig::new(identity.clone())
            .with_verified_epoch_log_path(&epochs)
            .with_confirmed_only_signing(&marker, std::time::Duration::from_secs(60), true)
            .with_background_verified_storage(NonZeroU64::new(4).unwrap()),
    )
    .unwrap();
    advance_confirmed_fixture(&runtime, &identity, 2);
    while runtime.flush_verified_epoch_archive().unwrap() {}
    let mut unreserved = runtime.next_epoch_target().unwrap();
    unreserved.nonce = Nonce::new(5);

    let backup = directory.path().join("retained-marker");
    fs::rename(&marker, &backup).unwrap();
    fs::create_dir(&marker).unwrap();
    assert!(runtime.refresh_confirmed_signing_window().is_err());
    assert!(!runtime.epoch_signing_permitted(&unreserved));
    fs::remove_dir(&marker).unwrap();
    fs::rename(&backup, &marker).unwrap();
    assert!(runtime.refresh_confirmed_signing_window().unwrap());
    assert!(runtime.epoch_signing_permitted(&unreserved));
}

#[cfg(test)]
#[test]
fn background_signing_maintenance_drains_to_one_ceiling_across_restart() {
    let directory = tempfile::tempdir().unwrap();
    let identity = NodeIdentity::generate("tcp", "127.0.0.1", 8084);
    let marker = directory.path().join("signer");
    let epochs = directory.path().join("epochs");
    let configure = |initialize| {
        RuntimeConfig::new(identity.clone())
            .with_verified_epoch_log_path(&epochs)
            .with_confirmed_only_signing(&marker, std::time::Duration::from_secs(60), initialize)
            .with_background_verified_storage(NonZeroU64::new(4).unwrap())
    };
    let operation_id = HashType::hash(b"coordinated maintenance");
    let other = HashType::hash(b"other operation");
    let through = Nonce::new(7);
    let runtime = NodeRuntime::try_new(configure(true)).unwrap();
    assert!(
        runtime
            .drain_confirmed_signing_window_through(operation_id, through)
            .is_err()
    );
    assert!(
        runtime
            .confirmed_signing_window_status()
            .unwrap()
            .maintenance
            .is_none()
    );
    let frozen = runtime
        .freeze_confirmed_signing_window(operation_id)
        .unwrap();
    assert_eq!(frozen.reserved_through, Nonce::new(4));
    assert_eq!(
        frozen.maintenance,
        Some(ConfirmedSigningMaintenance::Frozen { operation_id })
    );
    assert_eq!(
        runtime
            .freeze_confirmed_signing_window(operation_id)
            .unwrap(),
        frozen
    );
    assert!(runtime.freeze_confirmed_signing_window(other).is_err());
    assert!(
        runtime
            .drain_confirmed_signing_window_through(operation_id, Nonce::new(3))
            .is_err()
    );

    advance_confirmed_fixture(&runtime, &identity, 1);
    while runtime.flush_verified_epoch_archive().unwrap() {}
    assert!(!runtime.refresh_confirmed_signing_window().unwrap());
    let draining = runtime
        .drain_confirmed_signing_window_through(operation_id, through)
        .unwrap();
    assert_eq!(draining.reserved_through, Nonce::new(5));

    advance_confirmed_fixture(&runtime, &identity, 2);
    assert_eq!(
        runtime
            .drain_confirmed_signing_window_through(operation_id, through)
            .unwrap(),
        draining
    );
    while runtime.flush_verified_epoch_archive().unwrap() {}
    assert!(runtime.refresh_confirmed_signing_window().unwrap());
    assert_eq!(
        runtime
            .confirmed_signing_window_status()
            .unwrap()
            .reserved_through,
        Nonce::new(6)
    );

    advance_confirmed_fixture(&runtime, &identity, 3);
    while runtime.flush_verified_epoch_archive().unwrap() {}
    let drained = ConfirmedSigningWindowStatus {
        reserved_through: through,
        ..draining
    };
    assert_eq!(
        runtime
            .drain_confirmed_signing_window_through(operation_id, through)
            .unwrap(),
        drained
    );
    assert_eq!(
        runtime
            .freeze_confirmed_signing_window(operation_id)
            .unwrap(),
        drained
    );
    assert!(
        runtime
            .drain_confirmed_signing_window_through(operation_id, Nonce::new(8))
            .is_err()
    );
    assert_eq!(&fs::read(&marker).unwrap()[..2], &3u16.to_le_bytes());
    drop(runtime);

    let reopened = NodeRuntime::try_new(configure(false)).unwrap();
    assert_eq!(reopened.confirmed_signing_window_status().unwrap(), drained);
    advance_confirmed_fixture(&reopened, &identity, 6);
    while reopened.flush_verified_epoch_archive().unwrap() {}
    let last_reserved = reopened.next_epoch_target().unwrap();
    assert_eq!(last_reserved.nonce, through);
    assert!(!reopened.can_sign_epoch_target(&last_reserved).unwrap());
    assert!(!reopened.refresh_confirmed_signing_window().unwrap());
    advance_confirmed_fixture(&reopened, &identity, 7);
    while reopened.flush_verified_epoch_archive().unwrap() {}
    let next = reopened.next_epoch_target().unwrap();
    assert!(!reopened.can_sign_epoch_target(&next).unwrap());
    assert!(reopened.resume_confirmed_signing_window(other).is_err());
    let resumed = reopened
        .resume_confirmed_signing_window(operation_id)
        .unwrap();
    assert_eq!(
        resumed,
        ConfirmedSigningWindowStatus {
            reserved_through: Nonce::new(11),
            maintenance: None
        }
    );
    assert_eq!(
        reopened
            .resume_confirmed_signing_window(operation_id)
            .unwrap(),
        resumed
    );
    assert_eq!(&fs::read(&marker).unwrap()[..2], &2u16.to_le_bytes());
    assert!(!reopened.refresh_confirmed_signing_window().unwrap());
    assert!(reopened.can_sign_epoch_target(&next).unwrap());
}

#[cfg(test)]
#[test]
fn background_signing_maintenance_reconciles_a_visible_replacement_before_renewing() {
    let directory = tempfile::tempdir().unwrap();
    let identity = NodeIdentity::generate("tcp", "127.0.0.1", 8085);
    let runtime = NodeRuntime::try_new(
        RuntimeConfig::new(identity.clone())
            .with_verified_epoch_log_path(directory.path().join("epochs"))
            .with_confirmed_only_signing(
                directory.path().join("signer"),
                std::time::Duration::from_secs(60),
                true,
            )
            .with_background_verified_storage(NonZeroU64::new(4).unwrap()),
    )
    .unwrap();
    advance_confirmed_fixture(&runtime, &identity, 2);
    while runtime.flush_verified_epoch_archive().unwrap() {}
    let reservation = runtime.confirmed_signing_reservation().unwrap();
    let mut target = runtime.next_epoch_target().unwrap();
    target.nonce = Nonce::new(6);

    // Model a successful rename with an uncertain sync result while the
    // caller still advertises the preceding reservation.
    let renewed = ConfirmedSigningWindowStatus {
        reserved_through: target.nonce,
        maintenance: None,
    };
    write_confirmed_only_marker(
        &reservation.path,
        &reservation.identity,
        ConfirmedOnlyMarker::Reserved(renewed),
    )
    .unwrap();
    assert!(!runtime.epoch_signing_permitted(&target));
    assert_eq!(runtime.confirmed_signing_window_status().unwrap(), renewed);
    assert!(runtime.epoch_signing_permitted(&target));

    let frozen = ConfirmedSigningWindowStatus {
        maintenance: Some(ConfirmedSigningMaintenance::Frozen {
            operation_id: HashType::hash(b"uncertain freeze"),
        }),
        ..renewed
    };
    reservation.writer.lock().unwrap().pending = Some(frozen);
    write_confirmed_only_marker(
        &reservation.path,
        &reservation.identity,
        ConfirmedOnlyMarker::Reserved(frozen),
    )
    .unwrap();
    advance_confirmed_fixture(&runtime, &identity, 4);
    while runtime.flush_verified_epoch_archive().unwrap() {}
    assert!(!runtime.refresh_confirmed_signing_window().unwrap());
    assert_eq!(runtime.confirmed_signing_window_status().unwrap(), frozen);
}

impl NodeRuntime {
    /// Creates a runtime and panics when the configuration is invalid.
    pub fn new(config: RuntimeConfig) -> Self {
        Self::try_new(config).expect("invalid Blossom runtime configuration")
    }

    /// Returns the runtime's verified or trusted execution policy.
    pub fn trust_mode(&self) -> TrustMode {
        self.inner.trust_mode
    }

    /// Validates configuration and constructs a runtime.
    pub fn try_new(config: RuntimeConfig) -> Result<Self> {
        Self::try_new_with_network_client(
            config,
            TcpServiceClient::with_max_connections(
                NonZeroUsize::new(RUNTIME_BROADCAST_MAX_CONNECTIONS)
                    .expect("runtime broadcast pool size is non-zero"),
            ),
        )
    }

    /// Construct with an application-owned transport admission/deadline policy.
    ///
    /// The internal broadcast/prefill client is independent of `TcpNode`'s
    /// service client. Supply both explicitly when short leases or a wider
    /// admitted validator set require different bounds. No protocol state or
    /// durable snapshot changes; clones retain this same runtime-owned pool.
    pub fn try_new_with_network_client(
        mut config: RuntimeConfig,
        network_client: TcpServiceClient,
    ) -> Result<Self> {
        let size_limits = config.verified_epoch_size_limits.unwrap_or_default();
        if config.verified_epoch_size_limits.is_some() {
            let frame_limit = crate::wire::configured_max_frame_size().min(u32::MAX as usize);
            // Headroom for the v1 certified suffix, its vector and the wire envelope.
            const ARCHIVE_RESPONSE_HEADROOM: usize = 1024;
            if config.verified_epoch_log_path.is_none()
                || frame_limit > MAX_VERIFIED_EPOCH_BYTES
                || !(1..=MAX_VERIFIED_EPOCH_BYTES.min(frame_limit)).contains(&size_limits.candidate)
                || !(1..=MAX_VERIFIED_EPOCH_BYTES
                    .min(frame_limit.saturating_sub(ARCHIVE_RESPONSE_HEADROOM)))
                    .contains(&size_limits.archive)
            {
                return Err(BlossomError::InvalidConfiguration(
                    "verified epoch size limits require an archive and must fit the bounded peer frame".into(),
                ));
            }
        }
        if let Some((nonce, payload, encoded_block)) = config.verified_view_writer_limits_before
            && (nonce == Nonce::default()
                || payload == 0
                || payload > encoded_block
                || config
                    .verified_view_writer_payload_limit
                    .is_none_or(|limit| payload > limit)
                || config
                    .verified_view_writer_block_byte_limit
                    .is_none_or(|limit| encoded_block > limit))
        {
            return Err(BlossomError::InvalidConfiguration(
                "the previous verified writer limits must be positive, ordered, and no larger than the activated limits".into(),
            ));
        }
        if config.trust_mode.is_high_availability() {
            return Err(BlossomError::InvalidConfiguration(
                "high-availability mode uses HighAvailabilityRuntime, not NodeRuntime".to_string(),
            ));
        }
        if config.background_verified_storage.is_some()
            && (config.confirmed_only_signing.is_none()
                || config.trust_mode != TrustMode::Verified
                || config.mode != RuntimeMode::Consensus
                || config.verified_epoch_log_path.is_none())
        {
            return Err(BlossomError::InvalidConfiguration(
                "background verified storage requires confirmed-only verified consensus and an epoch archive".into(),
            ));
        }
        if let Some(limit) = config.bounded_verified_history
            && (limit.get() < 2 || config.background_verified_storage.is_none())
        {
            return Err(BlossomError::InvalidConfiguration(
                "bounded verified history requires at least two resident epochs and confirmed-only background verified storage".into(),
            ));
        }
        if config.cold_epoch_store.is_some() && config.background_verified_storage.is_none() {
            return Err(BlossomError::InvalidConfiguration(
                "cold epochs require background verified storage".into(),
            ));
        }
        let signer = config.self_node.signer().ok();
        if config.sealed_cold_epoch_prefix
            && (config.bounded_verified_history.is_none()
                || config.cold_epoch_store.is_none()
                || signer.is_none())
        {
            return Err(BlossomError::InvalidConfiguration(
                "sealing cold epoch prefixes requires bounded verified history, a cold archive, and the validator key".into(),
            ));
        }
        config.self_node = config.self_node.public_only();
        let requested_group_id = config.group_id;
        let configured_parameters = ConsensusParameters::new(config.quorum_size);
        configured_parameters.validate()?;
        let genesis = config.genesis.take().unwrap_or_else(|| {
            genesis_epoch_for_group_with_parameters(
                config.group_id,
                [config.self_node.clone()],
                configured_parameters,
            )
        });
        if requested_group_id != ConsensusGroupId::root()
            && requested_group_id != genesis.body.group_id
        {
            return Err(BlossomError::InvalidConfiguration(
                "runtime config group id does not match genesis group id".to_string(),
            ));
        }
        let committed_parameters = genesis.body.effective_consensus_parameters();
        committed_parameters.validate()?;
        if configured_parameters != committed_parameters {
            return Err(BlossomError::ConsensusParametersMismatch {
                configured: configured_parameters.quorum_size.get(),
                committed: committed_parameters.quorum_size.get(),
            });
        }
        let group_id = genesis.body.group_id;
        let activation = if let Some((path, timeout, allow_initialize)) =
            &config.confirmed_only_signing
        {
            if signer.is_none() {
                return Err(BlossomError::MissingSecretKey);
            }
            if timeout.is_zero() || *timeout > std::time::Duration::from_secs(60) {
                return Err(BlossomError::InvalidConfiguration(
                    "confirmed-only signing requires a timeout up to 60 seconds".into(),
                ));
            }
            if config.trust_mode != TrustMode::Verified
                || config.mode != RuntimeMode::Consensus
                || config.verified_vote_log_path.is_some()
                || config.verified_view_log.is_some()
                || config.trusted_epoch_log_path.is_some()
                || config.block_store_path.is_some()
                || config.snapshot_path.is_some()
                || config.epochchain.is_some()
            {
                return Err(BlossomError::InvalidConfiguration(
                    "confirmed-only signing requires verified consensus and no other journals or snapshots".into(),
                ));
            }
            let epoch_path = config.verified_epoch_log_path.as_deref().ok_or_else(|| {
                BlossomError::InvalidConfiguration(
                    "confirmed-only signing requires the verified epoch log".into(),
                )
            })?;
            Some(ConfirmedOnlyActivation::open(
                path,
                epoch_path,
                ConfirmedOnlyIdentity {
                    group: group_id,
                    genesis: genesis.hash,
                    voter: config.self_node.public_key(),
                },
                *allow_initialize,
                config.background_verified_storage,
            )?)
        } else {
            if let Some(epoch_path) = &config.verified_epoch_log_path {
                reject_background_signer_guard(epoch_path)?;
            }
            None
        };
        let verified_epoch_log = if let Some(path) = config.verified_epoch_log_path.take() {
            if config.trust_mode != TrustMode::Verified || config.mode != RuntimeMode::Consensus {
                return Err(BlossomError::InvalidConfiguration(
                    "verified epoch log requires a verified consensus runtime".into(),
                ));
            }
            let (log, recovered) = verified_epochs::VerifiedEpochLog::open(
                path.clone(),
                &genesis,
                config.epochchain.take(),
                config.consensus_node_removal_policy,
                verified_epochs::VerifiedEpochOpenOptions {
                    bounded_history: config.bounded_verified_history,
                    cold_store: config.cold_epoch_store.take(),
                    max_record_bytes: size_limits.archive,
                    prefix_validator: config
                        .sealed_cold_epoch_prefix
                        .then(|| config.self_node.public_key()),
                },
            )?;
            if activation.is_none() {
                reject_background_signer_guard(&path)?;
            }
            config.epochchain = Some(recovered);
            Some(Mutex::new(log))
        } else {
            None
        };
        add_self_consensus_service(&mut config.address_book, &config.self_node);
        let mut state = LocalState::new_with_consensus_node_removal_policy(
            config.self_node,
            genesis,
            config.consensus_node_removal_policy,
        );
        if let Some(epochchain) = config.epochchain.take() {
            for epoch in &epochchain.epochchain {
                let epoch_parameters = epoch.body.effective_consensus_parameters();
                if epoch_parameters != committed_parameters {
                    return Err(BlossomError::ConsensusParametersMismatch {
                        configured: committed_parameters.quorum_size.get(),
                        committed: epoch_parameters.quorum_size.get(),
                    });
                }
            }
            state.epochchain = epochchain;
        }
        if config.trusted_epoch_log_path.is_some() && !config.trust_mode.is_trusted() {
            return Err(BlossomError::InvalidConfiguration(
                "trusted epoch log is only applicable to TrustMode::Trusted".to_string(),
            ));
        }
        let trusted_epoch_log = match config.trusted_epoch_log_path.as_ref() {
            Some(path) => {
                let (store, recovered) = TrustedEpochLog::open(
                    path,
                    state.self_node.public_key(),
                    &state.epochchain,
                    state.consensus_node_removal_policy,
                )?;
                state.epochchain = recovered;
                let round_locks = store.round_locks()?;
                for (expected_round, round_lock) in round_locks.iter().enumerate() {
                    let head = state
                        .epochchain
                        .epochchain
                        .last()
                        .ok_or(BlossomError::EmptyEpochChain)?;
                    let head_hash = head.hash;
                    let head_nonce = head.body.nonce;
                    let head_verifiers = head.body.verifiers.clone();
                    if round_lock.round_id.group_id != group_id
                        || round_lock.round_id.previous_epoch_hash != head_hash
                        || round_lock.round_id.previous_epoch_nonce != head_nonce
                        || round_lock.round_id.nonce != head_nonce.new_next()
                        || usize::from(round_lock.round_id.round) != expected_round
                    {
                        return Err(BlossomError::InvalidConfiguration(
                            "trusted epoch log contains non-contiguous locks outside the current epoch"
                                .to_string(),
                        ));
                    }
                    let available_rounds = state
                        .get_mut_consensus(
                            &round_lock.round_id.previous_epoch_hash,
                            round_lock.round_id.nonce,
                        )
                        .peers
                        .len();
                    if expected_round >= available_rounds {
                        return Err(BlossomError::InvalidConfiguration(
                            "trusted epoch log contains a lock beyond the committed topology"
                                .to_string(),
                        ));
                    }
                    for block in round_lock.blocks.values() {
                        if !head_verifiers.contains_key(&block.body.validator) {
                            return Err(BlossomError::UnknownSender);
                        }
                    }
                    let quorum = state.get_mut_quorum(
                        &round_lock.round_id.previous_epoch_hash,
                        round_lock.round_id.nonce,
                        round_lock.round_id.round,
                    );
                    for (hash, block) in &round_lock.blocks {
                        quorum.record_verified_block(*hash, block.clone());
                    }
                    quorum.verified_blocks_hash = Some(quorum.verified_blocks_hash());
                    quorum
                        .trusted_confirmations
                        .record(round_lock.verification.clone())?;
                    quorum.verification_sent = true;
                }
                if let Some(highest) = round_locks.last() {
                    let consensus = state.get_mut_consensus(
                        &highest.round_id.previous_epoch_hash,
                        highest.round_id.nonce,
                    );
                    consensus.round = highest.round_id.round;
                    if let Some(quorum) = consensus.quorum.get_mut(&highest.round_id.round) {
                        quorum.verification_sent = false;
                    }
                }
                Some(store)
            }
            None => None,
        };
        let mut verified_vote_log = config
            .verified_vote_log_path
            .map(|path| {
                if config.trust_mode != TrustMode::Verified || config.mode != RuntimeMode::Consensus
                {
                    return Err(BlossomError::InvalidConfiguration(
                        "verified vote log requires a verified consensus runtime".into(),
                    ));
                }
                if signer.is_none() {
                    return Err(BlossomError::MissingSecretKey);
                }
                verified_vote::VerifiedVoteLog::open(path, group_id, state.self_node.public_key())
                    .map(Mutex::new)
            })
            .transpose()?;
        let durable_block_store = config
            .block_store_path
            .map(DurableBlockStore::open)
            .transpose()?;
        let mut local_blocks = LocalBlock::new(config.block_cap);
        if let Some(block) = trusted_epoch_log
            .as_ref()
            .map(TrustedEpochLog::pending_local_block)
            .transpose()?
            .flatten()
        {
            local_blocks.enqueue_preverified_block(block)?;
        }
        let committed_nonce = state
            .epochchain
            .epochchain
            .last()
            .map(|epoch| epoch.body.nonce)
            .unwrap_or_default();
        let (epoch_commit_tx, _) = watch::channel(committed_nonce);
        let verified_epoch_archive_tx = config
            .background_verified_storage
            .map(|_| watch::channel(committed_nonce).0);
        let committed_epoch = state
            .epochchain
            .epochchain
            .last()
            .ok_or(BlossomError::EmptyEpochChain)?;
        let committee = &committed_epoch.body.verifiers;
        if activation.is_some() && !committee.contains_key(&state.self_node.public_key()) {
            return Err(BlossomError::InvalidConfiguration(
                "confirmed-only signing requires a validator in the committed roster".into(),
            ));
        }
        let single_round = committee.len() <= committed_parameters.quorum_size.get();
        let two_quorums = activation.is_some()
            && committee.len() == committed_parameters.quorum_size.get().saturating_mul(2);
        let view_configuration = config
            .verified_view_log
            .take()
            .map(|(path, timeout)| (Some(path), timeout))
            .or_else(|| {
                if single_round || two_quorums {
                    config
                        .confirmed_only_signing
                        .take()
                        .map(|(_, timeout, _)| (None, timeout))
                } else {
                    None
                }
            });
        let verified_views = if let Some((path, timeout)) = view_configuration {
            if config.trust_mode != TrustMode::Verified
                || config.mode != RuntimeMode::Consensus
                || verified_epoch_log.is_none()
                || (activation.is_none() && verified_vote_log.is_none())
                || !(single_round || two_quorums)
                || !committee.contains_key(&state.self_node.public_key())
                || timeout.is_zero()
                || timeout > std::time::Duration::from_secs(60)
            {
                return Err(BlossomError::InvalidConfiguration(
                    "verified views require a supported validator roster, a signing policy, durable epochs, and a timeout up to 60 seconds".into(),
                ));
            }
            if signer.is_none() {
                return Err(BlossomError::MissingSecretKey);
            }
            if config.verified_view_proposal_grace > timeout / 2 {
                return Err(BlossomError::InvalidConfiguration(
                    "verified view proposal grace must not exceed half the base timeout".into(),
                ));
            }
            Some(Mutex::new(
                verified_view_consensus::VerifiedViewService::new(
                    path,
                    timeout,
                    config.verified_view_proposal_grace,
                ),
            ))
        } else {
            None
        };
        if config.verified_view_writer_validation.is_some()
            && (verified_views.is_none() || config.verified_view_writer_limits_before.is_none())
        {
            return Err(BlossomError::InvalidConfiguration(
                "writer validation requires verified views and scheduled writer limits".into(),
            ));
        }
        let confirmed_only_signer = activation
            .map(|activation| {
                let signer = activation.finish(committed_nonce)?;
                verified_vote_log = Some(Mutex::new(verified_vote::VerifiedVoteLog::in_memory(
                    group_id,
                    state.self_node.public_key(),
                )));
                Ok::<_, BlossomError>(signer)
            })
            .transpose()?;
        let initial_membership = Arc::new(VerifiedMembershipView {
            group_id,
            epoch_hash: committed_epoch.hash,
            epoch_nonce: committed_epoch.body.nonce.0,
            lease_expires_at_unix_millis: 0,
            valid_until: std::time::Instant::now(),
            members: Arc::new(committed_epoch.body.members.clone()),
            relays: Arc::new(RelaySet::new()),
        });
        let (verified_membership_tx, _) = watch::channel(initial_membership);

        Ok(Self {
            inner: Arc::new(RuntimeInner {
                group_id,
                state: RwLock::new(state),
                future_round_messages: RwLock::new(BTreeMap::new()),
                epoch_started_hints: RwLock::new(BTreeMap::new()),
                epoch_started_retry: RwLock::new(None),
                prefill_dispatch_retry: RwLock::new(None),
                local_blocks: RwLock::new(local_blocks),
                accepted_local_blocks: RwLock::new(BTreeMap::new()),
                #[cfg(feature = "availability-gossip")]
                availability: RwLock::new(AvailabilityStore::default()),
                address_book: RwLock::new(config.address_book),
                network_client,
                latency_topology: RwLock::new(LatencyTopology::default()),
                signer,
                trust_mode: config.trust_mode,
                mode: config.mode,
                block_cap: config.block_cap,
                consensus_parameters: committed_parameters,
                consensus_node_removal_policy: config.consensus_node_removal_policy,
                snapshot_path: config.snapshot_path,
                snapshot_write_lock: Mutex::new(()),
                verified_vote_log,
                verified_epoch_log,
                background_verified_storage: config.background_verified_storage,
                bounded_verified_history: config.bounded_verified_history,
                verified_epoch_archive_tx,
                verified_views,
                confirmed_only_signer,
                verified_view_writer_payload_limit: config.verified_view_writer_payload_limit,
                verified_view_writer_block_byte_limit: config.verified_view_writer_block_byte_limit,
                verified_view_writer_limits_before: config.verified_view_writer_limits_before,
                verified_view_writer_validation: config.verified_view_writer_validation,
                verified_epoch_size_limits: size_limits,
                durable_block_store,
                trusted_epoch_log,
                trusted_transition_lock: Mutex::new(()),
                dispatch_production_lock: Mutex::new(()),
                telemetry: config.telemetry,
                next_telemetry_span_id: AtomicU64::new(1),
                epoch_commit_tx,
                verified_membership_tx,
                membership_lease_watermarks: Mutex::new(config.membership_lease_watermarks),
            }),
        })
    }

    /// Reports whether this node can sign for the current certified target.
    /// A reopened confirmed-only signer waits for authenticated catch-up to
    /// durably advance its epoch before resuming participation.
    pub fn can_sign_epoch_target(&self, target: &EpochTarget) -> Result<bool> {
        Ok(self.epoch_signing_permitted(target) && self.next_epoch_target()? == *target)
    }

    /// Returns the durable reservation and the active maintenance operation.
    pub fn confirmed_signing_window_status(&self) -> Result<ConfirmedSigningWindowStatus> {
        let reservation = self.require_confirmed_signing_reservation()?;
        let mut writer = reservation
            .writer
            .lock()
            .map_err(|_| activation_error("signing reservation lock poisoned"))?;
        self.reconcile_confirmed_signing_status(reservation, &mut writer)?;
        Ok(writer.current)
    }

    /// Durably freezes reservation renewal while coordinating a maintenance operation.
    pub fn freeze_confirmed_signing_window(
        &self,
        operation_id: HashType,
    ) -> Result<ConfirmedSigningWindowStatus> {
        self.update_confirmed_signing_maintenance(
            operation_id,
            Some(ConfirmedSigningMaintenance::Frozen { operation_id }),
        )
    }

    /// Durably sets the maximum renewal epoch for this maintenance operation.
    ///
    /// The coordinated ceiling must cover every epoch already reserved.
    pub fn drain_confirmed_signing_window_through(
        &self,
        operation_id: HashType,
        through: Nonce,
    ) -> Result<ConfirmedSigningWindowStatus> {
        self.update_confirmed_signing_maintenance(
            operation_id,
            Some(ConfirmedSigningMaintenance::Draining {
                operation_id,
                through,
            }),
        )
    }

    /// Completes the matching maintenance operation and restores automatic renewal.
    pub fn resume_confirmed_signing_window(
        &self,
        operation_id: HashType,
    ) -> Result<ConfirmedSigningWindowStatus> {
        self.update_confirmed_signing_maintenance(operation_id, None)
    }

    fn update_confirmed_signing_maintenance(
        &self,
        operation_id: HashType,
        requested: Option<ConfirmedSigningMaintenance>,
    ) -> Result<ConfirmedSigningWindowStatus> {
        use ConfirmedSigningMaintenance::{Draining, Frozen};

        let reservation = self.require_confirmed_signing_reservation()?;
        let mut writer = reservation
            .writer
            .lock()
            .map_err(|_| activation_error("signing reservation lock poisoned"))?;
        self.reconcile_confirmed_signing_status(reservation, &mut writer)?;
        let current = writer.current;
        if current
            .maintenance
            .is_some_and(|active| active.operation_id() != operation_id)
        {
            return Err(BlossomError::InvalidConfiguration(
                "another confirmed signing maintenance operation is active".into(),
            ));
        }
        match (current.maintenance, requested) {
            (None, Some(Draining { .. })) => {
                return Err(BlossomError::InvalidConfiguration(
                    "freeze confirmed signing before setting a drain ceiling".into(),
                ));
            }
            (Some(Draining { .. }), Some(Frozen { .. })) => return Ok(current),
            (Some(Draining { through: old, .. }), Some(Draining { through, .. }))
                if old != through =>
            {
                return Err(BlossomError::InvalidConfiguration(
                    "confirmed signing drain ceiling is already set for this operation".into(),
                ));
            }
            (_, Some(Draining { through, .. })) if through < current.reserved_through => {
                return Err(BlossomError::InvalidConfiguration(
                    "signing renewal ceiling precedes the durable reservation".into(),
                ));
            }
            _ => {}
        }
        let mut next = ConfirmedSigningWindowStatus {
            maintenance: requested,
            ..current
        };
        if matches!(requested, Some(Draining { .. }))
            || (current.maintenance.is_some() && requested.is_none())
        {
            next.reserved_through = self.confirmed_signing_renewal_cap(reservation, next)?;
        }
        if next != current {
            reservation.persist_status(&mut writer, next)?;
        }
        Ok(writer.current)
    }

    fn reconcile_confirmed_signing_status(
        &self,
        reservation: &ConfirmedSigningReservation,
        writer: &mut ConfirmedSigningWriter,
    ) -> Result<()> {
        let stored = reservation.stored_status()?;
        let current = writer.current;
        let pending = writer.pending == Some(stored);
        if stored == current {
            writer.pending = None;
            return Ok(());
        }
        if stored.reserved_through < current.reserved_through
            || (stored.maintenance != current.maintenance && !pending)
        {
            return Err(activation_error(
                "signing reservation marker conflicts with the authorized status",
            ));
        }
        if stored.reserved_through > current.reserved_through {
            let base = self.confirmed_signing_renewal_base(self.confirmed_signing_head()?)?;
            let cap = base.value().saturating_add(reservation.window.get());
            if stored.reserved_through.value() > cap
                || (!pending
                    && matches!(
                        current.maintenance,
                        Some(ConfirmedSigningMaintenance::Frozen { .. })
                    ))
            {
                return Err(activation_error(
                    "signing reservation marker is outside the renewal range",
                ));
            }
        }
        // A previous replacement can rename before the directory sync fails.
        // Publish the observed status only after repeating the durable write.
        reservation.persist_status(writer, stored)
    }

    fn confirmed_signing_reservation(&self) -> Option<&ConfirmedSigningReservation> {
        self.inner
            .confirmed_only_signer
            .as_ref()?
            .reservation
            .as_ref()
    }

    fn require_confirmed_signing_reservation(&self) -> Result<&ConfirmedSigningReservation> {
        self.confirmed_signing_reservation().ok_or_else(|| {
            BlossomError::InvalidConfiguration(
                "signing window control requires a confirmed-only background-storage signer".into(),
            )
        })
    }

    fn confirmed_signing_head(&self) -> Result<Nonce> {
        Ok(self
            .inner
            .state
            .read()
            .expect("state lock poisoned")
            .epochchain
            .epochchain
            .last()
            .ok_or(BlossomError::EmptyEpochChain)?
            .body
            .nonce)
    }

    fn confirmed_signing_renewal_base(&self, committed: Nonce) -> Result<Nonce> {
        let archived = self.verified_epoch_archive_nonce().ok_or_else(|| {
            activation_error("signing reservation requires a durable archive watermark")
        })?;
        Ok(committed.min(archived))
    }

    fn confirmed_signing_renewal_cap(
        &self,
        reservation: &ConfirmedSigningReservation,
        status: ConfirmedSigningWindowStatus,
    ) -> Result<Nonce> {
        let reserved = status.reserved_through;
        let ceiling = match status.maintenance {
            Some(ConfirmedSigningMaintenance::Frozen { .. }) => return Ok(reserved),
            Some(ConfirmedSigningMaintenance::Draining { through, .. }) => Some(through),
            None => None,
        };
        if ceiling == Some(reserved) {
            return Ok(reserved);
        }
        let committed = self.confirmed_signing_head()?;
        let restart_fenced = self
            .inner
            .confirmed_only_signer
            .as_ref()
            .and_then(|signer| signer.blocked_through)
            .is_some_and(|blocked| committed < blocked);
        if restart_fenced
            || (ceiling.is_none()
                && reserved.value().saturating_sub(committed.value())
                    > reservation.window.get() / 2)
        {
            return Ok(reserved);
        }
        let base = self.confirmed_signing_renewal_base(committed)?;
        let desired = match ceiling {
            Some(through) => {
                Nonce::new(base.value().saturating_add(reservation.window.get())).min(through)
            }
            None => extend_signing_nonce(base, reservation.window.get())?,
        };
        Ok(desired.max(reserved))
    }

    /// Renews a background-storage signer's durable reservation as progress permits.
    ///
    /// Call this blocking maintenance operation outside the consensus hot path.
    /// Normal renewal starts when half remains. A draining signer uses
    /// available archive credit as it arrives, up to its coordinated ceiling.
    /// Returns `false` if renewal is unnecessary or the certificate history
    /// has yet to permit a larger reservation.
    pub fn refresh_confirmed_signing_window(&self) -> Result<bool> {
        let Some(reservation) = self.confirmed_signing_reservation() else {
            return Ok(false);
        };
        let mut writer = reservation
            .writer
            .lock()
            .map_err(|_| activation_error("signing reservation lock poisoned"))?;
        let original = writer.current.reserved_through;
        if writer.pending.is_some() {
            self.reconcile_confirmed_signing_status(reservation, &mut writer)?;
        }
        let before = writer.current;
        let mut desired = self.confirmed_signing_renewal_cap(reservation, before)?;
        if desired == before.reserved_through {
            return Ok(before.reserved_through > original);
        }
        self.reconcile_confirmed_signing_status(reservation, &mut writer)?;
        let current = writer.current;
        if current != before {
            desired = self.confirmed_signing_renewal_cap(reservation, current)?;
        }
        if desired == current.reserved_through {
            return Ok(current.reserved_through > original);
        }
        reservation.persist_status(
            &mut writer,
            ConfirmedSigningWindowStatus {
                reserved_through: desired,
                ..current
            },
        )?;
        Ok(true)
    }

    pub(super) fn epoch_signing_permitted(&self, target: &EpochTarget) -> bool {
        self.inner
            .confirmed_only_signer
            .as_ref()
            .is_none_or(|signer| {
                signer
                    .blocked_through
                    .is_none_or(|blocked| target.nonce > blocked)
                    && signer.reservation.as_ref().is_none_or(|reservation| {
                        target.nonce.value() <= reservation.reserved_through.load(Ordering::Acquire)
                    })
            })
    }

    pub(super) fn ensure_epoch_signing_permitted(&self, target: &EpochTarget) -> Result<()> {
        if self.epoch_signing_permitted(target) {
            return Ok(());
        }
        let message = if self
            .inner
            .confirmed_only_signer
            .as_ref()
            .is_some_and(|signer| signer.reservation.is_some())
        {
            "confirmed-only signing requires a certified head at the restart fence and a durable reservation for the target"
        } else {
            "confirmed-only signer is waiting for a newer durable certificate"
        };
        Err(BlossomError::InvalidConfiguration(message.into()))
    }

    /// Returns the local node's public identity.
    pub fn self_node(&self) -> NodeIdentity {
        self.inner
            .state
            .read()
            .expect("state lock poisoned")
            .self_node
            .clone()
    }

    /// Returns the runtime execution mode.
    pub fn mode(&self) -> RuntimeMode {
        self.inner.mode
    }

    /// Returns the consensus group served by this runtime.
    pub fn group_id(&self) -> ConsensusGroupId {
        self.inner.group_id
    }

    /// Returns the consensus parameters committed by the runtime.
    pub fn consensus_parameters(&self) -> ConsensusParameters {
        self.inner.consensus_parameters
    }

    /// Subscribes to local certified epoch-chain advancement.
    ///
    /// With background verified storage, this reports installed epochs before
    /// they are archived. Use the separate archive watch for durable progress.
    pub fn subscribe_epoch_commits(&self) -> watch::Receiver<Nonce> {
        self.inner.epoch_commit_tx.subscribe()
    }

    /// Returns the last epoch persisted by the background verified archive.
    pub fn verified_epoch_archive_nonce(&self) -> Option<Nonce> {
        self.inner
            .verified_epoch_archive_tx
            .as_ref()
            .map(|archive| *archive.borrow())
    }

    /// Watches durable epoch advancement when background verified storage is enabled.
    pub fn subscribe_verified_epoch_archive(&self) -> Option<watch::Receiver<Nonce>> {
        self.inner
            .verified_epoch_archive_tx
            .as_ref()
            .map(watch::Sender::subscribe)
    }

    /// Watches the current certified member/relay view.
    ///
    /// Receivers must call [`VerifiedMembershipView::require_fresh`] before
    /// forwarding. A newly installed epoch is published expired until a quorum
    /// membership lease for that exact epoch is installed.
    pub fn watch_verified_membership(&self) -> watch::Receiver<Arc<VerifiedMembershipView>> {
        self.inner.verified_membership_tx.subscribe()
    }

    /// Builds the exact membership lease statement this node can vote for.
    pub fn membership_lease_statement(
        &self,
        request: MembershipLeaseRequest,
    ) -> Result<MembershipLeaseStatement> {
        if request.valid_for_millis == 0
            || request.valid_for_millis > crate::membership::MAX_MEMBERSHIP_LEASE_MILLIS
        {
            return Err(BlossomError::InvalidConfiguration(
                "membership lease duration is outside the supported bound".to_string(),
            ));
        }
        let state = self.inner.state.read().expect("state lock poisoned");
        let head = state
            .epochchain
            .epochchain
            .last()
            .ok_or(BlossomError::EmptyEpochChain)?;
        let statement = MembershipLeaseStatement {
            group_id: self.inner.group_id,
            epoch_hash: head.hash,
            epoch_nonce: head.body.nonce,
            member_set_hash: head.body.members.hash()?,
            challenge: request.challenge,
            issued_at_unix_millis: request.issued_at_unix_millis,
            valid_for_millis: request.valid_for_millis,
        };
        statement.remaining_validity_at(service_unix_time_millis())?;
        Ok(statement)
    }

    /// Signs a membership lease statement after validating the local view.
    pub fn vote_membership_lease(
        &self,
        request: MembershipLeaseRequest,
    ) -> Result<MembershipLeaseVote> {
        let statement = self.membership_lease_statement(request)?;
        let signer = self
            .inner
            .signer
            .as_ref()
            .ok_or(BlossomError::MissingSecretKey)?;
        let state = self.inner.state.read().expect("state lock poisoned");
        let head = state
            .epochchain
            .epochchain
            .last()
            .ok_or(BlossomError::EmptyEpochChain)?;
        if !head.body.verifiers.contains_key(&signer.public_key()) {
            return Err(BlossomError::UnknownSender);
        }
        drop(state);
        let statement_hash = HashType::hash(&borsh::to_vec(&statement).map_err(|error| {
            BlossomError::WireProtocol(format!("encode membership lease watermark: {error}"))
        })?);
        let expires_at_unix_millis = statement.expires_at_unix_millis()?;
        let now_unix_millis = service_unix_time_millis();
        let mut watermarks = self
            .inner
            .membership_lease_watermarks
            .lock()
            .expect("membership lease watermark lock poisoned");
        watermarks.retain(|_, watermark| watermark.expires_at_unix_millis > now_unix_millis);
        match watermarks.get(&statement.challenge) {
            Some(previous) if previous.statement_hash != statement_hash => {
                return Err(BlossomError::InvalidConfiguration(
                    "membership lease challenge was already signed for a different statement"
                        .to_string(),
                ));
            }
            Some(_) => {}
            None => {
                watermarks.insert(
                    statement.challenge,
                    MembershipLeaseWatermark {
                        statement_hash,
                        expires_at_unix_millis,
                    },
                );
            }
        }
        MembershipLeaseVote::signed(statement, signer)
    }

    /// Validates and installs a quorum-certified membership lease.
    pub fn install_membership_lease(
        &self,
        certificate: MembershipLeaseCertificate,
    ) -> Result<Arc<VerifiedMembershipView>> {
        let (epoch_hash, epoch_nonce, members, validators) = {
            let state = self.inner.state.read().expect("state lock poisoned");
            let head = state
                .epochchain
                .epochchain
                .last()
                .ok_or(BlossomError::EmptyEpochChain)?;
            (
                head.hash,
                head.body.nonce,
                head.body.members.clone(),
                head.body.verifiers.clone(),
            )
        };
        let now_unix_millis = service_unix_time_millis();
        certificate.verify(&validators)?;
        if certificate.statement.group_id != self.inner.group_id
            || certificate.statement.epoch_hash != epoch_hash
            || certificate.statement.epoch_nonce != epoch_nonce
            || certificate.statement.member_set_hash != members.hash()?
        {
            return Err(BlossomError::InvalidEpochNonce);
        }
        let lease_expires_at_unix_millis = certificate.statement.expires_at_unix_millis()?;
        let remaining_millis = certificate
            .statement
            .remaining_validity_at(now_unix_millis)?;
        let now = std::time::Instant::now();
        let mut valid_until = now + std::time::Duration::from_millis(remaining_millis);
        let (relays, earliest_relay_expiry) = self.verified_relay_set(&members, now_unix_millis);
        if let Some(relay_expiry) = earliest_relay_expiry {
            valid_until = valid_until.min(
                now + std::time::Duration::from_millis(
                    relay_expiry.saturating_sub(now_unix_millis),
                ),
            );
        }
        let current = self.inner.verified_membership_tx.borrow().clone();
        if current.epoch_hash == epoch_hash
            && lease_expires_at_unix_millis <= current.lease_expires_at_unix_millis
        {
            valid_until = valid_until.min(current.valid_until);
        }
        let view = Arc::new(VerifiedMembershipView {
            group_id: self.inner.group_id,
            epoch_hash,
            epoch_nonce: epoch_nonce.0,
            lease_expires_at_unix_millis,
            valid_until,
            members: Arc::new(members),
            relays: Arc::new(relays),
        });
        self.inner.verified_membership_tx.send_replace(view.clone());
        Ok(view)
    }

    /// Waits for one epoch to appear in this node's committed chain.
    pub async fn wait_for_committed_epoch(
        &self,
        nonce: Nonce,
        timeout: std::time::Duration,
    ) -> Result<Epoch> {
        if timeout.is_zero() {
            return Err(BlossomError::InvalidConfiguration(
                "epoch commit wait timeout must be non-zero".to_string(),
            ));
        }
        let mut commits = self.subscribe_epoch_commits();
        let wait = async {
            loop {
                if self.inner.verified_epoch_log.is_none() || *commits.borrow() >= nonce {
                    let runtime = self.clone();
                    let epoch = tokio::task::spawn_blocking(move || runtime.epoch_by_nonce(nonce))
                        .await
                        .map_err(|error| {
                            BlossomError::Io(format!("epoch lookup task failed: {error}"))
                        })??;
                    if let Some(epoch) = epoch {
                        return Ok(epoch);
                    }
                }
                commits.changed().await.map_err(|_| {
                    BlossomError::ExternalService(
                        "local epoch commit notification channel closed".to_string(),
                    )
                })?;
            }
        };
        tokio::time::timeout(timeout, wait).await.map_err(|_| {
            BlossomError::ExternalService(format!(
                "timed out waiting for local epoch {nonce} commit"
            ))
        })?
    }

    /// Retries publication of an installed verified epoch.
    /// Updates the local commit and membership watches and finishes epoch storage
    /// when synchronous storage is configured.
    pub fn retry_verified_epoch_publication(&self) -> Result<()> {
        if self.inner.verified_epoch_log.is_none() {
            return Ok(());
        }
        let published = *self.inner.epoch_commit_tx.borrow();
        let pending = self
            .inner
            .state
            .read()
            .expect("state lock poisoned")
            .epochchain
            .epochchain
            .last()
            .is_some_and(|epoch| epoch.body.nonce > published);
        if pending {
            self.publish_epoch_commit()?;
        }
        Ok(())
    }

    pub(super) fn publish_epoch_commit(&self) -> Result<()> {
        let (nonce, hash, members) = {
            let state = self.inner.state.read().expect("state lock poisoned");
            self.append_verified_epochs(&state.epochchain, &[])?;
            let head = state
                .epochchain
                .epochchain
                .last()
                .ok_or(BlossomError::EmptyEpochChain)?;
            (head.body.nonce, head.hash, head.body.members.clone())
        };
        let membership = Arc::new(VerifiedMembershipView {
            group_id: self.inner.group_id,
            epoch_hash: hash,
            epoch_nonce: nonce.0,
            lease_expires_at_unix_millis: 0,
            valid_until: std::time::Instant::now(),
            members: Arc::new(members),
            relays: Arc::new(RelaySet::new()),
        });
        if self.inner.verified_epoch_log.is_some() {
            // Concurrent publishers can release the state lock in a different
            // order from their notifications. Keep both watch streams monotonic.
            self.inner.epoch_commit_tx.send_if_modified(|current| {
                if *current > nonce {
                    return false;
                }
                *current = nonce;
                true
            });
            self.inner
                .verified_membership_tx
                .send_if_modified(|current| {
                    if current.epoch_nonce > nonce.0 {
                        return false;
                    }
                    *current = membership;
                    true
                });
        } else {
            self.inner.epoch_commit_tx.send_replace(nonce);
            self.inner.verified_membership_tx.send_replace(membership);
        }
        Ok(())
    }

    /// Emits a structured runtime telemetry event through the configured sink.
    pub fn emit_telemetry_event(
        &self,
        stage: impl Into<String>,
        event: impl Into<String>,
        target: Option<&EpochTarget>,
    ) {
        if !self.inner.telemetry.is_enabled() {
            return;
        }
        let mut telemetry =
            TelemetryEvent::new(crate::telemetry::TelemetryEventKind::Event, stage, event)
                .with_node(self.self_node().public_key())
                .with_group_id(self.inner.group_id);
        telemetry = match target {
            Some(target) => telemetry.with_target(target.last_epoch, target.nonce),
            None => telemetry,
        };
        telemetry = self.with_quorum_telemetry(telemetry);
        self.inner.telemetry.record(telemetry);
    }

    /// Returns the configured event pipeline so embedding services can attach
    /// application events to the same metrics, spans, and structured logs.
    pub fn telemetry(&self) -> TelemetryHandle {
        self.inner.telemetry.clone()
    }

    /// Emits a structured failure without changing protocol behavior or
    /// applying a trusted-network recovery policy.
    pub fn emit_telemetry_failure(
        &self,
        stage: impl Into<String>,
        event: impl Into<String>,
        error: &BlossomError,
        target: Option<&EpochTarget>,
    ) {
        if !self.inner.telemetry.is_enabled() {
            return;
        }
        let mut telemetry =
            TelemetryEvent::new(crate::telemetry::TelemetryEventKind::Event, stage, event)
                .with_node(self.self_node().public_key())
                .with_group_id(self.inner.group_id)
                .with_outcome("error")
                .with_error(error.to_string());
        if let Some(target) = target {
            telemetry = telemetry.with_target(target.last_epoch, target.nonce);
        }
        self.inner
            .telemetry
            .record(self.with_quorum_telemetry(telemetry));
    }

    /// Returns a public snapshot of consensus and service state.
    pub fn status(&self) -> Result<NodeStatus> {
        let state = self.inner.state.read().expect("state lock poisoned");
        let epoch = state
            .epochchain
            .epochchain
            .last()
            .ok_or(BlossomError::EmptyEpochChain)?;
        let pending_blocks = self
            .inner
            .local_blocks
            .read()
            .expect("block lock poisoned")
            .pending_block_count();
        let services = self.address_book();

        let node = state.self_node.public_only();

        Ok(NodeStatus {
            group_id: self.inner.group_id,
            node,
            last_epoch: epoch.hash,
            last_epoch_nonce: epoch.body.nonce,
            next_nonce: epoch.body.nonce.new_next(),
            pending_blocks,
            configured_quorum_size: self.inner.consensus_parameters.quorum_size.get(),
            effective_quorum_size: self
                .inner
                .consensus_parameters
                .quorum_size
                .effective(epoch.body.verifiers.len()),
            consensus_parameters_hash: self.inner.consensus_parameters.hash(),
            services,
        })
    }

    /// Returns the durable trusted-log head, if trusted persistence is configured.
    pub fn trusted_epoch_log_head(&self) -> Result<Option<TrustedLogHead>> {
        if !self.inner.trust_mode.is_trusted() {
            return Err(BlossomError::InvalidConfiguration(
                "trusted epoch log status is only available in trusted mode".to_string(),
            ));
        }
        self.inner
            .trusted_epoch_log
            .as_ref()
            .map(TrustedEpochLog::head)
            .transpose()
    }

    /// Returns service-facing durability and quorum state for trusted active-
    /// active deployments.
    pub fn trusted_operational_status(&self) -> Result<TrustedOperationalStatus> {
        if !self.inner.trust_mode.is_trusted() {
            return Err(BlossomError::InvalidConfiguration(
                "trusted operational status is only available in trusted mode".to_string(),
            ));
        }
        let state = self.inner.state.read().expect("state lock poisoned");
        let head = state
            .epochchain
            .epochchain
            .last()
            .ok_or(BlossomError::EmptyEpochChain)?;
        let target_nonce = head.body.nonce.new_next();
        let consensus = state.get_consensus(&head.hash, target_nonce);
        let quorum = consensus.and_then(|consensus| consensus.quorum.get(&consensus.round));
        let expected_round_members = quorum
            .map(|quorum| quorum.msg_matrix.quorum_nodes.len())
            .unwrap_or_default();
        let observed_dispatch_members = quorum.map_or(0, |quorum| {
            quorum.received_dispatches.len() + usize::from(quorum.dispatch_status == Some(true))
        });
        let required_confirmations = if expected_round_members == 0 {
            0
        } else {
            supermajority_count(expected_round_members)
        };
        let required_acknowledgements = required_confirmations;
        let observed_matching_acknowledgements = quorum
            .and_then(|quorum| {
                quorum
                    .trusted_acknowledgements
                    .count
                    .values()
                    .max()
                    .copied()
            })
            .and_then(|count| usize::try_from(count).ok())
            .unwrap_or_default();
        let observed_matching_confirmations = quorum
            .and_then(|quorum| quorum.trusted_confirmations.count.values().max().copied())
            .and_then(|count| usize::try_from(count).ok())
            .unwrap_or_default();
        let head_nonce = head.body.nonce;
        let head_hash = head.hash;
        drop(state);

        let durable_head = self.trusted_epoch_log_head()?;
        let durable = durable_head.is_some();
        let durable_matches_memory = durable_head
            .is_some_and(|durable| durable.nonce == head_nonce && durable.hash == head_hash);
        let pending_round_lock = durable_head.is_some_and(|durable| durable.pending_round_lock);
        let (health, directives) = if !durable || !durable_matches_memory {
            (
                TrustedServiceHealth::Unavailable,
                vec![
                    TrustedServiceDirective::NotifyOperators,
                    TrustedServiceDirective::NotifyUsers,
                    TrustedServiceDirective::DrainWrites,
                    TrustedServiceDirective::RestartOrRedeploy,
                ],
            )
        } else if pending_round_lock && observed_matching_confirmations < required_confirmations {
            (
                TrustedServiceHealth::Degraded,
                vec![
                    TrustedServiceDirective::NotifyOperators,
                    TrustedServiceDirective::AwaitConfirmationQuorum,
                ],
            )
        } else {
            (
                TrustedServiceHealth::Ready,
                vec![TrustedServiceDirective::Continue],
            )
        };
        let status = TrustedOperationalStatus {
            health,
            durable,
            head_nonce,
            head_hash,
            durable_epoch_count: durable_head.map_or(0, |durable| durable.epoch_count),
            pending_round_lock,
            expected_round_members,
            observed_dispatch_members,
            required_acknowledgements,
            observed_matching_acknowledgements,
            required_confirmations,
            observed_matching_confirmations,
            accepts_writes: durable_matches_memory && health != TrustedServiceHealth::Unavailable,
            directives,
        };
        self.inner.telemetry.record_trusted_operational_status(
            self.self_node().public_key(),
            self.inner.group_id,
            &status,
        );
        Ok(status)
    }

    /// Classifies a trusted-runtime failure into service health and directives.
    pub fn assess_trusted_failure(&self, error: &BlossomError) -> Result<TrustedFailureAssessment> {
        if !self.inner.trust_mode.is_trusted() {
            return Err(BlossomError::InvalidConfiguration(
                "trusted failure assessment is only available in trusted mode".to_string(),
            ));
        }
        let assessment = assess_trusted_durability_failure(error);
        self.inner.telemetry.record_trusted_failure(
            self.self_node().public_key(),
            self.inner.group_id,
            error,
            &assessment,
        );
        Ok(assessment)
    }

    /// Returns diagnostic state for one round of the current epoch.
    pub fn consensus_round_status(&self, round: u8) -> Result<ConsensusRoundStatus> {
        self.ensure_consensus_mode("inspect consensus round")?;
        let target = self.next_epoch_target()?;
        let state = self.inner.state.read().expect("state lock poisoned");
        let quorum = state.get_quorum(&target.last_epoch, target.nonce, round);
        Ok(match quorum {
            Some(quorum) => ConsensusRoundStatus {
                target,
                round,
                expected_quorum_members: quorum.msg_matrix.quorum_nodes.len(),
                dispatch_status: quorum.dispatch_status,
                received_dispatches: quorum.received_dispatches.len(),
                pending_dispatches: quorum.pending_dispatches.len(),
                verified_blocks: quorum.verified_blocks.len(),
                verification_senders: if self.inner.trust_mode.is_trusted() {
                    quorum.trusted_confirmations.confirmations.len()
                } else {
                    quorum.verifications.verifications.len()
                },
                verification_counts: if self.inner.trust_mode.is_trusted() {
                    quorum
                        .trusted_confirmations
                        .count
                        .iter()
                        .map(|(hash, count)| (*hash, u8::try_from(*count).unwrap_or(u8::MAX)))
                        .collect()
                } else {
                    quorum.verifications.count.clone()
                },
                verification_consensus_hash: if self.inner.trust_mode.is_trusted() {
                    quorum.trusted_confirmations.consensus_hash()
                } else {
                    quorum.verifications.consensus_hash()
                },
                proposal_senders: quorum.proposals.proposals.len(),
                proposal_counts: quorum.proposals.count.clone(),
                proposal_consensus: quorum.proposals.consensus(),
                pending_proposals: quorum.pending_proposals.len(),
                pending_commits: quorum.pending_commits.len(),
                commit_senders: quorum.commit_senders.len(),
                commit_true_senders: quorum.commit_true_senders.len(),
            },
            None => ConsensusRoundStatus {
                target,
                round,
                expected_quorum_members: 0,
                dispatch_status: None,
                received_dispatches: 0,
                pending_dispatches: 0,
                verified_blocks: 0,
                verification_senders: 0,
                verification_counts: BTreeMap::new(),
                verification_consensus_hash: None,
                proposal_senders: 0,
                proposal_counts: BTreeMap::new(),
                proposal_consensus: None,
                pending_proposals: 0,
                pending_commits: 0,
                commit_senders: 0,
                commit_true_senders: 0,
            },
        })
    }

    /// Returns all currently validated service records in the address book.
    pub fn address_book(&self) -> Vec<Service> {
        self.inner
            .address_book
            .read()
            .expect("address book lock poisoned")
            .clone()
            .into_services()
    }

    /// Records a direct RTT measurement owned by this node.
    pub fn observe_peer_latency(
        &self,
        peer: PubKey,
        rtt_micros: u64,
        observed_at_millis: u64,
    ) -> bool {
        let source = self.self_node().public_key();
        self.inner
            .latency_topology
            .write()
            .expect("latency topology lock poisoned")
            .observe(source, peer, rtt_micros, observed_at_millis)
    }

    /// Returns the fresh directly observed RTT to `peer`, if one exists.
    /// This lookup never performs topology reconstruction.
    pub fn direct_peer_latency_micros(&self, peer: PubKey) -> Option<u64> {
        let source = self.self_node().public_key();
        self.inner
            .latency_topology
            .read()
            .expect("latency topology lock poisoned")
            .direct_rtt_micros(source, peer, unix_time_millis())
    }

    /// Measures a live peer RTT and records it after checking endpoint identity.
    pub async fn ping_and_observe_latency(
        &self,
        client: &TcpServiceClient,
        service: &Service,
        ping: NodePing,
    ) -> Result<NodePong> {
        let timed = client.timed_ping(service, ping).await?;
        if timed.pong.public_key != service.public_key {
            return Err(BlossomError::KeyMismatch);
        }
        if !timed
            .pong
            .consensus_parameters_compatible(self.inner.consensus_parameters)
        {
            return Err(BlossomError::ConsensusParametersMismatch {
                configured: self.inner.consensus_parameters.quorum_size.get(),
                committed: timed.pong.quorum_size,
            });
        }
        self.observe_peer_latency(
            timed.pong.public_key,
            timed.rtt.as_micros().min(u128::from(u64::MAX)) as u64,
            unix_time_millis(),
        );
        Ok(timed.pong)
    }

    /// Exports bounded, reporter-owned topology metadata.
    pub fn latency_topology_metadata(&self) -> LatencyTopologyMetadataV1 {
        let reporter = self.self_node().public_key();
        self.inner
            .latency_topology
            .read()
            .expect("latency topology lock poisoned")
            .metadata(reporter, unix_time_millis())
    }

    /// Merges topology metadata after binding it to an authenticated peer key.
    pub fn merge_latency_topology_metadata(
        &self,
        authenticated_reporter: PubKey,
        metadata: &LatencyTopologyMetadataV1,
    ) -> Result<usize> {
        self.inner
            .latency_topology
            .write()
            .expect("latency topology lock poisoned")
            .merge_metadata(authenticated_reporter, metadata, unix_time_millis())
    }

    /// Returns a direct, trilaterated, or bounded RTT estimate.
    pub fn estimate_peer_latency(&self, source: PubKey, peer: PubKey) -> Option<LatencyEstimate> {
        self.inner
            .latency_topology
            .read()
            .expect("latency topology lock poisoned")
            .estimate(source, peer, unix_time_millis())
    }

    /// Selects the closest candidate according to the live geometric map.
    pub fn closest_peer(&self, peers: impl IntoIterator<Item = PubKey>) -> Option<ClosestPeer> {
        let source = self.self_node().public_key();
        self.inner
            .latency_topology
            .read()
            .expect("latency topology lock poisoned")
            .closest_peer(source, peers, unix_time_millis())
    }
}
