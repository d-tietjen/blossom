//! Append-only durable storage for certified verified epochs.

use std::collections::VecDeque;
use std::io::{ErrorKind, Read};

use super::*;
use sha2::{Digest, Sha256};
use verified_view_commit::CertifiedViewEpoch;

mod index;
mod offload;

use index::VerifiedPrefixIndex;
pub use offload::{ColdEpochStore, VerifiedEpochArchiveReader};

const RECORD_VERSION: u16 = 1;
pub(super) const DEFAULT_MAX_RECORD_BYTES: usize = 64 * 1024 * 1024;

pub(super) struct VerifiedEpochOpenOptions {
    pub(super) bounded_history: Option<NonZeroUsize>,
    pub(super) cold_store: Option<Arc<dyn ColdEpochStore>>,
    pub(super) max_record_bytes: usize,
    pub(super) prefix_validator: Option<PubKey>,
}

pub(super) struct VerifiedEpochLog {
    directory: PathBuf,
    reader: VerifiedEpochArchiveReader,
    records: Vec<RecordDigest>,
    prefix_index: Option<Arc<EpochPrefixPublication>>,
    _exclusive: File,
}

pub(super) struct EpochPrefixPublication {
    index: VerifiedPrefixIndex,
    covered: Mutex<usize>,
}

impl EpochPrefixPublication {
    pub(super) fn refresh(
        &self,
        log: &Mutex<VerifiedEpochLog>,
        signer: &SecretSigner,
    ) -> Result<()> {
        // Serialize publishers across snapshots and writes, independently of the
        // archive lock used to append and serve records.
        const REFRESH_AFTER_EPOCHS: usize = 512;
        let mut covered = self.covered.lock().map_err(storage_error)?;
        let records = {
            let log = log.lock().map_err(storage_error)?;
            let count = usize::try_from(log.reader.first_local()).map_err(storage_error)?;
            if count <= *covered || (*covered != 0 && count - *covered < REFRESH_AFTER_EPOCHS) {
                return Ok(());
            }
            log.records
                .get(..count)
                .ok_or_else(|| storage_error("cold prefix exceeds its verified archive"))?
                .to_vec()
        };
        self.index.write(&records, signer)?;
        *covered = records.len();
        Ok(())
    }
}

#[derive(Clone, Copy)]
struct RecordDigest {
    encoded_len: usize,
    sha256: [u8; 32],
    epoch_hash: HashType,
}

/// A bounded copy of archive metadata; reading it requires no runtime locks.
pub(super) struct DetachedEpochRange {
    reader: VerifiedEpochArchiveReader,
    first_index: usize,
    records: Vec<RecordDigest>,
}

impl DetachedEpochRange {
    pub(super) fn offload(self) -> Result<usize> {
        self.reader.clone().offload(self)
    }

    pub(super) fn len(&self) -> usize {
        self.records.len()
    }

    pub(super) fn wire_len(&self) -> usize {
        self.records
            .iter()
            .map(|record| record.encoded_len - std::mem::size_of::<u16>())
            .sum()
    }

    pub(super) fn read(self) -> Result<Vec<Epoch>> {
        self.records
            .into_iter()
            .enumerate()
            .map(|(offset, expected)| {
                let nonce = Nonce::new((self.first_index + offset) as u64);
                let bytes = self
                    .reader
                    .read_bounded(nonce, Some(expected.encoded_len))?;
                verify_record(&bytes, expected)?;
                decode_record(&bytes, nonce)
            })
            .collect()
    }
}

fn verify_record(bytes: &[u8], expected: RecordDigest) -> Result<()> {
    let actual_sha256: [u8; 32] = Sha256::digest(bytes).into();
    if bytes.len() != expected.encoded_len || actual_sha256 != expected.sha256 {
        return Err(storage_error(
            "durable epoch record changed after validation",
        ));
    }
    Ok(())
}

struct HashingWriter<W> {
    writer: W,
    sha256: Sha256,
}

impl<W: Write> Write for HashingWriter<W> {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        let written = self.writer.write(bytes)?;
        self.sha256.update(&bytes[..written]);
        Ok(written)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.writer.flush()
    }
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
        options: VerifiedEpochOpenOptions,
    ) -> Result<(Self, EpochChain)> {
        let VerifiedEpochOpenOptions {
            bounded_history,
            cold_store,
            max_record_bytes,
            prefix_validator,
        } = options;
        if bounded_history.is_some() && snapshot.is_some() {
            return Err(storage_error(
                "bounded verified history cannot be seeded from a snapshot",
            ));
        }
        validate_genesis_anchor(genesis, genesis.body.group_id)?;
        let expected_genesis = encode_record(genesis, max_record_bytes)?;
        let directory = create_directory(directory)?;
        let exclusive = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(directory.join(".lock"))
            .map_err(storage_error)?;
        exclusive.try_lock().map_err(storage_error)?;
        let index = prefix_validator
            .zip(cold_store.as_ref())
            .map(|(validator, store)| {
                VerifiedPrefixIndex::new(
                    &directory,
                    &expected_genesis,
                    store.namespace(),
                    removal_policy,
                    validator,
                )
            });
        let reader = VerifiedEpochArchiveReader::open_with_max_record_bytes(
            directory.clone(),
            cold_store,
            max_record_bytes,
        )?;
        let first_local = reader.first_local();
        let mut local_count = 0u64;
        let mut next_nonce = first_local;
        let mut next_delete = first_local;
        for entry in fs::read_dir(&directory).map_err(storage_error)? {
            let entry = entry.map_err(storage_error)?;
            let path = entry.path();
            if path.extension().is_none_or(|suffix| suffix != "epoch") {
                continue;
            }
            let nonce = path
                .file_stem()
                .and_then(|stem| stem.to_str())
                .and_then(|stem| stem.parse::<u64>().ok())
                .filter(|nonce| path == record_path(&directory, Nonce::new(*nonce)))
                .ok_or_else(|| storage_error("invalid epoch record filename"))?;
            if !entry.file_type().map_err(storage_error)?.is_file() {
                return Err(storage_error("epoch record is not a regular file"));
            }
            if nonce < first_local {
                next_delete = next_delete.min(nonce);
            } else {
                local_count += 1;
                next_nonce = next_nonce.max(
                    nonce
                        .checked_add(1)
                        .ok_or(BlossomError::InvalidEpochNonce)?,
                );
            }
        }
        if next_nonce - first_local != local_count || (first_local != 0 && local_count == 0) {
            return Err(storage_error("epoch records are not contiguous"));
        }
        reader.reset_cleanup_start(next_delete)?;
        let record_count = usize::try_from(next_nonce).map_err(storage_error)?;

        let mut recovered: Vec<Epoch> = Vec::with_capacity(if bounded_history.is_some() {
            0
        } else {
            record_count
        });
        let (mut records, initial_tail) = match (&index, bounded_history) {
            (Some(index), Some(limit)) => {
                load_indexed_prefix(index, &reader, record_count, first_local as usize, limit)
                    .unwrap_or_default()
            }
            _ => (Vec::new(), VecDeque::new()),
        };
        let prefix_index = index.map(|index| {
            Arc::new(EpochPrefixPublication {
                index,
                covered: Mutex::new(records.len()),
            })
        });
        let mut bounded_tail = bounded_history.map(|_| initial_tail);
        records
            .try_reserve_exact(record_count - records.len())
            .map_err(storage_error)?;
        for index in records.len()..record_count {
            let nonce = Nonce::new(index as u64);
            let bytes = reader.read(nonce)?;
            let epoch = decode_record(&bytes, nonce)?;
            match bounded_tail
                .as_ref()
                .and_then(VecDeque::back)
                .or_else(|| recovered.last())
            {
                Some(previous) => validate_certified_extension(previous, &epoch, removal_policy)?,
                None if bytes != expected_genesis => {
                    return Err(storage_error(
                        "epoch log does not match the configured genesis",
                    ));
                }
                None => {}
            }
            records.push(RecordDigest {
                encoded_len: bytes.len(),
                sha256: Sha256::digest(&bytes).into(),
                epoch_hash: epoch.hash,
            });
            if let (Some(tail), Some(limit)) = (&mut bounded_tail, bounded_history) {
                tail.push_back(epoch);
                if tail.len() > limit.get() {
                    tail.pop_front();
                }
            } else {
                recovered.push(epoch);
            }
        }
        if let Some(tail) = bounded_tail {
            recovered = tail.into_iter().collect();
        }
        if record_count != 0 {
            // An earlier append can fail after rename but before directory sync.
            sync_directory(&directory)?;
        }
        let mut log = Self {
            directory,
            reader,
            records,
            prefix_index,
            _exclusive: exclusive,
        };
        if bounded_history.is_some() {
            if recovered.is_empty() {
                log.append_missing(std::slice::from_ref(genesis), &[], removal_policy)?;
                recovered.push(genesis.clone());
            }
            return Ok((
                log,
                EpochChain {
                    epochchain: recovered,
                },
            ));
        }
        if let Some(snapshot) = snapshot {
            let first = snapshot
                .epochchain
                .first()
                .ok_or(BlossomError::EmptyEpochChain)?;
            if encode_record(first, max_record_bytes)? != expected_genesis {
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
                recovered.extend(snapshot.epochchain.into_iter().skip(log.count()));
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

    pub(super) fn prefix_publication(&self) -> Option<Arc<EpochPrefixPublication>> {
        self.prefix_index.clone()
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
                .count()
                .checked_sub(1)
                .ok_or_else(|| storage_error("epoch archive is missing genesis"))?;
            let resident_start = installed
                .first()
                .ok_or_else(|| storage_error("installed history has no resident head"))?
                .body
                .nonce
                .value() as usize;
            let parent = installed
                .get(
                    parent_index.checked_sub(resident_start).ok_or_else(|| {
                        storage_error("durable parent is outside resident history")
                    })?,
                )
                .ok_or_else(|| storage_error("installed history ends before the durable epoch"))?;
            if Some(parent.hash) != self.tip() || parent.body.nonce.value() != parent_index as u64 {
                return Err(storage_error(
                    "installed history conflicts with the durable epoch",
                ));
            }
            let Some(next) = self
                .count()
                .checked_sub(resident_start)
                .and_then(|offset| installed.get(offset))
            else {
                return Ok(None);
            };
            if next.body.group_id != parent.body.group_id
                || next.body.last_epoch != parent.hash
                || next.body.previous_nonce != Some(parent.body.nonce)
                || next.body.nonce.value() != self.count() as u64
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
        let mut previous = match self.tip() {
            Some(tip) => {
                let previous = epochs
                    .nth(self.count() - 1)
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
        let record = self.write_epoch(epoch)?;
        self.records.push(record);
        Ok(())
    }

    fn write_epoch(&self, epoch: &Epoch) -> Result<RecordDigest> {
        let path = record_path(&self.directory, epoch.body.nonce);
        match fs::symlink_metadata(&path) {
            Ok(metadata) if metadata.is_file() => {
                // A previous rename may have succeeded before a directory sync failed.
                let file = File::open(&path).map_err(storage_error)?;
                let bytes = read_record(&file, self.reader.max_record_bytes())?;
                if bytes != encode_record(epoch, self.reader.max_record_bytes())? {
                    return Err(storage_error(
                        "existing epoch record has different contents",
                    ));
                }
                file.sync_all().map_err(storage_error)?;
                sync_directory(&self.directory)?;
                Ok(RecordDigest {
                    encoded_len: bytes.len(),
                    sha256: Sha256::digest(&bytes).into(),
                    epoch_hash: epoch.hash,
                })
            }
            Ok(_) => Err(storage_error("epoch record is not a regular file")),
            Err(error) if error.kind() == ErrorKind::NotFound => {
                let record = (RECORD_VERSION, epoch);
                let encoded_len = checked_record_length(epoch, self.reader.max_record_bytes(), 0)?;
                let mut sha256 = None;
                snapshot::write_runtime_file_atomic(&path, |writer| {
                    let mut hashing = HashingWriter {
                        writer,
                        sha256: Sha256::new(),
                    };
                    BorshSerialize::serialize(&record, &mut hashing).map_err(storage_error)?;
                    sha256 = Some(hashing.sha256.finalize().into());
                    Ok(())
                })?;
                Ok(RecordDigest {
                    encoded_len,
                    sha256: sha256
                        .ok_or_else(|| storage_error("epoch serialization produced no digest"))?,
                    epoch_hash: epoch.hash,
                })
            }
            Err(error) => Err(storage_error(error)),
        }
    }

    /// Snapshot at most one wire-sized contiguous range of durable metadata.
    pub(super) fn detached_range(
        &self,
        first_index: usize,
        max_epochs: usize,
        byte_budget: usize,
    ) -> Result<DetachedEpochRange> {
        let mut records = Vec::new();
        let mut remaining = byte_budget;
        if first_index < self.count() {
            for record in self.records[first_index..].iter().take(max_epochs) {
                // The archive adds a u16 version that the suffix wire body omits.
                let wire_len = record.encoded_len - std::mem::size_of::<u16>();
                if wire_len > remaining {
                    if records.is_empty() {
                        return Err(BlossomError::InvalidFrameSize(wire_len));
                    }
                    break;
                }
                remaining -= wire_len;
                records.push(*record);
            }
        }
        Ok(DetachedEpochRange {
            reader: self.reader.clone(),
            first_index,
            records,
        })
    }

    pub(super) fn offload_plan(
        &self,
        keep_local: NonZeroUsize,
        limit: NonZeroUsize,
    ) -> Result<DetachedEpochRange> {
        let start = usize::try_from(self.reader.first_local()).map_err(storage_error)?;
        let end = self.count().saturating_sub(keep_local.get());
        let count = end.saturating_sub(start).min(limit.get());
        self.detached_range(start, count, usize::MAX)
    }

    pub(super) fn count(&self) -> usize {
        self.records.len()
    }

    fn tip(&self) -> Option<HashType> {
        self.records.last().map(|record| record.epoch_hash)
    }

    pub(super) fn hash_at(&self, nonce: Nonce) -> Option<HashType> {
        usize::try_from(nonce.value())
            .ok()
            .and_then(|index| self.records.get(index))
            .map(|record| record.epoch_hash)
    }

    pub(super) fn contains_hash(&self, hash: &HashType) -> bool {
        self.records.iter().any(|record| record.epoch_hash == *hash)
    }
}

fn load_indexed_prefix(
    index: &VerifiedPrefixIndex,
    reader: &VerifiedEpochArchiveReader,
    record_count: usize,
    first_local: usize,
    resident_limit: NonZeroUsize,
) -> Result<(Vec<RecordDigest>, VecDeque<Epoch>)> {
    let records = index.read(record_count, first_local, reader.max_record_bytes())?;
    // Always authenticate the last covered epoch as the parent for the next
    // certificate. Also load any covered bodies still inside the resident window.
    let first_resident = records
        .len()
        .saturating_sub(1)
        .min(record_count.saturating_sub(resident_limit.get()));
    let mut tail = VecDeque::with_capacity(records.len() - first_resident);
    for (offset, expected) in records.iter().enumerate().skip(first_resident) {
        let nonce = Nonce::new(offset as u64);
        let bytes = reader.read_bounded(nonce, Some(expected.encoded_len))?;
        verify_record(&bytes, *expected)?;
        let epoch = decode_record(&bytes, nonce)?;
        if epoch.hash != expected.epoch_hash {
            return Err(storage_error(
                "indexed cold epoch hash does not match its body",
            ));
        }
        tail.push_back(epoch);
    }
    Ok((records, tail))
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

pub(super) fn read_archived_epoch(
    directory: &Path,
    nonce: Nonce,
    max_record_bytes: usize,
) -> Result<Option<Epoch>> {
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
    let bytes = read_record(&file, max_record_bytes)?;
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

pub(super) fn checked_record_length(
    epoch: &Epoch,
    max_record_bytes: usize,
    extra_bytes: usize,
) -> Result<usize> {
    borsh::object_length(&(RECORD_VERSION, epoch))
        .map_err(storage_error)?
        .checked_add(extra_bytes)
        .filter(|length| *length <= max_record_bytes)
        .ok_or_else(|| storage_error("epoch record exceeds the length limit"))
}

fn encode_record(epoch: &Epoch, max_record_bytes: usize) -> Result<Vec<u8>> {
    checked_record_length(epoch, max_record_bytes, 0)?;
    borsh::to_vec(&(RECORD_VERSION, epoch)).map_err(storage_error)
}

fn read_record(file: &File, max_record_bytes: usize) -> Result<Vec<u8>> {
    let metadata = file.metadata().map_err(storage_error)?;
    if !metadata.is_file() {
        return Err(storage_error("epoch record is not a regular file"));
    }
    if metadata.len() > max_record_bytes as u64 {
        return Err(storage_error("epoch record exceeds the length limit"));
    }
    let mut bytes = Vec::new();
    file.take(max_record_bytes as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(storage_error)?;
    if bytes.len() > max_record_bytes {
        return Err(storage_error("epoch record exceeds the length limit"));
    }
    Ok(bytes)
}

fn read_authenticated_record(file: &File, expected_len: usize) -> Result<Vec<u8>> {
    let metadata = file.metadata().map_err(storage_error)?;
    if !metadata.is_file() || metadata.len() != expected_len as u64 {
        return Err(storage_error(
            "durable epoch record changed after validation",
        ));
    }
    let mut bytes = vec![0; expected_len];
    let mut file = file;
    file.read_exact(&mut bytes).map_err(storage_error)?;
    if file.read(&mut [0]).map_err(storage_error)? != 0 {
        return Err(storage_error(
            "durable epoch record changed after validation",
        ));
    }
    Ok(bytes)
}

fn storage_error(error: impl std::fmt::Display) -> BlossomError {
    BlossomError::Io(format!("verified epoch log: {error}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn open_options(
        bounded_history: Option<NonZeroUsize>,
        cold_store: Option<Arc<dyn ColdEpochStore>>,
        max_record_bytes: usize,
    ) -> VerifiedEpochOpenOptions {
        VerifiedEpochOpenOptions {
            bounded_history,
            cold_store,
            max_record_bytes,
            prefix_validator: None,
        }
    }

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

    #[derive(Debug, Default)]
    struct MemoryColdEpochs {
        objects: Mutex<BTreeMap<u64, Vec<u8>>>,
        fail_readback: std::sync::atomic::AtomicBool,
        reads: AtomicU64,
    }

    impl ColdEpochStore for MemoryColdEpochs {
        fn namespace(&self) -> &str {
            "test/certified-epochs"
        }

        fn read(&self, nonce: Nonce, max_bytes: usize) -> std::io::Result<Vec<u8>> {
            self.reads.fetch_add(1, Ordering::Relaxed);
            if self.fail_readback.load(Ordering::Relaxed) {
                return Err(std::io::Error::other("injected cold read failure"));
            }
            let objects = self.objects.lock().unwrap();
            let object = objects.get(&nonce.value()).ok_or(ErrorKind::NotFound)?;
            if object.len() > max_bytes {
                return Err(std::io::Error::other("oversized cold object"));
            }
            Ok(object.clone())
        }

        fn put_if_absent(&self, nonce: Nonce, bytes: &[u8]) -> std::io::Result<()> {
            self.objects
                .lock()
                .unwrap()
                .entry(nonce.value())
                .or_insert_with(|| bytes.to_vec());
            Ok(())
        }
    }

    #[test]
    fn sealed_cold_prefix_reuses_digests_and_verifies_the_boundary_and_new_epochs() {
        let root = tempfile::tempdir().unwrap();
        let directory = root.path().join("epochs");
        let identity = NodeIdentity::generate("tcp", "127.0.0.1", 8080);
        let signer = identity.signer().unwrap();
        let source = NodeRuntime::new(RuntimeConfig::new(identity));
        for nonce in 1..=24u64 {
            commit(&source, &nonce.to_le_bytes());
        }
        let chain = source.epochchain();
        let genesis = &chain.epochchain[0];
        let policy = ConsensusNodeRemovalPolicy::disabled();
        let store = Arc::new(MemoryColdEpochs::default());
        let resident = NonZeroUsize::new(9).unwrap();
        let limit = NonZeroUsize::new(32).unwrap();
        let capacity = DEFAULT_MAX_RECORD_BYTES;
        let reopen = |prefix_validator| {
            VerifiedEpochLog::open(
                directory.clone(),
                genesis,
                None,
                policy,
                VerifiedEpochOpenOptions {
                    prefix_validator,
                    ..open_options(Some(resident), Some(store.clone()), capacity)
                },
            )
        };
        let (log, _) = VerifiedEpochLog::open(
            directory.clone(),
            genesis,
            Some(chain.clone()),
            policy,
            open_options(None, Some(store.clone()), capacity),
        )
        .unwrap();
        assert_eq!(
            log.offload_plan(NonZeroUsize::new(11).unwrap(), limit)
                .unwrap()
                .offload()
                .unwrap(),
            14
        );
        drop(log);

        store.reads.store(0, Ordering::Relaxed);
        let (log, original) = reopen(Some(signer.public_key())).unwrap();
        assert_eq!(store.reads.load(Ordering::Relaxed), 14);
        let publication = log.prefix_publication().unwrap();
        publication.refresh(&Mutex::new(log), &signer).unwrap();

        store.reads.store(0, Ordering::Relaxed);
        let (log, restored) = reopen(Some(signer.public_key())).unwrap();
        assert_eq!(store.reads.load(Ordering::Relaxed), 1);
        assert!(
            restored
                .epochchain
                .iter()
                .map(|epoch| epoch.hash)
                .eq(original.epochchain.iter().map(|epoch| epoch.hash))
        );
        assert_eq!(restored.epochchain.len(), resident.get());

        assert_eq!(
            log.offload_plan(resident, limit)
                .unwrap()
                .offload()
                .unwrap(),
            2
        );
        drop(log);
        store.reads.store(0, Ordering::Relaxed);
        let (log, _) = reopen(Some(signer.public_key())).unwrap();
        assert_eq!(store.reads.load(Ordering::Relaxed), 3);
        assert_eq!(log.tip(), chain.epochchain.last().map(|epoch| epoch.hash));

        // A covered historical body is checked on access.
        {
            let mut objects = store.objects.lock().unwrap();
            objects.get_mut(&0).unwrap()[0] ^= 1;
        }
        assert!(
            log.detached_range(0, 1, usize::MAX)
                .unwrap()
                .read()
                .is_err()
        );
        store.objects.lock().unwrap().get_mut(&0).unwrap()[0] ^= 1;
        drop(log);

        // Corruption at the covered parent fails the complete fallback scan too.
        store.objects.lock().unwrap().get_mut(&13).unwrap()[0] ^= 1;
        assert!(reopen(Some(signer.public_key())).is_err());
        store.objects.lock().unwrap().get_mut(&13).unwrap()[0] ^= 1;

        let latest = chain.epochchain.last().unwrap();
        let path = record_path(&directory, latest.body.nonce);
        let original_record = fs::read(&path).unwrap();
        let mut uncertified = latest.clone();
        uncertified.signatures.clear();
        fs::write(
            &path,
            borsh::to_vec(&(RECORD_VERSION, uncertified)).unwrap(),
        )
        .unwrap();
        assert!(reopen(Some(signer.public_key())).is_err());
        fs::write(&path, original_record).unwrap();

        // A wrong validator or a corrupted seal is never a trust anchor.
        let other = NodeIdentity::generate("tcp", "127.0.0.1", 8081);
        store.reads.store(0, Ordering::Relaxed);
        drop(reopen(Some(other.public_key())).unwrap());
        assert_eq!(store.reads.load(Ordering::Relaxed), 16);
        let path = directory.join(index::INDEX_FILE);
        let mut seal = fs::read(&path).unwrap();
        *seal.last_mut().unwrap() ^= 1;
        fs::write(path, seal).unwrap();
        store.reads.store(0, Ordering::Relaxed);
        drop(reopen(Some(signer.public_key())).unwrap());
        assert_eq!(store.reads.load(Ordering::Relaxed), 16);
        println!("cold GETs full=14 warm=1 stale_prefix=3 invalid_seal_fallback=16");
    }

    #[test]
    fn verified_epoch_large_archive_round_trips_through_cold_history() {
        let dir = tempfile::tempdir().unwrap();
        let directory = dir.path().join("epochs");
        let source = NodeRuntime::new(RuntimeConfig::new(NodeIdentity::generate(
            "tcp",
            "127.0.0.1",
            8080,
        )));
        let large_nonce = commit(&source, &vec![0x52; DEFAULT_MAX_RECORD_BYTES]);
        commit(&source, b"keep a local tail");
        let chain = source.epochchain();
        let genesis = &chain.epochchain[0];
        let expected_hash = chain.epochchain[1].hash;
        let policy = ConsensusNodeRemovalPolicy::disabled();
        let store = Arc::new(MemoryColdEpochs::default());
        let keep = NonZeroUsize::new(1).unwrap();
        let capacity = DEFAULT_MAX_RECORD_BYTES * 2;
        let (archive, _) = VerifiedEpochLog::open(
            directory.clone(),
            genesis,
            Some(chain.clone()),
            policy,
            open_options(None, Some(store.clone()), capacity),
        )
        .unwrap();
        let epoch = archive
            .detached_range(1, 1, capacity)
            .unwrap()
            .read()
            .unwrap()
            .pop()
            .unwrap();
        assert_eq!(epoch.hash, expected_hash);
        assert_eq!(
            archive
                .offload_plan(keep, NonZeroUsize::new(3).unwrap())
                .unwrap()
                .offload()
                .unwrap(),
            2
        );
        assert!(!record_path(&directory, large_nonce).exists());
        let legacy =
            VerifiedEpochArchiveReader::open(directory.clone(), Some(store.clone())).unwrap();
        assert!(legacy.read(large_nonce).is_err());
        let offline = VerifiedEpochArchiveReader::open_with_max_record_bytes(
            directory.clone(),
            Some(store.clone()),
            capacity,
        )
        .unwrap();
        assert_eq!(
            decode_record(&offline.read(large_nonce).unwrap(), large_nonce)
                .unwrap()
                .hash,
            expected_hash
        );
        drop(archive);

        let (reopened, recovered) = VerifiedEpochLog::open(
            directory,
            genesis,
            None,
            policy,
            open_options(Some(keep), Some(store), capacity),
        )
        .unwrap();
        assert_eq!(recovered.epochchain.len(), 1);
        assert_eq!(
            reopened
                .detached_range(1, 1, capacity)
                .unwrap()
                .read()
                .unwrap()[0]
                .hash,
            expected_hash
        );
    }

    #[test]
    fn cold_epoch_offload_reopens_and_authenticates_certified_history() {
        let dir = tempfile::tempdir().unwrap();
        let directory = dir.path().join("epochs");
        let source = NodeRuntime::new(RuntimeConfig::new(NodeIdentity::generate(
            "tcp",
            "127.0.0.1",
            8080,
        )));
        for payload in [b"a", b"b", b"c"] {
            commit(&source, payload);
        }
        let chain = source.epochchain();
        let genesis = &chain.epochchain[0];
        let policy = ConsensusNodeRemovalPolicy::disabled();
        let store = Arc::new(MemoryColdEpochs::default());
        let (log, _) = VerifiedEpochLog::open(
            directory.clone(),
            genesis,
            Some(chain.clone()),
            policy,
            open_options(None, Some(store.clone()), DEFAULT_MAX_RECORD_BYTES),
        )
        .unwrap();
        let keep = NonZeroUsize::new(2).unwrap();
        let limit = NonZeroUsize::new(8).unwrap();

        store.fail_readback.store(true, Ordering::Relaxed);
        assert!(log.offload_plan(keep, limit).unwrap().offload().is_err());
        assert!(record_path(&directory, Nonce::new(0)).is_file());
        store.fail_readback.store(false, Ordering::Relaxed);
        assert_eq!(log.offload_plan(keep, limit).unwrap().offload().unwrap(), 2);
        assert!(!record_path(&directory, Nonce::new(0)).exists());
        assert!(!record_path(&directory, Nonce::new(1)).exists());
        assert!(record_path(&directory, Nonce::new(2)).is_file());
        assert!(record_path(&directory, Nonce::new(3)).is_file());
        let from_tiers = log
            .detached_range(0, 4, usize::MAX)
            .unwrap()
            .read()
            .unwrap();
        assert!(
            from_tiers
                .iter()
                .map(|epoch| epoch.hash)
                .eq(chain.epochchain.iter().map(|epoch| epoch.hash))
        );
        drop(log);
        assert!(
            VerifiedEpochLog::open(
                directory.clone(),
                genesis,
                None,
                policy,
                open_options(None, None, DEFAULT_MAX_RECORD_BYTES),
            )
            .is_err()
        );

        let (reopened, recovered) = VerifiedEpochLog::open(
            directory,
            genesis,
            None,
            policy,
            open_options(Some(keep), Some(store.clone()), DEFAULT_MAX_RECORD_BYTES),
        )
        .unwrap();
        assert!(
            recovered
                .epochchain
                .iter()
                .map(|epoch| epoch.hash)
                .eq(chain.epochchain[2..].iter().map(|epoch| epoch.hash))
        );
        let cold_genesis = reopened
            .detached_range(0, 1, usize::MAX)
            .unwrap()
            .read()
            .unwrap();
        assert_eq!(cold_genesis[0].hash, genesis.hash);
        store.objects.lock().unwrap().get_mut(&0).unwrap()[2] ^= 1;
        assert!(
            reopened
                .detached_range(0, 1, usize::MAX)
                .unwrap()
                .read()
                .is_err()
        );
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
            .set_len(DEFAULT_MAX_RECORD_BYTES as u64 + 1)
            .unwrap();
        assert!(matches!(
            runtime.catch_up_archived_epoch(&archive),
            Err(BlossomError::Io(message)) if message.contains("exceeds the length limit")
        ));

        let genesis = runtime.epochchain().epochchain.pop().unwrap();
        fs::write(
            &next,
            encode_record(&genesis, DEFAULT_MAX_RECORD_BYTES).unwrap(),
        )
        .unwrap();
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
        fs::write(
            &next,
            encode_record(&wrong_group, DEFAULT_MAX_RECORD_BYTES).unwrap(),
        )
        .unwrap();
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
    fn background_suffix_reads_durable_prefix_and_resident_tail_with_integrity() {
        let temp = tempfile::tempdir().unwrap();
        let directory = temp.path().join("epochs");
        let identity = NodeIdentity::generate("tcp", "127.0.0.1", 8080);
        let runtime = NodeRuntime::try_new(
            RuntimeConfig::new(identity.clone())
                .with_verified_epoch_log_path(&directory)
                .with_confirmed_only_signing(
                    temp.path().join("activation"),
                    std::time::Duration::from_secs(60),
                    true,
                )
                .with_background_verified_storage(NonZeroU64::new(4).unwrap()),
        )
        .unwrap();
        let genesis = runtime.epochchain().epochchain.pop().unwrap();
        let signer = identity.signer().unwrap();
        let mut parent = genesis.clone();
        let mut epochs = Vec::new();
        for _ in 0..3 {
            let mut epoch = crate::state::build_verified_epoch(
                &parent,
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
            parent = epoch.clone();
            epochs.push(epoch);
        }
        assert!(
            runtime
                .catch_up_certified_suffix(CertifiedEpochSuffix {
                    version: CERTIFIED_EPOCH_SUFFIX_VERSION,
                    group_id: genesis.body.group_id,
                    anchor_hash: genesis.hash,
                    anchor_nonce: genesis.body.nonce,
                    epochs: epochs.clone(),
                })
                .unwrap()
        );
        assert!(runtime.flush_verified_epoch_archive().unwrap());
        assert!(runtime.flush_verified_epoch_archive().unwrap());
        assert_eq!(
            runtime.verified_epoch_archive_nonce(),
            Some(epochs[1].body.nonce)
        );

        let suffix = runtime
            .certified_epoch_suffix(genesis.hash, genesis.body.nonce, 3)
            .unwrap();
        assert_eq!(
            suffix
                .epochs
                .iter()
                .map(|epoch| epoch.hash)
                .collect::<Vec<_>>(),
            epochs.iter().map(|epoch| epoch.hash).collect::<Vec<_>>()
        );
        let page = runtime
            .certified_epoch_suffix(genesis.hash, genesis.body.nonce, 2)
            .unwrap();
        assert_eq!(page.epochs.len(), 2);
        let tail = runtime
            .certified_epoch_suffix(epochs[1].hash, epochs[1].body.nonce, 3)
            .unwrap();
        assert_eq!(tail.epochs.len(), 1);
        assert_eq!(tail.epochs[0].hash, epochs[2].hash);

        let first_path = record_path(&directory, epochs[0].body.nonce);
        let original = fs::read(&first_path).unwrap();
        let one_epoch_budget = original.len() - std::mem::size_of::<u16>();
        {
            let log = runtime.inner.verified_epoch_log.as_ref().unwrap();
            let log = log.lock().unwrap();
            let exact = log.detached_range(1, 2, one_epoch_budget).unwrap();
            assert_eq!(exact.len(), 1);
            assert_eq!(exact.wire_len(), one_epoch_budget);
            assert!(matches!(
                log.detached_range(1, 2, one_epoch_budget - 1),
                Err(BlossomError::InvalidFrameSize(_))
            ));
        }
        let mut altered = original.clone();
        *altered.last_mut().unwrap() ^= 1;
        fs::write(&first_path, altered).unwrap();
        assert!(matches!(
            runtime.certified_epoch_suffix(genesis.hash, genesis.body.nonce, 3),
            Err(BlossomError::Io(message)) if message.contains("changed after validation")
        ));
        fs::write(&first_path, original).unwrap();
        let second_path = record_path(&directory, epochs[1].body.nonce);
        fs::remove_file(second_path).unwrap();
        assert!(matches!(
            runtime.certified_epoch_suffix(genesis.hash, genesis.body.nonce, 3),
            Err(BlossomError::Io(_))
        ));
    }

    #[test]
    fn bounded_history_evicts_archived_bodies_and_reopens_old_catch_up() {
        let temp = tempfile::tempdir().unwrap();
        let directory = temp.path().join("epochs");
        let marker = temp.path().join("activation");
        let identity = NodeIdentity::generate("tcp", "127.0.0.1", 8080);
        let configure = |initialize| {
            RuntimeConfig::new(identity.clone())
                .with_verified_epoch_log_path(&directory)
                .with_confirmed_only_signing(
                    &marker,
                    std::time::Duration::from_secs(60),
                    initialize,
                )
                .with_background_verified_storage(NonZeroU64::new(4).unwrap())
                .with_bounded_verified_history(NonZeroUsize::new(2).unwrap())
        };
        let runtime = NodeRuntime::try_new(configure(true)).unwrap();
        let genesis = runtime.epochchain().epochchain.pop().unwrap();
        let signer = identity.signer().unwrap();
        let mut parent = genesis.clone();
        let mut hashes = Vec::new();
        for _ in 0..4 {
            let target_nonce = parent.body.nonce.new_next();
            {
                let mut state = runtime.inner.state.write().unwrap();
                state
                    .prefill_dispatches
                    .entry(crate::state::EpochNonce(parent.hash, target_nonce))
                    .or_default();
                state
                    .get_mut_quorum(&parent.hash, target_nonce, 0)
                    .epoch_started_senders
                    .insert(signer.public_key());
            }
            let mut epoch = crate::state::build_verified_epoch(
                &parent,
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
            assert!(
                runtime
                    .catch_up_certified_suffix(CertifiedEpochSuffix {
                        version: CERTIFIED_EPOCH_SUFFIX_VERSION,
                        group_id: genesis.body.group_id,
                        anchor_hash: parent.hash,
                        anchor_nonce: parent.body.nonce,
                        epochs: vec![epoch.clone()],
                    })
                    .unwrap()
            );
            {
                let state = runtime.inner.state.read().unwrap();
                let oldest_target = epoch.body.nonce.value().saturating_sub(1);
                assert!(
                    state
                        .consensus
                        .keys()
                        .all(|crate::state::EpochNonce(_, nonce)| nonce.value() >= oldest_target)
                );
                assert!(
                    state
                        .prefill_dispatches
                        .keys()
                        .all(|crate::state::EpochNonce(_, nonce)| nonce.value() >= oldest_target)
                );
                assert!(state.consensus.len() <= 3);
                assert!(state.prefill_dispatches.len() <= 2);
                assert!(
                    state
                        .get_quorum(&parent.hash, target_nonce, 0)
                        .is_some_and(|quorum| quorum
                            .epoch_started_senders
                            .contains(&signer.public_key()))
                );
                assert!(
                    state
                        .get_quorum(&epoch.hash, epoch.body.nonce.new_next(), 0)
                        .is_some_and(|quorum| quorum
                            .epoch_started_senders
                            .contains(&signer.public_key()))
                );
            }
            assert!(runtime.epochchain().epochchain.len() <= 2);
            assert!(runtime.flush_verified_epoch_archive().unwrap());
            assert!(record_path(&directory, epoch.body.nonce).is_file());
            assert_eq!(runtime.epochchain().epochchain.len(), 1);
            hashes.push(epoch.hash);
            parent = epoch;
        }
        assert_eq!(runtime.epochchain().epochchain[0].hash, hashes[3]);
        assert_eq!(
            runtime
                .epoch_by_nonce(genesis.body.nonce)
                .unwrap()
                .unwrap()
                .hash,
            genesis.hash
        );
        assert_eq!(runtime.snapshot().unwrap().epochchain.epochchain.len(), 5);
        let suffix = runtime
            .certified_epoch_suffix(genesis.hash, genesis.body.nonce, 4)
            .unwrap();
        assert_eq!(
            suffix
                .epochs
                .iter()
                .map(|epoch| epoch.hash)
                .collect::<Vec<_>>(),
            hashes
        );
        drop(runtime);

        let reopened = NodeRuntime::try_new(configure(false)).unwrap();
        assert_eq!(reopened.epochchain().epochchain.len(), 2);
        assert_eq!(reopened.status().unwrap().last_epoch, hashes[3]);
        let page = reopened
            .certified_epoch_suffix(genesis.hash, genesis.body.nonce, 4)
            .unwrap();
        assert_eq!(
            page.epochs
                .iter()
                .map(|epoch| epoch.hash)
                .collect::<Vec<_>>(),
            hashes
        );
        assert_eq!(
            reopened
                .try_epochchain_range(genesis.body.nonce, 5)
                .unwrap()
                .epochchain
                .len(),
            5
        );
        let oldest_path = record_path(&directory, genesis.body.nonce);
        let original = fs::read(&oldest_path).unwrap();
        let mut altered = original.clone();
        *altered.last_mut().unwrap() ^= 1;
        fs::write(&oldest_path, altered).unwrap();
        assert!(matches!(
            reopened.epoch_by_nonce(genesis.body.nonce),
            Err(BlossomError::Io(message)) if message.contains("changed after validation")
        ));
        fs::write(oldest_path, original).unwrap();
    }

    #[test]
    fn bounded_history_rejects_oversized_suffix_without_partial_publication() {
        let temp = tempfile::tempdir().unwrap();
        let identity = NodeIdentity::generate("tcp", "127.0.0.1", 8080);
        let source = NodeRuntime::new(RuntimeConfig::new(identity.clone()));
        for payload in [b"one".as_slice(), b"two", b"three"] {
            commit(&source, payload);
        }
        let chain = source.epochchain().epochchain;
        let genesis = &chain[0];
        let runtime = NodeRuntime::try_new(
            RuntimeConfig::new(identity)
                .with_verified_epoch_log_path(temp.path().join("epochs"))
                .with_confirmed_only_signing(
                    temp.path().join("activation"),
                    std::time::Duration::from_secs(60),
                    true,
                )
                .with_background_verified_storage(NonZeroU64::new(4).unwrap())
                .with_bounded_verified_history(NonZeroUsize::new(2).unwrap()),
        )
        .unwrap();
        let suffix = |anchor: &Epoch, epochs: Vec<Epoch>| CertifiedEpochSuffix {
            version: CERTIFIED_EPOCH_SUFFIX_VERSION,
            group_id: genesis.body.group_id,
            anchor_hash: anchor.hash,
            anchor_nonce: anchor.body.nonce,
            epochs,
        };
        let commits = runtime.subscribe_epoch_commits();
        assert!(matches!(
            runtime.catch_up_certified_suffix(suffix(genesis, chain[1..].to_vec())),
            Err(BlossomError::VerifiedArchiveBackpressure {
                available: 1,
                requested: 3
            })
        ));
        assert_eq!(
            runtime.status().unwrap().last_epoch_nonce,
            genesis.body.nonce
        );
        assert_eq!(runtime.epochchain().epochchain.len(), 1);
        assert_eq!(*commits.borrow(), genesis.body.nonce);
        assert!(
            runtime
                .catch_up_certified_suffix(suffix(genesis, vec![chain[1].clone()]))
                .unwrap()
        );
        assert_eq!(
            runtime.status().unwrap().last_epoch_nonce,
            chain[1].body.nonce
        );
        assert!(matches!(
            runtime.catch_up_certified_suffix(suffix(&chain[1], chain[2..].to_vec())),
            Err(BlossomError::VerifiedArchiveBackpressure {
                available: 0,
                requested: 2
            })
        ));
        assert_eq!(
            runtime.status().unwrap().last_epoch_nonce,
            chain[1].body.nonce
        );
        assert!(runtime.flush_verified_epoch_archive().unwrap());
        assert_eq!(runtime.certified_epoch_ingress_capacity().unwrap(), 1);
        assert_eq!(*commits.borrow(), chain[1].body.nonce);
        assert!(matches!(
            runtime.catch_up_certified_suffix(suffix(&chain[1], chain[2..].to_vec())),
            Err(BlossomError::VerifiedArchiveBackpressure {
                available: 1,
                requested: 2
            })
        ));
        assert_eq!(
            runtime.status().unwrap().last_epoch_nonce,
            chain[1].body.nonce
        );
        assert_eq!(*commits.borrow(), chain[1].body.nonce);
        assert!(
            runtime
                .catch_up_certified_suffix(suffix(&chain[1], vec![chain[2].clone()]))
                .unwrap()
        );
        assert_eq!(
            runtime.status().unwrap().last_epoch_nonce,
            chain[2].body.nonce
        );
        assert!(runtime.flush_verified_epoch_archive().unwrap());
        assert!(
            runtime
                .catch_up_certified_suffix(suffix(&chain[2], vec![chain[3].clone()]))
                .unwrap()
        );
        assert_eq!(
            runtime.status().unwrap().last_epoch_nonce,
            chain[3].body.nonce
        );
        assert!(runtime.epochchain().epochchain.len() <= 2);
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
