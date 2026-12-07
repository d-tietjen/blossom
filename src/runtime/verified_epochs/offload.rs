use std::fmt::Debug;
use std::io;
use std::sync::atomic::AtomicU64;

use super::*;

/// Immutable storage for one validator's cold certified epoch records.
///
/// A backend must isolate its namespace from other chains and validators.
/// Stored records use the same versioned bytes as the numbered local files.
pub trait ColdEpochStore: Debug + Send + Sync {
    /// Stable, credential-free identifier for the configured namespace.
    fn namespace(&self) -> &str;

    /// Reads one record, rejecting payloads larger than `max_bytes`.
    fn read(&self, nonce: Nonce, max_bytes: usize) -> io::Result<Vec<u8>>;

    /// Durably writes a record without replacing an existing object.
    ///
    /// An already-existing object may return success. The caller reads it
    /// back and compares bytes before publishing the offload boundary.
    fn put_if_absent(&self, nonce: Nonce, bytes: &[u8]) -> io::Result<()>;
}

const MARKER: &str = ".cold-prefix-v1";
const MAX_MARKER_BYTES: u64 = 4096;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Marker {
    namespace: String,
    first_local: u64,
}

struct ColdPrefix {
    store: Arc<dyn ColdEpochStore>,
    first_local: AtomicU64,
    next_delete: Mutex<u64>,
}

/// Byte reader for a local-plus-cold verified archive.
///
/// This reads format-checked storage bounds. A caller must still authenticate
/// the epoch against its trusted genesis or digest before using the contents.
#[derive(Clone)]
pub struct VerifiedEpochArchiveReader {
    directory: PathBuf,
    cold: Option<Arc<ColdPrefix>>,
    max_record_bytes: usize,
}

impl VerifiedEpochArchiveReader {
    /// Opens the local archive with its matching optional cold backend.
    pub fn open(directory: PathBuf, store: Option<Arc<dyn ColdEpochStore>>) -> Result<Self> {
        Self::open_with_max_record_bytes(directory, store, DEFAULT_MAX_RECORD_BYTES)
    }

    /// Opens an archive using the verified runtime's configured record capacity.
    /// Offline replay uses this bound without requiring a configured network frame.
    pub fn open_with_max_record_bytes(
        directory: PathBuf,
        store: Option<Arc<dyn ColdEpochStore>>,
        max_record_bytes: usize,
    ) -> Result<Self> {
        if !(1..=MAX_VERIFIED_EPOCH_BYTES).contains(&max_record_bytes) {
            return Err(storage_error("invalid verified archive record capacity"));
        }
        let mut reader = Self {
            directory,
            cold: None,
            max_record_bytes,
        };
        let marker = reader.marker()?;
        if let Some(store) = store {
            if store.namespace().is_empty() || store.namespace().len() > 512 {
                return Err(storage_error("invalid cold epoch namespace length"));
            }
            let first_local = match marker {
                Some(marker) => validate_marker(&marker, store.as_ref())?,
                None => 0,
            };
            reader.cold = Some(Arc::new(ColdPrefix {
                store,
                first_local: AtomicU64::new(first_local),
                next_delete: Mutex::new(0),
            }));
        } else if marker.is_some() {
            return Err(storage_error(
                "offloaded epoch archive requires its cold backend",
            ));
        }
        Ok(reader)
    }

    pub(super) fn max_record_bytes(&self) -> usize {
        self.max_record_bytes
    }

    /// Reads the exact versioned record for an epoch from local disk or storage.
    pub fn read(&self, nonce: Nonce) -> Result<Vec<u8>> {
        self.read_bounded(nonce, None)
    }

    pub(super) fn read_bounded(
        &self,
        nonce: Nonce,
        expected_len: Option<usize>,
    ) -> Result<Vec<u8>> {
        if expected_len.is_some_and(|length| length > self.max_record_bytes) {
            return Err(storage_error("epoch record exceeds the length limit"));
        }
        match self.open_local(nonce) {
            Ok(file) => match expected_len {
                Some(length) => read_authenticated_record(&file, length),
                None => read_record(&file, self.max_record_bytes),
            },
            Err(error) if error.kind() == ErrorKind::NotFound => {
                let Some(cold) = &self.cold else {
                    return Err(storage_error(error));
                };
                let mut first_local = cold.first_local.load(Ordering::Acquire);
                if nonce.value() >= first_local
                    && let Some(marker) = self.marker()?
                {
                    first_local = validate_marker(&marker, cold.store.as_ref())?;
                    cold.first_local.fetch_max(first_local, Ordering::AcqRel);
                }
                if nonce.value() >= first_local {
                    return Err(storage_error(error));
                }
                let limit = expected_len.unwrap_or(self.max_record_bytes);
                let bytes = cold.store.read(nonce, limit).map_err(storage_error)?;
                if bytes.len() > limit {
                    return Err(storage_error("cold epoch record exceeds the length limit"));
                }
                Ok(bytes)
            }
            Err(error) => Err(storage_error(error)),
        }
    }

    /// Returns the first nonce that has not been committed to the cold prefix.
    ///
    /// This describes the marker read when the archive was opened or most
    /// recently refreshed. Take a stable snapshot for offline recovery input.
    pub fn first_local_nonce(&self) -> Nonce {
        Nonce::new(self.first_local())
    }

    pub(super) fn first_local(&self) -> u64 {
        self.cold
            .as_ref()
            .map_or(0, |cold| cold.first_local.load(Ordering::Acquire))
    }

    pub(super) fn reset_cleanup_start(&self, nonce: u64) -> Result<()> {
        if let Some(cold) = &self.cold {
            *cold.next_delete.lock().map_err(storage_error)? = nonce;
        }
        Ok(())
    }

    fn open_local(&self, nonce: Nonce) -> io::Result<File> {
        let path = record_path(&self.directory, nonce);
        if !fs::symlink_metadata(&path)?.is_file() {
            return Err(io::Error::other("epoch record is not a regular file"));
        }
        File::open(path)
    }

    fn marker(&self) -> Result<Option<Marker>> {
        let path = self.directory.join(MARKER);
        match fs::symlink_metadata(&path) {
            Ok(metadata) if metadata.is_file() && metadata.len() <= MAX_MARKER_BYTES => {}
            Ok(_) => return Err(storage_error("invalid cold epoch prefix marker")),
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(storage_error(error)),
        }
        let file = File::open(path).map_err(storage_error)?;
        serde_json::from_reader(file.take(MAX_MARKER_BYTES + 1)).map_err(storage_error)
    }

    pub(super) fn offload(self, plan: DetachedEpochRange) -> Result<usize> {
        let cold = self
            .cold
            .as_ref()
            .ok_or_else(|| storage_error("cold epoch backend is disabled"))?;
        // Serialize eviction without holding a consensus, signer, or archive lock.
        let mut next_delete = cold.next_delete.lock().map_err(storage_error)?;
        let start = cold.first_local.load(Ordering::Acquire);
        self.delete_committed_prefix(&mut next_delete, start)?;
        let mut end = start;
        for (offset, expected) in plan.records.into_iter().enumerate() {
            let nonce = Nonce::new((plan.first_index + offset) as u64);
            if nonce.value() < end {
                continue;
            }
            if nonce.value() != end {
                return Err(storage_error("cold epoch eviction plan is not contiguous"));
            }
            let file = self.open_local(nonce).map_err(storage_error)?;
            let bytes = read_authenticated_record(&file, expected.encoded_len)?;
            verify_record(&bytes, expected)?;
            cold.store
                .put_if_absent(nonce, &bytes)
                .map_err(storage_error)?;
            let remote = cold.store.read(nonce, bytes.len()).map_err(storage_error)?;
            if remote != bytes {
                return Err(storage_error("cold epoch failed readback verification"));
            }
            end = end.checked_add(1).ok_or(BlossomError::InvalidEpochNonce)?;
        }
        if end != start {
            let marker = Marker {
                namespace: cold.store.namespace().into(),
                first_local: end,
            };
            snapshot::write_runtime_file_atomic(&self.directory.join(MARKER), |writer| {
                serde_json::to_writer(writer, &marker).map_err(storage_error)
            })?;
            cold.first_local.store(end, Ordering::Release);
            self.delete_committed_prefix(&mut next_delete, end)?;
        }
        Ok((end - start) as usize)
    }

    fn delete_committed_prefix(&self, next_delete: &mut u64, end: u64) -> Result<()> {
        while *next_delete < end {
            let path = record_path(&self.directory, Nonce::new(*next_delete));
            match fs::remove_file(path) {
                Ok(()) => {}
                Err(error) if error.kind() == ErrorKind::NotFound => {}
                Err(error) => return Err(storage_error(error)),
            }
            *next_delete += 1;
        }
        Ok(())
    }
}

fn validate_marker(marker: &Marker, store: &dyn ColdEpochStore) -> Result<u64> {
    if marker.first_local == 0 || marker.namespace != store.namespace() {
        return Err(storage_error(
            "cold epoch prefix does not match the configured backend",
        ));
    }
    Ok(marker.first_local)
}
