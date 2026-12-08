//! A signed local index for the cold records this validator already verified.

use std::fs::{self, File};
use std::io::{BufReader, ErrorKind, Read, Write};
use std::path::{Path, PathBuf};

use borsh::{BorshDeserialize, BorshSerialize};
use sha2::{Digest, Sha256};

use super::{HashingWriter, RECORD_VERSION, RecordDigest, storage_error};
use crate::crypto::{PubKey, SIGNATURE_LENGTH, SecretSigner, Signature};
use crate::error::Result;
use crate::hash::{HashType, protocol_hash_algorithm};
use crate::membership::ConsensusNodeRemovalPolicy;
use crate::runtime::{MAX_VERIFIED_EPOCH_BYTES, snapshot};

pub(super) const INDEX_FILE: &str = ".verified-epoch-prefix-v1";

const MAGIC: &[u8; 8] = b"BVEPIX01";
const SIGNATURE_DOMAIN: &[u8] = b"blossom/verified-epoch-prefix-index/signature/v1\0";
const SCOPE_DOMAIN: &[u8] = b"blossom/verified-epoch-prefix-index/scope/v1\0";
const HEADER_BYTES: usize = 8 + 32 + 8;
const ROW_BYTES: usize = 8 + 32 + 32;

pub(super) struct VerifiedPrefixIndex {
    path: PathBuf,
    genesis_digest: [u8; 32],
    scope: [u8; 32],
    validator: PubKey,
}

impl VerifiedPrefixIndex {
    pub(super) fn new(
        directory: &Path,
        expected_genesis: &[u8],
        namespace: &str,
        policy: ConsensusNodeRemovalPolicy,
        validator: PubKey,
    ) -> Self {
        let genesis_digest = Sha256::digest(expected_genesis).into();
        // Bump the scope domain if certificate, membership or record verification changes.
        let mut scope = Sha256::new();
        scope.update(SCOPE_DOMAIN);
        scope.update(RECORD_VERSION.to_le_bytes());
        scope.update(genesis_digest);
        scope.update(validator.as_array());
        scope.update((namespace.len() as u64).to_le_bytes());
        scope.update(namespace.as_bytes());
        scope.update([u8::from(policy.enabled)]);
        scope.update((policy.min_remaining_verifiers as u64).to_le_bytes());
        scope.update((policy.max_removals_per_epoch as u64).to_le_bytes());
        scope.update([u8::from(policy.required_observers.is_some())]);
        scope.update((policy.required_observers.unwrap_or_default() as u64).to_le_bytes());
        scope.update([
            u8::from(cfg!(feature = "post-quantum")),
            u8::from(cfg!(feature = "availability-gossip")),
            u8::from(cfg!(feature = "filtered-transactions")),
        ]);
        scope.update(protocol_hash_algorithm().as_bytes());
        Self {
            path: directory.join(INDEX_FILE),
            genesis_digest,
            scope: scope.finalize().into(),
            validator,
        }
    }

    pub(super) fn read(
        &self,
        durable_record_count: usize,
        first_local: usize,
        max_record_bytes: usize,
    ) -> Result<Vec<RecordDigest>> {
        match fs::symlink_metadata(&self.path) {
            Ok(metadata) if metadata.is_file() => {}
            Ok(_) => return Err(storage_error("verified prefix seal is not a regular file")),
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
            Err(error) => return Err(storage_error(error)),
        }
        let file = File::open(&self.path).map_err(storage_error)?;
        let size = file.metadata().map_err(storage_error)?.len();
        let mut reader = BufReader::new(file);
        let mut header = [0; HEADER_BYTES];
        reader.read_exact(&mut header).map_err(storage_error)?;
        let (magic, scope, count) =
            <([u8; 8], [u8; 32], u64)>::try_from_slice(&header).map_err(storage_error)?;
        if &magic != MAGIC || scope != self.scope {
            return Err(storage_error(
                "verified prefix seal scope or version differs",
            ));
        }
        let count = usize::try_from(count).map_err(storage_error)?;
        if count > durable_record_count || first_local > durable_record_count {
            return Err(storage_error(
                "verified prefix seal exceeds the durable archive",
            ));
        }
        let encoded_size = count
            .checked_mul(ROW_BYTES)
            .and_then(|bytes| bytes.checked_add(HEADER_BYTES + SIGNATURE_LENGTH))
            .ok_or_else(|| storage_error("verified prefix seal size overflow"))?;
        if size != encoded_size as u64 {
            return Err(storage_error("invalid verified prefix seal size"));
        }

        let retain = count.min(first_local);
        let mut records = Vec::new();
        records.try_reserve_exact(retain).map_err(storage_error)?;
        let mut digest = Sha256::new();
        digest.update(SIGNATURE_DOMAIN);
        digest.update(header);
        let mut row = [0; ROW_BYTES];
        for index in 0..count {
            reader.read_exact(&mut row).map_err(storage_error)?;
            digest.update(row);
            let (encoded_len, sha256, epoch_hash) =
                <(u64, [u8; 32], [u8; 32])>::try_from_slice(&row).map_err(storage_error)?;
            let encoded_len = usize::try_from(encoded_len).map_err(storage_error)?;
            self.validate_row(index, encoded_len, sha256, max_record_bytes)?;
            if index < retain {
                records.push(RecordDigest {
                    encoded_len,
                    sha256,
                    epoch_hash: HashType(epoch_hash),
                });
            }
        }
        let signature = Signature::deserialize_reader(&mut reader).map_err(storage_error)?;
        if reader.read(&mut [0]).map_err(storage_error)? != 0 {
            return Err(storage_error("verified prefix seal has trailing bytes"));
        }
        signature.verify(&digest.finalize(), &self.validator)?;
        Ok(records)
    }

    pub(super) fn write(&self, records: &[RecordDigest], signer: &SecretSigner) -> Result<()> {
        if !signer.matches_public_key(&self.validator) {
            return Err(storage_error("verified prefix seal signer differs"));
        }
        snapshot::write_runtime_file_atomic(&self.path, |output| {
            let digest = {
                let mut writer = HashingWriter {
                    writer: &mut *output,
                    sha256: Sha256::new(),
                };
                writer.sha256.update(SIGNATURE_DOMAIN);
                (*MAGIC, self.scope, records.len() as u64)
                    .serialize(&mut writer)
                    .map_err(storage_error)?;
                for (index, record) in records.iter().enumerate() {
                    self.validate_row(
                        index,
                        record.encoded_len,
                        record.sha256,
                        MAX_VERIFIED_EPOCH_BYTES,
                    )?;
                    (
                        record.encoded_len as u64,
                        record.sha256,
                        record.epoch_hash.0,
                    )
                        .serialize(&mut writer)
                        .map_err(storage_error)?;
                }
                writer.sha256.finalize()
            };
            signer
                .sign(&digest)
                .serialize(output)
                .map_err(storage_error)
        })
    }

    fn validate_row(
        &self,
        index: usize,
        encoded_len: usize,
        sha256: [u8; 32],
        max_record_bytes: usize,
    ) -> Result<()> {
        if !(size_of::<u16>()..=max_record_bytes).contains(&encoded_len) {
            return Err(storage_error(
                "verified prefix seal record length is out of bounds",
            ));
        }
        if index == 0 && sha256 != self.genesis_digest {
            return Err(storage_error("verified prefix seal genesis digest differs"));
        }
        Ok(())
    }
}
