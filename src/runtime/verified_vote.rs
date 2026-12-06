//! Durable finality vote fencing for verified validators.

use std::io::{ErrorKind, Read};

use super::*;

const VERSION: u16 = 1;
const MAX_FILE_BYTES: u64 = (2 * crate::crypto::SIGNATURE_LENGTH + 256) as u64;

#[derive(BorshSerialize, BorshDeserialize)]
struct VoteFile {
    version: u16,
    group: ConsensusGroupId,
    voter: PubKey,
    vote: Option<Commit>,
}

impl VoteFile {
    fn new(group: ConsensusGroupId, voter: PubKey) -> Self {
        Self {
            version: VERSION,
            group,
            voter,
            vote: None,
        }
    }
}

pub(super) struct VerifiedVoteLog {
    durable: Option<DurableVoteFile>,
    file: VoteFile,
    dispatch: Option<Dispatch>,
    failed: bool,
}

struct DurableVoteFile {
    path: PathBuf,
    dispatch_path: PathBuf,
    _exclusive: File,
}

impl VerifiedVoteLog {
    pub(super) fn in_memory(group: ConsensusGroupId, voter: PubKey) -> Self {
        Self {
            durable: None,
            file: VoteFile::new(group, voter),
            dispatch: None,
            failed: false,
        }
    }

    pub(super) fn open(path: PathBuf, group: ConsensusGroupId, voter: PubKey) -> Result<Self> {
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or_else(|| vote_error("path must end in a valid filename"))?;
        let parent = path
            .parent()
            .filter(|dir| !dir.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        fs::create_dir_all(parent).map_err(vote_error)?;
        let exclusive = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(parent.join(format!(".{name}.lock")))
            .map_err(vote_error)?;
        exclusive.try_lock().map_err(vote_error)?;
        let file = match File::open(&path) {
            Ok(file) => {
                let mut bytes = Vec::new();
                file.take(MAX_FILE_BYTES + 1)
                    .read_to_end(&mut bytes)
                    .map_err(vote_error)?;
                if bytes.len() as u64 > MAX_FILE_BYTES {
                    return Err(vote_error("record exceeds size limit"));
                }
                VoteFile::try_from_slice(&bytes).map_err(vote_error)?
            }
            Err(err) if err.kind() == ErrorKind::NotFound => {
                let file = VoteFile::new(group, voter);
                Self::write(&path, &file)?;
                file
            }
            Err(err) => return Err(vote_error(err)),
        };
        if (file.version, file.group, file.voter) != (VERSION, group, voter) {
            return Err(vote_error(
                "record belongs to a different version, chain, or voter",
            ));
        }
        if let Some(vote) = &file.vote {
            validate_vote(vote, voter)?;
        }
        let dispatch_path = parent.join(format!(".{name}.dispatch"));
        let dispatch = match File::open(&dispatch_path) {
            Ok(file) => {
                let mut bytes = Vec::new();
                let limit = crate::wire::MAX_FRAME_SIZE;
                file.take(limit as u64 + 1)
                    .read_to_end(&mut bytes)
                    .map_err(vote_error)?;
                if bytes.len() > limit {
                    return Err(vote_error("dispatch exceeds size limit"));
                }
                let dispatch = Dispatch::try_from_slice(&bytes).map_err(vote_error)?;
                let header = &dispatch.header;
                if header.sender != voter || header.round != 0 {
                    return Err(vote_error("record is not a local round-zero dispatch"));
                }
                let hash = Header::signature_hash_for_body(
                    &voter,
                    &header.last_epoch,
                    header.nonce,
                    0,
                    MSGKey::Dispatch,
                    &dispatch.body,
                );
                header
                    .signature
                    .verify(hash.as_ref(), &voter)
                    .map_err(vote_error)?;
                Some(dispatch)
            }
            Err(err) if err.kind() == ErrorKind::NotFound => None,
            Err(err) => return Err(vote_error(err)),
        };
        Ok(Self {
            durable: Some(DurableVoteFile {
                path,
                dispatch_path,
                _exclusive: exclusive,
            }),
            file,
            dispatch,
            failed: false,
        })
    }

    pub(super) fn blocks_submission(&self, nonce: Nonce) -> bool {
        self.failed
            || self
                .dispatch
                .as_ref()
                .is_some_and(|sealed| sealed.header.nonce >= nonce)
    }

    pub(super) fn sealed_dispatch(&self, target: &EpochTarget) -> Result<Option<&Dispatch>> {
        if self.failed {
            return Err(vote_error("reopen the vote log after a storage failure"));
        }
        let Some(dispatch) = &self.dispatch else {
            return Ok(None);
        };
        let header = &dispatch.header;
        if target.nonce < header.nonce
            || (target.nonce == header.nonce && target.last_epoch != header.last_epoch)
        {
            return Err(vote_error("local snapshot precedes the sealed dispatch"));
        }
        Ok((target.nonce == header.nonce).then_some(dispatch))
    }

    pub(super) fn seal_dispatch(
        &mut self,
        target: &EpochTarget,
        dispatch: &Dispatch,
    ) -> Result<()> {
        if let Some(previous) = self.sealed_dispatch(target)? {
            if previous.header.signature == dispatch.header.signature {
                return Ok(());
            }
            return Err(vote_error(
                "another dispatch is already sealed for this epoch",
            ));
        }
        if let Some(durable) = &self.durable {
            let encoded = borsh::to_vec(dispatch).map_err(vote_error)?;
            if encoded.len() > crate::wire::MAX_FRAME_SIZE {
                return Err(vote_error("dispatch exceeds size limit"));
            }
            if let Err(error) =
                snapshot::write_runtime_file_atomic(&durable.dispatch_path, |writer| {
                    writer.write_all(&encoded).map_err(vote_error)
                })
            {
                self.failed = true;
                return Err(error);
            }
        } else if borsh::object_length(dispatch).map_err(vote_error)? > crate::wire::MAX_FRAME_SIZE
        {
            return Err(vote_error("dispatch exceeds size limit"));
        }
        self.dispatch = Some(dispatch.clone());
        Ok(())
    }

    /// Called under the consensus state lock after checking the certified parent.
    pub(super) fn reserve(&mut self, proposed: Commit) -> Result<Option<Commit>> {
        if self.failed {
            return Err(vote_error("reopen the vote log after a storage failure"));
        }
        if let Some(previous) = &self.file.vote {
            if proposed.header.nonce < previous.header.nonce {
                return Ok(None);
            }
            if proposed.header.nonce == previous.header.nonce {
                let matches = proposed.header.last_epoch == previous.header.last_epoch
                    && proposed.header.round == previous.header.round
                    && proposed.body.epoch_hash == previous.body.epoch_hash;
                return Ok(matches.then(|| previous.clone()));
            }
        }
        self.file.vote = Some(proposed.clone());
        if let Some(durable) = &self.durable
            && let Err(error) = Self::write(&durable.path, &self.file)
        {
            self.failed = true;
            return Err(error);
        }
        Ok(Some(proposed))
    }

    pub(super) fn vote_for(&self, target: &EpochTarget, round: u8) -> Option<Commit> {
        self.file
            .vote
            .as_ref()
            .filter(|vote| {
                !self.failed
                    && target.group_id == self.file.group
                    && vote.header.last_epoch == target.last_epoch
                    && vote.header.nonce == target.nonce
                    && vote.header.round == round
            })
            .cloned()
    }

    fn write(path: &Path, file: &VoteFile) -> Result<()> {
        snapshot::write_runtime_file_atomic(path, |writer| {
            BorshSerialize::serialize(file, writer).map_err(vote_error)
        })
    }
}

fn validate_vote(vote: &Commit, voter: PubKey) -> Result<()> {
    let hash = vote
        .body
        .epoch_hash
        .ok_or_else(|| vote_error("missing epoch hash"))?;
    let signature = vote
        .body
        .epoch_signature
        .as_ref()
        .ok_or_else(|| vote_error("missing epoch signature"))?;
    if vote.header.sender != voter
        || !vote.body.consensus
        || vote.body.signature_tree_insert.is_some()
    {
        return Err(vote_error("invalid finality vote"));
    }
    signature
        .verify(hash.as_ref(), &voter)
        .map_err(vote_error)?;
    let header_hash = Header::signature_hash_for_body(
        &voter,
        &vote.header.last_epoch,
        vote.header.nonce,
        vote.header.round,
        MSGKey::Commit,
        &vote.body,
    );
    vote.header
        .signature
        .verify(header_hash.as_ref(), &voter)
        .map_err(vote_error)
}

fn vote_error(error: impl std::fmt::Display) -> BlossomError {
    BlossomError::Io(format!("verified vote log: {error}"))
}

pub(super) fn lock_error<T>(_: std::sync::PoisonError<T>) -> BlossomError {
    vote_error("lock poisoned")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn signed_vote(signer: &SecretSigner, nonce: u64, parent: &[u8], value: &[u8]) -> Commit {
        let sender = signer.public_key();
        let last_epoch = HashType::hash(parent);
        let hash = HashType::hash(value);
        let nonce = Nonce::new(nonce);
        let body = CommitBody {
            consensus: true,
            epoch_hash: Some(hash),
            epoch_signature: Some(signer.sign(hash.as_ref())),
            ..CommitBody::default()
        };
        let digest =
            Header::signature_hash_for_body(&sender, &last_epoch, nonce, 0, MSGKey::Commit, &body);
        let header = Header {
            sender,
            last_epoch,
            nonce,
            round: 0,
            signature: signer.sign(digest.as_ref()),
        };
        Commit { header, body }
    }

    #[test]
    fn finality_vote_survives_restart_and_fences_older_snapshots() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("finality-vote.borsh");
        let group_id = ConsensusGroupId::named("verified-vote-test");
        let signer = crate::crypto::Keypair::generate().signer();
        let voter = signer.public_key();
        let first = signed_vote(&signer, 4, b"parent", b"candidate");
        let mut log = VerifiedVoteLog::open(path.clone(), group_id, voter).unwrap();
        assert!(VerifiedVoteLog::open(path.clone(), group_id, voter).is_err());
        assert!(log.reserve(first.clone()).unwrap().is_some());
        drop(log);

        let mut log = VerifiedVoteLog::open(path, group_id, voter).unwrap();
        let target = EpochTarget {
            group_id,
            last_epoch: first.header.last_epoch,
            nonce: first.header.nonce,
        };
        let recovered = log.vote_for(&target, 0).unwrap();
        assert_eq!(
            borsh::to_vec(&recovered).unwrap(),
            borsh::to_vec(&first).unwrap()
        );
        assert!(
            log.reserve(signed_vote(&signer, 3, b"older parent", b"older candidate"))
                .unwrap()
                .is_none()
        );
        assert!(
            log.reserve(signed_vote(&signer, 4, b"parent", b"other candidate"))
                .unwrap()
                .is_none()
        );
        assert!(
            log.reserve(signed_vote(&signer, 4, b"other parent", b"candidate"))
                .unwrap()
                .is_none()
        );
        assert!(
            log.reserve(signed_vote(&signer, 5, b"next parent", b"next candidate"))
                .unwrap()
                .is_some()
        );
    }

    #[test]
    fn memory_vote_replays_exact_vote_and_dispatch_and_fences_conflicts() {
        let key = crate::crypto::Keypair::generate();
        let signer = key.signer();
        let voter = signer.public_key();
        let identity = NodeIdentity::new(key.public, Some(key.secret), "tcp", "127.0.0.1", 1, true);
        let runtime = NodeRuntime::try_new(RuntimeConfig::new(identity)).unwrap();
        let target = runtime.next_epoch_target().unwrap();
        let dispatch = runtime.dispatch_local_block(0).unwrap();
        let mut log = VerifiedVoteLog::in_memory(target.group_id, voter);
        log.seal_dispatch(&target, &dispatch).unwrap();
        log.seal_dispatch(&target, &dispatch).unwrap();
        assert!(log.blocks_submission(target.nonce));
        assert_eq!(
            borsh::to_vec(log.sealed_dispatch(&target).unwrap().unwrap()).unwrap(),
            borsh::to_vec(&dispatch).unwrap()
        );

        let first = signed_vote(&signer, 4, b"parent", b"candidate");
        log.reserve(first.clone()).unwrap().unwrap();
        let same = signed_vote(&signer, 4, b"parent", b"candidate");
        let replay = log.reserve(same).unwrap().unwrap();
        assert_eq!(
            borsh::to_vec(&replay).unwrap(),
            borsh::to_vec(&first).unwrap()
        );
        let conflicting = signed_vote(&signer, 4, b"parent", b"other candidate");
        assert!(log.reserve(conflicting).unwrap().is_none());
        let older = signed_vote(&signer, 3, b"older parent", b"older candidate");
        assert!(log.reserve(older).unwrap().is_none());
    }

    #[test]
    fn runtime_replays_the_sealed_dispatch_after_restart() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("finality-vote.borsh");
        let key = crate::crypto::Keypair::generate();
        let identity = NodeIdentity::new(key.public, Some(key.secret), "tcp", "127.0.0.1", 1, true);
        let runtime = |identity| {
            NodeRuntime::try_new(RuntimeConfig::new(identity).with_verified_vote_log_path(&path))
                .unwrap()
        };
        let before = {
            let first = runtime(identity.clone());
            borsh::to_vec(&first.dispatch_local_block(0).unwrap()).unwrap()
        };
        let restarted = runtime(identity);
        let after = borsh::to_vec(&restarted.dispatch_local_block(0).unwrap()).unwrap();
        assert_eq!(before, after);
    }
}
