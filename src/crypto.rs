//! Public identities, memory-only signing material, signatures, and verification.

use std::fmt;
use std::ops::Deref;
use std::sync::Arc;
#[cfg(feature = "post-quantum")]
use std::sync::OnceLock;

use borsh::{BorshDeserialize, BorshSerialize};
#[cfg(not(feature = "post-quantum"))]
use ed25519_dalek::{
    Sha512, Signature as DalekSignature, Signer, SigningKey, Verifier, VerifyingKey,
    hazmat::{ExpandedSecretKey, raw_sign},
    verify_batch as dalek_verify_batch,
};
use rand_core::{OsRng, RngCore};
#[cfg(feature = "post-quantum")]
use rayon::prelude::*;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use zeroize::Zeroize;

use crate::error::{BlossomError, Result};

#[cfg(feature = "post-quantum")]
mod post_quantum;

const PUBLIC_KEY_LENGTH: usize = 32;
const SECRET_KEY_LENGTH: usize = 32;
#[cfg(not(feature = "post-quantum"))]
pub const SIGNATURE_LENGTH: usize = ed25519_dalek::SIGNATURE_LENGTH;
#[cfg(feature = "post-quantum")]
pub const SIGNATURE_LENGTH: usize = post_quantum::SIGNATURE_LENGTH;

#[derive(Clone, PartialEq, Eq)]
pub struct Keypair {
    pub public: PubKey,
    pub secret: SecKey,
}

impl fmt::Debug for Keypair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Keypair")
            .field("public", &self.public)
            .field("secret", &"[REDACTED]")
            .finish()
    }
}

impl Keypair {
    pub fn generate() -> Self {
        let mut secret = SecKey([0; SECRET_KEY_LENGTH]);
        OsRng.fill_bytes(&mut secret.0);
        Self::from_secret(secret)
    }

    pub fn signer(&self) -> SecretSigner {
        SecretSigner::new(&self.secret)
    }

    pub fn from_secret(secret: SecKey) -> Self {
        #[cfg(not(feature = "post-quantum"))]
        let public = PubKey(
            SigningKey::from_bytes(secret.as_array())
                .verifying_key()
                .to_bytes(),
        );
        #[cfg(feature = "post-quantum")]
        let public = post_quantum::Signer::new(&secret).public_key();
        Self { public, secret }
    }
}

#[derive(
    BorshSerialize,
    BorshDeserialize,
    Debug,
    Clone,
    Hash,
    Eq,
    PartialEq,
    Ord,
    PartialOrd,
    Default,
    Copy,
)]
pub struct PubKey(pub [u8; PUBLIC_KEY_LENGTH]);

impl PubKey {
    pub fn try_from_hex(value: &str) -> Result<Self> {
        let bytes = hex::decode(value).map_err(|_| BlossomError::InvalidHex)?;
        Self::try_from(bytes.as_slice())
    }

    pub fn as_array(&self) -> &[u8; PUBLIC_KEY_LENGTH] {
        &self.0
    }
}

impl Deref for PubKey {
    type Target = [u8; PUBLIC_KEY_LENGTH];

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl AsRef<[u8]> for PubKey {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Display for PubKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", hex::encode(self.0))
    }
}

impl TryFrom<&[u8]> for PubKey {
    type Error = BlossomError;

    fn try_from(value: &[u8]) -> Result<Self> {
        let actual = value.len();
        let bytes = value.try_into().map_err(|_| BlossomError::InvalidLength {
            expected: PUBLIC_KEY_LENGTH,
            actual,
        })?;
        let public_key = Self(bytes);
        validate_public_key(&public_key)?;
        Ok(public_key)
    }
}

impl TryFrom<&str> for PubKey {
    type Error = BlossomError;

    fn try_from(value: &str) -> Result<Self> {
        Self::try_from_hex(value)
    }
}

impl From<&[u8; PUBLIC_KEY_LENGTH]> for PubKey {
    fn from(value: &[u8; PUBLIC_KEY_LENGTH]) -> Self {
        Self(*value)
    }
}

impl Serialize for PubKey {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for PubKey {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        let value = <String as Deserialize>::deserialize(deserializer)?;
        Self::try_from_hex(&value).map_err(serde::de::Error::custom)
    }
}

#[derive(Clone, Hash, Eq, PartialEq, Ord, PartialOrd, Default)]
pub struct SecKey(pub [u8; SECRET_KEY_LENGTH]);

impl fmt::Debug for SecKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecKey([REDACTED])")
    }
}

impl Drop for SecKey {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl SecKey {
    pub fn try_from_hex(value: &str) -> Result<Self> {
        let bytes = hex::decode(value).map_err(|_| BlossomError::InvalidHex)?;
        Self::try_from(bytes.as_slice())
    }

    pub fn as_array(&self) -> &[u8; SECRET_KEY_LENGTH] {
        &self.0
    }
}

impl Deref for SecKey {
    type Target = [u8; SECRET_KEY_LENGTH];

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl AsRef<[u8]> for SecKey {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl TryFrom<&[u8]> for SecKey {
    type Error = BlossomError;

    fn try_from(value: &[u8]) -> Result<Self> {
        let actual = value.len();
        let bytes = value.try_into().map_err(|_| BlossomError::InvalidLength {
            expected: SECRET_KEY_LENGTH,
            actual,
        })?;
        Ok(Self(bytes))
    }
}

impl TryFrom<&str> for SecKey {
    type Error = BlossomError;

    fn try_from(value: &str) -> Result<Self> {
        Self::try_from_hex(value)
    }
}

impl From<&[u8; SECRET_KEY_LENGTH]> for SecKey {
    fn from(value: &[u8; SECRET_KEY_LENGTH]) -> Self {
        Self(*value)
    }
}

#[cfg(not(feature = "post-quantum"))]
#[derive(
    BorshSerialize, BorshDeserialize, Debug, Clone, Hash, Eq, PartialEq, Ord, PartialOrd, Copy,
)]
pub struct Signature(pub [u8; SIGNATURE_LENGTH]);

#[cfg(feature = "post-quantum")]
#[derive(BorshSerialize, BorshDeserialize, Debug, Clone, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct Signature(pub Arc<[u8; SIGNATURE_LENGTH]>);

impl Signature {
    pub(crate) fn owned_signature(&self) -> Self {
        #[cfg(feature = "post-quantum")]
        {
            self.clone()
        }
        #[cfg(not(feature = "post-quantum"))]
        {
            *self
        }
    }

    pub fn from_bytes(bytes: [u8; SIGNATURE_LENGTH]) -> Self {
        #[cfg(feature = "post-quantum")]
        return Self(Arc::new(bytes));

        #[cfg(not(feature = "post-quantum"))]
        Self(bytes)
    }

    pub fn sign(message: &[u8], secret_key: &SecKey) -> Self {
        #[cfg(feature = "post-quantum")]
        return SecretSigner::new(secret_key).sign(message);

        #[cfg(not(feature = "post-quantum"))]
        Self(
            SigningKey::from_bytes(secret_key.as_array())
                .sign(message)
                .to_bytes(),
        )
    }

    pub fn verify(&self, message: &[u8], public_key: &PubKey) -> Result<()> {
        #[cfg(feature = "post-quantum")]
        return post_quantum::verify(self, message, public_key);

        #[cfg(not(feature = "post-quantum"))]
        {
            let verifying_key = validating_key(public_key)?;
            let signature = DalekSignature::from_bytes(&self.0);
            verifying_key
                .verify(message, &signature)
                .map_err(|_| BlossomError::SignatureError)
        }
    }

    pub fn try_from_hex(value: &str) -> Result<Self> {
        let bytes = hex::decode(value).map_err(|_| BlossomError::InvalidHex)?;
        Self::try_from(bytes.as_slice())
    }
}

#[cfg(feature = "post-quantum")]
pub(crate) const PARALLEL_VERIFICATION_THRESHOLD: usize = 12;

/// Checks each input and returns its result in input order.
///
/// With post-quantum verification enabled, large batches use the same bounded
/// worker pool as [`verify_batch`]. The callback must perform independent
/// verification without applying state changes. Small batches check as the
/// returned iterator is consumed.
pub fn verify_signature_checks<T: Send, E: Send>(
    inputs: impl ExactSizeIterator<Item = T>,
    verify: impl Fn(&T) -> std::result::Result<(), E> + Sync,
) -> impl Iterator<Item = (T, std::result::Result<(), E>)> {
    let check = move |input| {
        let result = verify(&input);
        (input, result)
    };

    #[cfg(feature = "post-quantum")]
    let mut inputs = inputs;
    #[cfg(feature = "post-quantum")]
    let completed = if inputs.len() >= PARALLEL_VERIFICATION_THRESHOLD
        && let Some(pool) = ml_dsa_verification_pool()
    {
        let batch: Vec<_> = inputs.by_ref().collect();
        pool.install(|| {
            batch
                .into_par_iter()
                .with_min_len(4)
                .map(&check)
                .collect::<Vec<_>>()
        })
    } else {
        Vec::new()
    };
    #[cfg(not(feature = "post-quantum"))]
    let completed = Vec::new();

    completed.into_iter().chain(inputs.map(check))
}

/// Verifies corresponding messages, signatures, and public keys.
///
/// Large ML-DSA batches share a bounded pool and report the first failure in
/// input order. Small batches verify inline.
pub fn verify_batch(
    messages: &[&[u8]],
    signatures: &[Signature],
    public_keys: &[PubKey],
) -> Result<()> {
    if messages.len() != signatures.len() || signatures.len() != public_keys.len() {
        return Err(BlossomError::InvalidLength {
            expected: messages.len(),
            actual: signatures.len().max(public_keys.len()),
        });
    }

    #[cfg(feature = "post-quantum")]
    {
        if messages.len() >= PARALLEL_VERIFICATION_THRESHOLD
            && let Some(pool) = ml_dsa_verification_pool()
        {
            return verify_ml_dsa_parallel(pool, messages, signatures, public_keys);
        }
        verify_ml_dsa_slice(messages, signatures, public_keys)
    }

    #[cfg(not(feature = "post-quantum"))]
    {
        let verifying_keys = public_keys
            .iter()
            .map(validating_key)
            .collect::<Result<Vec<_>>>()?;
        let signatures = signatures
            .iter()
            .map(|signature| DalekSignature::from_bytes(&signature.0))
            .collect::<Vec<_>>();
        dalek_verify_batch(messages, &signatures, &verifying_keys)
            .map_err(|_| BlossomError::SignatureError)
    }
}

#[cfg(feature = "post-quantum")]
pub(crate) fn ml_dsa_verification_pool() -> Option<&'static rayon::ThreadPool> {
    static POOL: OnceLock<Option<rayon::ThreadPool>> = OnceLock::new();
    POOL.get_or_init(|| {
        let workers = std::thread::available_parallelism()
            .map_or(1, |count| count.get())
            .min(8);
        if workers < 2 {
            return None;
        }
        rayon::ThreadPoolBuilder::new()
            .num_threads(workers)
            .thread_name(|worker| format!("blossom-ml-dsa-{worker}"))
            .build()
            .ok()
    })
    .as_ref()
}

#[cfg(feature = "post-quantum")]
fn verify_ml_dsa_slice(
    messages: &[&[u8]],
    signatures: &[Signature],
    public_keys: &[PubKey],
) -> Result<()> {
    messages
        .iter()
        .zip(signatures)
        .zip(public_keys)
        .try_for_each(|((message, signature), key)| signature.verify(message, key))
}

#[cfg(feature = "post-quantum")]
fn verify_ml_dsa_parallel(
    pool: &rayon::ThreadPool,
    messages: &[&[u8]],
    signatures: &[Signature],
    public_keys: &[PubKey],
) -> Result<()> {
    let chunk_size = messages.len().div_ceil(pool.current_num_threads()).max(4);
    pool.install(|| {
        messages
            .par_chunks(chunk_size)
            .zip(signatures.par_chunks(chunk_size))
            .zip(public_keys.par_chunks(chunk_size))
            .find_map_first(|((messages, signatures), keys)| {
                verify_ml_dsa_slice(messages, signatures, keys).err()
            })
            .map_or(Ok(()), Err)
    })
}

fn validate_public_key(public_key: &PubKey) -> Result<()> {
    #[cfg(feature = "post-quantum")]
    return post_quantum::validate_identity(public_key);

    #[cfg(not(feature = "post-quantum"))]
    validating_key(public_key).map(|_| ())
}

#[cfg(not(feature = "post-quantum"))]
fn validating_key(public_key: &PubKey) -> Result<VerifyingKey> {
    let verifying_key = VerifyingKey::from_bytes(public_key.as_array())
        .map_err(|_| BlossomError::InvalidPublicKey)?;
    if verifying_key.is_weak() {
        return Err(BlossomError::InvalidPublicKey);
    }
    Ok(verifying_key)
}

#[derive(Clone)]
pub struct SecretSigner {
    public_key: PubKey,
    #[cfg(not(feature = "post-quantum"))]
    verifying_key: VerifyingKey,
    #[cfg(not(feature = "post-quantum"))]
    expanded_key: Arc<ExpandedSecretKey>,
    #[cfg(feature = "post-quantum")]
    signer: Arc<post_quantum::Signer>,
}

impl SecretSigner {
    pub fn new(secret_key: &SecKey) -> Self {
        #[cfg(feature = "post-quantum")]
        {
            let signer = Arc::new(post_quantum::Signer::new(secret_key));
            Self {
                public_key: signer.public_key(),
                signer,
            }
        }

        #[cfg(not(feature = "post-quantum"))]
        {
            let signing_key = SigningKey::from_bytes(secret_key.as_array());
            let verifying_key = signing_key.verifying_key();
            let expanded_key = ExpandedSecretKey::from(secret_key.as_array());
            let public_key = PubKey(verifying_key.to_bytes());
            Self {
                public_key,
                verifying_key,
                expanded_key: Arc::new(expanded_key),
            }
        }
    }

    pub fn public_key(&self) -> PubKey {
        self.public_key
    }

    pub fn sign(&self, message: &[u8]) -> Signature {
        #[cfg(feature = "post-quantum")]
        return self.signer.sign(message);

        #[cfg(not(feature = "post-quantum"))]
        Signature(raw_sign::<Sha512>(&self.expanded_key, message, &self.verifying_key).to_bytes())
    }

    pub fn matches_public_key(&self, public_key: &PubKey) -> bool {
        self.public_key == *public_key
    }
}

impl fmt::Debug for SecretSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretSigner")
            .field("public_key", &self.public_key)
            .finish_non_exhaustive()
    }
}

impl Default for Signature {
    fn default() -> Self {
        Self::from_bytes([0; SIGNATURE_LENGTH])
    }
}

impl Deref for Signature {
    type Target = [u8; SIGNATURE_LENGTH];

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl AsRef<[u8]> for Signature {
    fn as_ref(&self) -> &[u8] {
        &self[..]
    }
}

impl fmt::Display for Signature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", hex::encode(self.as_ref()))
    }
}

impl TryFrom<&[u8]> for Signature {
    type Error = BlossomError;

    fn try_from(value: &[u8]) -> Result<Self> {
        let actual = value.len();
        let bytes = value.try_into().map_err(|_| BlossomError::InvalidLength {
            expected: SIGNATURE_LENGTH,
            actual,
        })?;
        Ok(Self::from_bytes(bytes))
    }
}

impl TryFrom<&str> for Signature {
    type Error = BlossomError;

    fn try_from(value: &str) -> Result<Self> {
        Self::try_from_hex(value)
    }
}

impl Serialize for Signature {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for Signature {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        let value = <String as Deserialize>::deserialize(deserializer)?;
        Self::try_from_hex(&value).map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signs_and_verifies() {
        let keypair = Keypair::generate();
        let message = b"blossom";
        let signature = Signature::sign(message, &keypair.secret);

        assert!(signature.verify(message, &keypair.public).is_ok());
        assert!(signature.verify(b"not blossom", &keypair.public).is_err());
    }

    #[test]
    fn secret_signer_reuses_key_material_and_produces_valid_signatures() {
        let keypair = Keypair::generate();
        let signer = keypair.signer();
        let message = b"cached signer";
        let signature = signer.sign(message);
        let expected = Signature::sign(message, &keypair.secret);

        assert_eq!(signer.public_key(), keypair.public);
        assert!(signer.matches_public_key(&keypair.public));
        #[cfg(not(feature = "post-quantum"))]
        assert_eq!(signature, expected);
        assert!(expected.verify(message, &keypair.public).is_ok());
        assert!(signature.verify(message, &keypair.public).is_ok());
    }

    #[cfg(not(feature = "post-quantum"))]
    #[test]
    fn ed25519_matches_rfc_8032_vector() {
        // RFC 8032 section 7.1, test 1.
        let secret = SecKey::try_from_hex(
            "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
        )
        .unwrap();
        let public = PubKey::try_from_hex(
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        )
        .unwrap();
        let signature = Signature::try_from_hex(concat!(
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155",
            "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
        ))
        .unwrap();
        let signer = SecretSigner::new(&secret);
        assert_eq!(Keypair::from_secret(secret).public, public);
        assert_eq!(signer.public_key(), public);
        assert_eq!(signer.sign(&[]), signature);
        signature.verify(&[], &public).unwrap();
        verify_batch(&[&[]], &[signature], &[public]).unwrap();
    }

    #[test]
    fn batch_verifies_multiple_signatures() {
        let keypairs = [
            Keypair::generate(),
            Keypair::generate(),
            Keypair::generate(),
            Keypair::generate(),
        ];
        let messages = [
            b"one".as_slice(),
            b"two".as_slice(),
            b"three".as_slice(),
            b"four".as_slice(),
        ];
        let signatures = keypairs
            .iter()
            .zip(messages)
            .map(|(keypair, message)| Signature::sign(message, &keypair.secret))
            .collect::<Vec<_>>();
        let public_keys = keypairs
            .iter()
            .map(|keypair| keypair.public)
            .collect::<Vec<_>>();

        assert!(verify_batch(&messages, &signatures, &public_keys).is_ok());

        let mut bad = signatures.clone();
        bad[0] = signatures[1].owned_signature();
        assert!(verify_batch(&messages, &bad, &public_keys).is_err());
    }

    #[cfg(feature = "post-quantum")]
    #[test]
    fn ml_dsa_parallel_batch_preserves_the_first_failure() {
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(4)
            .build()
            .unwrap();
        let signer = Keypair::from_secret(SecKey([42; 32])).signer();
        let inputs: Vec<_> = (0..36).map(|seed| [seed; 32]).collect();
        let mut messages: Vec<_> = inputs.iter().map(|input| input.as_slice()).collect();
        let signatures: Vec<_> = messages
            .iter()
            .map(|message| signer.sign(message))
            .collect();
        let mut keys = vec![signer.public_key(); messages.len()];
        assert_eq!(verify_batch(&messages, &signatures, &keys), Ok(()));
        assert_eq!(
            verify_ml_dsa_parallel(&pool, &messages, &signatures, &keys),
            Ok(())
        );

        messages[3] = b"incorrect message";
        keys[30] = PubKey::default();
        assert_eq!(
            verify_ml_dsa_parallel(&pool, &messages, &signatures, &keys),
            Err(BlossomError::SignatureError)
        );

        keys[1] = PubKey::default();
        assert_eq!(
            verify_ml_dsa_parallel(&pool, &messages, &signatures, &keys),
            Err(BlossomError::InvalidPublicKey)
        );
    }

    #[test]
    fn public_secret_and_signature_hex_round_trip() {
        let keypair = Keypair::generate();
        let signature = Signature::sign(b"message", &keypair.secret);
        let secret_hex = hex::encode(keypair.secret.as_array());

        assert_eq!(
            PubKey::try_from_hex(&keypair.public.to_string()),
            Ok(keypair.public)
        );
        assert_eq!(
            SecKey::try_from_hex(&secret_hex).unwrap().as_array(),
            keypair.secret.as_array()
        );
        assert_eq!(
            Signature::try_from_hex(&signature.to_string()),
            Ok(signature)
        );
    }

    #[test]
    fn malformed_key_material_is_rejected() {
        assert_eq!(PubKey::try_from_hex("xx"), Err(BlossomError::InvalidHex));
        assert_eq!(
            PubKey::try_from(&[1, 2][..]),
            Err(BlossomError::InvalidLength {
                expected: 32,
                actual: 2
            })
        );
        assert_eq!(
            SecKey::try_from(&[1, 2, 3][..]),
            Err(BlossomError::InvalidLength {
                expected: 32,
                actual: 3
            })
        );
        assert_eq!(
            Signature::try_from(&[1; 8][..]),
            Err(BlossomError::InvalidLength {
                expected: SIGNATURE_LENGTH,
                actual: 8
            })
        );
    }

    #[test]
    fn weak_public_keys_are_rejected_by_parsing_and_verification() {
        let weak_bytes = [0; PUBLIC_KEY_LENGTH];
        assert_eq!(
            PubKey::try_from(weak_bytes.as_slice()),
            Err(BlossomError::InvalidPublicKey)
        );
        assert_eq!(
            Signature::default().verify(b"message", &PubKey(weak_bytes)),
            Err(BlossomError::InvalidPublicKey)
        );
    }

    #[test]
    fn secret_keys_are_zeroized_on_drop() {
        assert!(std::mem::needs_drop::<SecKey>());
    }

    #[test]
    fn public_material_serde_round_trip_uses_hex_strings() {
        let keypair = Keypair::generate();
        let signature = Signature::sign(b"message", &keypair.secret);

        let public_json = serde_json::to_string(&keypair.public).unwrap();
        let signature_json = serde_json::to_string(&signature).unwrap();

        assert!(public_json.contains(&keypair.public.to_string()));
        assert_eq!(
            serde_json::from_str::<PubKey>(&public_json).unwrap(),
            keypair.public
        );
        assert_eq!(
            serde_json::from_str::<Signature>(&signature_json).unwrap(),
            signature
        );
        assert!(format!("{keypair:?}").contains("[REDACTED]"));
        assert!(format!("{:?}", keypair.secret).contains("[REDACTED]"));
    }
}
