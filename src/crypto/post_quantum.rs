//! ML-DSA-65 signing for verified post-quantum networks.

use ml_dsa::{
    MlDsa65, Signature as MlDsaSignature, Signer as _, SigningKey, Verifier, VerifyingKey,
};
use sha2::{Digest, Sha256};

use super::{PubKey, SecKey, Signature};
use crate::error::{BlossomError, Result};

const VERIFYING_KEY_LENGTH: usize = 1952;
const ML_DSA_SIGNATURE_LENGTH: usize = 3309;
pub(super) const SIGNATURE_LENGTH: usize = VERIFYING_KEY_LENGTH + ML_DSA_SIGNATURE_LENGTH;
const IDENTITY_DOMAIN: &[u8] = b"blossom.identity.ml-dsa-65.v1";

pub(super) struct Signer {
    key: SigningKey<MlDsa65>,
    verifying_key: [u8; VERIFYING_KEY_LENGTH],
    public_key: PubKey,
}

impl Signer {
    pub(super) fn new(secret: &SecKey) -> Self {
        let seed = zeroize::Zeroizing::new((*secret.as_array()).into());
        let key = SigningKey::<MlDsa65>::from_seed(&seed);
        let verifying_key: &VerifyingKey<MlDsa65> = key.as_ref();
        let verifying_key = verifying_key.encode().into();
        let public_key = identity(&verifying_key);
        Self {
            key,
            verifying_key,
            public_key,
        }
    }

    pub(super) fn public_key(&self) -> PubKey {
        self.public_key
    }

    pub(super) fn sign(&self, message: &[u8]) -> Signature {
        let signature = self.key.sign(message).encode();
        let mut bytes = [0; SIGNATURE_LENGTH];
        bytes[..VERIFYING_KEY_LENGTH].copy_from_slice(&self.verifying_key);
        bytes[VERIFYING_KEY_LENGTH..].copy_from_slice(&signature);
        Signature::from_bytes(bytes)
    }
}

fn identity(verifying_key: &[u8; VERIFYING_KEY_LENGTH]) -> PubKey {
    let mut hasher = Sha256::new();
    hasher.update(IDENTITY_DOMAIN);
    hasher.update(verifying_key);
    PubKey(hasher.finalize().into())
}

pub(super) fn validate_identity(public_key: &PubKey) -> Result<()> {
    if *public_key == PubKey::default() {
        return Err(BlossomError::InvalidPublicKey);
    }
    Ok(())
}

pub(super) fn verify(signature: &Signature, message: &[u8], public_key: &PubKey) -> Result<()> {
    validate_identity(public_key)?;
    let (key_bytes, signature_bytes) = signature.0.split_at(VERIFYING_KEY_LENGTH);
    let key_bytes: &[u8; VERIFYING_KEY_LENGTH] = key_bytes
        .try_into()
        .map_err(|_| BlossomError::InvalidPublicKey)?;
    if identity(key_bytes) != *public_key {
        return Err(BlossomError::SignatureError);
    }
    let key = VerifyingKey::<MlDsa65>::decode(&(*key_bytes).into());
    let signature = MlDsaSignature::<MlDsa65>::try_from(signature_bytes)
        .map_err(|_| BlossomError::SignatureError)?;
    key.verify(message, &signature)
        .map_err(|_| BlossomError::SignatureError)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::Keypair;

    #[test]
    fn verifies_only_the_bound_ml_dsa_key() {
        let alice = Keypair::generate();
        let bob = Keypair::generate();
        let message = b"consensus vote";
        let signed = alice.signer().sign(message);
        assert!(signed.verify(message, &bob.public).is_err());
        assert!(Signature::try_from(&[0u8; 64][..]).is_err());

        let other = bob.signer().sign(message);
        let mut substitution = *signed.0;
        substitution[..VERIFYING_KEY_LENGTH].copy_from_slice(&other[..VERIFYING_KEY_LENGTH]);
        assert!(
            Signature::from_bytes(substitution)
                .verify(message, &alice.public)
                .is_err()
        );
        let mut tampered = *signed.0;
        tampered[VERIFYING_KEY_LENGTH] ^= 1;
        assert!(
            Signature::from_bytes(tampered)
                .verify(message, &alice.public)
                .is_err()
        );
    }
}
