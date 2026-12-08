//! ML-DSA-65 signatures for validator identity keys.

use ml_dsa::signature::{Keypair, Signer, Verifier};
use ml_dsa::{EncodedSignature, EncodedVerifyingKey, MlDsa65};

pub const VERIFICATION_KEY_SIZE: usize = 1952;
pub const SIGNATURE_SIZE: usize = 3309;

#[derive(Debug, thiserror::Error)]
pub enum SignError {
    #[error("wrong length: expected {expected} bytes, got {got}")]
    Length { expected: usize, got: usize },
    #[error("malformed signature")]
    Malformed,
    #[error("signature does not verify")]
    Invalid,
}

/// A signing key, held as its 32-byte seed.
#[derive(Clone)]
pub struct SigningKey {
    seed: [u8; 32],
}

impl SigningKey {
    pub fn from_seed(seed: [u8; 32]) -> Self {
        Self { seed }
    }

    pub fn generate(rng: &mut (impl rand_core::RngCore + rand_core::CryptoRng)) -> Self {
        let mut seed = [0u8; 32];
        rng.fill_bytes(&mut seed);
        Self { seed }
    }

    pub fn seed(&self) -> [u8; 32] {
        self.seed
    }

    fn expanded(&self) -> ml_dsa::SigningKey<MlDsa65> {
        ml_dsa::SigningKey::<MlDsa65>::from_seed(&self.seed.into())
    }

    pub fn verification_key(&self) -> VerificationKey {
        let encoded = self.expanded().verifying_key().encode();
        VerificationKey(encoded.as_slice().to_vec())
    }

    pub fn sign(&self, message: &[u8]) -> Vec<u8> {
        let signature: ml_dsa::Signature<MlDsa65> = self.expanded().sign(message);
        signature.encode().as_slice().to_vec()
    }
}

/// A verification key in its FIPS 204 encoding (1952 bytes).
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct VerificationKey(Vec<u8>);

impl VerificationKey {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, SignError> {
        if bytes.len() != VERIFICATION_KEY_SIZE {
            return Err(SignError::Length {
                expected: VERIFICATION_KEY_SIZE,
                got: bytes.len(),
            });
        }
        Ok(Self(bytes.to_vec()))
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    pub fn verify(&self, message: &[u8], signature: &[u8]) -> Result<(), SignError> {
        let encoded_key = EncodedVerifyingKey::<MlDsa65>::try_from(&self.0[..])
            .map_err(|_| SignError::Malformed)?;
        let key = ml_dsa::VerifyingKey::<MlDsa65>::decode(&encoded_key);
        let encoded =
            EncodedSignature::<MlDsa65>::try_from(signature).map_err(|_| SignError::Length {
                expected: SIGNATURE_SIZE,
                got: signature.len(),
            })?;
        let signature =
            ml_dsa::Signature::<MlDsa65>::decode(&encoded).ok_or(SignError::Malformed)?;
        key.verify(message, &signature)
            .map_err(|_| SignError::Invalid)
    }
}

impl core::fmt::Debug for VerificationKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "VerificationKey({}…)", hex::encode(&self.0[..8]))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_and_verify() {
        let key = SigningKey::from_seed([4; 32]);
        let vk = key.verification_key();
        assert_eq!(vk.as_bytes().len(), VERIFICATION_KEY_SIZE);
        let signature = key.sign(b"validator definition");
        assert_eq!(signature.len(), SIGNATURE_SIZE);
        vk.verify(b"validator definition", &signature).unwrap();
        assert!(vk.verify(b"another message", &signature).is_err());
        let other = SigningKey::from_seed([5; 32]).verification_key();
        assert!(other.verify(b"validator definition", &signature).is_err());
        assert_eq!(VerificationKey::from_bytes(vk.as_bytes()).unwrap(), vk);
    }
}
