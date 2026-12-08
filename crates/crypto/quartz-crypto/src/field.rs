//! The KoalaBear field and 8-element digests.

use p3_field::{PrimeCharacteristicRing, PrimeField32};
use serde::{Deserialize, Serialize};
use sha3::digest::{ExtendableOutput, Update, XofReader};

pub use p3_koala_bear::KoalaBear as F;

/// Number of field elements in a digest.
pub const DIGEST: usize = 8;

/// The field modulus, `2^31 - 2^24 + 1`.
pub const MODULUS: u32 = 0x7f00_0001;

/// Eight field elements; 32 bytes on the wire.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Digest(pub [F; DIGEST]);

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum DigestError {
    #[error("digest must be 32 bytes")]
    Length,
    #[error("digest contains a non-canonical field element")]
    NonCanonical,
}

impl Digest {
    pub const ZERO: Digest = Digest([F::ZERO; DIGEST]);

    /// Canonical little-endian encoding.
    pub fn to_bytes(&self) -> [u8; 32] {
        let mut out = [0u8; 32];
        for (chunk, element) in out.chunks_exact_mut(4).zip(self.0) {
            chunk.copy_from_slice(&element.as_canonical_u32().to_le_bytes());
        }
        out
    }

    /// Decodes a canonical encoding, rejecting elements `>= p`.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, DigestError> {
        if bytes.len() != 32 {
            return Err(DigestError::Length);
        }
        let mut out = [F::ZERO; DIGEST];
        for (element, chunk) in out.iter_mut().zip(bytes.chunks_exact(4)) {
            let word = u32::from_le_bytes(chunk.try_into().expect("4 bytes"));
            if word >= MODULUS {
                return Err(DigestError::NonCanonical);
            }
            *element = F::from_u32(word);
        }
        Ok(Digest(out))
    }

    /// Maps 32 bytes of hash output to a digest: clear the top bit of each
    /// little-endian word and reduce mod `p`.
    pub fn from_hash_output(bytes: &[u8; 32]) -> Self {
        let mut out = [F::ZERO; DIGEST];
        for (element, chunk) in out.iter_mut().zip(bytes.chunks_exact(4)) {
            let word = u32::from_le_bytes(chunk.try_into().expect("4 bytes")) & 0x7fff_ffff;
            *element = F::from_u32(word % MODULUS);
        }
        Digest(out)
    }

    /// A digest whose first elements are the given small integers, the rest zero.
    pub fn from_limbs(limbs: &[u32]) -> Self {
        let mut out = [F::ZERO; DIGEST];
        for (element, limb) in out.iter_mut().zip(limbs) {
            *element = F::from_u32(*limb);
        }
        Digest(out)
    }

    /// A uniformly random digest.
    pub fn random(rng: &mut (impl rand_core::RngCore + rand_core::CryptoRng)) -> Self {
        let mut bytes = [0u8; 64];
        rng.fill_bytes(&mut bytes);
        // 64 bits reduced mod a 31-bit prime: bias below 2^-33 per element.
        let mut out = [F::ZERO; DIGEST];
        for (element, chunk) in out.iter_mut().zip(bytes.chunks_exact(8)) {
            let word = u64::from_le_bytes(chunk.try_into().expect("8 bytes"));
            *element = F::from_u32((word % MODULUS as u64) as u32);
        }
        Digest(out)
    }
}

/// SHAKE256 of a label and parts, `N` bytes of output.
pub fn shake<const N: usize>(label: &str, parts: &[&[u8]]) -> [u8; N] {
    let mut hasher = sha3::Shake256::default();
    hasher.update(&(label.len() as u32).to_le_bytes());
    hasher.update(label.as_bytes());
    for part in parts {
        hasher.update(&(part.len() as u64).to_le_bytes());
        hasher.update(part);
    }
    let mut out = [0u8; N];
    hasher.finalize_xof().read(&mut out);
    out
}

/// SHAKE256 of a label and parts, mapped to a digest.
pub fn shake_digest(label: &str, parts: &[&[u8]]) -> Digest {
    Digest::from_hash_output(&shake::<32>(label, parts))
}

impl core::fmt::Debug for Digest {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}", hex::encode(self.to_bytes()))
    }
}

impl core::fmt::Display for Digest {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}", hex::encode(self.to_bytes()))
    }
}

impl core::hash::Hash for Digest {
    fn hash<H: core::hash::Hasher>(&self, state: &mut H) {
        self.to_bytes().hash(state)
    }
}

impl PartialOrd for Digest {
    fn partial_cmp(&self, other: &Self) -> Option<core::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Digest {
    fn cmp(&self, other: &Self) -> core::cmp::Ordering {
        self.to_bytes().cmp(&other.to_bytes())
    }
}

impl Serialize for Digest {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.to_bytes().serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for Digest {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let bytes = <[u8; 32]>::deserialize(deserializer)?;
        Digest::from_bytes(&bytes).map_err(serde::de::Error::custom)
    }
}

impl TryFrom<&[u8]> for Digest {
    type Error = DigestError;
    fn try_from(bytes: &[u8]) -> Result<Self, Self::Error> {
        Digest::from_bytes(bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encoding_round_trips_and_rejects_non_canonical() {
        let d = shake_digest("test", &[b"x"]);
        assert_eq!(Digest::from_bytes(&d.to_bytes()), Ok(d));
        let mut bytes = d.to_bytes();
        bytes[0..4].copy_from_slice(&MODULUS.to_le_bytes());
        assert_eq!(Digest::from_bytes(&bytes), Err(DigestError::NonCanonical));
        assert_eq!(Digest::from_bytes(&bytes[..31]), Err(DigestError::Length));
    }
}
