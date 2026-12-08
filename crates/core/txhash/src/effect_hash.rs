use penumbra_sdk_proto::{penumbra::core::txhash::v1 as pb, DomainType, Message, Name};
use quartz_crypto::Digest;

/// A hash of a transaction's _effecting data_, describing its effects on the
/// chain state.
///
/// This includes, e.g., the commitments to new output notes created by the
/// transaction, or nullifiers spent by the transaction, but does not include
/// _authorizing data_ such as signatures or proofs.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct EffectHash(pub [u8; 64]);

/// A helper function to create a BLAKE2b `State` instance given a variable-length personalization string.
fn create_personalized_state(personalization: &str) -> blake2b_simd::State {
    let mut state = blake2b_simd::State::new();

    // The `TypeUrl` provided as a personalization string is variable length,
    // so we first include the length in bytes as a fixed-length prefix.
    let length = personalization.len() as u64;
    state.update(&length.to_le_bytes());
    state.update(personalization.as_bytes());

    state
}

impl EffectHash {
    pub fn as_bytes(&self) -> &[u8; 64] {
        &self.0
    }

    /// The `binding` public input of every proof in the transaction: the first
    /// 32 bytes of the effect hash, mapped to a digest.
    ///
    /// A proof absorbs this value into its transcript, so it is valid for
    /// exactly one transaction.
    pub fn binding(&self) -> Digest {
        let prefix: &[u8; 32] = self.0[..32].try_into().expect("an effect hash is 64 bytes");
        Digest::from_hash_output(prefix)
    }

    /// A helper function to hash the data of a proto-encoded message, using
    /// the variable-length `TypeUrl` of the corresponding domain type as a
    /// personalization string.
    pub fn from_proto_effecting_data<M: Message + Name>(message: &M) -> EffectHash {
        let mut state = create_personalized_state(&M::type_url());
        state.update(&message.encode_to_vec());

        EffectHash(*state.finalize().as_array())
    }
}

impl Default for EffectHash {
    fn default() -> Self {
        Self([0u8; 64])
    }
}

impl std::fmt::Debug for EffectHash {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("EffectHash")
            .field(&hex::encode(self.0))
            .finish()
    }
}

impl DomainType for EffectHash {
    type Proto = pb::EffectHash;
}

impl From<EffectHash> for pb::EffectHash {
    fn from(msg: EffectHash) -> Self {
        Self {
            inner: msg.0.to_vec(),
        }
    }
}

impl TryFrom<pb::EffectHash> for EffectHash {
    type Error = anyhow::Error;
    fn try_from(value: pb::EffectHash) -> Result<Self, Self::Error> {
        Ok(Self(value.inner.try_into().map_err(|_| {
            anyhow::anyhow!("incorrect length for effect hash")
        })?))
    }
}

impl AsRef<[u8]> for EffectHash {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn binding_uses_first_half_only() {
        let mut bytes = [0u8; 64];
        for (i, byte) in bytes.iter_mut().enumerate() {
            *byte = 0xff - i as u8;
        }
        let hash = EffectHash(bytes);
        let prefix: [u8; 32] = bytes[..32].try_into().expect("32 bytes");
        assert_eq!(hash.binding(), Digest::from_hash_output(&prefix));

        // The binding is always a canonical digest, even for non-canonical input words.
        let encoded = hash.binding().to_bytes();
        assert_eq!(Digest::from_bytes(&encoded), Ok(hash.binding()));

        // Changing the second half leaves the binding unchanged; the first half changes it.
        let mut other = bytes;
        other[63] ^= 1;
        assert_eq!(EffectHash(other).binding(), hash.binding());
        other[0] ^= 1;
        assert_ne!(EffectHash(other).binding(), hash.binding());
    }

    #[test]
    fn proto_round_trip() {
        let hash = EffectHash([7u8; 64]);
        let proto = pb::EffectHash::from(hash);
        assert_eq!(EffectHash::try_from(proto).expect("valid length"), hash);
        assert!(EffectHash::try_from(pb::EffectHash { inner: vec![0; 32] }).is_err());
    }
}
