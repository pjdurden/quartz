//! Note encryption: X-Wing key encapsulation and ChaCha20-Poly1305.

use chacha20poly1305::aead::{Aead, NewAead};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use rand_core::{CryptoRng, RngCore};
use serde::{Deserialize, Serialize};
use x_wing::kem::Decapsulate;

use crate::field::{shake, Digest};
use crate::keys::{Address, IncomingViewingKey, ADDRESS_SIZE};

pub const KEM_CT_SIZE: usize = x_wing::CIPHERTEXT_SIZE;
const PAYLOAD_PLAIN: usize = 8 + 32 + 32;
pub const PAYLOAD_SIZE: usize = PAYLOAD_PLAIN + 16;
const OVK_PLAIN: usize = 32 + 32;
pub const OVK_WRAP_SIZE: usize = OVK_PLAIN + 16;
pub const OUTPUT_CIPHERTEXT_SIZE: usize = KEM_CT_SIZE + PAYLOAD_SIZE + OVK_WRAP_SIZE;

pub const MEMO_TEXT_SIZE: usize = 432;
pub const MEMO_PLAIN_SIZE: usize = ADDRESS_SIZE + MEMO_TEXT_SIZE;
pub const MEMO_CIPHERTEXT_SIZE: usize = MEMO_PLAIN_SIZE + 16;

/// What the recipient learns about a note beyond what is public.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NotePlaintext {
    pub value: u64,
    pub rseed: Digest,
    pub memo_key: [u8; 32],
}

/// The encrypted part of a transfer output.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutputCiphertext {
    #[serde(with = "serde_bytes_array")]
    pub kem_ct: [u8; KEM_CT_SIZE],
    #[serde(with = "serde_bytes_array")]
    pub payload: [u8; PAYLOAD_SIZE],
    #[serde(with = "serde_bytes_array")]
    pub ovk_wrap: [u8; OVK_WRAP_SIZE],
}

mod serde_bytes_array {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer, const N: usize>(v: &[u8; N], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_bytes(v)
    }

    pub fn deserialize<'de, D: Deserializer<'de>, const N: usize>(
        d: D,
    ) -> Result<[u8; N], D::Error> {
        let bytes = <Vec<u8>>::deserialize(d)?;
        bytes
            .try_into()
            .map_err(|_| serde::de::Error::custom("wrong length"))
    }
}

fn aead(key: [u8; 32]) -> ChaCha20Poly1305 {
    ChaCha20Poly1305::new(Key::from_slice(&key))
}

// Every key below is derived for a single message, so the nonce is fixed.
fn seal(key: [u8; 32], plaintext: &[u8]) -> Vec<u8> {
    aead(key)
        .encrypt(Nonce::from_slice(&[0u8; 12]), plaintext)
        .expect("encryption cannot fail")
}

fn open(key: [u8; 32], ciphertext: &[u8]) -> Option<Vec<u8>> {
    aead(key)
        .decrypt(Nonce::from_slice(&[0u8; 12]), ciphertext)
        .ok()
}

fn payload_key(shared: &[u8], commitment: Digest) -> [u8; 32] {
    shake::<32>("quartz.payload", &[shared, &commitment.to_bytes()])
}

fn ovk_wrap_key(ovk: &[u8; 32], commitment: Digest, kem_ct: &[u8]) -> [u8; 32] {
    shake::<32>("quartz.ovkwrap", &[ovk, &commitment.to_bytes(), kem_ct])
}

impl NotePlaintext {
    fn to_bytes(self) -> [u8; PAYLOAD_PLAIN] {
        let mut out = [0u8; PAYLOAD_PLAIN];
        out[..8].copy_from_slice(&self.value.to_le_bytes());
        out[8..40].copy_from_slice(&self.rseed.to_bytes());
        out[40..].copy_from_slice(&self.memo_key);
        out
    }

    fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != PAYLOAD_PLAIN {
            return None;
        }
        Some(Self {
            value: u64::from_le_bytes(bytes[..8].try_into().ok()?),
            rseed: Digest::from_bytes(&bytes[8..40]).ok()?,
            memo_key: bytes[40..].try_into().ok()?,
        })
    }
}

impl OutputCiphertext {
    /// Encrypts a note for `recipient`, with a copy of the key material for the
    /// sender's outgoing viewing key.
    pub fn encrypt(
        rng: &mut (impl RngCore + CryptoRng),
        recipient: &Address,
        ovk: &[u8; 32],
        commitment: Digest,
        plaintext: NotePlaintext,
    ) -> Self {
        let mut randomness = [0u8; x_wing::ENCAPSULATION_RANDOMNESS_SIZE];
        rng.fill_bytes(&mut randomness);
        let (ct, shared) = recipient
            .encapsulation_key()
            .encapsulate_deterministic(&randomness.into());
        let mut kem_ct = [0u8; KEM_CT_SIZE];
        kem_ct.copy_from_slice(&ct);

        let payload = seal(payload_key(&shared, commitment), &plaintext.to_bytes());

        let mut wrapped = [0u8; OVK_PLAIN];
        wrapped[..32].copy_from_slice(&shared);
        wrapped[32..].copy_from_slice(&recipient.owner.to_bytes());
        let ovk_wrap = seal(ovk_wrap_key(ovk, commitment, &kem_ct), &wrapped);

        Self {
            kem_ct,
            payload: payload.try_into().expect("fixed size"),
            ovk_wrap: ovk_wrap.try_into().expect("fixed size"),
        }
    }

    /// Random bytes of the right shape, for outputs nobody needs to read.
    pub fn random(rng: &mut (impl RngCore + CryptoRng)) -> Self {
        let mut out = Self {
            kem_ct: [0; KEM_CT_SIZE],
            payload: [0; PAYLOAD_SIZE],
            ovk_wrap: [0; OVK_WRAP_SIZE],
        };
        rng.fill_bytes(&mut out.payload);
        rng.fill_bytes(&mut out.ovk_wrap);
        // A real encapsulation to a throwaway key, so the KEM part is well formed.
        let mut seed = [0u8; 32];
        rng.fill_bytes(&mut seed);
        let throwaway = IncomingViewingKey {
            owner: Digest::ZERO,
            dk: seed,
        }
        .address();
        let mut randomness = [0u8; x_wing::ENCAPSULATION_RANDOMNESS_SIZE];
        rng.fill_bytes(&mut randomness);
        let (ct, _) = throwaway
            .encapsulation_key()
            .encapsulate_deterministic(&randomness.into());
        out.kem_ct.copy_from_slice(&ct);
        out
    }

    /// Trial decryption with the recipient's key. The caller must still check
    /// that the decrypted note opens the commitment.
    pub fn decrypt_incoming(
        &self,
        ivk: &IncomingViewingKey,
        commitment: Digest,
    ) -> Option<NotePlaintext> {
        self.decrypt_incoming_with(&ivk.decapsulation_key(), commitment)
    }

    /// As [`Self::decrypt_incoming`], reusing an expanded decapsulation key.
    pub fn decrypt_incoming_with(
        &self,
        dk: &x_wing::DecapsulationKey,
        commitment: Digest,
    ) -> Option<NotePlaintext> {
        let shared = dk.decapsulate(&self.kem_ct.into());
        NotePlaintext::from_bytes(&open(payload_key(&shared, commitment), &self.payload)?)
    }

    /// Recovers an output with the sender's outgoing viewing key. Returns the
    /// plaintext and the owner digest of the recipient.
    pub fn decrypt_outgoing(
        &self,
        ovk: &[u8; 32],
        commitment: Digest,
    ) -> Option<(NotePlaintext, Digest)> {
        let wrapped = open(ovk_wrap_key(ovk, commitment, &self.kem_ct), &self.ovk_wrap)?;
        let owner = Digest::from_bytes(&wrapped[32..]).ok()?;
        let plaintext = NotePlaintext::from_bytes(&open(
            payload_key(&wrapped[..32], commitment),
            &self.payload,
        )?)?;
        Some((plaintext, owner))
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(OUTPUT_CIPHERTEXT_SIZE);
        out.extend_from_slice(&self.kem_ct);
        out.extend_from_slice(&self.payload);
        out.extend_from_slice(&self.ovk_wrap);
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != OUTPUT_CIPHERTEXT_SIZE {
            return None;
        }
        let (kem_ct, rest) = bytes.split_at(KEM_CT_SIZE);
        let (payload, ovk_wrap) = rest.split_at(PAYLOAD_SIZE);
        Some(Self {
            kem_ct: kem_ct.try_into().ok()?,
            payload: payload.try_into().ok()?,
            ovk_wrap: ovk_wrap.try_into().ok()?,
        })
    }
}

impl core::fmt::Debug for OutputCiphertext {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("OutputCiphertext(..)")
    }
}

/// A transaction memo: the sender's return address and a short text.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Memo {
    pub return_address: Address,
    pub text: String,
}

#[derive(Debug, thiserror::Error)]
pub enum MemoError {
    #[error("memo text is {0} bytes; the limit is {MEMO_TEXT_SIZE}")]
    TooLong(usize),
    #[error("memo could not be decrypted")]
    Decrypt,
    #[error("memo is malformed")]
    Malformed,
}

impl Memo {
    pub fn encrypt(&self, memo_key: [u8; 32]) -> Result<Vec<u8>, MemoError> {
        if self.text.len() > MEMO_TEXT_SIZE {
            return Err(MemoError::TooLong(self.text.len()));
        }
        let mut plain = vec![0u8; MEMO_PLAIN_SIZE];
        plain[..ADDRESS_SIZE].copy_from_slice(&self.return_address.to_bytes());
        plain[ADDRESS_SIZE..ADDRESS_SIZE + self.text.len()].copy_from_slice(self.text.as_bytes());
        Ok(seal(shake::<32>("quartz.memo", &[&memo_key]), &plain))
    }

    pub fn decrypt(memo_key: [u8; 32], ciphertext: &[u8]) -> Result<Self, MemoError> {
        if ciphertext.len() != MEMO_CIPHERTEXT_SIZE {
            return Err(MemoError::Malformed);
        }
        let plain =
            open(shake::<32>("quartz.memo", &[&memo_key]), ciphertext).ok_or(MemoError::Decrypt)?;
        let return_address =
            Address::from_bytes(&plain[..ADDRESS_SIZE]).map_err(|_| MemoError::Malformed)?;
        let text = &plain[ADDRESS_SIZE..];
        let end = text.iter().rposition(|b| *b != 0).map_or(0, |i| i + 1);
        let text = String::from_utf8(text[..end].to_vec()).map_err(|_| MemoError::Malformed)?;
        Ok(Self {
            return_address,
            text,
        })
    }
}

#[cfg(test)]
mod tests {
    use rand_core::OsRng;

    use super::*;
    use crate::keys::SpendKey;
    use crate::note::{asset_id, Note};

    #[test]
    fn recipient_and_sender_decrypt_and_others_do_not() {
        let sender = SpendKey::new([1; 32], 0).full_viewing_key();
        let recipient = SpendKey::new([2; 32], 0).full_viewing_key();
        let stranger = SpendKey::new([3; 32], 0).full_viewing_key();

        let note = Note {
            owner: recipient.owner(),
            asset: asset_id("uquartz"),
            value: 42,
            rseed: Digest::random(&mut OsRng),
        };
        let cm = note.commit();
        let plain = NotePlaintext {
            value: note.value,
            rseed: note.rseed,
            memo_key: [5; 32],
        };
        let ct =
            OutputCiphertext::encrypt(&mut OsRng, &recipient.address(), &sender.ovk, cm, plain);

        assert_eq!(ct.decrypt_incoming(&recipient.incoming(), cm), Some(plain));
        assert_eq!(ct.decrypt_incoming(&stranger.incoming(), cm), None);
        assert_eq!(
            ct.decrypt_outgoing(&sender.ovk, cm),
            Some((plain, recipient.owner()))
        );
        assert_eq!(ct.decrypt_outgoing(&stranger.ovk, cm), None);

        // Bound to the commitment.
        assert_eq!(
            ct.decrypt_incoming(&recipient.incoming(), Digest::ZERO),
            None
        );
        assert_eq!(OutputCiphertext::from_bytes(&ct.to_bytes()), Some(ct));
    }

    #[test]
    fn random_ciphertext_decrypts_for_nobody() {
        let key = SpendKey::new([2; 32], 0).full_viewing_key();
        let ct = OutputCiphertext::random(&mut OsRng);
        assert_eq!(ct.decrypt_incoming(&key.incoming(), Digest::ZERO), None);
        assert_eq!(ct.decrypt_outgoing(&key.ovk, Digest::ZERO), None);
    }

    #[test]
    fn memo_round_trips() {
        let memo = Memo {
            return_address: SpendKey::new([1; 32], 0).address(),
            text: "thanks for lunch".into(),
        };
        let ct = memo.encrypt([8; 32]).unwrap();
        assert_eq!(ct.len(), MEMO_CIPHERTEXT_SIZE);
        assert_eq!(Memo::decrypt([8; 32], &ct).unwrap(), memo);
        assert!(Memo::decrypt([9; 32], &ct).is_err());
    }
}
