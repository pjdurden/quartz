//! Notes and the public record of a newly created note.

use anyhow::{anyhow, Context};
use quartz_asset::{asset, Value};
use quartz_crypto::encrypt::OutputCiphertext;
use quartz_crypto::Digest;
use quartz_proto::core::component::compact_block::v1 as pb_cb;
use quartz_sct::Nullifier;
use quartz_tct::{Position, StateCommitment};
use serde::{Deserialize, Serialize};

/// A note: some value owned by an address.
///
/// The amount of a note always fits in 64 bits.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Note {
    owner: Digest,
    value: Value,
    rseed: Digest,
}

impl Note {
    /// Creates a note. Fails if the amount does not fit in 64 bits.
    pub fn new(owner: Digest, value: Value, rseed: Digest) -> anyhow::Result<Self> {
        note_amount(value)?;
        Ok(Self {
            owner,
            value,
            rseed,
        })
    }

    /// Creates a note with fresh randomness.
    pub fn generate(
        rng: &mut (impl rand_core::RngCore + rand_core::CryptoRng),
        owner: Digest,
        value: Value,
    ) -> anyhow::Result<Self> {
        Self::new(owner, value, Digest::random(rng))
    }

    pub fn owner(&self) -> Digest {
        self.owner
    }

    pub fn value(&self) -> Value {
        self.value
    }

    pub fn asset_id(&self) -> asset::Id {
        self.value.asset_id
    }

    /// The amount as the 64-bit integer the proof system works with.
    pub fn amount(&self) -> u64 {
        note_amount(self.value).expect("checked on construction")
    }

    pub fn rseed(&self) -> Digest {
        self.rseed
    }

    pub fn commit(&self) -> StateCommitment {
        StateCommitment(quartz_crypto::note::commitment(
            self.owner,
            self.value.asset_id.0,
            self.amount(),
            self.rseed,
        ))
    }

    /// The nullifier of this note at `position`, under the nullifier key `nk`.
    pub fn nullifier(&self, nk: Digest, position: Position) -> Nullifier {
        Nullifier::derive(nk, position, &self.commit())
    }
}

/// The amount of a value as a note amount, or an error if it is too large.
pub fn note_amount(value: Value) -> anyhow::Result<u64> {
    u64::try_from(value.amount.value())
        .map_err(|_| anyhow!("amount {} does not fit in a note (64 bits)", value.amount))
}

/// The public record of a new note: what the chain stores and what wallets scan.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    try_from = "pb_cb::state_payload::Output",
    into = "pb_cb::state_payload::Output"
)]
pub struct NotePayload {
    pub note_commitment: StateCommitment,
    pub ciphertext: OutputCiphertext,
    pub asset_id: asset::Id,
    /// The encrypted memo of the transaction that created the note; empty if
    /// there is none. Not part of the transfer itself: the chain copies it
    /// here for the benefit of scanning wallets.
    pub memo: Vec<u8>,
}

impl NotePayload {
    /// Trial-decrypts the payload with an incoming viewing key. Returns the
    /// note only if it decrypts and opens the commitment.
    pub fn decrypt_incoming(
        &self,
        ivk: &quartz_crypto::IncomingViewingKey,
        dk: &quartz_crypto::keys::DecapsulationKey,
    ) -> Option<(Note, [u8; 32])> {
        let plain = self
            .ciphertext
            .decrypt_incoming_with(dk, self.note_commitment.0)?;
        self.open(ivk.owner, plain)
    }

    /// Recovers a payload the holder of `ovk` created. Returns the note, the
    /// memo key and nothing if the payload was not created with this key.
    pub fn decrypt_outgoing(&self, ovk: &[u8; 32]) -> Option<(Note, [u8; 32])> {
        let (plain, owner) = self
            .ciphertext
            .decrypt_outgoing(ovk, self.note_commitment.0)?;
        self.open(owner, plain)
    }

    fn open(
        &self,
        owner: Digest,
        plain: quartz_crypto::encrypt::NotePlaintext,
    ) -> Option<(Note, [u8; 32])> {
        let note = Note {
            owner,
            value: Value {
                amount: plain.value.into(),
                asset_id: self.asset_id,
            },
            rseed: plain.rseed,
        };
        // A ciphertext that decrypts but does not open the commitment is
        // garbage (or an attack) and must be ignored.
        (note.commit() == self.note_commitment).then_some((note, plain.memo_key))
    }
}

impl From<NotePayload> for pb_cb::state_payload::Output {
    fn from(payload: NotePayload) -> Self {
        Self {
            commitment: payload.note_commitment.to_bytes().to_vec(),
            ciphertext: payload.ciphertext.to_bytes(),
            asset_id: Some(payload.asset_id.into()),
            memo: payload.memo,
        }
    }
}

impl TryFrom<pb_cb::state_payload::Output> for NotePayload {
    type Error = anyhow::Error;

    fn try_from(msg: pb_cb::state_payload::Output) -> Result<Self, Self::Error> {
        Ok(Self {
            note_commitment: StateCommitment::try_from(&msg.commitment[..])
                .context("invalid note commitment")?,
            ciphertext: OutputCiphertext::from_bytes(&msg.ciphertext)
                .ok_or_else(|| anyhow!("note ciphertext has the wrong length"))?,
            asset_id: msg
                .asset_id
                .ok_or_else(|| anyhow!("missing asset id"))?
                .try_into()?,
            memo: msg.memo,
        })
    }
}
