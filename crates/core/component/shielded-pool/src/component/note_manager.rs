use anyhow::{Context, Result};
use async_trait::async_trait;
use cnidarium::StateWrite;
use quartz_asset::Value;
use quartz_crypto::encrypt::{NotePlaintext, OutputCiphertext};
use quartz_crypto::field::shake;
use quartz_keys::Address;
use quartz_sct::component::tree::{SctManager, SctRead};
use quartz_sct::CommitmentSource;
use quartz_tct as tct;
use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;
use tracing::instrument;

use crate::state_key;
use crate::{Note, NotePayload};

/// Manages the addition of new notes to the chain state.
#[async_trait]
pub trait NoteManager: StateWrite {
    /// Mint a new (public) note into the shielded pool.
    ///
    /// Most notes in the shielded pool are created by client transactions.
    /// This method allows the chain to inject new value into the shielded pool
    /// on its own. Everything about such a note is public, including the
    /// randomness of its commitment and of its encryption.
    #[instrument(skip(self, value, address, source))]
    async fn mint_note(
        &mut self,
        value: Value,
        address: &Address,
        source: CommitmentSource,
    ) -> Result<()> {
        tracing::debug!(?value, ?address, "minting tokens");

        // The note is public, so its randomness only has to be unique and
        // identical on every validator. The tree position is both.
        let position: u64 = self.get_sct().await.position().into();
        let seed = shake::<32>("quartz.mint", &[&position.to_le_bytes()]);
        let mut rng = ChaCha20Rng::from_seed(seed);

        let recipient = address.inner();
        let note = Note::generate(&mut rng, recipient.owner, value)
            .context("minted value must fit in a note")?;
        let commitment = note.commit();
        let ciphertext = OutputCiphertext::encrypt(
            &mut rng,
            recipient,
            &[0u8; 32],
            commitment.0,
            NotePlaintext {
                value: note.amount(),
                rseed: note.rseed(),
                memo_key: [0u8; 32],
            },
        );
        self.add_note_payload(
            NotePayload {
                note_commitment: commitment,
                ciphertext,
                asset_id: value.asset_id,
                memo: Vec::new(),
            },
            source,
        )
        .await
    }

    /// Adds a new note to the commitment tree and to the current block's
    /// list of notes for clients.
    #[instrument(skip(self, note_payload, source), fields(commitment = ?note_payload.note_commitment))]
    async fn add_note_payload(
        &mut self,
        note_payload: NotePayload,
        source: CommitmentSource,
    ) -> Result<()> {
        tracing::debug!(source = ?source);

        // 1. Insert it into the SCT, recording its note source. This fails
        // only when the block has no room for more commitments.
        let position = self
            .add_sct_commitment(note_payload.note_commitment, source.clone())
            .await
            .context("the block cannot hold more note commitments")?;

        // 2. Record it to be inserted into the compact block:
        let mut payloads = self.pending_note_payloads();
        payloads.push_back((position, note_payload, source));
        self.object_put(state_key::pending_notes(), payloads);
        Ok(())
    }

    fn pending_note_payloads(&self) -> im::Vector<(tct::Position, NotePayload, CommitmentSource)> {
        self.object_get(state_key::pending_notes())
            .unwrap_or_default()
    }
}

impl<T: StateWrite + ?Sized> NoteManager for T {}
