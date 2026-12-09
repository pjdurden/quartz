use std::sync::Arc;

use anyhow::{ensure, Result};
use async_trait::async_trait;
use cnidarium::{StateRead, StateWrite};
use cnidarium_component::ActionHandler;
use quartz_proto::{DomainType as _, StateWriteProto as _};
use quartz_sct::component::{
    source::SourceContext,
    tree::{SctManager, VerificationExt},
};
use quartz_txhash::TransactionContext;

use crate::{component::NoteManager, event, Transfer};

#[async_trait]
impl ActionHandler for Transfer {
    type CheckStatelessContext = TransactionContext;

    async fn check_stateless(&self, context: TransactionContext) -> Result<()> {
        ensure!(
            self.body.nullifiers[0] != self.body.nullifiers[1],
            "a transfer cannot use the same nullifier twice"
        );
        ensure!(
            self.body.pub_in == 0 || self.body.pub_out == 0,
            "a transfer moves value into the pool or out of it, not both"
        );
        // Proof verification is CPU-bound (a few milliseconds); keep it off the async workers.
        let transfer = self.clone();
        tokio::task::spawn_blocking(move || transfer.verify(&context.effect_hash)).await??;
        Ok(())
    }

    async fn check_historical<S: StateRead + 'static>(&self, state: Arc<S>) -> Result<()> {
        state.check_claimed_anchor(self.body.anchor).await
    }

    async fn check_and_execute<S: StateWrite>(&self, mut state: S) -> Result<()> {
        let source: quartz_sct::CommitmentSource =
            state.get_current_source().expect("source is set").into();

        for nullifier in self.body.nullifiers {
            // Checked against the live state, so a nullifier used earlier in
            // the same block (or the same transaction) is caught.
            state.check_nullifier_unspent(nullifier).await?;
            state.nullify(nullifier, source.clone()).await;
            state.record_proto(event::EventSpend { nullifier }.to_proto());
        }

        // Wallets read memos from the compact block, next to the notes.
        let memo: Vec<u8> = state
            .object_get(crate::state_key::current_memo())
            .unwrap_or_default();
        for mut payload in self.body.note_payloads() {
            payload.memo = memo.clone();
            let note_commitment = payload.note_commitment;
            state.add_note_payload(payload, source.clone()).await?;
            state.record_proto(event::EventOutput { note_commitment }.to_proto());
        }

        Ok(())
    }
}
