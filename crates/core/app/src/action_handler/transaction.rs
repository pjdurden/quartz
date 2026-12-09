use std::sync::Arc;

use anyhow::Result;
use async_trait::async_trait;
use cnidarium::{StateRead, StateWrite};
use quartz_fee::component::FeePay as _;
use quartz_sct::component::source::SourceContext;
use quartz_transaction::{gas::GasCost as _, Transaction};
use quartz_txhash::{EffectingData as _, TransactionContext};
use tokio::task::JoinSet;
use tracing::{instrument, Instrument};

use super::AppActionHandler;

mod stateful;
mod stateless;

use self::stateful::tx_parameters_historical_check;
use stateless::{
    balance_is_zero, memo_is_present, public_action_count_is_valid, size_is_valid,
    transfer_count_is_valid,
};

#[async_trait]
impl AppActionHandler for Transaction {
    type CheckStatelessContext = ();

    // We only instrument the top-level `check_stateless`, so we get one span for each transaction.
    #[instrument(skip(self, _context))]
    async fn check_stateless(&self, _context: ()) -> Result<()> {
        // Cheap structural checks first, so that a malformed transaction is
        // refused before any proof is checked.
        size_is_valid(self)?;
        transfer_count_is_valid(self)?;
        public_action_count_is_valid(self)?;
        memo_is_present(self)?;
        // The balance rule is public: the actions must release exactly the
        // fee. Shielded value only enters or leaves through the declared
        // public amounts of transfers, whose proofs are checked below.
        balance_is_zero(self)?;

        // Transfer proofs commit to this hash, which covers every action, the
        // parameters and the memo. A proof lifted from another transaction
        // fails, and so does any change to this one.
        let context = TransactionContext {
            effect_hash: self.effect_hash(),
        };

        // Currently, we need to clone the component actions so that the spawned
        // futures can have 'static lifetimes. In the future, we could try to
        // use the yoke crate, but cloning is almost certainly not a big deal
        // for now.
        let mut action_checks = JoinSet::new();
        for (i, action) in self.actions().cloned().enumerate() {
            let context2 = context.clone();
            let span = action.create_span(i);
            action_checks
                .spawn(async move { action.check_stateless(context2).await }.instrument(span));
        }
        // Now check if any component action failed verification.
        while let Some(check) = action_checks.join_next().await {
            check??;
        }

        Ok(())
    }

    // We only instrument the top-level `check_stateful`, so we get one span for each transaction.
    #[instrument(skip(self, state))]
    async fn check_historical<S: StateRead + 'static>(&self, state: Arc<S>) -> Result<()> {
        let mut action_checks = JoinSet::new();

        // SAFETY: Transaction parameters (chain id, expiry height) against chain state
        // that cannot change during transaction execution.
        // The fee is _not_ checked here, but during execution.
        tx_parameters_historical_check(state.clone(), self).await?;
        // Currently, we need to clone the component actions so that the spawned
        // futures can have 'static lifetimes. In the future, we could try to
        // use the yoke crate, but cloning is almost certainly not a big deal
        // for now.
        for (i, action) in self.actions().cloned().enumerate() {
            let state2 = state.clone();
            let span = action.create_span(i);
            action_checks
                .spawn(async move { action.check_historical(state2).await }.instrument(span));
        }
        // Now check if any component action failed verification.
        while let Some(check) = action_checks.join_next().await {
            check??;
        }

        Ok(())
    }

    // We only instrument the top-level `execute`, so we get one span for each transaction.
    #[instrument(skip(self, state))]
    async fn check_and_execute<S: StateWrite>(&self, mut state: S) -> Result<()> {
        // While we have access to the full Transaction, hash it to
        // obtain a NoteSource we can cache for various actions.
        state.put_current_source(Some(self.id()));
        // The memo travels with the notes into the compact block.
        let memo: Vec<u8> = self.memo().map(|memo| memo.0.clone()).unwrap_or_default();
        state.object_put(quartz_shielded_pool::state_key::current_memo(), memo);

        // Check and record the transaction's fee payment,
        // before doing the rest of execution.
        let gas_used = self.gas_cost();
        let fee = self.transaction_body.transaction_parameters.fee;
        state.pay_fee(gas_used, fee).await?;

        for (i, action) in self.actions().enumerate() {
            let span = action.create_span(i);
            action
                .check_and_execute(&mut state)
                .instrument(span)
                .await?;
        }

        // Delete the note source, in case someone else tries to read it.
        state.put_current_source(None);
        state.object_delete(quartz_shielded_pool::state_key::current_memo());

        Ok(())
    }
}
