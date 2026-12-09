use anyhow::{ensure, Result};
use async_trait::async_trait;
use cnidarium::StateWrite;
use quartz_sct::component::clock::EpochRead;

use crate::component::action_handler::ActionHandler;
use crate::component::validator_handler::ValidatorDataRead;
use crate::component::SlashingData;
use crate::component::StateReadExt as _;
use crate::UndelegateClaim;

#[async_trait]
impl ActionHandler for UndelegateClaim {
    type CheckStatelessContext = ();
    async fn check_stateless(&self, _context: ()) -> Result<()> {
        // The claim is public; everything about it is checked against the
        // chain state when it executes.
        Ok(())
    }

    async fn check_and_execute<S: StateWrite>(&self, state: S) -> Result<()> {
        // These checks all formerly happened in the `check_historical` method,
        // if profiling shows that they cause a bottleneck we could (CAREFULLY)
        // move some of them back.

        let current_height = state.get_block_height().await?;
        let unbonding_start_height = self.body.unbonding_start_height;
        ensure!(
            current_height >= unbonding_start_height,
            "the unbonding start height must be less than or equal to the current height"
        );

        // Compute the unbonding height for the claim, and check that it is less than or equal to the current height.
        // If the pool is `Unbonded` or unbonding at an already elapsed height, we default to the current height.
        let computed_unbonding_height = state
            .compute_unbonding_height(&self.body.validator_identity, unbonding_start_height)
            .await?;
        // With no height of its own (the pool is already unbonded), the claim
        // is judged as of now, and must then carry a penalty recorded in the
        // current epoch as well: a validator can be slashed for misbehavior
        // after its pool has unbonded, and the unbonding tokens issued before
        // the rate was cut must not escape it by being claimed at once.
        //
        // Tokens whose own delay ran out before now were no longer at stake:
        // they are judged as of the height at which that delay ended.
        let matured_height = unbonding_start_height
            .saturating_add(state.get_stake_params().await?.unbonding_delay);
        let (allowed_unbonding_height, pool_already_unbonded) = match computed_unbonding_height {
            Some(height) => (height, false),
            None if matured_height <= current_height => (matured_height, false),
            None => (current_height, true),
        };

        let wait_blocks = allowed_unbonding_height.saturating_sub(current_height);

        ensure!(
            current_height >= allowed_unbonding_height,
            "cannot claim unbonding tokens before height {} (currently at {}, wait {} blocks)",
            allowed_unbonding_height,
            current_height,
            wait_blocks
        );

        let unbonding_epoch_start = state
            .get_epoch_by_height(self.body.unbonding_start_height)
            .await?;
        let unbonding_epoch_end = state.get_epoch_by_height(allowed_unbonding_height).await?;

        // This should never happen, but if it did we want to make sure that it wouldn't
        // crash the mempool.
        ensure!(
            unbonding_epoch_end.index >= unbonding_epoch_start.index,
            "unbonding epoch end must be greater than or equal to unbonding epoch start"
        );

        // Compute the penalty for the epoch range [unbonding_epoch_start, unbonding_epoch_end], and check
        // that it matches the penalty in the claim.
        let expected_penalty = state
            .compounded_penalty_over_range(
                &self.body.validator_identity,
                unbonding_epoch_start.index,
                if pool_already_unbonded {
                    unbonding_epoch_end.index.saturating_add(1)
                } else {
                    unbonding_epoch_end.index
                },
            )
            .await?;

        ensure!(
            self.body.penalty == expected_penalty,
            "penalty (kept_rate: {}) does not match expected penalty (kept_rate: {})",
            self.body.penalty.kept_rate(),
            expected_penalty.kept_rate(),
        );

        /* ---------- execution ----------- */
        // No state changes here - this action just converts one token to another

        Ok(())
    }
}
