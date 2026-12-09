//! If every active validator leaves the active set in the same epoch, the
//! epoch must still end, so that validators waiting with enough stake are
//! promoted. There is nobody to reward for that epoch.

#[path = "common/stake_chain.rs"]
mod stake_chain;

use {
    quartz_sct::component::clock::EpochRead as _,
    quartz_stake::{
        component::validator_handler::ValidatorDataRead as _, validator::State, StateReadExt as _,
    },
    stake_chain::StakeChain,
};

#[tokio::test]
async fn app_survives_an_epoch_with_no_active_stake() -> anyhow::Result<()> {
    // Two validators and room for one: after the first epoch one is active
    // and the other waits.
    let mut chain = StakeChain::start(2, |genesis| {
        genesis.sct_content.sct_params.epoch_duration = 5;
        genesis.stake_content.stake_params.active_validator_limit = 1;
    })
    .await?;
    while chain.snapshot().get_current_epoch().await?.index == 0 {
        chain.block_signed_by_all().await;
    }
    let mut active = None;
    let mut waiting = None;
    for (index, validator) in chain.validators.iter().enumerate() {
        match chain
            .snapshot()
            .get_validator_state(&validator.identity)
            .await?
        {
            Some(State::Active) => active = Some(index),
            Some(State::Inactive) => waiting = Some(index),
            other => anyhow::bail!("unexpected validator state {other:?}"),
        }
    }
    let (active, waiting) = (
        active.expect("one validator is active"),
        waiting.expect("one validator waits"),
    );
    let waiting_identity = chain.validators[waiting].identity;
    let active_identity = chain.validators[active].identity;

    // The only active validator is disabled by its operator.
    chain
        .upload_definition(active, |definition| {
            definition.enabled = false;
            Vec::new()
        })
        .await?;

    // The epoch ends with no active stake at all. This used to panic.
    let epoch = chain.snapshot().get_current_epoch().await?.index;
    while chain.snapshot().get_current_epoch().await?.index == epoch {
        chain.block_signed_by_all().await;
    }

    let snapshot = chain.snapshot();
    assert_eq!(
        snapshot.get_validator_state(&active_identity).await?,
        Some(State::Disabled)
    );
    assert_eq!(
        snapshot.get_validator_state(&waiting_identity).await?,
        Some(State::Active),
        "the waiting validator takes over"
    );
    assert!(
        snapshot
            .get_validator_power(&waiting_identity)
            .await?
            .expect("voting power")
            .value()
            > 0
    );
    assert_eq!(
        snapshot.get_current_base_rate().await?.base_reward_rate,
        0u128.into(),
        "nobody is rewarded for an epoch without active stake"
    );

    // The chain carries on through further epochs.
    let epoch = chain.snapshot().get_current_epoch().await?.index;
    while chain.snapshot().get_current_epoch().await?.index < epoch + 2 {
        chain.block_signed_by_all().await;
    }
    assert_eq!(
        chain
            .snapshot()
            .get_validator_state(&waiting_identity)
            .await?,
        Some(State::Active)
    );
    Ok(())
}
