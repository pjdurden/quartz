//! A validator can be shown to have equivocated after it left the active set:
//! it was jailed for downtime, or its operator disabled it just before
//! double-signing (the consensus engine keeps it in the set for two more
//! blocks). Its delegators must be slashed all the same.

#[path = "common/stake_chain.rs"]
mod stake_chain;

use {
    cnidarium::StateDelta,
    cnidarium_component::ActionHandler as _,
    quartz_sct::{component::clock::EpochRead as _, epoch::Epoch},
    quartz_stake::{
        component::{
            validator_handler::ValidatorDataRead as _, ConsensusIndexRead as _, SlashingData as _,
        },
        rate::RateData,
        validator::{BondingState, State},
        Penalty, UndelegateClaim, UndelegateClaimBody,
    },
    stake_chain::{StakeChain, GENESIS_DELEGATION},
};

/// Validator 1 is the offender in both tests; validator 0 keeps the chain up.
const V: usize = 1;

/// Runs the block that carries the evidence against `V`, then checks that the
/// penalty reaches everybody who held stake with `V` in `epoch`, the epoch of
/// that block, whose rate for `V` was `rate_before`.
async fn evidence_slashes(
    chain: &mut StakeChain,
    commit: &[([u8; 20], bool)],
    epoch: Epoch,
    rate_before: RateData,
) -> anyhow::Result<()> {
    let identity = chain.validators[V].identity;
    let evidence = chain.validators[V].equivocation();
    let misbehavior = Penalty::from_bps_squared(
        chain
            .snapshot()
            .get_stake_params()
            .await?
            .slashing_penalty_misbehavior,
    );
    use quartz_stake::StateReadExt as _;

    chain.block(commit, vec![evidence.clone()]).await;
    let snapshot = chain.snapshot();
    assert_eq!(
        snapshot.get_current_epoch().await?,
        epoch,
        "the evidence block belongs to the epoch the test prepared"
    );
    assert_eq!(
        snapshot.get_validator_state(&identity).await?,
        Some(State::Tombstoned)
    );
    assert_eq!(
        snapshot.get_validator_bonding_state(&identity).await,
        Some(BondingState::Unbonded)
    );
    assert_eq!(
        snapshot.get_penalty_in_epoch(&identity, epoch.index).await,
        Some(misbehavior),
        "the penalty is recorded once, in the epoch of the evidence"
    );

    // Stake undelegated during that epoch left at the rate from before the
    // slash, so its claim must carry the penalty. This is what a claim sees
    // in the evidence block itself...
    let unbonding_amount = rate_before.unbonded_amount(GENESIS_DELEGATION.into());
    let claim = |penalty| UndelegateClaim {
        body: UndelegateClaimBody {
            validator_identity: identity,
            penalty,
            unbonding_amount,
            unbonding_start_height: epoch.start_height,
        },
    };
    let no_penalty = Penalty::from_percent(0);
    assert!(
        claim(no_penalty)
            .check_and_execute(StateDelta::new(chain.snapshot()))
            .await
            .is_err(),
        "a claim without the penalty must be refused in the epoch of the evidence"
    );
    claim(misbehavior)
        .check_and_execute(StateDelta::new(chain.snapshot()))
        .await
        .expect("a claim with the penalty is accepted in the epoch of the evidence");

    // ... and the evidence ends that epoch at once, cutting the exchange rate.
    let commit_without_v: Vec<_> = commit
        .iter()
        .copied()
        .filter(|(address, _)| *address != chain.validators[V].address)
        .collect();
    chain.block(&commit_without_v, vec![]).await;
    let snapshot = chain.snapshot();
    let next_epoch = snapshot.get_current_epoch().await?;
    assert_eq!(
        next_epoch.index,
        epoch.index + 1,
        "evidence of misbehavior ends the epoch"
    );
    let slashed_rate = snapshot
        .get_validator_rate(&identity)
        .await?
        .expect("rate data");
    assert_eq!(
        slashed_rate,
        rate_before.slash(misbehavior),
        "the penalty is applied to the exchange rate when the epoch ends"
    );
    assert!(
        !snapshot.get_consensus_set().await?.contains(&identity),
        "a tombstoned validator does not stay in the consensus set index"
    );

    // In the next epoch: the old unbonding tokens still owe the penalty...
    assert!(claim(no_penalty)
        .check_and_execute(StateDelta::new(chain.snapshot()))
        .await
        .is_err());
    claim(misbehavior)
        .check_and_execute(StateDelta::new(chain.snapshot()))
        .await
        .expect("a claim with the penalty is accepted in the next epoch");
    // ... while stake undelegated now, at the slashed rate, is not penalized
    // a second time.
    let undelegate = slashed_rate.build_undelegate(next_epoch, GENESIS_DELEGATION.into());
    let mut fork = StateDelta::new(chain.snapshot());
    undelegate.check_and_execute(&mut fork).await?;
    UndelegateClaim {
        body: UndelegateClaimBody {
            validator_identity: identity,
            penalty: no_penalty,
            unbonding_amount: undelegate.unbonded_amount,
            unbonding_start_height: next_epoch.start_height,
        },
    }
    .check_and_execute(&mut fork)
    .await
    .expect("stake leaving at the slashed rate pays no further penalty");

    // More evidence for the same offence (signatures are randomized, so there
    // can be many distinct items) changes nothing, and evidence naming an
    // unknown address is ignored.
    let mut unknown = evidence.clone();
    unknown.validator.address = [9u8; 20];
    chain
        .block(&commit_without_v, vec![evidence, unknown])
        .await;
    let snapshot = chain.snapshot();
    assert_eq!(
        snapshot.get_penalty_in_epoch(&identity, epoch.index).await,
        Some(misbehavior)
    );
    let epoch_now = snapshot.get_current_epoch().await?;
    assert_eq!(
        snapshot.get_penalty_in_epoch(&identity, epoch_now.index).await,
        None
    );
    assert_eq!(
        snapshot.get_validator_rate(&identity).await?,
        Some(slashed_rate)
    );
    Ok(())
}

#[tokio::test]
async fn app_slashes_a_validator_tombstoned_while_jailed() -> anyhow::Result<()> {
    let mut chain = StakeChain::start(2, |genesis| {
        genesis.sct_content.sct_params.epoch_duration = 20;
        genesis.stake_content.stake_params.signed_blocks_window_len = 5;
        genesis.stake_content.stake_params.missed_blocks_maximum = 3;
        genesis.stake_content.stake_params.unbonding_delay = 1000;
    })
    .await?;
    let identity = chain.validators[V].identity;
    let commit = [
        (chain.validators[0].address, true),
        (chain.validators[V].address, false),
    ];

    // V never signs, and is jailed for it.
    while chain.snapshot().get_validator_state(&identity).await? != Some(State::Jailed) {
        assert!(chain.height < 10, "V should have been jailed by now");
        chain.block(&commit, vec![]).await;
    }
    // The next epoch begins; the downtime penalty is now in V's rate.
    chain.block(&commit, vec![]).await;
    let snapshot = chain.snapshot();
    let epoch = snapshot.get_current_epoch().await?;
    let rate = snapshot.get_validator_rate(&identity).await?.expect("rate");
    assert!(!snapshot.get_consensus_set().await?.contains(&identity));

    evidence_slashes(&mut chain, &commit, epoch, rate).await
}

#[tokio::test]
async fn app_slashes_a_validator_tombstoned_while_disabled() -> anyhow::Result<()> {
    let mut chain = StakeChain::start(2, |genesis| {
        genesis.sct_content.sct_params.epoch_duration = 10;
        genesis.stake_content.stake_params.unbonding_delay = 1000;
    })
    .await?;
    let identity = chain.validators[V].identity;
    for _ in 0..3 {
        chain.block_signed_by_all().await;
    }

    // V's operator disables the validator...
    chain
        .upload_definition(V, |definition| {
            definition.enabled = false;
            Vec::new()
        })
        .await?;
    assert_eq!(
        chain.snapshot().get_validator_state(&identity).await?,
        Some(State::Disabled)
    );
    // ... the epoch ends, and V is out of the consensus set index.
    let first_epoch = chain.snapshot().get_current_epoch().await?.index;
    while chain.snapshot().get_current_epoch().await?.index == first_epoch {
        chain.block_signed_by_all().await;
    }
    let snapshot = chain.snapshot();
    let epoch = snapshot.get_current_epoch().await?;
    let rate = snapshot.get_validator_rate(&identity).await?.expect("rate");
    assert!(!snapshot.get_consensus_set().await?.contains(&identity));

    // Evidence of a double-sign from V's last blocks in the set arrives.
    let commit = [
        (chain.validators[0].address, true),
        (chain.validators[V].address, true),
    ];
    evidence_slashes(&mut chain, &commit, epoch, rate).await
}
