//! When a validator uploads a definition with a new consensus key, the
//! consensus engine keeps using the previous key until the validator set
//! changes at the epoch boundary. Blocks signed with the previous key in the
//! meantime must count as signed, and blocks not signed at all as missed.

#[path = "common/stake_chain.rs"]
mod stake_chain;

use {
    quartz_sct::component::clock::EpochRead as _,
    quartz_stake::{component::validator_handler::ValidatorDataRead as _, validator::State},
    stake_chain::StakeChain,
};

/// Validator 1 rotates its key; validator 0 keeps the chain up.
const V: usize = 1;
const EPOCH_DURATION: u64 = 40;
const MISSED_BLOCKS_MAXIMUM: u64 = 10;

async fn start() -> anyhow::Result<StakeChain> {
    let mut chain = StakeChain::start(2, |genesis| {
        genesis.sct_content.sct_params.epoch_duration = EPOCH_DURATION;
        genesis.stake_content.stake_params.signed_blocks_window_len = 20;
        genesis.stake_content.stake_params.missed_blocks_maximum = MISSED_BLOCKS_MAXIMUM;
    })
    .await?;
    for _ in 0..3 {
        chain.block_signed_by_all().await;
    }
    Ok(chain)
}

async fn missed_blocks(chain: &StakeChain) -> anyhow::Result<usize> {
    let identity = chain.validators[V].identity;
    Ok(chain
        .snapshot()
        .get_validator_uptime(&identity)
        .await?
        .expect("uptime is tracked")
        .num_missed_blocks())
}

async fn state(chain: &StakeChain) -> anyhow::Result<State> {
    let identity = chain.validators[V].identity;
    Ok(chain
        .snapshot()
        .get_validator_state(&identity)
        .await?
        .expect("validator state"))
}

#[tokio::test]
async fn app_counts_blocks_signed_with_the_previous_key_after_a_rotation() -> anyhow::Result<()> {
    let mut chain = start().await?;
    let other = chain.validators[0].address;
    let old_address = chain.validators[V].address;
    let missed_before = missed_blocks(&chain).await?;

    let new_address = chain.rotate_consensus_key(V, 77).await?;
    assert_ne!(old_address, new_address);

    // V keeps signing every block with the key the consensus engine has: the
    // old one for the rest of the epoch and the two blocks after it, the new
    // one from then on.
    let first_epoch = chain.snapshot().get_current_epoch().await?;
    let switch_height = first_epoch.start_height + EPOCH_DURATION + 2;
    while chain.height < switch_height + 15 {
        // The commit in block `h` is for block `h - 1`.
        let address = if chain.height + 1 <= switch_height {
            old_address
        } else {
            new_address
        };
        chain.block(&[(other, true), (address, true)], vec![]).await;
        assert_eq!(
            state(&chain).await?,
            State::Active,
            "a validator that signs every block is not jailed (height {})",
            chain.height
        );
    }
    assert!(chain.snapshot().get_current_epoch().await?.index > first_epoch.index);
    assert_eq!(
        missed_blocks(&chain).await?,
        missed_before,
        "no block signed with either key counts as missed"
    );
    Ok(())
}

#[tokio::test]
async fn app_counts_blocks_signed_with_the_first_key_after_two_rotations() -> anyhow::Result<()> {
    let mut chain = start().await?;
    let other = chain.validators[0].address;
    let old_address = chain.validators[V].address;
    let missed_before = missed_blocks(&chain).await?;

    chain.rotate_consensus_key(V, 77).await?;
    chain.block(&[(other, true), (old_address, true)], vec![]).await;
    chain.rotate_consensus_key(V, 78).await?;

    // Still the same epoch: the consensus engine has only ever seen the
    // first key.
    for _ in 0..(2 * MISSED_BLOCKS_MAXIMUM) {
        chain.block(&[(other, true), (old_address, true)], vec![]).await;
        assert_eq!(state(&chain).await?, State::Active);
    }
    assert_eq!(missed_blocks(&chain).await?, missed_before);
    Ok(())
}

#[tokio::test]
async fn app_counts_missed_blocks_after_a_rotation() -> anyhow::Result<()> {
    let mut chain = start().await?;
    let other = chain.validators[0].address;
    let old_address = chain.validators[V].address;
    let missed_before = missed_blocks(&chain).await?;

    chain.rotate_consensus_key(V, 77).await?;

    // V stops signing. The consensus engine still lists its old key in each
    // commit, as absent.
    chain.block(&[(other, true), (old_address, false)], vec![]).await;
    chain.block(&[(other, true), (old_address, false)], vec![]).await;
    assert_eq!(
        missed_blocks(&chain).await?,
        missed_before + 2,
        "blocks the rotated validator did not sign are missed"
    );
    let mut blocks = 0;
    while state(&chain).await? != State::Jailed {
        assert!(
            blocks < MISSED_BLOCKS_MAXIMUM,
            "a rotated validator that stops signing is jailed like any other"
        );
        chain.block(&[(other, true), (old_address, false)], vec![]).await;
        blocks += 1;
    }
    Ok(())
}

#[tokio::test]
async fn app_does_not_credit_another_validators_signature() -> anyhow::Result<()> {
    let mut chain = start().await?;
    let other = chain.validators[0].address;
    let missed_before = missed_blocks(&chain).await?;

    chain.rotate_consensus_key(V, 77).await?;

    // A commit that contains neither of V's keys: the other validator's
    // signature must not be taken for V's.
    chain.block(&[(other, true)], vec![]).await;
    assert_eq!(missed_blocks(&chain).await?, missed_before + 1);
    Ok(())
}
