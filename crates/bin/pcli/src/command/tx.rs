use anyhow::Context as _;
use quartz_asset::{Value, STAKING_TOKEN_ASSET_ID, STAKING_TOKEN_DENOM};
use quartz_keys::Address;
use quartz_stake::{validator::BondingState, DelegationToken, IdentityKey, UnbondingToken};
use rand_core::OsRng;

use crate::app::App;
use crate::format::{format_value, is_bare_number, parse_value};

#[derive(Debug, clap::Subcommand)]
pub enum TxCmd {
    /// Pay someone.
    Send {
        /// How much to send. A bare number means whole staking tokens (`1.5`);
        /// other assets are written with their denomination.
        amount: String,
        /// The recipient's address.
        #[clap(long, required_unless_present = "to-file", conflicts_with = "to-file")]
        to: Option<String>,
        /// A file containing the recipient's address (addresses are long).
        #[clap(long)]
        to_file: Option<std::path::PathBuf>,
        /// A short message only the recipient can read.
        #[clap(long)]
        memo: Option<String>,
    },
    /// Merge the wallet's small notes into fewer, larger ones.
    ///
    /// One transaction can spend at most eight notes, so a wallet with many
    /// small notes needs this before it can make a large payment.
    Sweep,
    /// Stake with a validator.
    Delegate {
        /// How many staking tokens to delegate.
        amount: String,
        /// The identity key of the validator.
        #[clap(long)]
        to: String,
    },
    /// Start withdrawing stake from a validator.
    ///
    /// The stake becomes unbonding tokens, which `undelegate-claim` turns
    /// back into staking tokens once the unbonding period is over.
    Undelegate {
        /// How many delegation tokens to undelegate: a bare number, or a
        /// number followed by the delegation token's denomination.
        amount: String,
        /// The identity key of the validator, when the amount is a bare
        /// number and the wallet is staked with more than one validator.
        #[clap(long)]
        from: Option<String>,
    },
    /// Collect stake that has finished unbonding.
    UndelegateClaim,
}

impl TxCmd {
    pub async fn exec(&self, app: &mut App) -> anyhow::Result<()> {
        // Fail early on a view-only wallet, before any network traffic.
        app.spend_key()?;
        app.sync().await?;

        match self {
            TxCmd::Send {
                amount,
                to,
                to_file,
                memo,
            } => {
                let value = parse_value(amount)?;
                let to = match (to, to_file) {
                    (Some(to), _) => to.clone(),
                    (None, Some(path)) => std::fs::read_to_string(path)
                        .with_context(|| format!("could not read {}", path.display()))?,
                    (None, None) => anyhow::bail!("give the recipient with --to or --to-file"),
                };
                let to: Address = to
                    .trim()
                    .parse()
                    .context("the recipient is not a valid address")?;
                let memo = memo.clone();
                let plan = app
                    .plan(|planner| planner.send(&mut OsRng, &to, value, memo))
                    .await?;
                app.submit(plan).await?;
            }
            TxCmd::Sweep => {
                let mut merged_any = false;
                loop {
                    let plans = app.plan(|planner| planner.sweep(&mut OsRng)).await?;
                    if plans.is_empty() {
                        break;
                    }
                    merged_any = true;
                    // One transaction per sync: transactions planned together
                    // name the same tree root, which would link them.
                    let plan = plans.into_iter().next().expect("not empty");
                    app.submit(plan).await?;
                }
                if merged_any {
                    println!("Done: the wallet's notes are merged.");
                } else {
                    println!("Nothing to merge.");
                }
            }
            TxCmd::Delegate { amount, to } => {
                let value = parse_value(amount)?;
                anyhow::ensure!(
                    value.asset_id == *STAKING_TOKEN_ASSET_ID,
                    "only the staking token ({}) can be delegated",
                    STAKING_TOKEN_DENOM.default_unit()
                );
                let validator: IdentityKey = to
                    .trim()
                    .parse()
                    .context("that is not a valid validator identity key")?;
                let node = app.node().await?;
                let rate_data = node.validator_rate(validator).await?;
                let epoch = node.epoch_by_height(app.state()?.next_height()).await?;
                let plan = app
                    .plan(|planner| planner.delegate(&mut OsRng, &rate_data, epoch, value.amount))
                    .await?;
                // So the new tokens are shown by name from now on.
                let token = DelegationToken::new(validator);
                app.state()?
                    .register_denom(&token.denom().base_denom().denom);
                app.submit(plan).await?;
            }
            TxCmd::Undelegate { amount, from } => {
                let (validator, delegation_amount) = resolve_undelegation(app, amount, from)?;
                let node = app.node().await?;
                let rate_data = node.validator_rate(validator).await?;
                let epoch = node.epoch_by_height(app.state()?.next_height()).await?;
                let plan = app
                    .plan(|planner| {
                        planner.undelegate(&mut OsRng, &rate_data, epoch, delegation_amount)
                    })
                    .await?;
                let token = UnbondingToken::new(validator, epoch.start_height);
                app.state()?
                    .register_denom(&token.denom().base_denom().denom);
                app.submit(plan).await?;
                println!(
                    "The stake is now unbonding. Run `pcli tx undelegate-claim` once the \
                     unbonding period is over to get the staking tokens back."
                );
            }
            TxCmd::UndelegateClaim => claim_all(app).await?,
        }
        Ok(())
    }
}

/// Works out which validator to undelegate from, and how many delegation tokens.
fn resolve_undelegation(
    app: &mut App,
    amount: &str,
    from: &Option<String>,
) -> anyhow::Result<(IdentityKey, quartz_num::Amount)> {
    let state = app.state()?;
    let cache = state.asset_cache();
    let from: Option<IdentityKey> = from
        .as_ref()
        .map(|text| {
            text.trim()
                .parse()
                .context("that is not a valid validator identity key")
        })
        .transpose()?;

    if !is_bare_number(amount) {
        // The denomination names the validator.
        let value: Value = parse_value(amount)?;
        let token: DelegationToken = cache
            .get(&value.asset_id)
            .cloned()
            .context("the wallet holds no such asset")?
            .try_into()
            .context("that is not a delegation token; only delegation tokens can be undelegated")?;
        if let Some(from) = from {
            anyhow::ensure!(
                from == token.validator(),
                "the amount's denomination and --from name different validators"
            );
        }
        return Ok((token.validator(), value.amount));
    }

    let validator = match from {
        Some(validator) => validator,
        None => {
            // A bare number is unambiguous if the wallet stakes with one validator.
            let held: Vec<IdentityKey> = state
                .balances()
                .keys()
                .filter_map(|id| cache.get(id).cloned())
                .filter_map(|metadata| DelegationToken::try_from(metadata).ok())
                .map(|token| token.validator())
                .collect();
            match held.as_slice() {
                [validator] => *validator,
                [] => anyhow::bail!("the wallet holds no delegation tokens"),
                _ => anyhow::bail!(
                    "the wallet is staked with several validators; say which one with --from"
                ),
            }
        }
    };
    let unit = DelegationToken::new(validator).default_unit();
    let delegation_amount = unit
        .parse_value(amount.trim())
        .with_context(|| format!("'{amount}' is not a valid amount"))?;
    Ok((validator, delegation_amount))
}

/// Claims every kind of unbonding token the wallet holds that is ready.
async fn claim_all(app: &mut App) -> anyhow::Result<()> {
    let node = app.node().await?;
    let unbonding_delay = node
        .app_parameters()
        .await?
        .stake_params
        .context("the node returned no staking parameters")?
        .unbonding_delay;

    // A wallet restored from its seed phrase holds unbonding tokens it has
    // no names for. Claiming is public anyway, so ask the node here.
    for id in app.state()?.unnamed_assets() {
        if let Ok(Some(metadata)) = node.asset_metadata(id).await {
            app.state()?
                .register_denom(&metadata.base_denom().denom);
        }
    }

    // The unbonding tokens the wallet holds, oldest first.
    let mut tokens: Vec<UnbondingToken> = {
        let state = app.state()?;
        let cache = state.asset_cache();
        state
            .balances()
            .keys()
            .filter_map(|id| cache.get(id).cloned())
            .filter_map(|metadata| UnbondingToken::try_from(metadata).ok())
            .collect()
    };
    tokens.sort_by_key(|token| token.unbonding_start_height());
    if tokens.is_empty() {
        println!("The wallet holds no unbonding tokens.");
        return Ok(());
    }

    for token in tokens {
        let validator = token.validator();
        let start_height = token.unbonding_start_height();
        // A wallet with many notes of one token needs more than one transaction.
        loop {
            let (next_height, held, cache) = {
                let state = app.state()?;
                (
                    state.next_height(),
                    state.balance_of(token.id()),
                    state.asset_cache(),
                )
            };
            if held == 0 {
                break;
            }

            // When the chain lets this token be claimed. This mirrors the
            // chain's own rule: stake with a bonded validator waits out the
            // unbonding delay; stake with a validator that is itself
            // unbonding is free when the validator is, if that is sooner;
            // stake with an unbonded validator is free at once.
            let delay_end = start_height.saturating_add(unbonding_delay);
            let claimable_at = match node.validator_status(validator).await?.bonding_state {
                BondingState::Bonded => delay_end,
                BondingState::Unbonding { unbonds_at_height }
                    if unbonds_at_height > start_height =>
                {
                    unbonds_at_height.min(delay_end)
                }
                BondingState::Unbonding { .. } | BondingState::Unbonded => next_height,
            };
            let value = Value {
                amount: held.into(),
                asset_id: token.id(),
            };
            if claimable_at > next_height {
                println!(
                    "{} can be claimed from block {claimable_at} ({} blocks from now).",
                    format_value(value, &cache),
                    claimable_at - next_height
                );
                break;
            }

            // The penalty is whatever slashing the validator suffered while
            // the tokens were unbonding; the chain checks it against its records.
            let start_epoch = node.epoch_by_height(start_height).await?;
            let end_epoch = node.epoch_by_height(claimable_at).await?;
            let penalty = node
                .validator_penalty(validator, start_epoch.index, end_epoch.index)
                .await?;

            println!("Claiming {}...", format_value(value, &cache));
            let plan = app
                .plan(|planner| {
                    planner.undelegate_claim(&mut OsRng, validator, start_height, penalty)
                })
                .await?;
            app.submit(plan).await?;
        }
    }
    Ok(())
}
