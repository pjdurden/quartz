use anyhow::Context as _;
use penumbra_sdk_asset::Value;
use penumbra_sdk_stake::{validator::ValidatorToml, IdentityKey};
use penumbra_sdk_transaction::Action;
use penumbra_sdk_txhash::TransactionId;

use crate::app::App;
use crate::format::format_value;

#[derive(Debug, clap::Subcommand)]
pub enum QueryCmd {
    /// Validators.
    #[clap(subcommand)]
    Validator(ValidatorQuery),
    /// The chain itself.
    #[clap(subcommand)]
    Chain(ChainQuery),
    /// Look up a transaction by its id.
    Tx {
        /// The transaction id (64 hex characters).
        hash: String,
    },
}

#[derive(Debug, clap::Subcommand)]
pub enum ValidatorQuery {
    /// List the validators.
    List {
        /// Include validators that are not in the active set.
        #[clap(short = 'i', long)]
        show_inactive: bool,
    },
    /// Show one validator's definition.
    Definition {
        /// The validator's identity key.
        identity_key: String,
    },
}

#[derive(Debug, clap::Subcommand)]
pub enum ChainQuery {
    /// The chain's parameters.
    Params,
    /// The chain's current height, epoch and gas prices.
    Info,
}

impl QueryCmd {
    pub async fn exec(&self, app: &mut App) -> anyhow::Result<()> {
        let node = app.node().await?;
        match self {
            QueryCmd::Validator(ValidatorQuery::List { show_inactive }) => {
                let mut validators = node.validators(*show_inactive).await?;
                // Most voting power first.
                validators.sort_by_key(|info| std::cmp::Reverse(info.status.voting_power));
                if validators.is_empty() {
                    println!("No validators.");
                }
                let cache = penumbra_sdk_asset::asset::Cache::with_known_assets();
                for info in validators {
                    let commission_bps: u64 = info
                        .validator
                        .funding_streams
                        .iter()
                        .map(|s| s.rate_bps() as u64)
                        .sum();
                    let power = Value {
                        amount: info.status.voting_power,
                        asset_id: *penumbra_sdk_asset::STAKING_TOKEN_ASSET_ID,
                    };
                    println!("{}", info.validator.identity_key);
                    println!("    name:         {}", info.validator.name);
                    println!(
                        "    state:        {}, {}",
                        info.status.state, info.status.bonding_state
                    );
                    println!("    voting power: {}", format_value(power, &cache));
                    println!(
                        "    commission:   {}.{:02}%",
                        commission_bps / 100,
                        commission_bps % 100
                    );
                }
            }
            QueryCmd::Validator(ValidatorQuery::Definition { identity_key }) => {
                let identity_key: IdentityKey = identity_key
                    .trim()
                    .parse()
                    .context("that is not a valid validator identity key")?;
                let info = node
                    .validator(identity_key)
                    .await?
                    .with_context(|| format!("the chain has no validator {identity_key}"))?;
                let definition: ValidatorToml = info.validator.into();
                println!("{}", toml::to_string_pretty(&definition)?);
            }
            QueryCmd::Chain(ChainQuery::Params) => {
                let params = node.app_parameters().await?;
                println!("{}", serde_json::to_string_pretty(&params)?);
            }
            QueryCmd::Chain(ChainQuery::Info) => {
                let params = node.app_parameters().await?;
                println!("Chain id:    {}", params.chain_id);
                // The height comes from the consensus engine, which may be
                // unreachable even when the node itself answers.
                match node.latest_height().await {
                    Ok(height) => {
                        println!("Height:      {height}");
                        let epoch = node.epoch_by_height(height).await?;
                        println!(
                            "Epoch:       {} (started at block {})",
                            epoch.index, epoch.start_height
                        );
                    }
                    Err(error) => println!("Height:      unavailable ({error:#})"),
                }
                let prices = node.gas_prices().await?;
                println!(
                    "Gas prices:  block space {}, compact block space {}, verification {}, execution {}",
                    prices.block_space_price,
                    prices.compact_block_space_price,
                    prices.verification_price,
                    prices.execution_price
                );
            }
            QueryCmd::Tx { hash } => {
                let id: TransactionId = hash
                    .trim()
                    .parse()
                    .context("that is not a valid transaction id")?;
                let found = node
                    .transaction(id)
                    .await?
                    .with_context(|| format!("the node does not know transaction {id}"))?;
                let tx = found.transaction;
                let cache = penumbra_sdk_asset::asset::Cache::with_known_assets();
                let parameters = &tx.transaction_body.transaction_parameters;
                println!("Transaction {id}");
                println!("    block:  {}", found.height);
                println!("    chain:  {}", parameters.chain_id);
                println!("    fee:    {}", format_value(parameters.fee.0, &cache));
                println!(
                    "    memo:   {}",
                    if tx.memo().is_some() {
                        "yes (encrypted)"
                    } else {
                        "none"
                    }
                );
                println!("    actions:");
                for action in tx.actions() {
                    match action {
                        Action::Transfer(transfer) => {
                            let body = &transfer.body;
                            let public = if body.pub_out > 0 {
                                let value = Value {
                                    amount: body.pub_out.into(),
                                    asset_id: body.asset_id,
                                };
                                format!(
                                    ", {} leaves the shielded pool",
                                    format_value(value, &cache)
                                )
                            } else if body.pub_in > 0 {
                                let value = Value {
                                    amount: body.pub_in.into(),
                                    asset_id: body.asset_id,
                                };
                                format!(
                                    ", {} enters the shielded pool",
                                    format_value(value, &cache)
                                )
                            } else {
                                String::new()
                            };
                            println!("      transfer (amounts and parties are private){public}");
                        }
                        Action::Delegate(delegate) => println!(
                            "      delegate {} to {}",
                            format_value(delegate.unbonded_value(), &cache),
                            delegate.validator_identity
                        ),
                        Action::Undelegate(undelegate) => println!(
                            "      undelegate {} delegation tokens from {}",
                            undelegate.delegation_amount, undelegate.validator_identity
                        ),
                        Action::UndelegateClaim(claim) => println!(
                            "      claim {} unbonding tokens of {}",
                            claim.body.unbonding_amount, claim.body.validator_identity
                        ),
                        Action::ValidatorDefinition(definition) => println!(
                            "      validator definition for {}",
                            definition.validator.identity_key
                        ),
                    }
                }
            }
        }
        Ok(())
    }
}
