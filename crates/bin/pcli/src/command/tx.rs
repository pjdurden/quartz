use std::{
    fs::{self, File},
    path::PathBuf,
};

use anyhow::{Context, Result};
use clap::Parser;
use decaf377::{Fq, Fr};
use rand_core::OsRng;

use penumbra_sdk_asset::{Value, STAKING_TOKEN_ASSET_ID};
use penumbra_sdk_fee::FeeTier;
use penumbra_sdk_keys::{keys::AddressIndex, Address};
use penumbra_sdk_proto::core::app::v1::{
    query_service_client::QueryServiceClient as AppQueryServiceClient, AppParametersRequest,
};
use penumbra_sdk_proto::{
    core::component::{
        sct::v1::{
            query_service_client::QueryServiceClient as SctQueryServiceClient, EpochByHeightRequest,
        },
        stake::v1::{
            query_service_client::QueryServiceClient as StakeQueryServiceClient,
            ValidatorPenaltyRequest, ValidatorStatusRequest,
        },
    },
    view::v1::GasPricesRequest,
};
use penumbra_sdk_stake::{
    rate::RateData,
    validator::{self},
};
use penumbra_sdk_stake::{
    DelegationToken, IdentityKey, Penalty, UnbondingToken, UndelegateClaimPlan,
};
use penumbra_sdk_transaction::Transaction;
use penumbra_sdk_view::{SpendableNoteRecord, ViewClient};
use penumbra_sdk_wallet::plan::{self, Planner};

use crate::App;


#[derive(Debug, Parser)]
pub struct TxCmdWithOptions {
    /// If present, a file to save the transaction to instead of broadcasting it
    #[clap(long)]
    pub offline: Option<PathBuf>,
    #[clap(subcommand)]
    pub cmd: TxCmd,
}

impl TxCmdWithOptions {
    /// Determine if this command requires a network sync before it executes.
    pub fn offline(&self) -> bool {
        self.cmd.offline()
    }

    pub async fn exec(&self, app: &mut App) -> Result<()> {
        app.save_transaction_here_instead = self.offline.clone();
        self.cmd.exec(app).await
    }
}

#[derive(Debug, clap::Subcommand)]
pub enum TxCmd {
    /// Send funds to a Penumbra address.
    #[clap(display_order = 100)]
    Send {
        /// The destination address to send funds to.
        #[clap(long, display_order = 100)]
        to: String,
        /// The amounts to send, written as typed values 1.87penumbra, 12cubes, etc.
        values: Vec<String>,
        /// Only spend funds originally received by the given account.
        #[clap(long, default_value = "0", display_order = 300)]
        source: u32,
        /// Optional. Set the transaction's memo field to the provided text.
        #[clap(long)]
        memo: Option<String>,
        /// The selected fee tier to multiply the fee amount by.
        #[clap(short, long, default_value_t)]
        fee_tier: FeeTier,
    },
    /// Deposit stake into a validator's delegation pool.
    #[clap(display_order = 200)]
    Delegate {
        /// The identity key of the validator to delegate to.
        #[clap(long, display_order = 100)]
        to: String,
        /// The amount of stake to delegate.
        amount: String,
        /// Only spend funds originally received by the given account.
        #[clap(long, default_value = "0", display_order = 300)]
        source: u32,
        /// The selected fee tier to multiply the fee amount by.
        #[clap(short, long, default_value_t)]
        fee_tier: FeeTier,
    },
    /// Delegate to many validators in a single transaction.
    #[clap(display_order = 200)]
    DelegateMany {
        /// A path to a CSV file of (validator identity, UM amount) pairs.
        ///
        /// The amount is in UM, not upenumbra.
        #[clap(long, display_order = 100)]
        csv_path: String,
        /// Only spend funds originally received by the given account.
        #[clap(long, default_value = "0", display_order = 300)]
        source: u32,
        /// The selected fee tier to multiply the fee amount by.
        #[clap(short, long, default_value_t)]
        fee_tier: FeeTier,
    },
    /// Withdraw stake from a validator's delegation pool.
    #[clap(display_order = 200)]
    Undelegate {
        /// The amounts of delegation tokens to undelegate.
        #[clap(required = true)]
        amounts: Vec<String>,
        /// Only spend funds originally received by the given account.
        #[clap(long, default_value = "0", display_order = 300)]
        source: u32,
        /// The selected fee tier to multiply the fee amount by.
        #[clap(short, long, default_value_t)]
        fee_tier: FeeTier,
    },
    /// Claim any undelegations that have finished unbonding.
    #[clap(display_order = 200)]
    UndelegateClaim {
        /// The selected fee tier to multiply the fee amount by.
        #[clap(short, long, default_value_t)]
        fee_tier: FeeTier,
    },
    /// Consolidate many small notes into a few larger notes.
    ///
    /// Since Penumbra transactions reveal their arity (how many spends,
    /// outputs, etc), but transactions are unlinkable from each other, it is
    /// slightly preferable to sweep small notes into larger ones in an isolated
    /// "sweep" transaction, rather than at the point that they should be spent.
    ///
    /// Currently, only zero-fee sweep transactions are implemented.
    #[clap(display_order = 990)]
    Sweep,
    /// Broadcast a saved transaction to the network
    #[clap(display_order = 1000)]
    Broadcast {
        /// The transaction to be broadcast
        transaction: PathBuf,
    },
}

impl TxCmd {
    /// Determine if this command requires a network sync before it executes.
    pub fn offline(&self) -> bool {
        match self {
            TxCmd::Send { .. } => false,
            TxCmd::Sweep { .. } => false,
            TxCmd::Delegate { .. } => false,
            TxCmd::DelegateMany { .. } => false,
            TxCmd::Undelegate { .. } => false,
            TxCmd::UndelegateClaim { .. } => false,
            TxCmd::Broadcast { .. } => false,
        }
    }

    pub async fn exec(&self, app: &mut App) -> Result<()> {
        // TODO: use a command line flag to determine the fee token,
        // and pull the appropriate GasPrices out of this rpc response,
        // the rest should follow
        // TODO: fetching this here means that no tx commands
        // can be run in offline mode, which is a bit annoying
        let gas_prices = app
            .view
            .as_mut()
            .context("view service must be initialized")?
            .gas_prices(GasPricesRequest {})
            .await?
            .into_inner()
            .gas_prices
            .expect("gas prices must be available")
            .try_into()?;

        match self {
            TxCmd::Send {
                values,
                to,
                source: from,
                memo,
                fee_tier,
            } => {
                // Parse all of the values provided.
                let values = values
                    .iter()
                    .map(|v| v.parse())
                    .collect::<Result<Vec<Value>, _>>()?;
                let to = to
                    .parse::<Address>()
                    .map_err(|_| anyhow::anyhow!("address is invalid"))?;

                let mut planner = Planner::new(OsRng);

                planner
                    .set_gas_prices(gas_prices)
                    .set_fee_tier((*fee_tier).into());
                for value in values.iter().cloned() {
                    planner.output(value, to.clone());
                }
                let plan = planner
                    .memo(memo.clone().unwrap_or_default())
                    .plan(
                        app.view
                            .as_mut()
                            .context("view service must be initialized")?,
                        AddressIndex::new(*from),
                    )
                    .await
                    .context("can't build send transaction")?;
                app.build_and_submit_transaction(plan).await?;
            }
            TxCmd::Sweep => loop {
                let plans = plan::sweep(
                    app.view
                        .as_mut()
                        .context("view service must be initialized")?,
                    OsRng,
                )
                .await?;
                let num_plans = plans.len();

                for (i, plan) in plans.into_iter().enumerate() {
                    println!("building sweep {i} of {num_plans}");
                    app.build_and_submit_transaction(plan).await?;
                }
                if num_plans == 0 {
                    println!("finished sweeping");
                    break;
                }
            },
            TxCmd::Delegate {
                to,
                amount,
                source,
                fee_tier,
            } => {
                let unbonded_amount = {
                    let Value { amount, asset_id } = amount.parse::<Value>()?;
                    if asset_id != *STAKING_TOKEN_ASSET_ID {
                        anyhow::bail!("staking can only be done with the staking token");
                    }
                    amount
                };

                let to = to.parse::<IdentityKey>()?;

                let mut stake_client = StakeQueryServiceClient::new(app.pd_channel().await?);
                let rate_data: RateData = stake_client
                    .current_validator_rate(tonic::Request::new(to.into()))
                    .await?
                    .into_inner()
                    .try_into()?;

                let mut sct_client = SctQueryServiceClient::new(app.pd_channel().await?);
                let latest_sync_height = app.view().status().await?.full_sync_height;
                let epoch = sct_client
                    .epoch_by_height(EpochByHeightRequest {
                        height: latest_sync_height,
                    })
                    .await?
                    .into_inner()
                    .epoch
                    .expect("epoch must be available")
                    .into();

                let mut planner = Planner::new(OsRng);
                planner
                    .set_gas_prices(gas_prices)
                    .set_fee_tier((*fee_tier).into());
                let plan = planner
                    .delegate(epoch, unbonded_amount, rate_data)
                    .plan(app.view(), AddressIndex::new(*source))
                    .await
                    .context("can't plan delegation, try running pcli tx sweep and try again")?;

                app.build_and_submit_transaction(plan).await?;
            }
            TxCmd::DelegateMany {
                csv_path,
                source,
                fee_tier,
            } => {
                let mut stake_client = StakeQueryServiceClient::new(app.pd_channel().await?);

                let mut sct_client = SctQueryServiceClient::new(app.pd_channel().await?);
                let latest_sync_height = app.view().status().await?.full_sync_height;
                let epoch = sct_client
                    .epoch_by_height(EpochByHeightRequest {
                        height: latest_sync_height,
                    })
                    .await?
                    .into_inner()
                    .epoch
                    .expect("epoch must be available")
                    .into();

                let mut planner = Planner::new(OsRng);
                planner
                    .set_gas_prices(gas_prices)
                    .set_fee_tier((*fee_tier).into());

                let file = File::open(csv_path).context("can't open CSV file")?;
                let mut reader = csv::ReaderBuilder::new()
                    .has_headers(false) // Don't skip any rows
                    .from_reader(file);
                for result in reader.records() {
                    let record = result?;
                    let validator_identity: IdentityKey = record[0].parse()?;

                    let rate_data: RateData = stake_client
                        .current_validator_rate(tonic::Request::new(validator_identity.into()))
                        .await?
                        .into_inner()
                        .try_into()?;

                    let typed_amount_str = format!("{}penumbra", &record[1]);

                    let unbonded_amount = {
                        let Value { amount, asset_id } = typed_amount_str.parse::<Value>()?;
                        if asset_id != *STAKING_TOKEN_ASSET_ID {
                            anyhow::bail!("staking can only be done with the staking token");
                        }
                        amount
                    };

                    planner.delegate(epoch, unbonded_amount, rate_data);
                }

                let plan = planner
                    .plan(app.view(), AddressIndex::new(*source))
                    .await
                    .context("can't plan delegation, try running pcli tx sweep and try again")?;

                app.build_and_submit_transaction(plan).await?;
            }
            TxCmd::Undelegate {
                amounts,
                source,
                fee_tier,
            } => {
                let mut sct_client = SctQueryServiceClient::new(app.pd_channel().await?);
                let latest_sync_height = app.view().status().await?.full_sync_height;
                let epoch = sct_client
                    .epoch_by_height(EpochByHeightRequest {
                        height: latest_sync_height,
                    })
                    .await?
                    .into_inner()
                    .epoch
                    .expect("epoch must be available")
                    .into();

                let mut planner = Planner::new(OsRng);
                planner
                    .set_gas_prices(gas_prices)
                    .set_fee_tier((*fee_tier).into());

                let mut stake_client = StakeQueryServiceClient::new(app.pd_channel().await?);

                for amount in amounts {
                    let delegation_value @ Value {
                        amount: _,
                        asset_id,
                    } = amount.parse::<Value>()?;

                    // TODO: it's awkward that we can't just pull the denom out of the `amount` string we were already given
                    let delegation_token: DelegationToken = app
                        .view()
                        .assets()
                        .await?
                        .get(&asset_id)
                        .ok_or_else(|| anyhow::anyhow!("unknown asset id {}", asset_id))?
                        .clone()
                        .try_into()
                        .context("could not parse supplied denomination as a delegation token")?;

                    let from = delegation_token.validator();

                    let rate_data: RateData = stake_client
                        .current_validator_rate(tonic::Request::new(from.into()))
                        .await?
                        .into_inner()
                        .try_into()?;

                    planner.undelegate(epoch, delegation_value.amount, rate_data);
                }

                let plan = planner
                    .plan(
                        app.view
                            .as_mut()
                            .context("view service must be initialized")?,
                        AddressIndex::new(*source),
                    )
                    .await
                    .context("can't build undelegate plan")?;

                app.build_and_submit_transaction(plan).await?;
            }
            TxCmd::UndelegateClaim { fee_tier } => {
                let channel = app.pd_channel().await?;
                let view: &mut dyn ViewClient = app
                    .view
                    .as_mut()
                    .context("view service must be initialized")?;

                let current_height = view.status().await?.full_sync_height;
                let asset_cache = view.assets().await?;

                // Query the view client for the list of undelegations that are ready to be claimed.
                // We want to claim them into the same address index that currently holds the tokens.
                let notes = view.unspent_notes_by_address_and_asset().await?;

                let notes: Vec<(
                    AddressIndex,
                    Vec<(UnbondingToken, Vec<SpendableNoteRecord>)>,
                )> = notes
                    .into_iter()
                    .map(|(address_index, notes_by_asset)| {
                        let mut filtered_notes: Vec<(UnbondingToken, Vec<SpendableNoteRecord>)> =
                            notes_by_asset
                                .into_iter()
                                .filter_map(|(asset_id, notes)| {
                                    // Filter for notes that are unbonding tokens.
                                    let denom = asset_cache
                                        .get(&asset_id)
                                        .expect("asset ID should exist in asset cache")
                                        .clone();
                                    match UnbondingToken::try_from(denom) {
                                        Ok(token) => Some((token, notes)),
                                        Err(_) => None,
                                    }
                                })
                                .collect();

                        filtered_notes.sort_by_key(|(token, _)| token.unbonding_start_height());

                        (address_index, filtered_notes)
                    })
                    .collect();

                for (address_index, notes_by_asset) in notes.into_iter() {
                    for (token, notes) in notes_by_asset.into_iter() {
                        println!("claiming {}", token.denom().default_unit());

                        let validator_identity = token.validator();
                        let unbonding_start_height = token.unbonding_start_height();

                        let mut app_client = AppQueryServiceClient::new(channel.clone());
                        let mut stake_client = StakeQueryServiceClient::new(channel.clone());
                        let mut sct_client = SctQueryServiceClient::new(channel.clone());

                        let min_block_delay = app_client
                            .app_parameters(AppParametersRequest {})
                            .await?
                            .into_inner()
                            .app_parameters
                            .expect("app parameters must be available")
                            .stake_params
                            .expect("stake params must be available")
                            .unbonding_delay;

                        // Fetch the validator pool's state at present:
                        let bonding_state = stake_client
                            .validator_status(ValidatorStatusRequest {
                                identity_key: Some(validator_identity.into()),
                            })
                            .await?
                            .into_inner()
                            .status
                            .context("unable to get validator status")?
                            .bonding_state
                            .expect("bonding state must be available")
                            .try_into()
                            .expect("valid bonding state");

                        let upper_bound_block_delay = unbonding_start_height + min_block_delay;

                        // We have to be cautious to compute the penalty over the exact range of epochs
                        // because we could be processing old unbonding tokens that are bound to a validator
                        // that transitioned to a variety of states, incurring penalties that do not apply
                        // to these tokens.
                        // We can replace this with a single gRPC call to the staking component.
                        // For now, this is sufficient.
                        let unbonding_height = match bonding_state {
                            validator::BondingState::Bonded => upper_bound_block_delay,
                            validator::BondingState::Unbonding { unbonds_at_height } => {
                                if unbonds_at_height > unbonding_start_height {
                                    unbonds_at_height.min(upper_bound_block_delay)
                                } else {
                                    current_height
                                }
                            }
                            validator::BondingState::Unbonded => current_height,
                        };

                        // if the unbonding height is in the future we clamp to the current height:
                        let unbonding_height = unbonding_height.min(current_height);

                        let start_epoch_index = sct_client
                            .epoch_by_height(EpochByHeightRequest {
                                height: unbonding_start_height,
                            })
                            .await
                            .expect("can get epoch by height")
                            .into_inner()
                            .epoch
                            .context("unable to get epoch for unbonding start height")?
                            .index;

                        let end_epoch_index = sct_client
                            .epoch_by_height(EpochByHeightRequest {
                                height: unbonding_height,
                            })
                            .await
                            .expect("can get epoch by height")
                            .into_inner()
                            .epoch
                            .context("unable to get epoch for unbonding end height")?
                            .index;

                        let penalty: Penalty = stake_client
                            .validator_penalty(tonic::Request::new(ValidatorPenaltyRequest {
                                identity_key: Some(validator_identity.into()),
                                start_epoch_index,
                                end_epoch_index,
                            }))
                            .await?
                            .into_inner()
                            .penalty
                            .ok_or_else(|| {
                                anyhow::anyhow!(
                                    "no penalty returned for validator {}",
                                    validator_identity
                                )
                            })?
                            .try_into()?;

                        let mut planner = Planner::new(OsRng);
                        planner
                            .set_gas_prices(gas_prices.clone())
                            .set_fee_tier((*fee_tier).into());
                        let unbonding_amount = notes.iter().map(|n| n.note.amount()).sum();

                        let plan = planner
                            .undelegate_claim(UndelegateClaimPlan {
                                validator_identity,
                                unbonding_start_height,
                                penalty,
                                unbonding_amount,
                                balance_blinding: Fr::rand(&mut OsRng),
                                proof_blinding_r: Fq::rand(&mut OsRng),
                                proof_blinding_s: Fq::rand(&mut OsRng),
                            })
                            .plan(
                                app.view
                                    .as_mut()
                                    .context("view service must be initialized")?,
                                address_index,
                            )
                            .await?;
                        app.build_and_submit_transaction(plan).await?;
                    }
                }
            }
            TxCmd::Broadcast { transaction } => {
                let transaction: Transaction = serde_json::from_slice(&fs::read(transaction)?)?;
                app.submit_transaction(transaction).await?;
            }
        }

        Ok(())
    }
}
