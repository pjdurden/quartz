use std::path::PathBuf;

use anyhow::Context as _;
use penumbra_sdk_stake::{
    validator::{Validator, ValidatorToml},
    FundingStream, FundingStreams, IdentityKey,
};
use rand_core::OsRng;

use crate::app::App;

#[derive(Debug, clap::Subcommand)]
pub enum ValidatorCmd {
    /// Show the validator identity key that belongs to this wallet.
    Identity,
    /// Manage this wallet's validator definition.
    #[clap(subcommand)]
    Definition(DefinitionCmd),
}

#[derive(Debug, clap::Subcommand)]
pub enum DefinitionCmd {
    /// Write a definition for this wallet's validator, ready to be filled in.
    Template {
        /// The node's consensus public key: its `priv_validator_key.json`, or
        /// a file with the output of `cometbft show-validator`.
        #[clap(long, visible_alias = "tendermint-validator-keyfile")]
        consensus_key_file: PathBuf,
        /// Where to write the template; printed if not given.
        #[clap(long)]
        file: Option<PathBuf>,
    },
    /// Sign a definition with this wallet's identity key and submit it, to
    /// create the validator or to update it.
    Upload {
        /// The definition file, as written by `template` or `fetch`.
        #[clap(long)]
        file: PathBuf,
    },
    /// Fetch this validator's current definition from the chain.
    Fetch {
        /// Where to write the definition; printed if not given.
        #[clap(long)]
        file: Option<PathBuf>,
    },
}

impl ValidatorCmd {
    pub async fn exec(&self, app: &mut App) -> anyhow::Result<()> {
        // The identity key is derived from the spend key, so a view-only
        // wallet has none.
        let verification_key = app.spend_key()?.validator_identity_key().verification_key();
        let identity_key = IdentityKey::from_verification_key(&verification_key);

        match self {
            ValidatorCmd::Identity => println!("{identity_key}"),
            ValidatorCmd::Definition(DefinitionCmd::Template {
                consensus_key_file,
                file,
            }) => {
                let template: ValidatorToml = Validator {
                    identity_key,
                    identity_verification_key: verification_key,
                    consensus_key: read_consensus_key(consensus_key_file)?,
                    name: String::new(),
                    website: String::new(),
                    description: String::new(),
                    // Off by default, so that an operator turns the validator
                    // on deliberately once the node is ready.
                    enabled: false,
                    funding_streams: FundingStreams::try_from(vec![FundingStream::ToAddress {
                        address: app.config.full_viewing_key.address(),
                        rate_bps: 100,
                    }])?,
                    sequence_number: 0,
                }
                .into();
                let text = format!(
                    "# A validator definition.\n\
                     #\n\
                     # The identity key belongs to this wallet and the consensus key to your node;\n\
                     # leave both as they are. Fill in the name, website and description.\n\
                     #\n\
                     # The funding stream is the validator's commission: the share of its\n\
                     # delegators' rewards, in hundredths of a percent, paid to the given address.\n\
                     #\n\
                     # The validator starts disabled and cannot be delegated to until you set\n\
                     # `enabled = true`. Each time you upload a changed definition, increase\n\
                     # `sequence_number`.\n\n{}",
                    toml::to_string_pretty(&template)?
                );
                write_or_print(file, &text)?;
            }
            ValidatorCmd::Definition(DefinitionCmd::Upload { file }) => {
                let text = std::fs::read_to_string(file)
                    .with_context(|| format!("could not read {}", file.display()))?;
                let definition: ValidatorToml = toml::from_str(&text)
                    .with_context(|| format!("{} is not a validator definition", file.display()))?;
                let validator: Validator = definition
                    .try_into()
                    .with_context(|| format!("{} is not a valid definition", file.display()))?;
                anyhow::ensure!(
                    validator.identity_key == identity_key,
                    "the definition is for validator {}, but this wallet's validator is {identity_key}",
                    validator.identity_key
                );
                app.sync().await?;
                let plan = app
                    .plan(|planner| planner.validator_definition(&mut OsRng, validator))
                    .await?;
                app.submit(plan).await?;
                println!("The validator definition is uploaded.");
            }
            ValidatorCmd::Definition(DefinitionCmd::Fetch { file }) => {
                let node = app.node().await?;
                let info = node.validator(identity_key).await?.with_context(|| {
                    format!("the chain has no validator {identity_key}; upload a definition first")
                })?;
                let definition: ValidatorToml = info.validator.into();
                write_or_print(file, &toml::to_string_pretty(&definition)?)?;
            }
        }
        Ok(())
    }
}

/// Reads a consensus public key from a node's `priv_validator_key.json`
/// (where it is the `pub_key` field) or from the output of
/// `cometbft show-validator` (where it is the whole document).
fn read_consensus_key<K: serde::de::DeserializeOwned>(path: &std::path::Path) -> anyhow::Result<K> {
    let text = std::fs::read_to_string(path)
        .with_context(|| format!("could not read {}", path.display()))?;
    let document: serde_json::Value = serde_json::from_str(&text)
        .with_context(|| format!("{} is not a JSON file", path.display()))?;
    let key = match document.get("pub_key") {
        Some(key) => key.clone(),
        None => document,
    };
    serde_json::from_value(key)
        .with_context(|| format!("{} does not contain a consensus public key", path.display()))
}

fn write_or_print(file: &Option<PathBuf>, text: &str) -> anyhow::Result<()> {
    match file {
        Some(path) => {
            std::fs::write(path, text)
                .with_context(|| format!("could not write {}", path.display()))?;
            println!("Wrote {}.", path.display());
        }
        None => println!("{text}"),
    }
    Ok(())
}
