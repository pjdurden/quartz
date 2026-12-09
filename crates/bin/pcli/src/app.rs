//! What every command needs: the configuration, the wallet state on disk and
//! a connection to the node.

use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::Context as _;
use quartz_keys::SpendKey;
use quartz_transaction::UnprovenTransaction;
use quartz_txhash::TransactionId;
use quartz_wallet::{ChainContext, NodeClient, Planner, WalletState};

use crate::config::{PcliConfig, CONFIG_FILE};
use crate::format::format_value;

/// The name of the wallet state file inside the home directory.
pub const STATE_FILE: &str = "wallet.json";

/// How long to wait for a broadcast transaction to appear in a block.
const CONFIRMATION_TIMEOUT: Duration = Duration::from_secs(120);

pub struct App {
    pub config: PcliConfig,
    home: PathBuf,
    /// The node address in use: `--node` if given, else the configured one.
    node_url: String,
    /// Loaded on first use.
    state: Option<WalletState>,
    /// Connected on first use.
    node: Option<NodeClient>,
    /// Where to read the wallet password from instead of asking for it.
    password_file: Option<PathBuf>,
    /// The spend key, once decrypted.
    unlocked: Option<SpendKey>,
    /// The largest fee a transaction may pay, in the smallest unit.
    pub max_fee: u64,
}

impl App {
    pub fn load(
        home: &Path,
        node_override: Option<String>,
        password_file: Option<PathBuf>,
    ) -> anyhow::Result<Self> {
        let config = PcliConfig::load(&home.join(CONFIG_FILE))?;
        let node_url = node_override.unwrap_or_else(|| config.grpc_url.clone());
        Ok(Self {
            config,
            home: home.to_path_buf(),
            node_url,
            state: None,
            node: None,
            password_file,
            unlocked: None,
            max_fee: u64::MAX,
        })
    }

    pub fn state_path(&self) -> PathBuf {
        self.home.join(STATE_FILE)
    }

    pub fn config_path(&self) -> PathBuf {
        self.home.join(CONFIG_FILE)
    }

    /// The spend key, or an explanation if this is a view-only wallet. Asks
    /// for the wallet password the first time, if the key is encrypted.
    pub fn spend_key(&mut self) -> anyhow::Result<SpendKey> {
        if let Some(spend_key) = &self.config.spend_key {
            return Ok(spend_key.clone());
        }
        if self.unlocked.is_none() {
            let encrypted =
                self.config.encrypted_spend_key.as_ref().context(
                    "this is a view-only wallet: it has no spend key, so it cannot do this",
                )?;
            let password = crate::keystore::ask_password(self.password_file.as_deref())?;
            let spend_key = crate::keystore::decrypt(encrypted, &password)?;
            anyhow::ensure!(
                spend_key.full_viewing_key() == &self.config.full_viewing_key,
                "the encrypted spend key belongs to a different wallet than the configuration"
            );
            self.unlocked = Some(spend_key);
        }
        Ok(self.unlocked.clone().expect("just unlocked"))
    }

    /// The connection to the node, made on first use.
    pub async fn node(&mut self) -> anyhow::Result<NodeClient> {
        if self.node.is_none() {
            self.node = Some(NodeClient::connect(&self.node_url).await?);
        }
        Ok(self.node.clone().expect("just connected"))
    }

    /// The wallet state, read from disk on first use (empty for a new wallet).
    pub fn state(&mut self) -> anyhow::Result<&mut WalletState> {
        if self.state.is_none() {
            let path = self.state_path();
            let state = if path.exists() {
                let state = WalletState::load(&path).with_context(|| {
                    "the saved wallet state cannot be used; run `pcli view reset` to discard \
                     it and sync again"
                })?;
                anyhow::ensure!(
                    state.full_viewing_key() == &self.config.full_viewing_key,
                    "{} belongs to a different wallet than the configuration; run `pcli view \
                     reset` to discard it",
                    path.display()
                );
                state
            } else {
                WalletState::new(self.config.full_viewing_key.clone())
            };
            self.state = Some(state);
        }
        Ok(self.state.as_mut().expect("just loaded"))
    }

    pub fn save_state(&mut self) -> anyhow::Result<()> {
        let path = self.state_path();
        self.state()?.save(&path)
    }

    /// Brings the wallet up to date with the node and saves it.
    pub async fn sync(&mut self) -> anyhow::Result<()> {
        let node = self.node().await?;
        self.state()?;
        let state = self.state.as_mut().expect("loaded above");
        let start = state.next_height();
        let mut last_report = start;
        let result = node
            .sync(state, None, |height| {
                // A line now and then, so a long first sync is visibly alive.
                if height >= last_report + 5_000 {
                    eprintln!("Synced to block {height}...");
                    last_report = height;
                }
            })
            .await;
        if let Err(error) = result {
            // The state in memory may be half-updated; drop it, keep the file.
            self.state = None;
            return Err(error.context("could not sync with the node"));
        }

        // Learn the names of new assets (delegation and unbonding tokens),
        // and read the memos of newly received notes. Neither is essential,
        // so a failure here only costs the nicer display.
        let state = self.state.as_mut().expect("loaded above");
        if !state.unnamed_assets().is_empty() {
            // Delegation tokens are named after their validator; the full
            // validator list names them without telling the node which ones
            // this wallet holds.
            if let Ok(validators) = node.validators(true).await {
                for info in validators {
                    let token = quartz_stake::DelegationToken::new(info.validator.identity_key);
                    state.register_denom(&token.denom().base_denom().denom);
                }
            }
            // Anything still unnamed is shown by its id. Asking the node for
            // one asset's name would tell it that this wallet holds it, and
            // anyone can send a wallet a token made to be recognised that way.
        }
        self.save_state()
    }

    /// The chain facts the planner needs, fetched fresh from the node.
    pub async fn chain_context(&mut self) -> anyhow::Result<ChainContext> {
        let node = self.node().await?;
        let chain_id = self
            .state()?
            .chain_id()
            .context("the wallet has not synced yet")?
            .to_string();
        Ok(ChainContext {
            chain_id,
            gas_prices: node.gas_prices().await?,
            // A transaction that a node holds back must not be usable long
            // afterwards. The height is rounded so that it says little about
            // when exactly this wallet last synced.
            expiry_height: (self.state()?.next_height() / 100 + 4) * 100,
        })
    }

    /// Runs `plan` with a planner for this wallet.
    pub async fn plan<T>(
        &mut self,
        plan: impl FnOnce(&Planner<'_>) -> Result<T, quartz_wallet::PlanError>,
    ) -> anyhow::Result<T> {
        let chain = self.chain_context().await?;
        let spend_key = self.spend_key()?;
        let planner = Planner::new(self.state()?, &spend_key, chain)?;
        plan(&planner).map_err(|error| anyhow::anyhow!("{error}"))
    }

    /// Proves a planned transaction, sends it to the node, and waits until it
    /// is in a block. The wallet is synced and saved along the way.
    pub async fn submit(&mut self, plan: UnprovenTransaction) -> anyhow::Result<TransactionId> {
        let cache = self.state()?.asset_cache();
        println!(
            "Fee: {}",
            format_value(plan.transaction_parameters.fee.0, &cache)
        );
        anyhow::ensure!(
            plan.transaction_parameters.fee.amount() <= quartz_num::Amount::from(self.max_fee),
            "the fee is above the limit of {} (smallest units). The node sets the gas \
             price: check that you trust it, or raise the limit with --max-fee",
            self.max_fee
        );
        eprintln!("Building the transaction...");
        // Proving is CPU work; keep it off the async runtime's threads.
        let transaction = tokio::task::spawn_blocking(move || plan.prove())
            .await
            .context("the prover stopped unexpectedly")?
            .context("could not build the transaction")?;

        eprintln!("Sending transaction {}...", transaction.id());
        let node = self.node().await?;
        self.state()?;
        let state = self.state.as_mut().expect("loaded above");
        match node
            .submit_and_wait(state, &transaction, CONFIRMATION_TIMEOUT)
            .await
        {
            Ok((id, height)) => {
                self.save_state()?;
                println!("Transaction {id} is confirmed in block {height}.");
                Ok(id)
            }
            Err(error) => {
                self.state = None;
                Err(error)
            }
        }
    }
}
