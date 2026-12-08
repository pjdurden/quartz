//! What every command needs: the configuration, the wallet state on disk and
//! a connection to the node.

use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::Context as _;
use penumbra_sdk_keys::SpendKey;
use penumbra_sdk_transaction::UnprovenTransaction;
use penumbra_sdk_txhash::TransactionId;
use penumbra_sdk_wallet::{ChainContext, NodeClient, Planner, WalletState};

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
}

impl App {
    pub fn load(home: &Path, node_override: Option<String>) -> anyhow::Result<Self> {
        let config = PcliConfig::load(&home.join(CONFIG_FILE))?;
        let node_url = node_override.unwrap_or_else(|| config.grpc_url.clone());
        Ok(Self {
            config,
            home: home.to_path_buf(),
            node_url,
            state: None,
            node: None,
        })
    }

    pub fn state_path(&self) -> PathBuf {
        self.home.join(STATE_FILE)
    }

    /// The spend key, or an explanation if this is a view-only wallet.
    pub fn spend_key(&self) -> anyhow::Result<&SpendKey> {
        self.config
            .spend_key
            .as_ref()
            .context("this is a view-only wallet: it has no spend key, so it cannot do this")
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
        for id in state.unnamed_assets() {
            if let Ok(Some(metadata)) = node.asset_metadata(id).await {
                state.register_denom(&metadata.base_denom().denom);
            }
        }
        if let Err(error) = node.fetch_memos(state).await {
            eprintln!("Note: could not fetch memos ({error:#}).");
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
            expiry_height: 0,
        })
    }

    /// Runs `plan` with a planner for this wallet.
    pub async fn plan<T>(
        &mut self,
        plan: impl FnOnce(&Planner<'_>) -> Result<T, penumbra_sdk_wallet::PlanError>,
    ) -> anyhow::Result<T> {
        let chain = self.chain_context().await?;
        let spend_key = self.spend_key()?.clone();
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
