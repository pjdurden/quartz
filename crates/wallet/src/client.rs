//! A thin client for the gRPC services a Quartz node (`pd`) serves.
//!
//! This is the only part of the wallet that does I/O with the network. It
//! fetches compact blocks and feeds them to [`WalletState::scan_block`], looks
//! up the chain facts the planner needs, and broadcasts transactions.

use std::time::Duration;

use anyhow::{anyhow, bail, Context};
use futures::StreamExt as _;
use penumbra_sdk_asset::asset;
use penumbra_sdk_compact_block::CompactBlock;
use penumbra_sdk_fee::GasPrices;
use penumbra_sdk_proto::{
    core::{
        app::v1::{self as pb_app, query_service_client::QueryServiceClient as AppClient},
        component::{
            compact_block::v1::{
                query_service_client::QueryServiceClient as CompactBlockClient,
                CompactBlockRangeRequest,
            },
            fee::v1::{
                query_service_client::QueryServiceClient as FeeClient, CurrentGasPricesRequest,
            },
            sct::v1::{
                query_service_client::QueryServiceClient as SctClient, EpochByHeightRequest,
            },
            shielded_pool::v1::{
                query_service_client::QueryServiceClient as ShieldedPoolClient,
                AssetMetadataByIdRequest,
            },
            stake::v1::{
                query_service_client::QueryServiceClient as StakeClient,
                CurrentValidatorRateRequest, GetValidatorInfoRequest, ValidatorInfoRequest,
                ValidatorPenaltyRequest, ValidatorStatusRequest,
            },
        },
    },
    util::tendermint_proxy::v1::{
        tendermint_proxy_service_client::TendermintProxyServiceClient as TendermintClient,
        BroadcastTxSyncRequest, GetStatusRequest, GetTxRequest,
    },
};
use penumbra_sdk_sct::{epoch::Epoch, Nullifier};
use penumbra_sdk_stake::{rate::RateData, validator, IdentityKey, Penalty};
use penumbra_sdk_transaction::{memo::MemoCiphertext, Transaction};
use penumbra_sdk_txhash::TransactionId;
use tonic::transport::{Channel, ClientTlsConfig, Endpoint};

use crate::state::{MemoRecord, WalletState};

/// Blocks can hold megabytes of transactions; the default gRPC limit is 4 MB.
const MAX_MESSAGE_SIZE: usize = 64 * 1024 * 1024;

/// A transaction found on chain.
#[derive(Clone, Debug)]
pub struct IncludedTransaction {
    pub height: u64,
    pub transaction: Transaction,
}

/// A connection to a node.
#[derive(Clone, Debug)]
pub struct NodeClient {
    channel: Channel,
}

impl NodeClient {
    /// Connects to the gRPC endpoint of a node, for example `http://127.0.0.1:8080`.
    pub async fn connect(url: &str) -> anyhow::Result<Self> {
        let mut endpoint = Endpoint::from_shared(url.to_string())
            .with_context(|| format!("'{url}' is not a valid node address"))?
            .connect_timeout(Duration::from_secs(10));
        if url.starts_with("https://") {
            endpoint = endpoint
                .tls_config(ClientTlsConfig::new().with_webpki_roots())
                .context("could not set up TLS")?;
        }
        let channel = endpoint
            .connect()
            .await
            .with_context(|| format!("could not connect to the node at {url}"))?;
        Ok(Self { channel })
    }

    /// Wraps an existing channel (useful for in-process test nodes).
    pub fn from_channel(channel: Channel) -> Self {
        Self { channel }
    }

    /// The application parameters, as the node reports them.
    pub async fn app_parameters(&self) -> anyhow::Result<pb_app::AppParameters> {
        AppClient::new(self.channel.clone())
            .app_parameters(pb_app::AppParametersRequest {})
            .await
            .context("could not fetch the chain parameters")?
            .into_inner()
            .app_parameters
            .ok_or_else(|| anyhow!("the node returned no chain parameters"))
    }

    /// The chain id.
    pub async fn chain_id(&self) -> anyhow::Result<String> {
        Ok(self.app_parameters().await?.chain_id)
    }

    /// The height of the latest block the node's consensus engine knows.
    pub async fn latest_height(&self) -> anyhow::Result<u64> {
        let status = TendermintClient::new(self.channel.clone())
            .get_status(GetStatusRequest {})
            .await
            .context("could not fetch the node status")?
            .into_inner();
        Ok(status
            .sync_info
            .ok_or_else(|| anyhow!("the node status has no sync information"))?
            .latest_block_height)
    }

    /// The current gas prices.
    pub async fn gas_prices(&self) -> anyhow::Result<GasPrices> {
        FeeClient::new(self.channel.clone())
            .current_gas_prices(CurrentGasPricesRequest {})
            .await
            .context("could not fetch gas prices")?
            .into_inner()
            .gas_prices
            .ok_or_else(|| anyhow!("the node returned no gas prices"))?
            .try_into()
    }

    /// The epoch that the block at `height` belongs to.
    pub async fn epoch_by_height(&self, height: u64) -> anyhow::Result<Epoch> {
        Ok(SctClient::new(self.channel.clone())
            .epoch_by_height(EpochByHeightRequest { height })
            .await
            .with_context(|| format!("could not fetch the epoch of height {height}"))?
            .into_inner()
            .epoch
            .ok_or_else(|| anyhow!("the node returned no epoch for height {height}"))?
            .into())
    }

    /// The current exchange rate of a validator's delegation token.
    pub async fn validator_rate(&self, identity_key: IdentityKey) -> anyhow::Result<RateData> {
        StakeClient::new(self.channel.clone())
            .current_validator_rate(CurrentValidatorRateRequest::from(identity_key))
            .await
            .map_err(|status| match status.code() {
                tonic::Code::NotFound => anyhow!("the chain has no validator {identity_key}"),
                _ => anyhow!("could not fetch the rate of validator {identity_key}: {status}"),
            })?
            .into_inner()
            .try_into()
    }

    /// All validators, optionally including those outside the active set.
    pub async fn validators(&self, show_inactive: bool) -> anyhow::Result<Vec<validator::Info>> {
        let mut stream = StakeClient::new(self.channel.clone())
            .validator_info(ValidatorInfoRequest { show_inactive })
            .await
            .context("could not fetch the validator list")?
            .into_inner();
        let mut validators = Vec::new();
        while let Some(response) = stream.next().await {
            validators.push(
                response
                    .context("the validator list was cut short")?
                    .try_into()?,
            );
        }
        Ok(validators)
    }

    /// One validator's definition, status and rate, or `None` if the chain does not know it.
    pub async fn validator(
        &self,
        identity_key: IdentityKey,
    ) -> anyhow::Result<Option<validator::Info>> {
        let response = StakeClient::new(self.channel.clone())
            .get_validator_info(GetValidatorInfoRequest {
                identity_key: Some(identity_key.into()),
            })
            .await;
        match response {
            Ok(response) => Ok(Some(
                response
                    .into_inner()
                    .validator_info
                    .ok_or_else(|| anyhow!("the node returned no validator information"))?
                    .try_into()?,
            )),
            Err(status) if status.code() == tonic::Code::NotFound => Ok(None),
            Err(status) => Err(anyhow!(
                "could not fetch validator {identity_key}: {status}"
            )),
        }
    }

    /// A validator's status, including whether its stake is bonded.
    pub async fn validator_status(
        &self,
        identity_key: IdentityKey,
    ) -> anyhow::Result<validator::Status> {
        StakeClient::new(self.channel.clone())
            .validator_status(ValidatorStatusRequest {
                identity_key: Some(identity_key.into()),
            })
            .await
            .with_context(|| format!("could not fetch the status of validator {identity_key}"))?
            .into_inner()
            .status
            .ok_or_else(|| anyhow!("the node returned no status for validator {identity_key}"))?
            .try_into()
    }

    /// The penalty a validator accumulated between two epochs (inclusive).
    pub async fn validator_penalty(
        &self,
        identity_key: IdentityKey,
        start_epoch_index: u64,
        end_epoch_index: u64,
    ) -> anyhow::Result<Penalty> {
        StakeClient::new(self.channel.clone())
            .validator_penalty(ValidatorPenaltyRequest {
                identity_key: Some(identity_key.into()),
                start_epoch_index,
                end_epoch_index,
            })
            .await
            .with_context(|| format!("could not fetch the penalty of validator {identity_key}"))?
            .into_inner()
            .penalty
            .ok_or_else(|| anyhow!("the node returned no penalty for validator {identity_key}"))?
            .try_into()
    }

    /// The registered name of an asset, or `None` if the chain has none.
    pub async fn asset_metadata(&self, id: asset::Id) -> anyhow::Result<Option<asset::Metadata>> {
        ShieldedPoolClient::new(self.channel.clone())
            .asset_metadata_by_id(AssetMetadataByIdRequest {
                asset_id: Some(id.into()),
            })
            .await
            .context("could not fetch asset metadata")?
            .into_inner()
            .denom_metadata
            .map(TryInto::try_into)
            .transpose()
    }

    /// The transactions of the block at `height`.
    pub async fn transactions_by_height(&self, height: u64) -> anyhow::Result<Vec<Transaction>> {
        AppClient::new(self.channel.clone())
            .max_decoding_message_size(MAX_MESSAGE_SIZE)
            .transactions_by_height(pb_app::TransactionsByHeightRequest {
                block_height: height,
            })
            .await
            .with_context(|| format!("could not fetch the transactions of block {height}"))?
            .into_inner()
            .transactions
            .into_iter()
            .map(Transaction::try_from)
            .collect()
    }

    /// Looks a transaction up by id. This asks the node's consensus engine,
    /// which only answers if its transaction index is enabled.
    pub async fn transaction(
        &self,
        id: TransactionId,
    ) -> anyhow::Result<Option<IncludedTransaction>> {
        let response = TendermintClient::new(self.channel.clone())
            .max_decoding_message_size(MAX_MESSAGE_SIZE)
            .get_tx(GetTxRequest {
                hash: id.0.to_vec(),
                prove: false,
            })
            .await;
        match response {
            Ok(response) => {
                let response = response.into_inner();
                Ok(Some(IncludedTransaction {
                    height: response.height,
                    transaction: Transaction::try_from(response.tx.as_slice())?,
                }))
            }
            Err(status) if status.message().contains("not found") => Ok(None),
            Err(status) => Err(anyhow!("could not look up transaction {id}: {status}")),
        }
    }

    /// Hands a transaction to the node. Returns once the node's mempool has
    /// accepted it, which means it passed the node's checks but is not yet in
    /// a block. Fails with the node's reason if the transaction is refused.
    pub async fn broadcast(&self, transaction: &Transaction) -> anyhow::Result<TransactionId> {
        let id = transaction.id();
        let response = TendermintClient::new(self.channel.clone())
            .broadcast_tx_sync(BroadcastTxSyncRequest {
                params: transaction.encode_to_vec(),
                req_id: 0,
            })
            .await
            .context("could not send the transaction to the node")?
            .into_inner();
        if response.code != 0 {
            bail!("the node refused the transaction: {}", response.log);
        }
        Ok(id)
    }

    /// Scans every block the node has that the wallet has not seen yet.
    ///
    /// `on_block` is called after each block with its height. Returns the
    /// height of the first scanned block that contains `watch`, if one is
    /// given and found: this is how inclusion of a transaction is detected,
    /// since each of its nullifiers appears on chain exactly once.
    ///
    /// On an error the state may be ahead of what was saved last; reload it
    /// rather than saving it.
    pub async fn sync(
        &self,
        state: &mut WalletState,
        watch: Option<Nullifier>,
        mut on_block: impl FnMut(u64),
    ) -> anyhow::Result<Option<u64>> {
        state.set_chain_id(&self.chain_id().await?)?;

        let mut stream = CompactBlockClient::new(self.channel.clone())
            .max_decoding_message_size(MAX_MESSAGE_SIZE)
            .compact_block_range(CompactBlockRangeRequest {
                start_height: state.next_height(),
                // Zero means "up to the latest block".
                end_height: 0,
                keep_alive: false,
            })
            .await
            .context("could not start fetching blocks")?
            .into_inner();

        let mut found = None;
        while let Some(response) = stream.next().await {
            let block: CompactBlock = response
                .context("the node stopped sending blocks")?
                .try_into()
                .context("the node sent a block that could not be read")?;
            if found.is_none() && watch.is_some_and(|nf| block.nullifiers.contains(&nf)) {
                found = Some(block.height);
            }
            state.scan_block(&block)?;
            on_block(block.height);
        }
        Ok(found)
    }

    /// Fetches and decrypts the memos of received notes that do not have one
    /// yet. Compact blocks do not carry memos, so this downloads the full
    /// transactions of each block that created such a note. Returns how many
    /// memos were found.
    pub async fn fetch_memos(&self, state: &mut WalletState) -> anyhow::Result<usize> {
        use penumbra_sdk_sct::CommitmentSource;
        use std::collections::BTreeMap;

        // Group the notes that could have a memo by the block that created them.
        let mut wanted: BTreeMap<u64, Vec<_>> = BTreeMap::new();
        for record in state.notes() {
            if !record.memo_checked && matches!(record.source, CommitmentSource::Transaction { .. })
            {
                wanted
                    .entry(record.height_created)
                    .or_default()
                    .push((record.commitment, record.memo_key));
            }
        }

        let mut count = 0;
        for (height, notes) in wanted {
            let transactions = self.transactions_by_height(height).await?;
            for (commitment, memo_key) in notes {
                let memo: Option<&MemoCiphertext> = transactions
                    .iter()
                    .find(|tx| tx.state_commitments().any(|c| c == commitment))
                    .and_then(|tx| tx.memo());
                // Our own change notes carry the memo key too, so memos we
                // sent show up next to the change they came with.
                let record = memo
                    .and_then(|memo| memo.decrypt(memo_key).ok())
                    .map(|plaintext| MemoRecord {
                        return_address: plaintext.return_address(),
                        text: plaintext.text().to_string(),
                    });
                count += usize::from(record.is_some());
                state.set_memo(commitment, record);
            }
        }
        Ok(count)
    }

    /// Broadcasts a transaction and waits until it is in a block, syncing the
    /// wallet as blocks arrive. Returns the transaction id and the height of
    /// the block that included it.
    ///
    /// Gives up after `timeout`; the transaction may still be included later.
    pub async fn submit_and_wait(
        &self,
        state: &mut WalletState,
        transaction: &Transaction,
        timeout: Duration,
    ) -> anyhow::Result<(TransactionId, u64)> {
        // Every transaction has a transfer, and every transfer publishes two
        // nullifiers that appear on chain when, and only when, it is included.
        let nullifier = transaction
            .spent_nullifiers()
            .next()
            .ok_or_else(|| anyhow!("the transaction has no transfer"))?;
        let id = self.broadcast(transaction).await?;

        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            if let Some(height) = self.sync(state, Some(nullifier), |_| {}).await? {
                return Ok((id, height));
            }
            if tokio::time::Instant::now() >= deadline {
                bail!(
                    "transaction {id} was accepted by the node but is not in a block after {} \
                     seconds; it may still be included later",
                    timeout.as_secs()
                );
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    }
}
