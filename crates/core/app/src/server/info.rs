//! Logic for enabling `pd` to interact with chain state.
use std::{
    future::Future,
    pin::Pin,
    task::{Context, Poll},
    vec,
};

use anyhow::Context as _;
use cnidarium::Storage;
use futures::FutureExt;
use prost::Message;
use tendermint::v0_37::abci::{
    request,
    response::{self, Echo},
    InfoRequest, InfoResponse,
};
use tower_abci::BoxError;
use tracing::Instrument;

use penumbra_sdk_tower_trace::v037::RequestExt;

const ABCI_INFO_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Implements service traits for Tonic gRPC services.
///
/// The fields of this struct are the configuration and data
/// necessary to the gRPC services.
#[derive(Clone, Debug)]
pub struct Info {
    /// Storage interface for retrieving chain state.
    storage: Storage,
    // height_rx: watch::Receiver<block::Height>,
}

impl Info {
    pub fn new(storage: Storage) -> Self {
        Self { storage }
    }

    async fn info(&self, info: request::Info) -> anyhow::Result<response::Info> {
        let state = self.storage.latest_snapshot();
        // Previously, we used the latest version of the JMT state to
        // report the current block height. This worked well because
        // the JMT version and the current height were always aligned.
        // However, adding support for genesis migrations breaks this
        // invariant because there is a pregenesis (aka. phantom)
        // block that occurs immediately after an upgrade. This block
        // has height 0. To support this case, we report back the height
        // that is stored in the state store.
        let last_block_height =
            penumbra_sdk_sct::component::clock::EpochRead::get_block_height(&state)
                .await
                // if we can't get the block height, we're in pregenesis
                // in that case we want to report 0 to cometbft.
                .unwrap_or_default()
                .try_into()?;

        let app_version = crate::APP_VERSION;

        tracing::info!(?info, state_version = ?state.version(), last_block_height = ?last_block_height, ?app_version,"reporting height in info query");

        let last_block_app_hash = state.root_hash().await?.0.to_vec().try_into()?;

        Ok(response::Info {
            data: "quartz".to_string(),
            version: ABCI_INFO_VERSION.to_string(),
            app_version,
            last_block_height,
            last_block_app_hash,
        })
    }

    async fn get_snapshot_for_height(
        &self,
        height: u64,
    ) -> anyhow::Result<(cnidarium::Snapshot, u64)> {
        match height {
            // ABCI docs say:
            //
            // The default `0` returns data for the latest committed block. Note that
            // this is the height of the block containing the application's Merkle root
            // hash, which represents the state as it was after committing the block at
            // `height - 1`.
            //
            // Try to do this behavior by querying at height = latest-1.
            0 => {
                let height = self.storage.latest_snapshot().version().saturating_sub(1);
                let snapshot = self
                    .storage
                    .snapshot(height)
                    .ok_or_else(|| anyhow::anyhow!("no snapshot of height {height}"))?;

                Ok((snapshot, height))
            }
            height => {
                let snapshot = self
                    .storage
                    .snapshot(height)
                    .ok_or_else(|| anyhow::anyhow!("no snapshot of height {height}"))?;

                Ok((snapshot, height))
            }
        }
    }

    async fn query(&self, query: request::Query) -> anyhow::Result<response::Query> {
        // The other query params are already in the span, so we just need to emit an event.
        tracing::debug!("got query");

        match query.path.as_str() {
            "state/key" => {
                let (snapshot, height) = self
                    .get_snapshot_for_height(u64::from(query.height))
                    .await?;

                let key = hex::decode(&query.data).unwrap_or_else(|_| query.data.to_vec());

                let (value, proof) =
                    snapshot
                        .get_with_proof(key.clone())
                        .await
                        .with_context(|| {
                            format!("failed to get key {}", String::from_utf8_lossy(&key))
                        })?;

                let mut ops = vec![];
                for commitment_proof in proof.proofs {
                    match commitment_proof
                        .clone()
                        .proof
                        .expect("should have non empty commitment proofs")
                    {
                        ics23::commitment_proof::Proof::Exist(x_proof) => {
                            let proof_op = tendermint::merkle::proof::ProofOp {
                                field_type: "jmt:v".to_string(),
                                key: x_proof.key,
                                data: commitment_proof.encode_to_vec(),
                            };
                            ops.push(proof_op);
                        }
                        ics23::commitment_proof::Proof::Nonexist(nx_proof) => {
                            let proof_op = tendermint::merkle::proof::ProofOp {
                                field_type: "jmt:v".to_string(),
                                key: nx_proof.key,
                                data: commitment_proof.encode_to_vec(),
                            };
                            ops.push(proof_op);
                        }
                        ics23::commitment_proof::Proof::Batch(_) => {
                            anyhow::bail!("batch proofs not supported in abci query")
                        }
                        ics23::commitment_proof::Proof::Compressed(_) => {
                            anyhow::bail!("compressed proofs not supported in abci query")
                        }
                    }
                }
                let proof_ops = tendermint::merkle::proof::ProofOps { ops };
                let value = value.unwrap_or_else(Vec::new);

                Ok(response::Query {
                    code: 0.into(),
                    key: query.data,
                    log: "".to_string(),
                    value: value.into(),
                    proof: Some(proof_ops),
                    height: height.try_into().context("failed to convert height")?,
                    codespace: "".to_string(),
                    info: "".to_string(),
                    index: 0,
                })
            }
            _ => Err(anyhow::anyhow!(
                "requested unrecognized path in ABCI query: {}",
                query.path
            )),
        }
    }
}

impl tower_service::Service<InfoRequest> for Info {
    type Response = InfoResponse;
    type Error = BoxError;
    type Future = Pin<Box<dyn Future<Output = Result<InfoResponse, BoxError>> + Send + 'static>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, req: InfoRequest) -> Self::Future {
        let span = req.create_span();
        let self2 = self.clone();

        async move {
            match req {
                InfoRequest::Info(info) => self2
                    .info(info)
                    .await
                    .map(InfoResponse::Info)
                    .map_err(Into::into),
                InfoRequest::Query(query) => match self2.query(query).await {
                    Ok(rsp) => {
                        tracing::debug!(value = ?rsp.value);
                        Ok(InfoResponse::Query(rsp))
                    }
                    Err(e) => {
                        tracing::debug!(error = ?e);
                        Ok(InfoResponse::Query(response::Query {
                            code: 1.into(),
                            log: format!("{:#}", e),
                            ..Default::default()
                        }))
                    }
                },
                InfoRequest::Echo(echo) => Ok(InfoResponse::Echo(Echo {
                    message: echo.message,
                })),
            }
        }
        .instrument(span)
        .boxed()
    }
}
