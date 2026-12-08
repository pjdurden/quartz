//! The Quartz wallet library.
//!
//! Three small parts, no database and no background service:
//!
//! - [`state`]: [`WalletState`], everything the wallet knows about one
//!   account. It is updated by scanning compact blocks with
//!   [`WalletState::scan_block`], which does no I/O, and is saved as one file.
//! - [`plan`]: [`Planner`], which turns an intent (send, sweep, delegate,
//!   undelegate, claim, upload a validator definition) into an unproven
//!   transaction, given the state and a few chain facts. Also pure.
//! - [`client`]: [`NodeClient`], a thin gRPC client for a node: block
//!   streaming, chain queries, and broadcasting.
//!
//! Typical use:
//!
//! ```ignore
//! let node = NodeClient::connect("http://127.0.0.1:8080").await?;
//! let mut state = WalletState::new(spend_key.full_viewing_key().clone());
//! node.sync(&mut state, None, |_| {}).await?;
//!
//! let chain = ChainContext {
//!     chain_id: state.chain_id().unwrap().to_string(),
//!     gas_prices: state.gas_prices(),
//!     expiry_height: 0,
//! };
//! let plan = Planner::new(&state, &spend_key, chain)?.send(&mut OsRng, &to, value, None)?;
//! let transaction = plan.prove()?;
//! node.submit_and_wait(&mut state, &transaction, Duration::from_secs(60)).await?;
//! ```
#![deny(clippy::unwrap_used)]

pub mod client;
pub mod plan;
pub mod state;

pub use client::{IncludedTransaction, NodeClient};
pub use plan::{ChainContext, PlanError, Planner, MAX_INPUTS_PER_TRANSACTION};
pub use state::{MemoRecord, NoteRecord, ScanResult, WalletState};
