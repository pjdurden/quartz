//! Quartz transactions.
//!
//! A transaction is a list of actions plus parameters and an optional memo.
//! Every action has a public balance; the balances of all actions minus the
//! fee must sum to zero. Transfers are the only actions that touch shielded
//! value, and their proofs bind to the effect hash of the whole transaction,
//! which is what authorizes it.
#![deny(clippy::unwrap_used)]
#![allow(clippy::clone_on_copy)]

mod build;
mod error;
mod parameters;
mod transaction;

pub mod action;
pub mod gas;
pub mod memo;

pub use action::Action;
pub use build::{UnprovenAction, UnprovenTransaction};
pub use error::Error;
pub use parameters::TransactionParameters;
pub use penumbra_sdk_txhash as txhash;
pub use transaction::{Transaction, TransactionBody, MAX_TRANSFERS_PER_TRANSACTION};
