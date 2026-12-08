#![deny(clippy::unwrap_used)]
// Requires nightly.
#![cfg_attr(docsrs, feature(doc_auto_cfg))]
//! Keys and addresses.
//!
//! These are thin wrappers around the key hierarchy of [`quartz_crypto`],
//! adding protobuf and serde encodings. One spend key controls one account,
//! and one account has exactly one address.

pub mod address;
pub mod keys;
pub mod test_keys;

pub use address::Address;
pub use keys::{FullViewingKey, IncomingViewingKey, SeedPhrase, SpendKey, WalletId};
