//! Source code for the Penumbra node software.
#![allow(clippy::clone_on_copy)]
#![deny(clippy::unwrap_used)]
#![recursion_limit = "512"]
// Requires nightly.
#![cfg_attr(docsrs, feature(doc_auto_cfg))]

pub mod metrics;

pub mod cli;
pub mod export;
pub mod network;

pub use crate::metrics::register_metrics;
pub use penumbra_sdk_app::app::App;
