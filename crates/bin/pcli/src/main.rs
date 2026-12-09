//! `pcli`: the command-line wallet for Quartz.
//!
//! The wallet keeps two files in its home directory: `config.toml` (keys,
//! with the spend key encrypted under the wallet password, and the node address) and `wallet.json` (what it has learned from the chain).
//! Commands that need chain data first sync with the node, then act.
#![deny(clippy::unwrap_used)]

mod app;
mod command;
mod config;
mod format;
mod keystore;
mod opt;

use clap::Parser as _;

#[tokio::main]
async fn main() {
    // TLS support for `https://` node addresses.
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

    let opt = opt::Opt::parse();
    if let Err(error) = opt.run().await {
        // One line per cause, outermost first, without a backtrace. Library
        // errors often repeat their cause in their own text; skip those.
        let mut shown = error.to_string();
        eprintln!("Error: {shown}");
        for cause in error.chain().skip(1) {
            let cause = cause.to_string();
            if !shown.contains(&cause) {
                eprintln!("  caused by: {cause}");
                shown = cause;
            }
        }
        std::process::exit(1);
    }
}
