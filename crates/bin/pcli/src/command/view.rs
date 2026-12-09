use quartz_asset::Value;

use crate::app::App;
use crate::format::format_value;

#[derive(Debug, clap::Subcommand)]
pub enum ViewCmd {
    /// Show the wallet's address, to give to people who want to pay you.
    Address,
    /// Show how much the wallet holds of each asset.
    Balance,
    /// List the wallet's notes.
    Notes {
        /// Include notes that have been spent.
        #[clap(long)]
        all: bool,
    },
    /// Catch up with the chain.
    Sync,
    /// Forget everything learned from the chain. Keys are kept; the next
    /// command syncs from the start.
    Reset,
}

impl ViewCmd {
    pub async fn exec(&self, app: &mut App) -> anyhow::Result<()> {
        match self {
            ViewCmd::Address => {
                println!("{}", app.config.full_viewing_key.address());
            }
            ViewCmd::Balance => {
                app.sync().await?;
                let state = app.state()?;
                let cache = state.asset_cache();
                let balances = state.balances();
                if balances.is_empty() {
                    println!("The wallet is empty.");
                }
                for (asset_id, amount) in balances {
                    let value = Value {
                        amount: amount.into(),
                        asset_id,
                    };
                    let notes = state.unspent_notes_of(asset_id).len();
                    let plural = if notes == 1 { "" } else { "s" };
                    println!("{}  ({notes} note{plural})", format_value(value, &cache));
                }
            }
            ViewCmd::Notes { all } => {
                app.sync().await?;
                let state = app.state()?;
                let cache = state.asset_cache();
                let mut shown = 0;
                for record in state.notes() {
                    if record.is_spent() && !all {
                        continue;
                    }
                    shown += 1;
                    let status = match record.height_spent {
                        Some(height) => format!("spent in block {height}"),
                        None => "unspent".to_string(),
                    };
                    println!(
                        "{}  received in block {}, {status}",
                        format_value(record.value(), &cache),
                        record.height_created,
                    );
                    if let Some(memo) = &record.memo {
                        // The text and the return address are whatever the
                        // sender chose to write; nothing verifies them.
                        if !memo.text.is_empty() {
                            println!("    memo: {}", printable(&memo.text));
                        }
                        if memo.return_address != state.address() {
                            println!(
                                "    reply-to, as given by the sender (unverified): {}",
                                memo.return_address
                            );
                        }
                    }
                }
                if shown == 0 {
                    println!("No notes.");
                }
            }
            ViewCmd::Sync => {
                app.sync().await?;
                match app.state()?.last_height() {
                    Some(height) => println!("Synced to block {height}."),
                    None => println!("The node has no blocks yet."),
                }
            }
            ViewCmd::Reset => {
                let path = app.state_path();
                match std::fs::remove_file(&path) {
                    Ok(()) => println!("Removed {}.", path.display()),
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                        println!("Nothing to reset.")
                    }
                    Err(error) => {
                        return Err(anyhow::Error::new(error)
                            .context(format!("could not remove {}", path.display())))
                    }
                }
            }
        }
        Ok(())
    }
}

/// Memo text comes from whoever sent the payment. Control characters could
/// rewrite what the terminal shows (hide lines, fake others), so they are
/// shown escaped.
fn printable(text: &str) -> String {
    text.chars()
        .flat_map(|c| {
            if c.is_control() {
                c.escape_default().collect::<Vec<char>>()
            } else {
                vec![c]
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    #[test]
    fn control_characters_are_escaped() {
        assert_eq!(super::printable("thanks!"), "thanks!");
        let shown = super::printable("a\u{1b}[2K\rfake\nline");
        assert!(!shown.chars().any(char::is_control));
        assert!(shown.contains("fake"));
    }
}
