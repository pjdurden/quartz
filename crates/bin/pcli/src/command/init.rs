use std::io::Read as _;
use std::path::Path;

use anyhow::Context as _;
use quartz_keys::{FullViewingKey, SeedPhrase, SpendKey};
use rand_core::OsRng;

use crate::config::{PcliConfig, CONFIG_FILE};
use crate::opt::DEFAULT_NODE;

#[derive(Debug, clap::Args)]
#[clap(args_conflicts_with_subcommands = true)]
pub struct InitCmd {
    /// Read an existing seed phrase from standard input instead of generating one.
    #[clap(long)]
    seed_phrase_stdin: bool,
    /// Which account of the seed phrase to use. Each account is a separate wallet.
    #[clap(long, default_value = "0")]
    account: u32,
    /// Store the spend key without a password. Anyone who can read the
    /// wallet's files can then spend its funds; meant for tests and scripts.
    #[clap(long, global = true)]
    unencrypted: bool,
    #[clap(subcommand)]
    subcommand: Option<InitSubCmd>,
}

#[derive(Debug, clap::Subcommand)]
enum InitSubCmd {
    /// Create a wallet that can see funds but not spend them.
    ViewOnly {
        /// The full viewing key of the wallet to watch.
        full_viewing_key: String,
    },
    /// Create a wallet from a spend key, such as the validator wallet key
    /// that `pd network generate` writes to `validator_spend_key.txt`.
    ImportSpendKey {
        /// A file containing the spend key, or `-` to read it from standard input.
        file: String,
    },
}

impl InitCmd {
    pub fn exec(
        &self,
        home: &Path,
        node: Option<String>,
        password_file: Option<&Path>,
    ) -> anyhow::Result<()> {
        let grpc_url = node.unwrap_or_else(|| DEFAULT_NODE.to_string());
        let (full_viewing_key, spend_key, new_phrase) = match &self.subcommand {
            Some(InitSubCmd::ViewOnly { full_viewing_key }) => {
                let fvk: FullViewingKey = full_viewing_key
                    .trim()
                    .parse()
                    .context("that is not a valid full viewing key")?;
                (fvk, None, None)
            }
            Some(InitSubCmd::ImportSpendKey { file }) => {
                let text = if file == "-" {
                    read_stdin()?
                } else {
                    std::fs::read_to_string(file)
                        .with_context(|| format!("could not read {file}"))?
                };
                let spend_key: SpendKey = text
                    .trim()
                    .parse()
                    .context("the input is not a valid spend key")?;
                (spend_key.full_viewing_key().clone(), Some(spend_key), None)
            }
            None => {
                let (phrase, is_new) = if self.seed_phrase_stdin {
                    let phrase: SeedPhrase = read_stdin()?
                        .parse()
                        .context("the input is not a valid seed phrase")?;
                    if phrase.length() < 24 {
                        eprintln!(
                            "warning: this is a {}-word phrase. It protects the wallet with 128 \
                             bits, about 64 against a quantum computer. Prefer a 24-word phrase \
                             for money you keep for years.",
                            phrase.length()
                        );
                    }
                    (phrase, false)
                } else {
                    (SeedPhrase::generate(OsRng), true)
                };
                let spend_key = SpendKey::from_seed_phrase(phrase.clone(), self.account);
                let fvk = spend_key.full_viewing_key().clone();
                (fvk, Some(spend_key), is_new.then_some(phrase))
            }
        };

        std::fs::create_dir_all(home)
            .with_context(|| format!("could not create {}", home.display()))?;
        let path = home.join(CONFIG_FILE);
        anyhow::ensure!(
            !path.exists(),
            "a wallet already exists at {}; move it away first if you really want a new one",
            path.display()
        );
        let view_only = spend_key.is_none();
        let (spend_key, encrypted_spend_key) = match spend_key {
            Some(spend_key) if !self.unencrypted => {
                let password = crate::keystore::ask_new_password(password_file)?;
                (None, Some(crate::keystore::encrypt(&spend_key, &password)?))
            }
            other => (other, None),
        };
        let encrypted = encrypted_spend_key.is_some();
        PcliConfig {
            grpc_url: grpc_url.clone(),
            full_viewing_key,
            spend_key,
            encrypted_spend_key,
        }
        .create(&path)?;

        if let Some(phrase) = new_phrase {
            println!("Your new seed phrase is:\n\n  {phrase}\n");
            println!(
                "Write it down and keep it somewhere safe. It is the only way to recover \
                 this wallet, anyone who has it can spend your funds, and it will not be \
                 shown again."
            );
        }
        if !view_only && !encrypted {
            println!(
                "The spend key is stored without a password. Run `pcli password set` to \
                 protect it."
            );
        }
        println!(
            "Created a {}wallet at {} using the node at {grpc_url}.",
            if view_only { "view-only " } else { "" },
            path.display()
        );
        Ok(())
    }
}

fn read_stdin() -> anyhow::Result<String> {
    let mut text = String::new();
    std::io::stdin()
        .read_to_string(&mut text)
        .context("could not read standard input")?;
    Ok(text)
}
