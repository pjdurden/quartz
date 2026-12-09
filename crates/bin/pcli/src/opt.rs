//! Top-level command-line options.

use std::path::PathBuf;

use clap::Parser;

use crate::app::App;
use crate::command::Command;

/// The node address used when none is configured.
pub const DEFAULT_NODE: &str = "http://127.0.0.1:8080";

#[derive(Debug, Parser)]
#[clap(name = "pcli", about = "The command-line wallet for Quartz.", version)]
pub struct Opt {
    /// The directory holding the wallet's configuration and state.
    #[clap(long, env = "PCLI_HOME", default_value_os_t = default_home(), global = true)]
    pub home: PathBuf,

    /// The gRPC address of the node to use, for example http://127.0.0.1:8080.
    ///
    /// `init` stores it in the configuration; for other commands it replaces
    /// the configured address for this run only.
    #[clap(long, env = "PCLI_NODE", global = true)]
    pub node: Option<String>,

    /// A file holding the wallet password, for use without a terminal.
    /// Without it, the password is asked for when it is needed.
    #[clap(long, env = "PCLI_PASSWORD_FILE", global = true)]
    pub password_file: Option<PathBuf>,

    /// The largest fee a transaction may pay, in the smallest unit (uquartz).
    ///
    /// Gas prices come from the node; this stops a wrong or dishonest node
    /// from making the wallet spend its balance on fees.
    #[clap(long, env = "PCLI_MAX_FEE", default_value_t = 1_000_000, global = true)]
    pub max_fee: u64,

    #[clap(subcommand)]
    pub command: Command,
}

/// The default home directory, in the platform's place for application data.
fn default_home() -> PathBuf {
    directories::ProjectDirs::from("zone", "quartz", "pcli")
        .map(|dirs| dirs.data_dir().to_path_buf())
        .unwrap_or_else(|| PathBuf::from(".pcli"))
}

impl Opt {
    pub async fn run(self) -> anyhow::Result<()> {
        match self.command {
            // `init` creates the configuration, so it cannot load one.
            Command::Init(cmd) => cmd.exec(&self.home, self.node, self.password_file.as_deref()),
            command => {
                let mut app = App::load(&self.home, self.node, self.password_file)?;
                app.max_fee = self.max_fee;
                match command {
                    Command::Init(_) => unreachable!("handled above"),
                    Command::View(cmd) => cmd.exec(&mut app).await,
                    Command::Tx(cmd) => cmd.exec(&mut app).await,
                    Command::Validator(cmd) => cmd.exec(&mut app).await,
                    Command::Query(cmd) => cmd.exec(&mut app).await,
                    Command::Password(cmd) => cmd.exec(&mut app),
                }
            }
        }
    }
}
