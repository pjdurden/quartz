//! The commands of `pcli`.

mod init;
mod password;
mod query;
mod tx;
mod validator;
mod view;

pub use init::InitCmd;
pub use password::PasswordCmd;
pub use query::QueryCmd;
pub use tx::TxCmd;
pub use validator::ValidatorCmd;
pub use view::ViewCmd;

#[derive(Debug, clap::Subcommand)]
pub enum Command {
    /// Create a wallet: generate or import keys and write the configuration.
    Init(InitCmd),
    /// Look at the wallet: address, balance, notes.
    #[clap(subcommand)]
    View(ViewCmd),
    /// Make a transaction: send, sweep, delegate, undelegate.
    #[clap(subcommand, visible_alias = "transaction")]
    Tx(TxCmd),
    /// Run a validator: identity key and definition.
    #[clap(subcommand)]
    Validator(ValidatorCmd),
    /// Ask the node about the chain.
    #[clap(subcommand, visible_alias = "q")]
    Query(QueryCmd),
    /// Set, change or remove the password protecting the spend key.
    #[clap(subcommand)]
    Password(PasswordCmd),
}
