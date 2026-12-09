use crate::app::App;
use crate::keystore;

/// Manage the password that protects the wallet's spend key.
#[derive(Debug, clap::Subcommand)]
pub enum PasswordCmd {
    /// Set a password, or change it. Asks for the current password first if
    /// there is one; `--password-file` then gives the current password, and
    /// the new one is always asked for on the terminal unless
    /// `--new-password-file` is given.
    Set {
        /// A file holding the new password, for use without a terminal.
        #[clap(long)]
        new_password_file: Option<std::path::PathBuf>,
    },
    /// Remove the password and store the spend key in the clear.
    Remove,
}

impl PasswordCmd {
    pub fn exec(&self, app: &mut App) -> anyhow::Result<()> {
        let spend_key = app.spend_key()?;
        let mut config = app.config.clone();
        match self {
            PasswordCmd::Set { new_password_file } => {
                let password = keystore::ask_new_password(new_password_file.as_deref())?;
                config.encrypted_spend_key = Some(keystore::encrypt(&spend_key, &password)?);
                config.spend_key = None;
                config.replace(&app.config_path())?;
                println!("The spend key is now encrypted under the new password.");
            }
            PasswordCmd::Remove => {
                config.encrypted_spend_key = None;
                config.spend_key = Some(spend_key);
                config.replace(&app.config_path())?;
                println!("The password is removed; the spend key is stored in the clear.");
            }
        }
        Ok(())
    }
}
