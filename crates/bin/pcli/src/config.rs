//! The wallet's configuration file.

use std::io::Write as _;
use std::path::Path;

use anyhow::Context as _;
use quartz_keys::{FullViewingKey, SpendKey};
use serde::{Deserialize, Serialize};

/// The name of the configuration file inside the home directory.
pub const CONFIG_FILE: &str = "config.toml";

/// Contents of `config.toml`.
///
/// The file is created readable by its owner only. The spend key is normally
/// stored encrypted under the wallet password (`encrypted_spend_key`); a
/// wallet made with `--unencrypted` stores it in the clear (`spend_key`). A
/// view-only wallet has neither.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PcliConfig {
    /// The gRPC address of the node.
    pub grpc_url: String,
    /// The key used to find the wallet's notes.
    #[serde(with = "as_string")]
    pub full_viewing_key: FullViewingKey,
    /// The key that can spend, absent for a view-only wallet.
    #[serde(
        default,
        with = "as_optional_string",
        skip_serializing_if = "Option::is_none"
    )]
    pub spend_key: Option<SpendKey>,
    /// The spend key encrypted under the wallet password.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub encrypted_spend_key: Option<String>,
}

impl PcliConfig {
    pub fn load(path: &Path) -> anyhow::Result<Self> {
        let contents = std::fs::read_to_string(path).with_context(|| {
            format!(
                "no wallet configuration at {}; run `pcli init` to create a wallet",
                path.display()
            )
        })?;
        let config: Self = toml::from_str(&contents)
            .with_context(|| format!("{} is not a valid configuration file", path.display()))?;
        if let Some(spend_key) = &config.spend_key {
            anyhow::ensure!(
                spend_key.full_viewing_key() == &config.full_viewing_key,
                "{}: the spend key and the full viewing key belong to different wallets",
                path.display()
            );
        }
        anyhow::ensure!(
            config.spend_key.is_none() || config.encrypted_spend_key.is_none(),
            "{}: holds both an encrypted and an unencrypted spend key",
            path.display()
        );
        Ok(config)
    }

    /// Replaces an existing configuration file, through a temporary file so
    /// that a failure cannot leave it half written.
    pub fn replace(&self, path: &Path) -> anyhow::Result<()> {
        let temporary = path.with_extension("toml.new");
        let _ = std::fs::remove_file(&temporary);
        self.create(&temporary)?;
        std::fs::rename(&temporary, path)
            .with_context(|| format!("could not replace {}", path.display()))
    }

    /// Writes a new configuration file. Fails if one already exists, so that
    /// keys are never overwritten by accident.
    pub fn create(&self, path: &Path) -> anyhow::Result<()> {
        let contents =
            toml::to_string_pretty(self).context("could not encode the configuration")?;
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options.mode(0o600);
        }
        let mut file = options.open(path).map_err(|error| {
            if error.kind() == std::io::ErrorKind::AlreadyExists {
                anyhow::anyhow!(
                    "a wallet already exists at {}; move it away first if you really want a new one",
                    path.display()
                )
            } else {
                anyhow::Error::new(error).context(format!("could not create {}", path.display()))
            }
        })?;
        file.write_all(contents.as_bytes())
            .and_then(|()| file.sync_all())
            .with_context(|| format!("could not write {}", path.display()))
    }
}

/// Stores a value as its text form (the bech32 encoding, for keys).
mod as_string {
    use std::{fmt::Display, str::FromStr};

    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<T: Display, S: Serializer>(value: &T, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(value)
    }

    pub fn deserialize<'de, T, D>(d: D) -> Result<T, D::Error>
    where
        T: FromStr,
        T::Err: Display,
        D: Deserializer<'de>,
    {
        String::deserialize(d)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}

/// Like [`as_string`], for an optional value.
mod as_optional_string {
    use std::{fmt::Display, str::FromStr};

    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<T: Display, S: Serializer>(
        value: &Option<T>,
        s: S,
    ) -> Result<S::Ok, S::Error> {
        match value {
            Some(value) => s.collect_str(value),
            None => s.serialize_none(),
        }
    }

    pub fn deserialize<'de, T, D>(d: D) -> Result<Option<T>, D::Error>
    where
        T: FromStr,
        T::Err: Display,
        D: Deserializer<'de>,
    {
        Option::<String>::deserialize(d)?
            .map(|text| text.parse().map_err(serde::de::Error::custom))
            .transpose()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_round_trips_and_is_private() {
        let spend_key = SpendKey::new([3; 32], 0);
        let config = PcliConfig {
            grpc_url: "http://127.0.0.1:8080".into(),
            full_viewing_key: spend_key.full_viewing_key().clone(),
            spend_key: Some(spend_key.clone()),
            encrypted_spend_key: None,
        };
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join(CONFIG_FILE);
        config.create(&path).expect("create");
        assert_eq!(PcliConfig::load(&path).expect("load"), config);
        // An existing wallet is never overwritten.
        assert!(config.create(&path).is_err());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(&path)
                .expect("metadata")
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }

        // View-only: no spend key in the file at all.
        let view_only = PcliConfig {
            spend_key: None,
            ..config.clone()
        };
        let path = dir.path().join("view-only.toml");
        view_only.create(&path).expect("create");
        assert!(!std::fs::read_to_string(&path)
            .expect("read")
            .contains("spend_key"));
        assert_eq!(PcliConfig::load(&path).expect("load"), view_only);

        // Mismatched keys are refused.
        let mismatched = PcliConfig {
            spend_key: Some(SpendKey::new([4; 32], 0)),
            ..config
        };
        let path = dir.path().join("mismatched.toml");
        mismatched.create(&path).expect("create");
        assert!(PcliConfig::load(&path).is_err());
    }
}
