use anyhow::Context;
use directories::UserDirs;
use quartz_app::genesis::AppState;
use quartz_crypto::sign::SigningKey;
use quartz_keys::keys::SpendKey;
use rand::Rng;
use rand_core::OsRng;
use regex::{Captures, Regex};
use std::{
    env::current_dir,
    fs::{self, File},
    io::Write,
    net::SocketAddr,
    path::PathBuf,
    str::FromStr,
};
use tendermint::{node::Id, Genesis, Moniker};
use tendermint_config::{net::Address as TendermintAddress, TendermintConfig};
use url::Url;

use crate::network::generate::NetworkValidator;

/// Wrapper for a [TendermintConfig], with a constructor for convenient defaults.
pub struct NetworkTendermintConfig(pub TendermintConfig);

impl NetworkTendermintConfig {
    /// Use a hard-coded Tendermint config as a base template, substitute
    /// values via a typed interface, and rerender as TOML.
    pub fn new(
        node_name: &str,
        peers: Vec<TendermintAddress>,
        external_address: Option<TendermintAddress>,
        tm_rpc_bind: Option<SocketAddr>,
        tm_p2p_bind: Option<SocketAddr>,
    ) -> anyhow::Result<Self> {
        tracing::debug!("List of CometBFT peers: {:?}", peers);
        let moniker: Moniker = Moniker::from_str(node_name)?;
        let mut tm_config = TendermintConfig::parse_toml(include_str!(
            "../../../../../testnets/cometbft_config_template.toml"
        ))
        .context("Failed to parse the TOML config template for CometBFT")?;
        tm_config.moniker = moniker;
        tm_config.p2p.seeds = peers;
        tracing::debug!("External address looks like: {:?}", external_address);
        tm_config.p2p.external_address = external_address;
        // The CometBFT config wants URLs, not SocketAddrs, so we'll prepend protocol.
        if let Some(rpc) = tm_rpc_bind {
            tm_config.rpc.laddr =
                parse_tm_address(None, &Url::parse(format!("tcp://{}", rpc).as_str())?)?;
        }
        if let Some(p2p) = tm_p2p_bind {
            tm_config.p2p.laddr =
                parse_tm_address(None, &Url::parse(format!("tcp://{}", p2p).as_str())?)?;
        }

        Ok(Self(tm_config))
    }
}

impl NetworkTendermintConfig {
    /// Write Tendermint config files to disk. This includes not only the `config.toml` file,
    /// but also all keypairs required for node and/or validator identity.
    pub fn write_config(
        &self,
        node_dir: PathBuf,
        v: &NetworkValidator,
        genesis: &Genesis<AppState>,
    ) -> anyhow::Result<()> {
        // We'll also create the pd state directory here, since it's convenient.
        let pd_dir = node_dir.clone().join("pd");
        let cb_data_dir = node_dir.clone().join("cometbft").join("data");
        let cb_config_dir = node_dir.clone().join("cometbft").join("config");

        tracing::info!(config_dir = %node_dir.display(), "Writing validator configs to");

        fs::create_dir_all(pd_dir)?;
        fs::create_dir_all(&cb_data_dir)?;
        fs::create_dir_all(&cb_config_dir)?;

        let genesis_file_path = cb_config_dir.clone().join("genesis.json");
        tracing::debug!(genesis_file_path = %genesis_file_path.display(), "writing genesis");
        let mut genesis_file = File::create(genesis_file_path)?;
        genesis_file.write_all(serde_json::to_string_pretty(&genesis)?.as_bytes())?;

        let cb_config_filepath = cb_config_dir.clone().join("config.toml");
        tracing::debug!(cometbft_config = %cb_config_filepath.display(), "writing cometbft config.toml");
        let mut cb_config_file = File::create(cb_config_filepath)?;
        cb_config_file.write_all(toml::to_string(&self.0)?.as_bytes())?;

        // Write this node's node_key.json
        let cb_node_key_filepath = cb_config_dir.clone().join("node_key.json");
        tracing::debug!(cb_node_key_filepath = %cb_node_key_filepath.display(), "writing node key file");
        write_secret_file(
            &cb_node_key_filepath,
            serde_json::to_string_pretty(&v.keys.node_key_json())?.as_bytes(),
        )?;

        // Write this node's priv_validator_key.json
        let priv_validator_key_filepath = cb_config_dir.clone().join("priv_validator_key.json");
        tracing::debug!(priv_validator_key_filepath = %priv_validator_key_filepath.display(), "writing validator private key");
        write_secret_file(
            &priv_validator_key_filepath,
            serde_json::to_string_pretty(&v.keys.priv_validator_key_json())?.as_bytes(),
        )?;

        // Write the initial validator state:
        let priv_validator_state_filepath = cb_data_dir.clone().join("priv_validator_state.json");
        tracing::debug!(priv_validator_state_filepath = %priv_validator_state_filepath.display(), "writing validator state");
        let mut priv_validator_state_file = File::create(priv_validator_state_filepath)?;
        priv_validator_state_file.write_all(NetworkValidator::initial_state().as_bytes())?;

        // Write the validator's spend key. It controls the validator's
        // identity and its funds; import it into a wallet with
        // `pcli init import-spend-key`.
        let validator_spend_key_filepath = cb_config_dir.clone().join("validator_spend_key.txt");
        tracing::debug!(validator_spend_key_filepath = %validator_spend_key_filepath.display(), "writing validator spend key file");
        write_secret_file(
            &validator_spend_key_filepath,
            format!("{}\n", v.keys.validator_spend_key).as_bytes(),
        )?;

        Ok(())
    }
}

/// Construct a [`tendermint_config::net::Address`] from an optional node [`Id`] and `node_address`.
/// The `node_address` can be an IP address or a hostname. Supports custom ports, defaulting
/// to 26656 if not specified.
pub fn parse_tm_address(
    node_id: Option<&Id>,
    node_address: &Url,
) -> anyhow::Result<TendermintAddress> {
    let hostname = match node_address.host() {
        Some(h) => h,
        None => {
            anyhow::bail!(format!("Could not find hostname in URL: {}", node_address))
        }
    };
    // Default to 26656 for Tendermint port, if not specified.
    let port = node_address.port().unwrap_or(26656);
    match node_id {
        Some(id) => Ok(format!("{id}@{hostname}:{port}").parse()?),
        None => Ok(format!("{hostname}:{port}").parse()?),
    }
}

/// Writes a file that only its owner can read.
fn write_secret_file(path: &std::path::Path, contents: &[u8]) -> anyhow::Result<()> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .open(path)
        .with_context(|| format!("cannot create {}", path.display()))?;
    // The mode above applies only to a new file; tighten one that existed.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
    }
    file.write_all(contents)?;
    Ok(())
}

/// The JSON type names the consensus engine uses for ML-DSA-65 keys.
const PRIV_KEY_TYPE: &str = "tendermint/PrivKeyMlDsa65";
const PUB_KEY_TYPE: &str = "tendermint/PubKeyMlDsa65";

/// An ML-DSA-65 key pair as the consensus engine stores it: the private key
/// is the 32-byte seed the key pair is generated from.
pub struct ConsensusKeyPair {
    pub seed: [u8; 32],
    pub public_key: tendermint::PublicKey,
}

impl ConsensusKeyPair {
    pub fn from_seed(seed: [u8; 32]) -> Self {
        let vk = SigningKey::from_seed(seed).verification_key();
        let public_key = tendermint::PublicKey::from_raw_mldsa65(vk.as_bytes())
            .expect("an ML-DSA-65 verification key is 1952 bytes");
        Self { seed, public_key }
    }

    pub fn generate() -> Self {
        Self::from_seed(OsRng.gen())
    }

    fn priv_key_json(&self) -> serde_json::Value {
        use base64::Engine as _;
        serde_json::json!({
            "type": PRIV_KEY_TYPE,
            "value": base64::engine::general_purpose::STANDARD.encode(self.seed),
        })
    }

    fn pub_key_json(&self) -> serde_json::Value {
        use base64::Engine as _;
        serde_json::json!({
            "type": PUB_KEY_TYPE,
            "value": base64::engine::general_purpose::STANDARD.encode(self.public_key.to_bytes()),
        })
    }
}

/// Collection of all keypairs required for a Quartz validator.
/// Used to generate a stable identity for a [`NetworkValidator`].
pub struct ValidatorKeys {
    /// The validator's wallet. Its funds and its identity key derive from it.
    pub validator_spend_key: SpendKey,
    /// Identity key (ML-DSA-65), derived from the spend key.
    pub validator_id_sk: SigningKey,
    /// Consensus key, used to sign blocks.
    pub validator_cons: ConsensusKeyPair,
    /// P2P key, used to authenticate connections between nodes.
    pub node_key: ConsensusKeyPair,
}

impl ValidatorKeys {
    /// Use a hard-coded seed to generate a new set of validator keys.
    ///
    /// The wallet and the node key are derived from the seed; the consensus
    /// key is always fresh.
    pub fn from_seed(seed: [u8; 32]) -> Self {
        let validator_spend_key = SpendKey::new(seed, 0);
        let validator_id_sk = validator_spend_key.validator_identity_key();
        let node_seed = quartz_crypto::field::shake::<32>("quartz.pd.node_key", &[&seed]);
        ValidatorKeys {
            validator_spend_key,
            validator_id_sk,
            validator_cons: ConsensusKeyPair::generate(),
            node_key: ConsensusKeyPair::from_seed(node_seed),
        }
    }

    pub fn generate() -> Self {
        Self::from_seed(OsRng.gen())
    }

    /// The identity verification key, as carried in validator definitions.
    pub fn validator_id_vk(&self) -> quartz_crypto::sign::VerificationKey {
        self.validator_id_sk.verification_key()
    }

    /// The contents of `priv_validator_key.json`.
    pub fn priv_validator_key_json(&self) -> serde_json::Value {
        let address: tendermint::account::Id = self.validator_cons.public_key.into();
        serde_json::json!({
            "address": address.to_string(),
            "pub_key": self.validator_cons.pub_key_json(),
            "priv_key": self.validator_cons.priv_key_json(),
        })
    }

    /// The contents of `node_key.json`.
    pub fn node_key_json(&self) -> serde_json::Value {
        serde_json::json!({ "priv_key": self.node_key.priv_key_json() })
    }

    /// The node ID peers know this node by.
    pub fn node_id(&self) -> Id {
        Id::try_from(self.node_key.public_key).expect("ML-DSA-65 keys have a node ID")
    }
}

impl Default for ValidatorKeys {
    fn default() -> Self {
        Self::generate()
    }
}

/// Expand tildes in a path.
/// Modified from `<https://stackoverflow.com/a/68233480>`
pub fn canonicalize_path(input: &str) -> PathBuf {
    let tilde = Regex::new(r"^~(/|$)").expect("tilde regex is valid");
    if input.starts_with('/') {
        // if the input starts with a `/`, we use it as is
        input.into()
    } else if tilde.is_match(input) {
        // if the input starts with `~` as first token, we replace
        // this `~` with the user home directory
        PathBuf::from(&*tilde.replace(input, |c: &Captures| {
            if let Some(user_dirs) = UserDirs::new() {
                format!("{}{}", user_dirs.home_dir().to_string_lossy(), &c[1],)
            } else {
                c[0].to_string()
            }
        }))
    } else {
        PathBuf::from(format!(
            "{}/{}",
            current_dir()
                .expect("current working dir is valid")
                .display(),
            input
        ))
    }
}

/// Convert an optional CLI arg into a [`PathBuf`], defaulting to
/// `~/.quartz/network_data`.
pub fn get_network_dir(network_dir: Option<PathBuf>) -> PathBuf {
    // By default output directory will be in `~/.quartz/network_data/`
    match network_dir {
        Some(o) => o,
        None => canonicalize_path("~/.quartz/network_data"),
    }
}

/// Check that a [Url] has all the necessary parts defined for use as a CLI arg.
pub fn url_has_necessary_parts(url: &Url) -> bool {
    url.scheme() != "" && url.has_host() && url.port().is_some()
}
