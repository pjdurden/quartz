//! The wallet's view of the chain: which notes it owns, which are spent, and
//! the part of the commitment tree needed to spend them.
//!
//! Everything here is pure: [`WalletState::scan_block`] takes a compact block
//! and updates the state without any I/O, so it can be driven by a network
//! client, by a test that builds blocks by hand, or by a node test harness.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write as _;
use std::path::Path;

use anyhow::{anyhow, bail, ensure, Context};
use penumbra_sdk_asset::{asset, Value};
use penumbra_sdk_compact_block::CompactBlock;
use penumbra_sdk_fee::GasPrices;
use penumbra_sdk_keys::{Address, FullViewingKey};
use penumbra_sdk_sct::{epoch::Epoch, CommitmentSource, Nullifier};
use penumbra_sdk_shielded_pool::Note;
use penumbra_sdk_tct as tct;
use serde::{Deserialize, Serialize};

/// Version of the on-disk format. Bump it when the format changes; an old
/// file is then refused with a message telling the user to resync.
const STATE_VERSION: u32 = 1;

/// A memo that came with a received note, once it has been fetched and decrypted.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoRecord {
    /// The address the sender asked replies to go to.
    pub return_address: Address,
    pub text: String,
}

/// A note the wallet owns, with everything needed to spend it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NoteRecord {
    pub note: Note,
    pub commitment: tct::StateCommitment,
    /// Where the commitment sits in the tree.
    pub position: tct::Position,
    /// The tag the chain publishes when this note is spent.
    pub nullifier: Nullifier,
    /// The height of the block that created the note.
    pub height_created: u64,
    /// The height of the block that spent the note, if it is spent.
    pub height_spent: Option<u64>,
    /// How the note came to exist (genesis, a transaction, a reward).
    pub source: CommitmentSource,
    /// The key of the memo of the transaction that created the note.
    #[serde(with = "hex_bytes")]
    pub memo_key: [u8; 32],
    /// The decrypted memo, if the transaction had one and it has been fetched.
    pub memo: Option<MemoRecord>,
    /// Whether the creating transaction has been checked for a memo. Compact
    /// blocks carry no memos, so this stays `false` until someone fetches the
    /// full transaction (see `NodeClient::fetch_memos`).
    #[serde(default)]
    pub memo_checked: bool,
}

impl NoteRecord {
    pub fn asset_id(&self) -> asset::Id {
        self.note.asset_id()
    }

    pub fn amount(&self) -> u64 {
        self.note.amount()
    }

    pub fn value(&self) -> Value {
        self.note.value()
    }

    pub fn is_spent(&self) -> bool {
        self.height_spent.is_some()
    }
}

/// What a call to [`WalletState::scan_block`] found.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ScanResult {
    pub height: u64,
    /// Commitments of notes received in this block.
    pub received: Vec<tct::StateCommitment>,
    /// Commitments of our notes that this block spent.
    pub spent: Vec<tct::StateCommitment>,
}

/// The fields of the state that are written to disk.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct Data {
    version: u32,
    fvk: FullViewingKey,
    /// The chain this state was synced from, once known.
    chain_id: Option<String>,
    /// The height of the last scanned block; `None` before genesis is scanned.
    last_height: Option<u64>,
    #[serde(with = "tree_bytes")]
    tree: tct::Tree,
    /// Every note ever received, in tree order.
    notes: Vec<NoteRecord>,
    gas_prices: GasPrices,
    /// The epoch that the block after `last_height` belongs to.
    epoch: Epoch,
    /// Base denominations of assets the wallet has learned about, so that
    /// balances can be shown by name instead of by asset id.
    denoms: BTreeSet<String>,
}

/// Everything a wallet knows, for one account.
///
/// Serializes with serde (as JSON; see [`WalletState::save`]).
#[derive(Clone, Debug)]
pub struct WalletState {
    data: Data,
    /// Index of `data.notes` by nullifier, rebuilt on load.
    by_nullifier: BTreeMap<Nullifier, usize>,
}

impl Serialize for WalletState {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.data.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for WalletState {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let data = Data::deserialize(deserializer)?;
        if data.version != STATE_VERSION {
            return Err(serde::de::Error::custom(format!(
                "wallet state has format version {}, this software reads version {STATE_VERSION}",
                data.version
            )));
        }
        let by_nullifier = data
            .notes
            .iter()
            .enumerate()
            .map(|(i, record)| (record.nullifier, i))
            .collect();
        Ok(Self { data, by_nullifier })
    }
}

impl WalletState {
    /// An empty state for the account of `fvk`, ready to scan from genesis.
    pub fn new(fvk: FullViewingKey) -> Self {
        Self {
            data: Data {
                version: STATE_VERSION,
                fvk,
                chain_id: None,
                last_height: None,
                tree: tct::Tree::new(),
                notes: Vec::new(),
                gas_prices: GasPrices::zero(),
                epoch: Epoch {
                    index: 0,
                    start_height: 0,
                },
                denoms: BTreeSet::new(),
            },
            by_nullifier: BTreeMap::new(),
        }
    }

    pub fn full_viewing_key(&self) -> &FullViewingKey {
        &self.data.fvk
    }

    /// The account's address.
    pub fn address(&self) -> Address {
        self.data.fvk.address()
    }

    /// The height of the last scanned block, or `None` if nothing was scanned.
    pub fn last_height(&self) -> Option<u64> {
        self.data.last_height
    }

    /// The height of the block [`scan_block`](Self::scan_block) expects next.
    pub fn next_height(&self) -> u64 {
        self.data.last_height.map_or(0, |h| h + 1)
    }

    pub fn chain_id(&self) -> Option<&str> {
        self.data.chain_id.as_deref()
    }

    /// Records the chain this state belongs to. Fails if the state was synced
    /// from a different chain, which means the node or the wallet is the wrong one.
    pub fn set_chain_id(&mut self, chain_id: &str) -> anyhow::Result<()> {
        match &self.data.chain_id {
            Some(known) if known != chain_id => bail!(
                "this wallet was synced with chain '{known}' but the node is on chain \
                 '{chain_id}'; reset the wallet state to switch chains"
            ),
            _ => self.data.chain_id = Some(chain_id.to_string()),
        }
        Ok(())
    }

    /// The latest gas prices seen in a scanned block.
    pub fn gas_prices(&self) -> GasPrices {
        self.data.gas_prices
    }

    /// The epoch that the next block belongs to, as far as the scanned blocks tell.
    pub fn epoch(&self) -> Epoch {
        self.data.epoch
    }

    /// The commitment tree as of the last scanned block.
    pub fn tree(&self) -> &tct::Tree {
        &self.data.tree
    }

    /// The tree root after the last scanned block: the anchor for new transfers.
    pub fn anchor(&self) -> tct::Root {
        self.data.tree.root()
    }

    /// Every note the wallet ever received, spent or not, in tree order.
    pub fn notes(&self) -> &[NoteRecord] {
        &self.data.notes
    }

    /// The notes that are not spent.
    pub fn unspent_notes(&self) -> impl Iterator<Item = &NoteRecord> {
        self.data.notes.iter().filter(|record| !record.is_spent())
    }

    /// The unspent notes of one asset, largest first.
    pub fn unspent_notes_of(&self, asset_id: asset::Id) -> Vec<&NoteRecord> {
        let mut notes: Vec<_> = self
            .unspent_notes()
            .filter(|record| record.asset_id() == asset_id)
            .collect();
        notes.sort_by(|a, b| {
            b.amount()
                .cmp(&a.amount())
                .then(a.position.cmp(&b.position))
        });
        notes
    }

    /// The unspent balance of every asset the wallet holds.
    pub fn balances(&self) -> BTreeMap<asset::Id, u128> {
        let mut balances = BTreeMap::new();
        for record in self.unspent_notes() {
            *balances.entry(record.asset_id()).or_insert(0u128) += record.amount() as u128;
        }
        balances
    }

    /// The unspent balance of one asset.
    pub fn balance_of(&self, asset_id: asset::Id) -> u128 {
        self.unspent_notes()
            .filter(|record| record.asset_id() == asset_id)
            .map(|record| record.amount() as u128)
            .sum()
    }

    /// The authentication path of an unspent note against [`anchor`](Self::anchor).
    pub fn witness(&self, record: &NoteRecord) -> anyhow::Result<tct::Proof> {
        self.data.tree.witness(record.position).ok_or_else(|| {
            anyhow!(
                "the wallet has no authentication path for note {}",
                record.commitment
            )
        })
    }

    /// Records the outcome of looking for the memo of the note with the given
    /// commitment: the decrypted memo, or `None` if its transaction had none.
    pub fn set_memo(&mut self, commitment: tct::StateCommitment, memo: Option<MemoRecord>) {
        if let Some(record) = self
            .data
            .notes
            .iter_mut()
            .find(|record| record.commitment == commitment)
        {
            record.memo = memo;
            record.memo_checked = true;
        }
    }

    /// Remembers a base denomination (for example `udelegation_quartzvalid1…`),
    /// so that the asset can be shown and parsed by name.
    pub fn register_denom(&mut self, base_denom: &str) {
        self.data.denoms.insert(base_denom.to_string());
    }

    /// Names for the assets this wallet knows: the built-in ones plus every
    /// registered denomination.
    pub fn asset_cache(&self) -> asset::Cache {
        let mut cache = asset::Cache::with_known_assets();
        cache.extend(
            self.data
                .denoms
                .iter()
                .filter_map(|denom| asset::REGISTRY.parse_denom(denom)),
        );
        cache
    }

    /// Assets the wallet holds notes of but has no name for.
    pub fn unnamed_assets(&self) -> Vec<asset::Id> {
        let cache = self.asset_cache();
        let ids: BTreeSet<_> = self
            .unspent_notes()
            .map(NoteRecord::asset_id)
            .filter(|id| !cache.contains_key(id))
            .collect();
        ids.into_iter().collect()
    }

    /// Applies one compact block to the state.
    ///
    /// Blocks must be scanned in order, starting from height 0 (genesis),
    /// without gaps. For every new note commitment the wallet tries to decrypt
    /// the note; its own notes are recorded and kept witnessed in the tree,
    /// the others only contribute to the tree root. Then every nullifier in
    /// the block is checked against the wallet's notes to mark them spent.
    ///
    /// The tree is advanced exactly as the chain advances its own, and the
    /// resulting block (and epoch) root is checked against the block's. On an
    /// error the state may be partly updated and must be discarded, not saved.
    pub fn scan_block(&mut self, block: &CompactBlock) -> anyhow::Result<ScanResult> {
        let height = block.height;
        ensure!(
            height == self.next_height(),
            "blocks must be scanned in order: expected height {}, got {height}",
            self.next_height()
        );
        let mut result = ScanResult {
            height,
            ..Default::default()
        };

        // New notes. Deriving the decryption key is not free, so skip it for
        // the many blocks that create no notes.
        if !block.state_payloads.is_empty() {
            let ivk = self.data.fvk.incoming();
            let dk = ivk.decapsulation_key();
            let nk = self.data.fvk.nk();
            for payload in &block.state_payloads {
                let commitment = payload.note.note_commitment;
                // Zero-value notes carry nothing and cannot pay for their own
                // spending, so they are not worth tracking.
                let ours = payload
                    .note
                    .decrypt_incoming(&ivk, &dk)
                    .filter(|(note, _)| note.amount() > 0);
                let Some((note, memo_key)) = ours else {
                    self.data
                        .tree
                        .insert(tct::Witness::Forget, commitment)
                        .context("could not add a commitment to the tree")?;
                    continue;
                };
                let position = self
                    .data
                    .tree
                    .insert(tct::Witness::Keep, commitment)
                    .context("could not add a commitment to the tree")?;
                let nullifier = note.nullifier(nk, position);
                self.by_nullifier.insert(nullifier, self.data.notes.len());
                self.data.notes.push(NoteRecord {
                    note,
                    commitment,
                    position,
                    nullifier,
                    height_created: height,
                    height_spent: None,
                    source: payload.source.clone(),
                    memo_key,
                    memo: None,
                    memo_checked: false,
                });
                result.received.push(commitment);
            }
        }

        // Close the block (and the epoch) the way the chain does, and check
        // that we arrive at the same roots.
        let block_root = self
            .data
            .tree
            .end_block()
            .context("could not end the block")?;
        ensure!(
            block_root == block.block_root,
            "the wallet's commitment tree disagrees with the chain at height {height}; \
             the wallet state is out of step with this node and must be reset"
        );
        if let Some(expected) = block.epoch_root {
            let epoch_root = self
                .data
                .tree
                .end_epoch()
                .context("could not end the epoch")?;
            ensure!(
                epoch_root == expected,
                "the wallet's commitment tree disagrees with the chain at the epoch ending at \
                 height {height}; the wallet state must be reset"
            );
        }

        // Spends. A spent note no longer needs an authentication path.
        for nullifier in &block.nullifiers {
            if let Some(&index) = self.by_nullifier.get(nullifier) {
                let record = &mut self.data.notes[index];
                if record.height_spent.is_none() {
                    record.height_spent = Some(height);
                    self.data.tree.forget(record.position);
                    result.spent.push(record.commitment);
                }
            }
        }

        if let Some(gas_prices) = block.gas_prices {
            self.data.gas_prices = gas_prices;
        }
        // A block that carries an epoch root is the last of its epoch.
        self.data.epoch = if block.epoch_root.is_some() {
            Epoch {
                index: block.epoch_index + 1,
                start_height: height + 1,
            }
        } else if block.epoch_index != self.data.epoch.index {
            // Only possible if earlier blocks were not seen by this state;
            // trust the block for the index and keep what we know otherwise.
            Epoch {
                index: block.epoch_index,
                start_height: self.data.epoch.start_height,
            }
        } else {
            self.data.epoch
        };
        self.data.last_height = Some(height);
        Ok(result)
    }

    /// The state as JSON.
    pub fn to_json(&self) -> anyhow::Result<Vec<u8>> {
        serde_json::to_vec(self).context("could not encode the wallet state")
    }

    /// Reads a state from JSON.
    pub fn from_json(bytes: &[u8]) -> anyhow::Result<Self> {
        serde_json::from_slice(bytes).context("could not decode the wallet state")
    }

    /// Writes the state to `path` atomically: the new contents are written to
    /// a temporary file next to it, flushed to disk, and renamed into place,
    /// so a crash never leaves a half-written file. The file is readable by
    /// its owner only, since it contains the viewing key.
    pub fn save(&self, path: &Path) -> anyhow::Result<()> {
        let bytes = self.to_json()?;
        let file_name = path
            .file_name()
            .ok_or_else(|| anyhow!("{} is not a file path", path.display()))?
            .to_string_lossy();
        let temp = path.with_file_name(format!(".{file_name}.tmp"));
        {
            let mut options = std::fs::OpenOptions::new();
            options.write(true).create(true).truncate(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt as _;
                options.mode(0o600);
            }
            let mut file = options
                .open(&temp)
                .with_context(|| format!("could not create {}", temp.display()))?;
            file.write_all(&bytes)
                .and_then(|()| file.sync_all())
                .with_context(|| format!("could not write {}", temp.display()))?;
        }
        std::fs::rename(&temp, path)
            .with_context(|| format!("could not move the new state to {}", path.display()))
    }

    /// Reads a state written by [`save`](Self::save).
    pub fn load(path: &Path) -> anyhow::Result<Self> {
        let bytes =
            std::fs::read(path).with_context(|| format!("could not read {}", path.display()))?;
        Self::from_json(&bytes).with_context(|| format!("{} is not usable", path.display()))
    }
}

/// The tree as base64 of its compact binary encoding.
mod tree_bytes {
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    use penumbra_sdk_tct::Tree;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(tree: &Tree, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&STANDARD.encode(tree.to_bytes()))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Tree, D::Error> {
        let text = String::deserialize(deserializer)?;
        let bytes = STANDARD.decode(text).map_err(serde::de::Error::custom)?;
        Tree::from_bytes(&bytes).map_err(serde::de::Error::custom)
    }
}

/// 32 bytes as a hex string.
mod hex_bytes {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(bytes: &[u8; 32], serializer: S) -> Result<S::Ok, S::Error> {
        let text: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
        serializer.serialize_str(&text)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<[u8; 32], D::Error> {
        let text = String::deserialize(deserializer)?;
        let err = || serde::de::Error::custom("expected 64 hex characters");
        if text.len() != 64 || !text.is_ascii() {
            return Err(err());
        }
        let mut out = [0u8; 32];
        for (i, byte) in out.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&text[2 * i..2 * i + 2], 16).map_err(|_| err())?;
        }
        Ok(out)
    }
}
