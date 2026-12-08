//! The note commitment tree.
//!
//! A binary Merkle tree of height 48 in three tiers of 16 levels: a position is
//! `epoch || block || commitment`, 16 bits each. Ending a block (or epoch)
//! skips to the start of the next one; skipped leaves are empty.
//!
//! The tree is stored sparsely. A validator keeps only the frontier. A wallet
//! additionally keeps what it needs to produce Merkle paths for the commitments
//! it marks as witnessed, and can skip whole blocks or epochs it has no notes
//! in by inserting their roots.

use std::collections::BTreeMap;
use std::sync::OnceLock;

use serde::{Deserialize, Serialize};

use crate::field::Digest;
use crate::hash::{hash, tag};
use crate::note::TREE_HEIGHT;

const TIER: u32 = 16;
const BLOCK_HEIGHT: u8 = 16;
const EPOCH_HEIGHT: u8 = 32;
const TOP: u8 = TREE_HEIGHT as u8;

pub type Path = [Digest; TREE_HEIGHT];

/// Hash of a node at `height` (1 to 48) from its children.
pub fn node(height: u8, left: Digest, right: Digest) -> Digest {
    hash(tag::NODE, height as u32, left, right)
}

/// Root of an empty subtree of the given height (0 to 48).
pub fn empty(height: u8) -> Digest {
    static EMPTY: OnceLock<Vec<Digest>> = OnceLock::new();
    EMPTY.get_or_init(|| {
        let mut roots = vec![Digest::ZERO];
        for h in 1..=TOP {
            let below = roots[h as usize - 1];
            roots.push(node(h, below, below));
        }
        roots
    })[height as usize]
}

/// The root obtained by walking `path` up from `leaf` at `position`.
pub fn root_from_path(leaf: Digest, position: u64, path: &Path) -> Digest {
    let mut current = leaf;
    for (h, sibling) in path.iter().enumerate() {
        current = if (position >> h) & 1 == 0 {
            node(h as u8 + 1, current, *sibling)
        } else {
            node(h as u8 + 1, *sibling, current)
        };
    }
    current
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum TreeError {
    #[error("the current block is full")]
    BlockFull,
    #[error("the current epoch is full")]
    EpochFull,
    #[error("the tree is full")]
    TreeFull,
    #[error("a block root can only be inserted at the start of a block")]
    NotAtBlockStart,
    #[error("an epoch root can only be inserted at the start of an epoch")]
    NotAtEpochStart,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tree {
    /// The next free leaf position.
    position: u64,
    /// The last block (epoch) was filled completely, so `position` already
    /// points into the next one and the pending end-of-block must not skip again.
    block_full: bool,
    epoch_full: bool,
    tree_full: bool,
    /// Known node hashes, keyed by (height, index). Absent nodes are empty.
    nodes: BTreeMap<(u8, u64), Digest>,
    /// Positions whose paths are kept, with their commitments.
    witnessed: BTreeMap<u64, Digest>,
}

impl Tree {
    pub fn new() -> Self {
        Self::default()
    }

    /// The next free leaf position.
    pub fn position(&self) -> u64 {
        self.position
    }

    pub fn root(&self) -> Digest {
        self.get(TOP, 0)
    }

    /// Number of stored nodes (for tests and diagnostics).
    pub fn stored_nodes(&self) -> usize {
        self.nodes.len()
    }

    fn get(&self, height: u8, index: u64) -> Digest {
        self.nodes
            .get(&(height, index))
            .copied()
            .unwrap_or_else(|| empty(height))
    }

    /// Recomputes the ancestors of node (`height`, `index`).
    fn update_ancestors(&mut self, height: u8, index: u64) {
        let mut index = index;
        for h in height + 1..=TOP {
            index >>= 1;
            let value = node(
                h,
                self.get(h - 1, 2 * index),
                self.get(h - 1, 2 * index + 1),
            );
            self.nodes.insert((h, index), value);
        }
    }

    fn has_witness(&self, height: u8, index: u64) -> bool {
        let start = index << height;
        let end = start + ((1u64 << height) - 1);
        self.witnessed.range(start..=end).next().is_some()
    }

    fn is_complete(&self, height: u8, index: u64) -> bool {
        self.tree_full || ((index + 1) << height) <= self.position
    }

    fn remove_descendants(&mut self, height: u8, index: u64) {
        for h in 0..height {
            let shift = height - h;
            let (start, end) = (index << shift, ((index + 1) << shift) - 1);
            let keys: Vec<_> = self
                .nodes
                .range((h, start)..=(h, end))
                .map(|(key, _)| *key)
                .collect();
            for key in keys {
                self.nodes.remove(&key);
            }
        }
    }

    /// Drops every node that is no longer needed for the root, for future
    /// insertions, or for the path of a witnessed position.
    fn prune(&mut self, height: u8, index: u64) {
        if height == 0 {
            return;
        }
        if self.is_complete(height, index) && !self.has_witness(height, index) {
            self.remove_descendants(height, index);
            return;
        }
        if !self.nodes.contains_key(&(height, index)) {
            return;
        }
        self.prune(height - 1, 2 * index);
        self.prune(height - 1, 2 * index + 1);
    }

    fn advance(&mut self, new_position: u128) {
        if new_position >= 1u128 << TREE_HEIGHT {
            self.tree_full = true;
            self.position = (1u64 << TREE_HEIGHT) - 1;
        } else {
            self.position = new_position as u64;
        }
    }

    /// Appends a commitment and returns its position. If `witness` is set the
    /// tree keeps what is needed to produce its path later.
    pub fn insert(&mut self, commitment: Digest, witness: bool) -> Result<u64, TreeError> {
        if self.tree_full {
            return Err(TreeError::TreeFull);
        }
        if self.epoch_full {
            return Err(TreeError::EpochFull);
        }
        if self.block_full {
            return Err(TreeError::BlockFull);
        }
        let position = self.position;
        self.nodes.insert((0, position), commitment);
        if witness {
            self.witnessed.insert(position, commitment);
        }
        self.update_ancestors(0, position);
        self.advance(position as u128 + 1);

        // Subtrees completed by this leaf no longer need their children,
        // unless a witnessed leaf lives below them.
        for h in 1..=TOP {
            if (position + 1) % (1u64 << h) != 0 {
                break;
            }
            let index = position >> h;
            if self.has_witness(h, index) {
                break;
            }
            self.nodes.remove(&(h - 1, 2 * index));
            self.nodes.remove(&(h - 1, 2 * index + 1));
        }

        if self.position % (1 << TIER) == 0 || self.tree_full {
            self.block_full = true;
            if self.position % (1u64 << (2 * TIER)) == 0 || self.tree_full {
                self.epoch_full = true;
            }
        }
        Ok(position)
    }

    /// Ends the current block and returns its root.
    pub fn end_block(&mut self) -> Digest {
        if self.block_full {
            self.block_full = false;
            let index = (self.position >> TIER).wrapping_sub(1);
            return if self.tree_full {
                self.get(BLOCK_HEIGHT, self.position >> TIER)
            } else {
                self.get(BLOCK_HEIGHT, index)
            };
        }
        let block = self.position >> TIER;
        let root = self.get(BLOCK_HEIGHT, block);
        self.advance((block as u128 + 1) << TIER);
        if self.position % (1u64 << (2 * TIER)) == 0 || self.tree_full {
            self.epoch_full = true;
        }
        self.prune(TOP, 0);
        root
    }

    /// Ends the current epoch and returns its root. Any block in progress is
    /// ended with it.
    pub fn end_epoch(&mut self) -> Digest {
        self.block_full = false;
        if self.epoch_full {
            self.epoch_full = false;
            let index = (self.position >> (2 * TIER)).wrapping_sub(1);
            return if self.tree_full {
                self.get(EPOCH_HEIGHT, self.position >> (2 * TIER))
            } else {
                self.get(EPOCH_HEIGHT, index)
            };
        }
        let epoch = self.position >> (2 * TIER);
        let root = self.get(EPOCH_HEIGHT, epoch);
        self.advance((epoch as u128 + 1) << (2 * TIER));
        self.prune(TOP, 0);
        root
    }

    /// Inserts a whole block by its root, without its commitments, and ends it.
    pub fn insert_block_root(&mut self, root: Digest) -> Result<(), TreeError> {
        if self.tree_full {
            return Err(TreeError::TreeFull);
        }
        if self.epoch_full {
            return Err(TreeError::EpochFull);
        }
        if self.block_full || self.position % (1 << TIER) != 0 {
            return Err(TreeError::NotAtBlockStart);
        }
        let block = self.position >> TIER;
        if root != empty(BLOCK_HEIGHT) {
            self.nodes.insert((BLOCK_HEIGHT, block), root);
            self.update_ancestors(BLOCK_HEIGHT, block);
        }
        self.end_block();
        Ok(())
    }

    /// Inserts a whole epoch by its root and ends it.
    pub fn insert_epoch_root(&mut self, root: Digest) -> Result<(), TreeError> {
        if self.tree_full {
            return Err(TreeError::TreeFull);
        }
        if self.epoch_full || self.block_full || self.position % (1u64 << (2 * TIER)) != 0 {
            return Err(TreeError::NotAtEpochStart);
        }
        let epoch = self.position >> (2 * TIER);
        if root != empty(EPOCH_HEIGHT) {
            self.nodes.insert((EPOCH_HEIGHT, epoch), root);
            self.update_ancestors(EPOCH_HEIGHT, epoch);
        }
        self.end_epoch();
        Ok(())
    }

    /// The commitment and Merkle path of a witnessed position, valid against
    /// the current root.
    pub fn witness(&self, position: u64) -> Option<(Digest, Path)> {
        let commitment = *self.witnessed.get(&position)?;
        let path = core::array::from_fn(|h| self.get(h as u8, (position >> h) ^ 1));
        Some((commitment, path))
    }

    /// Stops tracking a witnessed position.
    pub fn forget(&mut self, position: u64) -> bool {
        let known = self.witnessed.remove(&position).is_some();
        if known {
            self.prune(TOP, 0);
        }
        known
    }

    pub fn witnessed_positions(&self) -> impl Iterator<Item = u64> + '_ {
        self.witnessed.keys().copied()
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        postcard::to_allocvec(self).expect("tree serializes")
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, postcard::Error> {
        postcard::from_bytes(bytes)
    }
}

/// Splits a position into (epoch, block, commitment) indices.
pub fn position_parts(position: u64) -> (u16, u16, u16) {
    (
        (position >> (2 * TIER)) as u16,
        (position >> TIER) as u16,
        position as u16,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn leaf(i: u32) -> Digest {
        Digest::from_limbs(&[i + 1, 77])
    }

    /// Root computed the slow way from a full list of (position, leaf).
    fn naive_root(leaves: &[(u64, Digest)]) -> Digest {
        let mut level: BTreeMap<u64, Digest> = leaves.iter().copied().collect();
        for h in 1..=TOP {
            let mut parents = BTreeMap::new();
            for index in level.keys().map(|i| i >> 1).collect::<Vec<_>>() {
                let get = |i: u64| level.get(&i).copied().unwrap_or_else(|| empty(h - 1));
                parents.insert(index, node(h, get(2 * index), get(2 * index + 1)));
            }
            level = parents;
        }
        level.get(&0).copied().unwrap_or_else(|| empty(TOP))
    }

    #[test]
    fn matches_naive_root_across_blocks_and_epochs() {
        let mut tree = Tree::new();
        let mut leaves = Vec::new();
        assert_eq!(tree.root(), empty(TOP));
        let mut n = 0;
        for (count, end_epoch) in [
            (3, false),
            (0, false),
            (5, true),
            (1, false),
            (0, true),
            (2, false),
        ] {
            for _ in 0..count {
                let position = tree.insert(leaf(n), n % 2 == 0).unwrap();
                leaves.push((position, leaf(n)));
                n += 1;
                assert_eq!(tree.root(), naive_root(&leaves));
            }
            tree.end_block();
            if end_epoch {
                tree.end_epoch();
            }
            assert_eq!(tree.root(), naive_root(&leaves));
        }
        assert_eq!(position_parts(leaves[3].0), (0, 2, 0));
        assert_eq!(position_parts(leaves[8].0), (1, 0, 0));
        assert_eq!(position_parts(leaves[9].0), (2, 0, 0));

        // Every witnessed leaf has a valid path against the latest root.
        for (position, commitment) in &leaves {
            match tree.witness(*position) {
                Some((cm, path)) => {
                    assert_eq!(cm, *commitment);
                    assert_eq!(root_from_path(cm, *position, &path), tree.root());
                }
                None => assert!(tree.witnessed.get(position).is_none()),
            }
        }
        let restored = Tree::from_bytes(&tree.to_bytes()).unwrap();
        assert_eq!(restored, tree);
    }

    #[test]
    fn unwitnessed_tree_stays_small() {
        let mut tree = Tree::new();
        for block in 0..40u32 {
            for i in 0..(block % 7) {
                tree.insert(leaf(block * 10 + i), false).unwrap();
            }
            tree.end_block();
            if block % 9 == 8 {
                tree.end_epoch();
            }
        }
        assert!(
            tree.stored_nodes() <= 2 * TREE_HEIGHT,
            "{}",
            tree.stored_nodes()
        );
    }

    #[test]
    fn fast_sync_with_roots_matches_full_sync() {
        // The validator sees everything.
        let mut full = Tree::new();
        // The wallet only inserts the block that holds its note.
        let mut wallet = Tree::new();
        let mut mine = None;

        for epoch in 0..3u32 {
            let mut skip_epoch = Tree::new();
            let _ = &mut skip_epoch;
            let epoch_is_mine = epoch == 1;
            let mut block_roots = Vec::new();
            for block in 0..4u32 {
                let block_is_mine = epoch_is_mine && block == 2;
                for i in 0..3u32 {
                    let cm = leaf(epoch * 100 + block * 10 + i);
                    full.insert(cm, false).unwrap();
                    if block_is_mine {
                        let position = wallet.insert(cm, i == 1).unwrap();
                        if i == 1 {
                            mine = Some(position);
                        }
                    }
                }
                let root = full.end_block();
                if block_is_mine {
                    assert_eq!(wallet.end_block(), root);
                } else if epoch_is_mine {
                    wallet.insert_block_root(root).unwrap();
                }
                block_roots.push(root);
            }
            let root = full.end_epoch();
            if epoch_is_mine {
                assert_eq!(wallet.end_epoch(), root);
            } else {
                wallet.insert_epoch_root(root).unwrap();
            }
            assert_eq!(wallet.root(), full.root());
            assert_eq!(wallet.position(), full.position());
        }

        let position = mine.unwrap();
        let (cm, path) = wallet.witness(position).unwrap();
        assert_eq!(root_from_path(cm, position, &path), full.root());

        assert!(wallet.forget(position));
        assert!(wallet.witness(position).is_none());
        assert_eq!(wallet.root(), full.root());
        assert!(wallet.stored_nodes() <= 2 * TREE_HEIGHT);
    }

    #[test]
    fn full_block_rolls_over_without_skipping() {
        let mut tree = Tree::new();
        for i in 0..(1u32 << 16) {
            tree.insert(leaf(i % 5), false).unwrap();
        }
        assert_eq!(tree.insert(leaf(0), false), Err(TreeError::BlockFull));
        tree.end_block();
        assert_eq!(
            position_parts(tree.insert(leaf(0), false).unwrap()),
            (0, 1, 0)
        );
    }
}
