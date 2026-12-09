//! The note commitment tree.
//!
//! A binary Merkle tree of height 48 in three tiers (epoch, block,
//! commitment), implemented in [`quartz_crypto::tree`]. This crate adds the
//! domain types the rest of the workspace uses: commitments, roots, positions
//! and authentication paths, with their protobuf encodings.

use quartz_crypto::tree as inner;
use quartz_crypto::Digest;
use quartz_proto::{crypto::tct::v1 as pb, DomainType};
use serde::{Deserialize, Serialize};

pub use quartz_crypto::note::TREE_HEIGHT;

/// Whether the tree should retain what is needed to witness a commitment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Witness {
    /// Keep the commitment's authentication path up to date.
    Keep,
    /// Only account for the commitment in the root.
    Forget,
}

/// A commitment to a note, stored as a leaf of the tree.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "pb::StateCommitment", into = "pb::StateCommitment")]
pub struct StateCommitment(pub Digest);

impl StateCommitment {
    pub fn to_bytes(&self) -> [u8; 32] {
        self.0.to_bytes()
    }

    pub fn parse_hex(s: &str) -> anyhow::Result<Self> {
        Self::try_from(&hex::decode(s)?[..])
    }
}

impl From<Digest> for StateCommitment {
    fn from(digest: Digest) -> Self {
        Self(digest)
    }
}

impl TryFrom<&[u8]> for StateCommitment {
    type Error = anyhow::Error;
    fn try_from(bytes: &[u8]) -> Result<Self, Self::Error> {
        Ok(Self(Digest::from_bytes(bytes)?))
    }
}

impl std::fmt::Display for StateCommitment {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl std::fmt::Debug for StateCommitment {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "StateCommitment({})", self.0)
    }
}

impl DomainType for StateCommitment {
    type Proto = pb::StateCommitment;
}

impl From<StateCommitment> for pb::StateCommitment {
    fn from(commitment: StateCommitment) -> Self {
        pb::StateCommitment {
            inner: commitment.to_bytes().to_vec(),
        }
    }
}

impl TryFrom<pb::StateCommitment> for StateCommitment {
    type Error = anyhow::Error;
    fn try_from(value: pb::StateCommitment) -> Result<Self, Self::Error> {
        Self::try_from(&value.inner[..])
    }
}

/// The root of the tree, or of one block or epoch inside it.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "pb::MerkleRoot", into = "pb::MerkleRoot")]
pub struct Root(pub Digest);

impl Root {
    pub fn to_bytes(&self) -> [u8; 32] {
        self.0.to_bytes()
    }

    /// The root of a block that holds no commitments.
    pub fn empty_block() -> Self {
        Self(inner::empty(16))
    }

    /// Whether this is the root of a block that holds no commitments.
    pub fn is_empty_block(&self) -> bool {
        *self == Self::empty_block()
    }

    /// Whether this is the root of an empty tree.
    pub fn is_empty(&self) -> bool {
        self.0 == inner::empty(TREE_HEIGHT as u8)
    }
}

impl TryFrom<&[u8]> for Root {
    type Error = anyhow::Error;
    fn try_from(bytes: &[u8]) -> Result<Self, Self::Error> {
        Ok(Self(Digest::from_bytes(bytes)?))
    }
}

impl std::fmt::Display for Root {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl std::fmt::Debug for Root {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Root({})", self.0)
    }
}

impl DomainType for Root {
    type Proto = pb::MerkleRoot;
}

impl From<Root> for pb::MerkleRoot {
    fn from(root: Root) -> Self {
        pb::MerkleRoot {
            inner: root.to_bytes().to_vec(),
        }
    }
}

impl TryFrom<pb::MerkleRoot> for Root {
    type Error = anyhow::Error;
    fn try_from(value: pb::MerkleRoot) -> Result<Self, Self::Error> {
        Self::try_from(&value.inner[..])
    }
}

/// Block and epoch roots share the representation of the tree root.
pub mod builder {
    pub mod block {
        pub type Root = crate::Root;
    }
    pub mod epoch {
        pub type Root = crate::Root;
    }
}

/// The position of a commitment: `epoch || block || commitment`, 16 bits each.
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize,
)]
pub struct Position(u64);

impl Position {
    pub fn epoch(&self) -> u16 {
        inner::position_parts(self.0).0
    }

    pub fn block(&self) -> u16 {
        inner::position_parts(self.0).1
    }

    pub fn commitment(&self) -> u16 {
        inner::position_parts(self.0).2
    }
}

impl From<u64> for Position {
    fn from(position: u64) -> Self {
        Self(position)
    }
}

impl From<Position> for u64 {
    fn from(position: Position) -> Self {
        position.0
    }
}

/// An authentication path from a commitment to a root.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Proof {
    pub commitment: StateCommitment,
    pub position: Position,
    pub path: Vec<Digest>,
}

impl Proof {
    pub fn commitment(&self) -> StateCommitment {
        self.commitment
    }

    pub fn position(&self) -> Position {
        self.position
    }

    /// The path as the fixed-size array the transfer proof takes.
    ///
    /// A path of the wrong length (possible only in a damaged wallet file)
    /// is padded with zero digests: it then leads to no known root and the
    /// proof is refused, instead of the caller panicking.
    pub fn path(&self) -> inner::Path {
        let zero = Digest([Default::default(); 8]);
        core::array::from_fn(|i| self.path.get(i).copied().unwrap_or(zero))
    }

    /// The root this path leads to.
    pub fn root(&self) -> Root {
        Root(inner::root_from_path(
            self.commitment.0,
            self.position.0,
            &self.path(),
        ))
    }

    pub fn verify(&self, root: Root) -> anyhow::Result<()> {
        anyhow::ensure!(self.path.len() == TREE_HEIGHT, "wrong path length");
        anyhow::ensure!(self.root() == root, "path does not lead to the given root");
        Ok(())
    }
}

#[derive(Debug, thiserror::Error)]
pub enum InsertError {
    #[error(transparent)]
    Tree(#[from] inner::TreeError),
}

/// The note commitment tree.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tree(inner::Tree);

impl Tree {
    pub fn new() -> Self {
        Self::default()
    }

    /// Appends a commitment and returns its position.
    pub fn insert(
        &mut self,
        witness: Witness,
        commitment: StateCommitment,
    ) -> Result<Position, InsertError> {
        Ok(Position(
            self.0.insert(commitment.0, witness == Witness::Keep)?,
        ))
    }

    /// Ends the current block and returns its root.
    pub fn end_block(&mut self) -> Result<Root, InsertError> {
        Ok(Root(self.0.end_block()))
    }

    /// Ends the current epoch and returns its root.
    pub fn end_epoch(&mut self) -> Result<Root, InsertError> {
        Ok(Root(self.0.end_epoch()))
    }

    /// Inserts a whole block by its root, for blocks whose commitments are not needed.
    pub fn insert_block(&mut self, root: Root) -> Result<(), InsertError> {
        Ok(self.0.insert_block_root(root.0)?)
    }

    /// Inserts a whole epoch by its root.
    pub fn insert_epoch(&mut self, root: Root) -> Result<(), InsertError> {
        Ok(self.0.insert_epoch_root(root.0)?)
    }

    pub fn root(&self) -> Root {
        Root(self.0.root())
    }

    /// The position the next commitment will take.
    pub fn position(&self) -> Position {
        Position(self.0.position())
    }

    /// The authentication path of a witnessed position against the current root.
    pub fn witness(&self, position: Position) -> Option<Proof> {
        let (commitment, path) = self.0.witness(position.0)?;
        Some(Proof {
            commitment: StateCommitment(commitment),
            position,
            path: path.to_vec(),
        })
    }

    /// Stops tracking a witnessed position.
    pub fn forget(&mut self, position: Position) -> bool {
        self.0.forget(position.0)
    }

    pub fn witnessed_positions(&self) -> impl Iterator<Item = Position> + '_ {
        self.0.witnessed_positions().map(Position)
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        self.0.to_bytes()
    }

    pub fn from_bytes(bytes: &[u8]) -> anyhow::Result<Self> {
        Ok(Self(inner::Tree::from_bytes(bytes)?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn insert_witness_and_verify() {
        let mut tree = Tree::new();
        assert!(tree.root().is_empty());
        let a = StateCommitment(Digest::from_limbs(&[1]));
        let b = StateCommitment(Digest::from_limbs(&[2]));
        tree.insert(Witness::Forget, a).unwrap();
        let position = tree.insert(Witness::Keep, b).unwrap();
        tree.end_block().unwrap();
        tree.insert(Witness::Forget, a).unwrap();
        tree.end_epoch().unwrap();

        assert_eq!(
            (position.epoch(), position.block(), position.commitment()),
            (0, 0, 1)
        );
        let proof = tree.witness(position).unwrap();
        proof.verify(tree.root()).unwrap();
        assert_eq!(proof.commitment(), b);
        assert!(tree.witness(Position::from(0)).is_none());

        let restored = Tree::from_bytes(&tree.to_bytes()).unwrap();
        assert_eq!(restored, tree);

        let encoded: pb::MerkleRoot = tree.root().into();
        assert_eq!(Root::try_from(encoded).unwrap(), tree.root());
    }
}
