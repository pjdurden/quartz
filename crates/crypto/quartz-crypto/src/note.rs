//! Notes, commitments and nullifiers.

use serde::{Deserialize, Serialize};

use crate::field::{shake_digest, Digest};
use crate::hash::{hash, tag};

/// Height of the commitment tree.
pub const TREE_HEIGHT: usize = 48;
/// Largest valid leaf position.
pub const MAX_POSITION: u64 = (1 << TREE_HEIGHT) - 1;

/// The asset identifier of a denomination.
pub fn asset_id(denom: &str) -> Digest {
    shake_digest("quartz.asset", &[denom.as_bytes()])
}

/// The 16-bit little-endian limbs of a value.
pub fn value_limbs(value: u64) -> [u32; 4] {
    core::array::from_fn(|i| ((value >> (16 * i)) & 0xffff) as u32)
}

/// The 16-bit little-endian limbs of a tree position.
pub fn position_limbs(position: u64) -> [u32; 3] {
    core::array::from_fn(|i| ((position >> (16 * i)) & 0xffff) as u32)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Note {
    pub owner: Digest,
    pub asset: Digest,
    pub value: u64,
    pub rseed: Digest,
}

impl Note {
    pub fn commit(&self) -> Digest {
        commitment(self.owner, self.asset, self.value, self.rseed)
    }

    /// The nullifier of this note at `position`, under nullifier key `nk`.
    pub fn nullifier(&self, nk: Digest, position: u64) -> Digest {
        nullifier(nk, self.commit(), position)
    }
}

pub fn commitment(owner: Digest, asset: Digest, value: u64, rseed: Digest) -> Digest {
    let a = hash(tag::NOTE_A, 0, owner, asset);
    let b = hash(
        tag::NOTE_B,
        0,
        rseed,
        Digest::from_limbs(&value_limbs(value)),
    );
    hash(tag::COMMIT, 0, a, b)
}

pub fn nullifier(nk: Digest, commitment: Digest, position: u64) -> Digest {
    let q = hash(
        tag::POSITION,
        0,
        commitment,
        Digest::from_limbs(&position_limbs(position)),
    );
    hash(tag::NULLIFIER, 0, nk, q)
}
