use crate::EffectHash;
use quartz_crypto::Digest;

/// Stateless verification context for a transaction.
///
/// TODO: this is located in this crate just for convenience (at the bottom of the dep tree).
#[derive(Clone, Debug)]
pub struct TransactionContext {
    /// The transaction's anchor: the commitment tree root its proofs are made against.
    pub anchor: Digest,
    /// The transaction's effect hash.
    pub effect_hash: EffectHash,
}
