use crate::EffectHash;

/// Stateless verification context for a transaction.
#[derive(Clone, Debug)]
pub struct TransactionContext {
    /// The transaction's effect hash, which every transfer proof is bound to.
    pub effect_hash: EffectHash,
}
