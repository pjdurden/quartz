use quartz_proto::{quartz::core::component::stake::v1 as pb, DomainType};
use quartz_txhash::{EffectHash, EffectingData};
use serde::{Deserialize, Serialize};

use crate::validator::Validator;

/// Authenticated configuration data for a validator.
#[derive(Debug, PartialEq, Eq, Clone, Serialize, Deserialize)]
#[serde(try_from = "pb::ValidatorDefinition", into = "pb::ValidatorDefinition")]
pub struct Definition {
    pub validator: Validator,
    /// An ML-DSA-65 signature by the identity key over
    /// [`Definition::sign_bytes`].
    pub auth_sig: Vec<u8>,
    /// An ML-DSA-65 signature by the consensus key over
    /// [`Definition::consensus_key_sign_bytes`]: proof that whoever defines
    /// the validator holds its consensus key. Empty when a definition keeps
    /// the consensus key the validator already has.
    pub consensus_key_sig: Vec<u8>,
}

fn labelled(label: &[u8], chain_id: &str, payload: &[u8]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(label.len() + 4 + chain_id.len() + payload.len());
    bytes.extend_from_slice(label);
    bytes.extend_from_slice(&(chain_id.len() as u32).to_le_bytes());
    bytes.extend_from_slice(chain_id.as_bytes());
    bytes.extend_from_slice(payload);
    bytes
}

impl Definition {
    /// What the identity key signs: a label, the chain id and the encoded
    /// validator. The chain id keeps a definition made for one network from
    /// being replayed on another where the operator uses the same wallet.
    pub fn sign_bytes(chain_id: &str, validator: &Validator) -> Vec<u8> {
        labelled(
            b"quartz.validator.definition\0",
            chain_id,
            &validator.encode_to_vec(),
        )
    }

    /// What the consensus key signs to show it belongs to this validator.
    pub fn consensus_key_sign_bytes(chain_id: &str, identity_key: &crate::IdentityKey) -> Vec<u8> {
        labelled(
            b"quartz.validator.consensus_key\0",
            chain_id,
            &identity_key.0,
        )
    }
}

impl DomainType for Definition {
    type Proto = pb::ValidatorDefinition;
}

impl From<Definition> for pb::ValidatorDefinition {
    fn from(v: Definition) -> Self {
        pb::ValidatorDefinition {
            validator: Some(v.validator.into()),
            auth_sig: v.auth_sig,
            consensus_key_sig: v.consensus_key_sig,
        }
    }
}

impl TryFrom<pb::ValidatorDefinition> for Definition {
    type Error = anyhow::Error;
    fn try_from(v: pb::ValidatorDefinition) -> Result<Self, Self::Error> {
        let validator = v
            .validator
            .ok_or_else(|| anyhow::anyhow!("missing validator field in proto"))?;
        // Validation:
        // The validator fields are validated by the `try_into` call below:
        Ok(Definition {
            validator: validator.try_into()?,
            auth_sig: v.auth_sig,
            consensus_key_sig: v.consensus_key_sig,
        })
    }
}

impl EffectingData for Definition {
    fn effect_hash(&self) -> EffectHash {
        EffectHash::from_proto_effecting_data(&self.to_proto())
    }
}
