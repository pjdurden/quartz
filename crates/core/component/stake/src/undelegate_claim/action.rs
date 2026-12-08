use penumbra_sdk_asset::Balance;
use penumbra_sdk_num::Amount;
use penumbra_sdk_proto::{penumbra::core::component::stake::v1 as pb, DomainType};
use penumbra_sdk_txhash::{EffectHash, EffectingData};
use serde::{Deserialize, Serialize};

use crate::{IdentityKey, Penalty, UnbondingToken};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "pb::UndelegateClaimBody", into = "pb::UndelegateClaimBody")]
pub struct UndelegateClaimBody {
    /// The identity key of the validator to undelegate from.
    pub validator_identity: IdentityKey,
    /// The penalty applied to undelegation, in bps^2.
    pub penalty: Penalty,
    /// The amount of unbonding tokens claimed.
    pub unbonding_amount: Amount,
    /// The height at which unbonding started.
    pub unbonding_start_height: u64,
}

/// Converts unbonding tokens back into staking tokens once unbonding is over.
///
/// The conversion is public: the claimed amount and the penalty are in the
/// body, and the chain checks the penalty against its own records.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "pb::UndelegateClaim", into = "pb::UndelegateClaim")]
pub struct UndelegateClaim {
    pub body: UndelegateClaimBody,
}

impl UndelegateClaimBody {
    pub fn unbonding_token(&self) -> UnbondingToken {
        UnbondingToken::new(self.validator_identity, self.unbonding_start_height)
    }

    /// The action's contribution to the transaction's balance: it consumes
    /// the unbonding tokens and produces staking tokens, less the penalty.
    pub fn balance(&self) -> Balance {
        self.penalty
            .balance_for_claim(self.unbonding_token().id(), self.unbonding_amount)
    }
}

impl UndelegateClaim {
    pub fn balance(&self) -> Balance {
        self.body.balance()
    }
}

impl EffectingData for UndelegateClaimBody {
    fn effect_hash(&self) -> EffectHash {
        EffectHash::from_proto_effecting_data(&self.to_proto())
    }
}

impl EffectingData for UndelegateClaim {
    fn effect_hash(&self) -> EffectHash {
        self.body.effect_hash()
    }
}

impl DomainType for UndelegateClaimBody {
    type Proto = pb::UndelegateClaimBody;
}

impl From<UndelegateClaimBody> for pb::UndelegateClaimBody {
    #[allow(deprecated)]
    fn from(d: UndelegateClaimBody) -> Self {
        pb::UndelegateClaimBody {
            validator_identity: Some(d.validator_identity.into()),
            start_epoch_index: 0,
            penalty: Some(d.penalty.into()),
            balance_commitment: None,
            unbonding_start_height: d.unbonding_start_height,
            unbonding_amount: Some(d.unbonding_amount.into()),
        }
    }
}

impl TryFrom<pb::UndelegateClaimBody> for UndelegateClaimBody {
    type Error = anyhow::Error;
    fn try_from(d: pb::UndelegateClaimBody) -> Result<Self, Self::Error> {
        Ok(Self {
            validator_identity: d
                .validator_identity
                .ok_or_else(|| anyhow::anyhow!("missing validator identity"))?
                .try_into()?,
            penalty: d
                .penalty
                .ok_or_else(|| anyhow::anyhow!("missing penalty"))?
                .try_into()?,
            unbonding_amount: d
                .unbonding_amount
                .ok_or_else(|| anyhow::anyhow!("missing unbonding amount"))?
                .try_into()
                .map_err(anyhow::Error::from)
                .and_then(crate::check_action_amount)?,
            unbonding_start_height: d.unbonding_start_height,
        })
    }
}

impl DomainType for UndelegateClaim {
    type Proto = pb::UndelegateClaim;
}

impl From<UndelegateClaim> for pb::UndelegateClaim {
    fn from(d: UndelegateClaim) -> Self {
        pb::UndelegateClaim {
            body: Some(d.body.into()),
            proof: Vec::new(),
        }
    }
}

impl TryFrom<pb::UndelegateClaim> for UndelegateClaim {
    type Error = anyhow::Error;
    fn try_from(d: pb::UndelegateClaim) -> Result<Self, Self::Error> {
        anyhow::ensure!(d.proof.is_empty(), "undelegate claims carry no proof");
        Ok(Self {
            body: d
                .body
                .ok_or_else(|| anyhow::anyhow!("missing body"))?
                .try_into()?,
        })
    }
}
