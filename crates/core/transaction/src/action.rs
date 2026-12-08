use anyhow::anyhow;
use penumbra_sdk_asset::Balance;
use penumbra_sdk_proto::{core::transaction::v1 as pb, DomainType};
use penumbra_sdk_txhash::{EffectHash, EffectingData};
use serde::{Deserialize, Serialize};

/// An action performed by a Quartz transaction.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(try_from = "pb::Action", into = "pb::Action")]
#[allow(clippy::large_enum_variant)]
pub enum Action {
    Transfer(penumbra_sdk_shielded_pool::Transfer),
    ValidatorDefinition(penumbra_sdk_stake::validator::Definition),
    Delegate(penumbra_sdk_stake::Delegate),
    Undelegate(penumbra_sdk_stake::Undelegate),
    UndelegateClaim(penumbra_sdk_stake::UndelegateClaim),
}

impl EffectingData for Action {
    fn effect_hash(&self) -> EffectHash {
        match self {
            Action::Transfer(transfer) => transfer.effect_hash(),
            Action::Delegate(delegate) => delegate.effect_hash(),
            Action::Undelegate(undelegate) => undelegate.effect_hash(),
            Action::UndelegateClaim(claim) => claim.effect_hash(),
            Action::ValidatorDefinition(defn) => defn.effect_hash(),
        }
    }
}

impl Action {
    /// Create a tracing span to track execution related to this action.
    pub fn create_span(&self, idx: usize) -> tracing::Span {
        match self {
            Action::Transfer(_) => tracing::info_span!("Transfer", ?idx),
            Action::ValidatorDefinition(_) => tracing::info_span!("ValidatorDefinition", ?idx),
            Action::Delegate(_) => tracing::info_span!("Delegate", ?idx),
            Action::Undelegate(_) => tracing::info_span!("Undelegate", ?idx),
            Action::UndelegateClaim(_) => tracing::info_span!("UndelegateClaim", ?idx),
        }
    }

    /// The field number of this action in the protobuf `Action` message.
    pub fn variant_index(&self) -> usize {
        match self {
            Action::Transfer(_) => 5,
            Action::ValidatorDefinition(_) => 16,
            Action::Delegate(_) => 40,
            Action::Undelegate(_) => 41,
            Action::UndelegateClaim(_) => 42,
        }
    }

    /// The public value this action releases to (positive) or takes from
    /// (negative) the rest of the transaction.
    pub fn balance(&self) -> Balance {
        match self {
            Action::Transfer(transfer) => transfer.balance(),
            Action::Delegate(delegate) => delegate.balance(),
            Action::Undelegate(undelegate) => undelegate.balance(),
            Action::UndelegateClaim(claim) => claim.balance(),
            Action::ValidatorDefinition(_) => Balance::zero(),
        }
    }
}

impl DomainType for Action {
    type Proto = pb::Action;
}

impl From<Action> for pb::Action {
    fn from(msg: Action) -> Self {
        use pb::action::Action as A;
        let action = match msg {
            Action::Transfer(inner) => A::Transfer(inner.into()),
            Action::Delegate(inner) => A::Delegate(inner.into()),
            Action::Undelegate(inner) => A::Undelegate(inner.into()),
            Action::UndelegateClaim(inner) => A::UndelegateClaim(inner.into()),
            Action::ValidatorDefinition(inner) => A::ValidatorDefinition(inner.into()),
        };
        pb::Action {
            action: Some(action),
        }
    }
}

impl TryFrom<pb::Action> for Action {
    type Error = anyhow::Error;

    fn try_from(proto: pb::Action) -> anyhow::Result<Self, Self::Error> {
        use pb::action::Action as A;
        match proto.action.ok_or_else(|| anyhow!("missing action"))? {
            A::Transfer(inner) => Ok(Action::Transfer(inner.try_into()?)),
            A::Delegate(inner) => Ok(Action::Delegate(inner.try_into()?)),
            A::Undelegate(inner) => Ok(Action::Undelegate(inner.try_into()?)),
            A::UndelegateClaim(inner) => Ok(Action::UndelegateClaim(inner.try_into()?)),
            A::ValidatorDefinition(inner) => Ok(Action::ValidatorDefinition(inner.try_into()?)),
            #[allow(unreachable_patterns)]
            _ => Err(anyhow!("unsupported action")),
        }
    }
}
