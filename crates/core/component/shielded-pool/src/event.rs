use anyhow::{anyhow, Context};
use penumbra_sdk_proto::{core::component::shielded_pool::v1 as pb, DomainType};
use penumbra_sdk_sct::Nullifier;
use prost::Name as _;

use penumbra_sdk_tct::StateCommitment;

// // These are sort of like the proto/domain type From impls, because
// // we don't have separate domain types for the events (yet, possibly ever).
// Narrator: we did in fact need the separate domain types.

#[derive(Clone, Debug)]
pub struct EventSpend {
    pub nullifier: Nullifier,
}

impl TryFrom<pb::EventSpend> for EventSpend {
    type Error = anyhow::Error;

    fn try_from(value: pb::EventSpend) -> Result<Self, Self::Error> {
        fn inner(value: pb::EventSpend) -> anyhow::Result<EventSpend> {
            Ok(EventSpend {
                nullifier: value
                    .nullifier
                    .ok_or(anyhow!("missing `nullifier`"))?
                    .try_into()?,
            })
        }
        inner(value).context(format!("parsing {}", pb::EventSpend::NAME))
    }
}

impl From<EventSpend> for pb::EventSpend {
    fn from(value: EventSpend) -> Self {
        Self {
            nullifier: Some(value.nullifier.into()),
        }
    }
}

impl DomainType for EventSpend {
    type Proto = pb::EventSpend;
}

#[derive(Clone, Debug)]
pub struct EventOutput {
    pub note_commitment: StateCommitment,
}

impl TryFrom<pb::EventOutput> for EventOutput {
    type Error = anyhow::Error;

    fn try_from(value: pb::EventOutput) -> Result<Self, Self::Error> {
        fn inner(value: pb::EventOutput) -> anyhow::Result<EventOutput> {
            Ok(EventOutput {
                note_commitment: value
                    .note_commitment
                    .ok_or(anyhow!("missing `note_commitment`"))?
                    .try_into()?,
            })
        }
        inner(value).context(format!("parsing {}", pb::EventOutput::NAME))
    }
}

impl From<EventOutput> for pb::EventOutput {
    fn from(value: EventOutput) -> Self {
        Self {
            note_commitment: Some(value.note_commitment.into()),
        }
    }
}

impl DomainType for EventOutput {
    type Proto = pb::EventOutput;
}
