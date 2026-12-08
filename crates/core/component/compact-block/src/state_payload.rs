use std::convert::TryFrom;

use anyhow::{Context, Result};
use penumbra_sdk_proto::penumbra::core::component::compact_block::v1::{self as pb};
use penumbra_sdk_shielded_pool::NotePayload;
use penumbra_sdk_tct::StateCommitment;

use serde::{Deserialize, Serialize};

use penumbra_sdk_sct::CommitmentSource;

/// A new note, as clients see it in a compact block.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(try_from = "pb::StatePayload", into = "pb::StatePayload")]
pub struct StatePayload {
    pub source: CommitmentSource,
    pub note: Box<NotePayload>,
}

impl StatePayload {
    pub fn commitment(&self) -> &StateCommitment {
        &self.note.note_commitment
    }

    pub fn source(&self) -> &CommitmentSource {
        &self.source
    }
}

impl From<(NotePayload, CommitmentSource)> for StatePayload {
    fn from((note, source): (NotePayload, CommitmentSource)) -> Self {
        Self {
            note: Box::new(note),
            source,
        }
    }
}

impl From<StatePayload> for pb::StatePayload {
    fn from(msg: StatePayload) -> Self {
        pb::StatePayload {
            source: Some(msg.source.into()),
            state_payload: Some(pb::state_payload::StatePayload::Output((*msg.note).into())),
        }
    }
}

impl TryFrom<pb::StatePayload> for StatePayload {
    type Error = anyhow::Error;
    fn try_from(value: pb::StatePayload) -> Result<Self, Self::Error> {
        let source = value
            .source
            .ok_or_else(|| anyhow::anyhow!("state payload missing source"))?
            .try_into()
            .context("could not parse commitment source")?;
        match value.state_payload {
            Some(pb::state_payload::StatePayload::Output(output)) => Ok(StatePayload {
                note: Box::new(output.try_into()?),
                source,
            }),
            Some(_) => Err(anyhow::anyhow!("unsupported state payload")),
            None => Err(anyhow::anyhow!("missing state payload")),
        }
    }
}
