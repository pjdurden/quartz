use penumbra_sdk_proto::penumbra::core::component::shielded_pool::v1 as pb;

use penumbra_sdk_proto::DomainType;
use serde::{Deserialize, Serialize};

/// Parameters of the shielded pool. There are none in v1; the type is kept so
/// the application parameters keep their shape.
#[derive(Clone, Debug, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(
    try_from = "pb::ShieldedPoolParameters",
    into = "pb::ShieldedPoolParameters"
)]
pub struct ShieldedPoolParameters {}

impl DomainType for ShieldedPoolParameters {
    type Proto = pb::ShieldedPoolParameters;
}

impl TryFrom<pb::ShieldedPoolParameters> for ShieldedPoolParameters {
    type Error = anyhow::Error;

    fn try_from(_msg: pb::ShieldedPoolParameters) -> anyhow::Result<Self> {
        Ok(ShieldedPoolParameters {})
    }
}

impl From<ShieldedPoolParameters> for pb::ShieldedPoolParameters {
    fn from(_params: ShieldedPoolParameters) -> Self {
        #[allow(deprecated)]
        pb::ShieldedPoolParameters {
            fmd_meta_params: None,
            fixed_fmd_params: None,
        }
    }
}
