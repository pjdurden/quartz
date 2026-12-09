use crate::Value;
use base64::Engine;
use quartz_crypto::Digest;
use quartz_num::Amount;
use quartz_proto::{quartz::core::asset::v1 as pb, serializers::bech32str, DomainType};
use serde::{Deserialize, Serialize};

/// An identifier for an asset type.
///
/// A base denomination is hashed to a [`Digest`] (eight field elements) rather
/// than a byte string, so that asset IDs can be used directly inside the
/// transfer proof.
///
/// On the wire an asset ID is the canonical 32-byte encoding of its digest;
/// non-canonical encodings are rejected.
#[derive(Serialize, Deserialize, Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[serde(try_from = "pb::AssetId", into = "pb::AssetId")]
pub struct Id(pub Digest);

impl From<Id> for pb::AssetId {
    fn from(id: Id) -> Self {
        pb::AssetId {
            inner: id.0.to_bytes().to_vec(),
            // Never produce a proto encoding with the alt string encoding.
            alt_bech32m: String::new(),
            // Never produce a proto encoding with the alt base denom.
            alt_base_denom: String::new(),
        }
    }
}

impl TryFrom<pb::AssetId> for Id {
    type Error = anyhow::Error;
    fn try_from(value: pb::AssetId) -> Result<Self, Self::Error> {
        if !value.inner.is_empty() {
            if !value.alt_base_denom.is_empty() || !value.alt_bech32m.is_empty() {
                anyhow::bail!(
                    "AssetId proto has both inner and alt_bech32m or alt_base_denom fields set"
                );
            }
            value.inner.as_slice().try_into()
        } else if !value.alt_bech32m.is_empty() {
            value.alt_bech32m.parse()
        } else if !value.alt_base_denom.is_empty() {
            Ok(Self::from_raw_denom(&value.alt_base_denom))
        } else {
            Err(anyhow::anyhow!(
                "AssetId proto has neither inner nor alt_bech32m nor alt_base_denom fields set"
            ))
        }
    }
}

impl DomainType for Id {
    type Proto = pb::AssetId;
}

impl TryFrom<&[u8]> for Id {
    type Error = anyhow::Error;

    fn try_from(slice: &[u8]) -> Result<Id, Self::Error> {
        Ok(Id(Digest::from_bytes(slice)?))
    }
}

impl TryFrom<[u8; 32]> for Id {
    type Error = anyhow::Error;

    fn try_from(bytes: [u8; 32]) -> Result<Id, Self::Error> {
        bytes.as_slice().try_into()
    }
}

impl std::fmt::Debug for Id {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&bech32str::encode(
            &self.0.to_bytes(),
            bech32str::asset_id::BECH32_PREFIX,
            bech32str::Bech32m,
        ))
    }
}

impl std::fmt::Display for Id {
    // IMPORTANT: Changing this is state-breaking.
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str(&bech32str::encode(
            &self.0.to_bytes(),
            bech32str::asset_id::BECH32_PREFIX,
            bech32str::Bech32m,
        ))
    }
}

impl std::str::FromStr for Id {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let inner = bech32str::decode(s, bech32str::asset_id::BECH32_PREFIX, bech32str::Bech32m)?;
        pb::AssetId {
            inner,
            alt_bech32m: String::new(),
            alt_base_denom: String::new(),
        }
        .try_into()
    }
}

impl Id {
    /// Convert the asset ID to bytes.
    pub fn to_bytes(&self) -> [u8; 32] {
        self.0.to_bytes()
    }

    /// Create a value of this denomination.
    pub fn value(&self, amount: Amount) -> Value {
        Value {
            amount,
            asset_id: *self,
        }
    }

    pub(super) fn from_raw_denom(base_denom: &str) -> Self {
        Id(quartz_crypto::asset_id(base_denom))
    }

    /// Returns the base64 encoded string of the inner bytes.
    pub fn to_base64(&self) -> String {
        base64::engine::general_purpose::STANDARD.encode(self.to_bytes())
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use serde_json;
    use std::str::FromStr;

    #[test]
    fn asset_id_encoding() {
        let id = Id::from_raw_denom("uquartz");

        let bech32m_id = format!("{id}");

        let id2 = Id::from_str(&bech32m_id).expect("can decode valid asset id");

        use quartz_proto::Message;

        let proto = id.encode_to_vec();
        let proto2 = pb::AssetId {
            alt_bech32m: bech32m_id,
            ..Default::default()
        }
        .encode_to_vec();
        let proto3 = pb::AssetId {
            alt_base_denom: "uquartz".to_owned(),
            ..Default::default()
        }
        .encode_to_vec();

        let id3 = Id::decode(proto.as_ref()).expect("can decode valid asset id");
        let id4 = Id::decode(proto2.as_ref()).expect("can decode valid asset id");
        let id5 = Id::decode(proto3.as_ref()).expect("can decode valid asset id");

        assert_eq!(id2, id);
        assert_eq!(id3, id);
        assert_eq!(id4, id);
        assert_eq!(id5, id);
    }

    #[test]
    fn bytes_to_bech32() {
        for denom in ["uquartz", "ugm", "ugn", "transfer/channel-0/uatom"] {
            let id = Id::from_raw_denom(denom);
            assert_eq!(id.0, quartz_crypto::asset_id(denom));

            let bytes = id.to_bytes();
            assert_eq!(Id::try_from(bytes).expect("valid asset ID bytes"), id);
            assert_eq!(Id::try_from(&bytes[..]).expect("valid asset ID bytes"), id);

            let bech32_str = id.to_string();
            assert!(bech32_str.starts_with("passet1"));
            let id_decoded = Id::from_str(&bech32_str).expect("valid bech32 string");
            assert_eq!(id, id_decoded);

            // The proto JSON encoding round trips too.
            let json = serde_json::to_string(&id).unwrap();
            assert_eq!(serde_json::from_str::<Id>(&json).unwrap(), id);
        }
    }

    #[test]
    fn rejects_non_canonical_and_short_encodings() {
        // Every 4-byte word of a digest must be below the field modulus.
        assert!(Id::try_from([0xff; 32]).is_err());
        let non_canonical = pb::AssetId {
            inner: vec![0xff; 32],
            ..Default::default()
        };
        assert!(Id::try_from(non_canonical).is_err());

        assert!(Id::try_from(&[0u8; 31][..]).is_err());
        assert!(Id::try_from(&[0u8; 33][..]).is_err());
    }

    /// A bech32m string with a valid checksum whose data is not a whole
    /// number of bytes is an error, not a panic: asset ids arrive inside
    /// transactions from the network.
    #[test]
    fn malformed_bech32_asset_id_is_an_error() {
        assert!("passet1pxs685v".parse::<Id>().is_err());
        let proto = pb::AssetId {
            inner: Vec::new(),
            alt_bech32m: "passet1pxs685v".to_owned(),
            alt_base_denom: String::new(),
        };
        assert!(Id::try_from(proto).is_err());
    }
}
