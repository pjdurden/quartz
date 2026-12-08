use penumbra_sdk_proto::{penumbra::core::keys::v1 as pb, DomainType};
use quartz_crypto::Digest;
use serde::{Deserialize, Serialize};

use super::{IncomingViewingKey, WalletId};
use crate::Address;

/// The length of the byte encoding of a full viewing key.
pub const FVK_LEN_BYTES: usize = 128;

/// The root viewing key of an account: it sees incoming and outgoing notes
/// and which notes are spent, but cannot spend.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "pb::FullViewingKey", into = "pb::FullViewingKey")]
pub struct FullViewingKey(quartz_crypto::FullViewingKey);

impl FullViewingKey {
    /// The address of the account this key views.
    pub fn address(&self) -> Address {
        self.0.address().into()
    }

    /// Derives the incoming viewing key, which sees incoming notes only.
    pub fn incoming(&self) -> IncomingViewingKey {
        self.0.incoming()
    }

    /// The outgoing viewing key, used to recover the notes this account sent.
    pub fn ovk(&self) -> [u8; 32] {
        self.0.ovk
    }

    /// The nullifier key, used to derive the nullifiers of this account's notes.
    pub fn nk(&self) -> Digest {
        self.0.nk
    }

    /// The spend authorization key: the public image of the spend secret.
    pub fn ak(&self) -> Digest {
        self.0.ak
    }

    /// Hashes the full viewing key into a [`WalletId`], a stable identifier
    /// of the wallet that is safe to show.
    pub fn wallet_id(&self) -> WalletId {
        WalletId(self.0.wallet_id().to_bytes())
    }

    /// The byte encoding of this key.
    pub fn to_bytes(&self) -> [u8; FVK_LEN_BYTES] {
        self.0.to_bytes()
    }

    /// The underlying [`quartz_crypto::FullViewingKey`].
    pub fn inner(&self) -> &quartz_crypto::FullViewingKey {
        &self.0
    }
}

impl From<quartz_crypto::FullViewingKey> for FullViewingKey {
    fn from(fvk: quartz_crypto::FullViewingKey) -> Self {
        Self(fvk)
    }
}

impl From<FullViewingKey> for quartz_crypto::FullViewingKey {
    fn from(fvk: FullViewingKey) -> Self {
        fvk.0
    }
}

impl TryFrom<&[u8]> for FullViewingKey {
    type Error = anyhow::Error;

    fn try_from(bytes: &[u8]) -> Result<Self, Self::Error> {
        Ok(Self(quartz_crypto::FullViewingKey::from_bytes(bytes)?))
    }
}

impl DomainType for FullViewingKey {
    type Proto = pb::FullViewingKey;
}

impl TryFrom<pb::FullViewingKey> for FullViewingKey {
    type Error = anyhow::Error;

    fn try_from(value: pb::FullViewingKey) -> Result<Self, Self::Error> {
        value.inner.as_slice().try_into()
    }
}

impl From<FullViewingKey> for pb::FullViewingKey {
    fn from(value: FullViewingKey) -> pb::FullViewingKey {
        pb::FullViewingKey {
            inner: value.to_bytes().to_vec(),
        }
    }
}

impl std::fmt::Display for FullViewingKey {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

impl std::fmt::Debug for FullViewingKey {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

impl std::str::FromStr for FullViewingKey {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Ok(Self(s.parse()?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_keys;

    #[test]
    fn encodings_round_trip() {
        let fvk = test_keys::FULL_VIEWING_KEY.clone();

        let bech32m = fvk.to_string();
        assert!(bech32m.starts_with("quartzfullviewingkey1"));
        assert_eq!(bech32m.parse::<FullViewingKey>().expect("valid fvk"), fvk);

        let proto = pb::FullViewingKey::from(fvk.clone());
        assert_eq!(proto.inner.len(), FVK_LEN_BYTES);
        let decoded = FullViewingKey::decode(fvk.encode_to_vec().as_ref()).expect("valid fvk");
        assert_eq!(decoded, fvk);

        let json = serde_json::to_string(&fvk).expect("can serialize");
        let from_json: FullViewingKey = serde_json::from_str(&json).expect("can deserialize");
        assert_eq!(from_json, fvk);
    }

    #[test]
    fn rejects_invalid_encodings() {
        let bytes = test_keys::FULL_VIEWING_KEY.to_bytes();
        assert!(FullViewingKey::try_from(&bytes[..FVK_LEN_BYTES - 1]).is_err());

        // `ak` and `nk` must be canonical digests.
        let mut non_canonical = bytes;
        non_canonical[32..36].copy_from_slice(&[0xff; 4]);
        assert!(FullViewingKey::try_from(&non_canonical[..]).is_err());

        // Other key types are not full viewing keys.
        assert!(test_keys::SPEND_KEY
            .to_string()
            .parse::<FullViewingKey>()
            .is_err());
    }

    #[test]
    fn components_are_consistent() {
        let fvk = &*test_keys::FULL_VIEWING_KEY;
        assert_eq!(fvk.address(), *test_keys::ADDRESS_0);
        assert_eq!(Address::from(fvk.incoming().address()), fvk.address());
        assert_eq!(fvk.incoming().owner, fvk.address().owner());
        assert_eq!(fvk.nk(), test_keys::SPEND_KEY.nk());
        assert_ne!(fvk.ak(), test_keys::SPEND_KEY.ask());
    }

    #[test]
    fn wallet_id_round_trips() {
        let wallet_id = test_keys::FULL_VIEWING_KEY.wallet_id();
        assert_eq!(wallet_id, *test_keys::WALLET_ID);

        let bech32m = wallet_id.to_string();
        assert!(bech32m.starts_with("penumbrawalletid1"));
        assert_eq!(bech32m.parse::<WalletId>().expect("valid id"), wallet_id);

        let decoded = WalletId::decode(wallet_id.encode_to_vec().as_ref()).expect("valid id");
        assert_eq!(decoded, wallet_id);
        assert!(WalletId::try_from(pb::WalletId { inner: vec![0; 31] }).is_err());
    }
}
