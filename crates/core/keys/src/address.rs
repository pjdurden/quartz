//! Payment addresses.

use penumbra_sdk_proto::{penumbra::core::keys::v1 as pb, DomainType};
use quartz_crypto::Digest;
use rand_core::{CryptoRng, RngCore};
use serde::{Deserialize, Serialize};

/// The length of the byte encoding of an address.
pub const ADDRESS_LEN_BYTES: usize = quartz_crypto::keys::ADDRESS_SIZE;

/// A valid payment address: the owner digest of an account and the
/// encapsulation key that notes sent to it are encrypted to.
#[derive(Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "pb::Address", into = "pb::Address")]
pub struct Address(quartz_crypto::Address);

impl Address {
    /// The digest that notes sent to this address commit to as their owner.
    pub fn owner(&self) -> Digest {
        self.0.owner
    }

    /// The underlying [`quartz_crypto::Address`].
    pub fn inner(&self) -> &quartz_crypto::Address {
        &self.0
    }

    /// Converts this address into the underlying [`quartz_crypto::Address`].
    pub fn into_inner(self) -> quartz_crypto::Address {
        self.0
    }

    /// The byte encoding of this address ([`ADDRESS_LEN_BYTES`] bytes).
    pub fn to_vec(&self) -> Vec<u8> {
        self.0.to_bytes()
    }

    /// Generates the address of a random throwaway key.
    ///
    /// Nobody holds the key, so notes sent to a dummy address are unspendable.
    pub fn dummy<R: CryptoRng + RngCore>(rng: &mut R) -> Self {
        let mut seed = [0u8; 32];
        rng.fill_bytes(&mut seed);
        Self(quartz_crypto::SpendKey::new(seed, 0).address())
    }

    /// Short form suitable for displaying in a UI.
    pub fn display_short_form(&self) -> String {
        self.0.short_form()
    }
}

impl From<quartz_crypto::Address> for Address {
    fn from(address: quartz_crypto::Address) -> Self {
        Self(address)
    }
}

impl From<Address> for quartz_crypto::Address {
    fn from(address: Address) -> Self {
        address.0
    }
}

impl AsRef<quartz_crypto::Address> for Address {
    fn as_ref(&self) -> &quartz_crypto::Address {
        &self.0
    }
}

impl std::cmp::PartialOrd for Address {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl std::cmp::Ord for Address {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        (self.0.owner, &self.0.ek[..]).cmp(&(other.0.owner, &other.0.ek[..]))
    }
}

impl DomainType for Address {
    type Proto = pb::Address;
}

impl From<Address> for pb::Address {
    fn from(a: Address) -> Self {
        Self::from(&a)
    }
}

impl From<&Address> for pb::Address {
    fn from(a: &Address) -> Self {
        pb::Address {
            inner: a.to_vec(),
            // Always produce encodings without the alt format.
            alt_bech32m: String::new(),
        }
    }
}

impl TryFrom<pb::Address> for Address {
    type Error = anyhow::Error;

    fn try_from(value: pb::Address) -> Result<Self, Self::Error> {
        match (value.inner.is_empty(), value.alt_bech32m.is_empty()) {
            (false, true) => value.inner.try_into(),
            (true, false) => value.alt_bech32m.parse(),
            (false, false) => Err(anyhow::anyhow!(
                "Address proto has both inner and alt_bech32m fields set"
            )),
            (true, true) => Err(anyhow::anyhow!(
                "Address proto has neither inner nor alt_bech32m fields set"
            )),
        }
    }
}

impl std::fmt::Display for Address {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

impl std::fmt::Debug for Address {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

impl std::str::FromStr for Address {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Ok(Self(s.parse()?))
    }
}

impl TryFrom<Vec<u8>> for Address {
    type Error = anyhow::Error;

    fn try_from(vec: Vec<u8>) -> Result<Self, Self::Error> {
        vec.as_slice().try_into()
    }
}

impl TryFrom<&Vec<u8>> for Address {
    type Error = anyhow::Error;

    fn try_from(vec: &Vec<u8>) -> Result<Self, Self::Error> {
        vec.as_slice().try_into()
    }
}

impl TryFrom<&[u8]> for Address {
    type Error = anyhow::Error;

    fn try_from(slice: &[u8]) -> Result<Self, Self::Error> {
        Ok(Self(quartz_crypto::Address::from_bytes(slice)?))
    }
}

#[cfg(test)]
mod tests {
    use std::str::FromStr;

    use penumbra_sdk_proto::Message;
    use rand_core::OsRng;

    use super::*;
    use crate::test_keys;

    #[test]
    fn test_address_encoding() {
        let address = test_keys::ADDRESS_0.clone();
        assert_eq!(address.to_vec().len(), ADDRESS_LEN_BYTES);
        assert_eq!(ADDRESS_LEN_BYTES, 1248);

        let bech32m_addr = format!("{address}");
        assert!(bech32m_addr.starts_with("quartz1"));
        let addr = Address::from_str(&bech32m_addr).expect("can decode valid address");
        assert_eq!(addr, address);

        let proto_addr = address.encode_to_vec();
        let proto_addr_bech32m = pb::Address {
            inner: Vec::new(),
            alt_bech32m: bech32m_addr.clone(),
        }
        .encode_to_vec();
        let proto_addr_direct: pb::Address = address.clone().into();
        assert_eq!(proto_addr_direct.inner.len(), ADDRESS_LEN_BYTES);
        assert!(proto_addr_direct.alt_bech32m.is_empty());
        let proto_addr_direct = proto_addr_direct.encode_to_vec();

        let addr2 = Address::decode(proto_addr.as_ref()).expect("can decode valid address");
        let addr3 = Address::decode(proto_addr_bech32m.as_ref()).expect("can decode valid address");
        let addr4 = Address::decode(proto_addr_direct.as_ref()).expect("can decode valid address");
        assert_eq!(addr2, address);
        assert_eq!(addr3, address);
        assert_eq!(addr4, address);

        let addr5 = Address::try_from(address.to_vec()).expect("can decode valid address");
        assert_eq!(addr5, address);
        assert_eq!(addr5.owner(), test_keys::FULL_VIEWING_KEY.inner().owner());
    }

    #[test]
    fn rejects_invalid_encodings() {
        let address = test_keys::ADDRESS_0.clone();
        let bytes = address.to_vec();
        let bech32m_addr = address.to_string();

        // Wrong lengths.
        assert!(Address::try_from(&bytes[..ADDRESS_LEN_BYTES - 1]).is_err());
        assert!(Address::try_from([&bytes[..], &[0u8]].concat()).is_err());

        // A non-canonical owner digest.
        let mut non_canonical = bytes.clone();
        non_canonical[..4].copy_from_slice(&[0xff; 4]);
        assert!(Address::try_from(non_canonical).is_err());

        // Protos with both or neither of the fields set.
        let both = pb::Address {
            inner: bytes,
            alt_bech32m: bech32m_addr.clone(),
        };
        assert!(Address::try_from(both).is_err());
        assert!(Address::try_from(pb::Address::default()).is_err());

        // A corrupted character is caught by the checksum.
        let mut corrupted = bech32m_addr.into_bytes();
        corrupted[100] = if corrupted[100] == b'q' { b'p' } else { b'q' };
        let corrupted = String::from_utf8(corrupted).expect("ascii");
        assert!(Address::from_str(&corrupted).is_err());

        // Other key types are not addresses.
        assert!(Address::from_str(&test_keys::FULL_VIEWING_KEY.to_string()).is_err());
    }

    #[test]
    fn json_round_trip() {
        let address = test_keys::ADDRESS_1.clone();
        let json = serde_json::to_string(&address).expect("can serialize");
        let address2: Address = serde_json::from_str(&json).expect("can deserialize");
        assert_eq!(address, address2);
    }

    #[test]
    fn dummy_addresses_are_valid_and_distinct() {
        let a = Address::dummy(&mut OsRng);
        let b = Address::dummy(&mut OsRng);
        assert_ne!(a, b);
        assert_eq!(Address::try_from(a.to_vec()).expect("valid address"), a);
        assert_eq!(a.to_string().parse::<Address>().expect("valid address"), a);
        assert!(a.display_short_form().len() < a.to_string().len());
    }
}
