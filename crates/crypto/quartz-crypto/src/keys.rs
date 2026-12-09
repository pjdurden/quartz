//! Key hierarchy and addresses.

use serde::{Deserialize, Serialize};
use x_wing::kem::{Decapsulator, KeyExport};
use zeroize::Zeroize;

pub use x_wing::DecapsulationKey;

use crate::field::{shake, shake_digest, Digest};
use crate::hash::{hash, tag};

pub const EK_SIZE: usize = x_wing::ENCAPSULATION_KEY_SIZE;
pub const ADDRESS_SIZE: usize = 32 + EK_SIZE;
pub const ADDRESS_PREFIX: &str = "quartz";
pub const FVK_PREFIX: &str = "quartzfullviewingkey";
pub const SPEND_KEY_PREFIX: &str = "quartzspendkey";

#[derive(Debug, thiserror::Error)]
pub enum KeyError {
    #[error("invalid encoding: {0}")]
    Encoding(String),
    #[error("wrong prefix: expected {expected}, got {got}")]
    Prefix { expected: &'static str, got: String },
    #[error("wrong length: expected {expected} bytes, got {got}")]
    Length { expected: usize, got: usize },
}

/// The root secret of an account.
///
/// It holds a seed derived for this one account, not the wallet's root seed:
/// a spend key that leaks or is exported gives away its own account only, not
/// the other accounts of the same seed phrase.
#[derive(Clone)]
pub struct SpendKey {
    seed: [u8; 32],
}

impl Drop for SpendKey {
    fn drop(&mut self) {
        self.seed.zeroize();
    }
}

impl SpendKey {
    /// The spend key of account `index` of a root seed.
    pub fn new(root_seed: [u8; 32], index: u32) -> Self {
        Self {
            seed: shake::<32>("quartz.account", &[&root_seed, &index.to_le_bytes()]),
        }
    }

    fn part<const N: usize>(&self, label: &str) -> [u8; N] {
        shake::<N>(label, &[&self.seed])
    }

    /// The spend secret proven inside every transfer.
    pub fn ask(&self) -> Digest {
        Digest::from_hash_output(&self.part::<32>("quartz.ask"))
    }

    pub fn nk(&self) -> Digest {
        Digest::from_hash_output(&self.part::<32>("quartz.nk"))
    }

    pub fn full_viewing_key(&self) -> FullViewingKey {
        FullViewingKey {
            ak: hash(tag::AK, 0, self.ask(), Digest::ZERO),
            nk: self.nk(),
            ovk: self.part::<32>("quartz.ovk"),
            dk: self.part::<32>("quartz.kem"),
        }
    }

    pub fn address(&self) -> Address {
        self.full_viewing_key().address()
    }

    /// The ML-DSA-65 key this account uses to sign validator definitions.
    ///
    /// Derived from the same seed, so one backup covers both the funds and
    /// the validator identity.
    pub fn validator_identity_key(&self) -> crate::sign::SigningKey {
        crate::sign::SigningKey::from_seed(self.part::<32>("quartz.validator.identity"))
    }

    pub fn to_bytes(&self) -> [u8; 32] {
        self.seed
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, KeyError> {
        let seed: [u8; 32] = bytes.try_into().map_err(|_| KeyError::Length {
            expected: 32,
            got: bytes.len(),
        })?;
        Ok(Self { seed })
    }
}

/// Sees incoming and outgoing notes and which notes are spent. Cannot spend.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FullViewingKey {
    pub ak: Digest,
    pub nk: Digest,
    pub ovk: [u8; 32],
    /// X-Wing decapsulation key (its 32-byte seed form).
    pub dk: [u8; 32],
}

impl FullViewingKey {
    pub fn owner(&self) -> Digest {
        hash(tag::OWNER, 0, self.ak, self.nk)
    }

    pub fn incoming(&self) -> IncomingViewingKey {
        IncomingViewingKey {
            owner: self.owner(),
            dk: self.dk,
        }
    }

    pub fn address(&self) -> Address {
        self.incoming().address()
    }

    /// A stable identifier of the wallet, safe to show.
    pub fn wallet_id(&self) -> Digest {
        shake_digest("quartz.walletid", &[&self.to_bytes()])
    }

    pub fn to_bytes(&self) -> [u8; 128] {
        let mut out = [0u8; 128];
        out[..32].copy_from_slice(&self.ak.to_bytes());
        out[32..64].copy_from_slice(&self.nk.to_bytes());
        out[64..96].copy_from_slice(&self.ovk);
        out[96..].copy_from_slice(&self.dk);
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, KeyError> {
        if bytes.len() != 128 {
            return Err(KeyError::Length {
                expected: 128,
                got: bytes.len(),
            });
        }
        let digest = |range: core::ops::Range<usize>| {
            Digest::from_bytes(&bytes[range]).map_err(|e| KeyError::Encoding(e.to_string()))
        };
        Ok(Self {
            ak: digest(0..32)?,
            nk: digest(32..64)?,
            ovk: bytes[64..96].try_into().expect("32 bytes"),
            dk: bytes[96..].try_into().expect("32 bytes"),
        })
    }
}

impl core::fmt::Debug for FullViewingKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "FullViewingKey({})", self.wallet_id())
    }
}

impl core::fmt::Display for FullViewingKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(&bech32_encode(FVK_PREFIX, &self.to_bytes()))
    }
}

impl core::str::FromStr for FullViewingKey {
    type Err = KeyError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::from_bytes(&bech32_decode(FVK_PREFIX, s)?)
    }
}

/// Sees incoming notes only.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IncomingViewingKey {
    pub owner: Digest,
    pub dk: [u8; 32],
}

impl IncomingViewingKey {
    pub fn decapsulation_key(&self) -> x_wing::DecapsulationKey {
        x_wing::DecapsulationKey::from(self.dk)
    }

    pub fn address(&self) -> Address {
        let ek = self.decapsulation_key().encapsulation_key().to_bytes();
        let mut bytes = [0u8; EK_SIZE];
        bytes.copy_from_slice(&ek);
        Address {
            owner: self.owner,
            ek: bytes,
        }
    }
}

/// A payment address: the owner digest and the X-Wing encapsulation key.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct Address {
    pub owner: Digest,
    pub ek: [u8; EK_SIZE],
}

impl Address {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(ADDRESS_SIZE);
        out.extend_from_slice(&self.owner.to_bytes());
        out.extend_from_slice(&self.ek);
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, KeyError> {
        if bytes.len() != ADDRESS_SIZE {
            return Err(KeyError::Length {
                expected: ADDRESS_SIZE,
                got: bytes.len(),
            });
        }
        let owner =
            Digest::from_bytes(&bytes[..32]).map_err(|e| KeyError::Encoding(e.to_string()))?;
        let ek: [u8; EK_SIZE] = bytes[32..].try_into().expect("checked length");
        // Reject keys the KEM itself would reject.
        x_wing::EncapsulationKey::try_from(&ek[..])
            .map_err(|_| KeyError::Encoding("invalid encapsulation key".into()))?;
        Ok(Self { owner, ek })
    }

    pub fn encapsulation_key(&self) -> x_wing::EncapsulationKey {
        x_wing::EncapsulationKey::try_from(&self.ek[..]).expect("validated on construction")
    }

    /// A short fingerprint for display; not an address.
    pub fn short_form(&self) -> String {
        let full = self.to_string();
        format!("{}…{}", &full[..24], &full[full.len() - 8..])
    }
}

impl core::fmt::Debug for Address {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Address({})", self.short_form())
    }
}

/// Length of the checksum inside an address's text form.
const ADDRESS_CHECKSUM_SIZE: usize = 4;

fn address_checksum(bytes: &[u8]) -> [u8; ADDRESS_CHECKSUM_SIZE] {
    shake::<ADDRESS_CHECKSUM_SIZE>("quartz.address.checksum", &[bytes])
}

// An address is about 2,000 characters, twice the length up to which the
// bech32m checksum guarantees to catch small errors. Its text form therefore
// carries a second checksum, a hash of the address, inside the bech32m data.
impl core::fmt::Display for Address {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let mut bytes = self.to_bytes();
        let checksum = address_checksum(&bytes);
        bytes.extend_from_slice(&checksum);
        f.write_str(&bech32_encode(ADDRESS_PREFIX, &bytes))
    }
}

impl core::str::FromStr for Address {
    type Err = KeyError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let bytes = bech32_decode(ADDRESS_PREFIX, s)?;
        if bytes.len() != ADDRESS_SIZE + ADDRESS_CHECKSUM_SIZE {
            return Err(KeyError::Length {
                expected: ADDRESS_SIZE + ADDRESS_CHECKSUM_SIZE,
                got: bytes.len(),
            });
        }
        let (address, checksum) = bytes.split_at(ADDRESS_SIZE);
        if address_checksum(address) != checksum {
            return Err(KeyError::Encoding(
                "the address is damaged (checksum mismatch)".into(),
            ));
        }
        Self::from_bytes(address)
    }
}

impl Serialize for Address {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_bytes(&self.to_bytes())
    }
}

impl<'de> Deserialize<'de> for Address {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let bytes = <Vec<u8>>::deserialize(deserializer)?;
        Address::from_bytes(&bytes).map_err(serde::de::Error::custom)
    }
}

pub fn bech32_encode(prefix: &str, data: &[u8]) -> String {
    use bech32::ToBase32;
    bech32::encode(prefix, data.to_base32(), bech32::Variant::Bech32m).expect("valid prefix")
}

pub fn bech32_decode(prefix: &'static str, s: &str) -> Result<Vec<u8>, KeyError> {
    use bech32::FromBase32;
    let (hrp, data, variant) = bech32::decode(s).map_err(|e| KeyError::Encoding(e.to_string()))?;
    if variant != bech32::Variant::Bech32m {
        return Err(KeyError::Encoding("not bech32m".into()));
    }
    if hrp != prefix {
        return Err(KeyError::Prefix {
            expected: prefix,
            got: hrp,
        });
    }
    Vec::<u8>::from_base32(&data).map_err(|e| KeyError::Encoding(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn address_round_trips() {
        let sk = SpendKey::new([7; 32], 0);
        let address = sk.address();
        let text = address.to_string();
        assert!(text.starts_with("quartz1"));
        assert_eq!(text.parse::<Address>().unwrap(), address);
        assert_eq!(Address::from_bytes(&address.to_bytes()).unwrap(), address);

        // A corrupted character is rejected by the checksum.
        let mut bad = text.into_bytes();
        bad[100] = if bad[100] == b'q' { b'p' } else { b'q' };
        assert!(String::from_utf8(bad).unwrap().parse::<Address>().is_err());
    }

    #[test]
    fn accounts_are_independent_and_deterministic() {
        let a = SpendKey::new([7; 32], 0);
        let b = SpendKey::new([7; 32], 1);
        assert_eq!(a.address(), SpendKey::new([7; 32], 0).address());
        assert_ne!(a.address(), b.address());
        assert_ne!(a.ask(), b.ask());
        assert_ne!(a.ask(), a.nk());
    }

    #[test]
    fn viewing_key_round_trips() {
        let fvk = SpendKey::new([9; 32], 3).full_viewing_key();
        assert_eq!(fvk.to_string().parse::<FullViewingKey>().unwrap(), fvk);
    }

    /// Bech32m only guarantees to catch small errors in strings of up to
    /// 1023 characters: beyond that, the same error applied to two characters
    /// 1023 apart goes unnoticed. The inner checksum catches those.
    #[test]
    fn address_text_detects_errors_bech32m_misses() {
        const CHARSET: &[u8] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
        let address = SpendKey::new([7; 32], 0).address();
        let text = address.to_string();
        assert_eq!(text.parse::<Address>().unwrap(), address);
        let data_start = text.find('1').unwrap() + 1;
        let flip = |c: u8| {
            let index = CHARSET.iter().position(|x| *x == c).unwrap();
            CHARSET[index ^ 1]
        };
        for offset in [0usize, 5, 100, 511, 900] {
            let mut bytes = text.clone().into_bytes();
            for position in [data_start + offset, data_start + offset + 1023] {
                bytes[position] = flip(bytes[position]);
            }
            let damaged = String::from_utf8(bytes).unwrap();
            assert!(damaged.parse::<Address>().is_err(), "offset {offset}");
        }
    }

    /// The exported spend key of one account says nothing about another.
    #[test]
    fn accounts_are_independent() {
        let a = SpendKey::new([7; 32], 0);
        let b = SpendKey::new([7; 32], 1);
        assert_ne!(a.to_bytes(), b.to_bytes());
        assert_ne!(a.to_bytes(), [7; 32]);
        assert_eq!(
            SpendKey::from_bytes(&a.to_bytes()).unwrap().address(),
            a.address()
        );
    }
}
