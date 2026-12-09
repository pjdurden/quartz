use std::convert::TryFrom;

use hmac::Hmac;
use pbkdf2::pbkdf2;
use quartz_crypto::keys::{bech32_decode, bech32_encode, SPEND_KEY_PREFIX};
use quartz_crypto::Digest;
use quartz_proto::{quartz::core::keys::v1 as pb, DomainType};
use serde::{Deserialize, Serialize};

use super::{
    seed_phrase::{SeedPhrase, NUM_PBKDF2_ROUNDS},
    FullViewingKey,
};
use crate::Address;

/// The length of the byte encoding of a spend key: a 32-byte seed followed by
/// the little-endian account index.
pub const SPENDKEY_LEN_BYTES: usize = 32;

/// A key representing a single spending authority: the root secret of one
/// account, from which all of the account's other keys derive.
#[derive(Clone, Deserialize, Serialize)]
#[serde(try_from = "pb::SpendKey", into = "pb::SpendKey")]
pub struct SpendKey {
    inner: quartz_crypto::SpendKey,
    fvk: FullViewingKey,
}

impl PartialEq for SpendKey {
    fn eq(&self, other: &Self) -> bool {
        self.to_bytes() == other.to_bytes()
    }
}

impl Eq for SpendKey {}

impl std::fmt::Debug for SpendKey {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        // Never print the secret; identify the key by what it controls.
        f.debug_struct("SpendKey")
            .field("fvk", &self.fvk)
            .finish_non_exhaustive()
    }
}

impl DomainType for SpendKey {
    type Proto = pb::SpendKey;
}

impl TryFrom<pb::SpendKey> for SpendKey {
    type Error = anyhow::Error;

    fn try_from(msg: pb::SpendKey) -> Result<Self, Self::Error> {
        msg.inner.as_slice().try_into()
    }
}

impl From<SpendKey> for pb::SpendKey {
    fn from(msg: SpendKey) -> Self {
        Self {
            inner: msg.to_bytes().to_vec(),
        }
    }
}

impl From<quartz_crypto::SpendKey> for SpendKey {
    fn from(inner: quartz_crypto::SpendKey) -> Self {
        let fvk = inner.full_viewing_key().into();
        Self { inner, fvk }
    }
}

impl TryFrom<&[u8]> for SpendKey {
    type Error = anyhow::Error;

    fn try_from(slice: &[u8]) -> Result<Self, Self::Error> {
        Ok(quartz_crypto::SpendKey::from_bytes(slice)?.into())
    }
}

impl SpendKey {
    /// Creates the spend key of account `account` of a 32-byte seed.
    pub fn new(seed: [u8; 32], account: u32) -> Self {
        quartz_crypto::SpendKey::new(seed, account).into()
    }

    /// Deterministically generate the [`SpendKey`] of account `account` from a [`SeedPhrase`].
    ///
    /// The choice of KDF (PBKDF2), iteration count, PRF (HMAC-SHA512) and salt (the
    /// string "mnemonic", i.e. no passphrase) are specified in [`BIP39`]. The seed is the
    /// first 32 bytes of the BIP39 seed. Each account's spend key is a separate
    /// seed derived from it and the account number, so the accounts of one seed
    /// phrase are independent: a spend key that leaks exposes its own account
    /// only.
    ///
    /// [`BIP39`]: https://github.com/bitcoin/bips/blob/master/bip-0039.mediawiki
    pub fn from_seed_phrase(seed_phrase: SeedPhrase, account: u32) -> Self {
        let password = format!("{seed_phrase}");
        let salt = "mnemonic";
        let mut seed_bytes = [0u8; 32];
        pbkdf2::<Hmac<sha2::Sha512>>(
            password.as_bytes(),
            salt.as_bytes(),
            NUM_PBKDF2_ROUNDS,
            &mut seed_bytes,
        )
        .expect("seed phrase hash always succeeds");
        Self::new(seed_bytes, account)
    }

    /// The byte encoding of this key.
    ///
    /// This is useful for serialization.
    pub fn to_bytes(&self) -> [u8; SPENDKEY_LEN_BYTES] {
        self.inner.to_bytes()
    }

    /// The underlying [`quartz_crypto::SpendKey`].
    pub fn inner(&self) -> &quartz_crypto::SpendKey {
        &self.inner
    }

    /// The spend secret, knowledge of which is proven inside every transfer.
    pub fn ask(&self) -> Digest {
        self.inner.ask()
    }

    /// The nullifier key, used to derive the nullifiers of this account's notes.
    pub fn nk(&self) -> Digest {
        self.fvk.nk()
    }

    pub fn full_viewing_key(&self) -> &FullViewingKey {
        &self.fvk
    }

    /// The address of the account this key controls.
    /// The ML-DSA-65 key this account uses to sign validator definitions.
    pub fn validator_identity_key(&self) -> quartz_crypto::sign::SigningKey {
        self.inner.validator_identity_key()
    }

    pub fn address(&self) -> Address {
        self.fvk.address()
    }
}

impl std::fmt::Display for SpendKey {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str(&bech32_encode(SPEND_KEY_PREFIX, &self.to_bytes()))
    }
}

impl std::str::FromStr for SpendKey {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        bech32_decode(SPEND_KEY_PREFIX, s)?.as_slice().try_into()
    }
}

#[cfg(test)]
mod tests {
    use std::str::FromStr;

    use super::*;
    use crate::test_keys;

    fn phrase() -> SeedPhrase {
        SeedPhrase::from_str(test_keys::SEED_PHRASE).expect("valid seed phrase")
    }

    #[test]
    fn account_key_comes_from_the_bip39_seed() {
        // Test vector from https://github.com/trezor/python-mnemonic/blob/master/vectors.json,
        // recomputed without the "TREZOR" passphrase: the first 32 bytes of the
        // BIP39 seed are the wallet's root seed.
        let root: [u8; 32] =
            hex::decode("5eb00bbddcf069084889a8ab9155568165f5c453ccb85e70811aaed6f6da5fc1")
                .expect("hex")
                .try_into()
                .expect("32 bytes");
        let phrase = SeedPhrase::from_str(
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
        )
        .expect("valid seed phrase");
        let spend_key = SpendKey::from_seed_phrase(phrase, 7);
        // The spend key is the account's own seed, derived from the root
        // seed and the account number; it does not contain the root seed.
        assert_eq!(spend_key.to_bytes(), SpendKey::new(root, 7).to_bytes());
        assert_ne!(spend_key.to_bytes(), root);
        assert_ne!(spend_key.to_bytes(), SpendKey::new(root, 8).to_bytes());
    }

    #[test]
    fn derivation_is_deterministic() {
        let a = SpendKey::from_seed_phrase(phrase(), 0);
        let b = SpendKey::from_seed_phrase(phrase(), 0);
        assert_eq!(a, b);
        assert_eq!(a, *test_keys::SPEND_KEY);
        assert_eq!(a.full_viewing_key(), b.full_viewing_key());
        assert_eq!(a.address(), b.address());
        assert_eq!(a.address(), *test_keys::ADDRESS_0);
        assert_eq!(a.full_viewing_key().wallet_id(), *test_keys::WALLET_ID);
    }

    #[test]
    fn accounts_are_independent() {
        let account_0 = SpendKey::from_seed_phrase(phrase(), 0);
        let account_1 = SpendKey::from_seed_phrase(phrase(), 1);
        assert_ne!(account_0, account_1);
        assert_eq!(account_1.address(), *test_keys::ADDRESS_1);

        let (fvk_0, fvk_1) = (account_0.full_viewing_key(), account_1.full_viewing_key());
        assert_ne!(account_0.ask(), account_1.ask());
        assert_ne!(fvk_0.ak(), fvk_1.ak());
        assert_ne!(fvk_0.nk(), fvk_1.nk());
        assert_ne!(fvk_0.ovk(), fvk_1.ovk());
        assert_ne!(fvk_0.incoming().dk, fvk_1.incoming().dk);
        assert_ne!(fvk_0.wallet_id(), fvk_1.wallet_id());
        assert_ne!(account_0.address(), account_1.address());
        assert_ne!(account_0.address().owner(), account_1.address().owner());

        // A different phrase gives different keys for the same account.
        let other = SpendKey::from_seed_phrase(SeedPhrase::from_randomness(&[1u8; 32]), 0);
        assert_ne!(other, account_0);
        assert_ne!(other.address(), account_0.address());
    }

    #[test]
    fn encodings_round_trip() {
        let spend_key = SpendKey::from_seed_phrase(phrase(), 3);

        let bech32m = spend_key.to_string();
        assert!(bech32m.starts_with("quartzspendkey1"));
        assert_eq!(SpendKey::from_str(&bech32m).expect("valid key"), spend_key);

        let proto = pb::SpendKey::from(spend_key.clone());
        assert_eq!(proto.inner.len(), SPENDKEY_LEN_BYTES);
        let decoded = SpendKey::decode(spend_key.encode_to_vec().as_ref()).expect("valid key");
        assert_eq!(decoded, spend_key);
        assert_eq!(decoded.address(), spend_key.address());

        let json = serde_json::to_string(&spend_key).expect("can serialize");
        let from_json: SpendKey = serde_json::from_str(&json).expect("can deserialize");
        assert_eq!(from_json, spend_key);
    }

    #[test]
    fn rejects_invalid_encodings() {
        assert!(SpendKey::try_from(&[0u8; 36][..]).is_err());
        assert!(SpendKey::try_from(pb::SpendKey { inner: vec![0; 37] }).is_err());
        assert!(SpendKey::from_str(&test_keys::ADDRESS_0.to_string()).is_err());
    }

    #[test]
    fn debug_does_not_leak_the_seed() {
        let spend_key = SpendKey::new([0xab; 32], 0);
        let debug = format!("{spend_key:?}");
        assert!(!debug.contains("abab"));
        assert!(!debug.contains("171, 171"));
    }
}
