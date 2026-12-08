//! Test keys used by the `Default` genesis state and test code.

use once_cell::sync::Lazy;

use crate::{
    keys::{SeedPhrase, SpendKey, WalletId},
    Address, FullViewingKey,
};

/// The seed phrase of the test wallet. Never use it for anything of value.
pub const SEED_PHRASE: &str = "comfort ten front cycle churn burger oak absent rice ice urge result art couple benefit cabbage frequent obscure hurry trick segment cool job debate";

fn spend_key(account: u32) -> SpendKey {
    let seed_phrase: SeedPhrase = SEED_PHRASE
        .parse()
        .expect("hardcoded test seed phrase should be valid");
    SpendKey::from_seed_phrase(seed_phrase, account)
}

/// The spend key of account 0 of the test wallet.
pub static SPEND_KEY: Lazy<SpendKey> = Lazy::new(|| spend_key(0));

/// The full viewing key of account 0 of the test wallet.
pub static FULL_VIEWING_KEY: Lazy<FullViewingKey> =
    Lazy::new(|| SPEND_KEY.full_viewing_key().clone());

/// The wallet id of account 0 of the test wallet.
pub static WALLET_ID: Lazy<WalletId> = Lazy::new(|| FULL_VIEWING_KEY.wallet_id());

/// The address of account 0 of the test wallet.
pub static ADDRESS_0: Lazy<Address> = Lazy::new(|| SPEND_KEY.address());

/// The address of account 1 of the test wallet.
pub static ADDRESS_1: Lazy<Address> = Lazy::new(|| spend_key(1).address());

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_keys_are_consistent() {
        assert_eq!(*ADDRESS_0, FULL_VIEWING_KEY.address());
        assert_ne!(*ADDRESS_0, *ADDRESS_1);
        assert_eq!(*ADDRESS_0, SPEND_KEY.address());
    }
}
