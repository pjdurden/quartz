use std::str::FromStr;

use penumbra_sdk_keys::keys::{SeedPhrase, SpendKey, WalletId};
use penumbra_sdk_proto::serializers::bech32str;

#[test]
fn wallet_id_to_bech32() {
    let seed = SeedPhrase::from_str("comfort ten front cycle churn burger oak absent rice ice urge result art couple benefit cabbage frequent obscure hurry trick segment cool job debate").unwrap();
    let spend_key = SpendKey::from_seed_phrase(seed.clone(), 0);
    let fvk = spend_key.full_viewing_key();
    let wallet_id = fvk.wallet_id();
    let bech32_str = wallet_id.to_string();

    // The wallet id is deterministic, and specific to the account.
    assert_eq!(
        SpendKey::from_seed_phrase(seed.clone(), 0)
            .full_viewing_key()
            .wallet_id(),
        wallet_id
    );
    assert_ne!(
        SpendKey::from_seed_phrase(seed, 1)
            .full_viewing_key()
            .wallet_id(),
        wallet_id
    );

    // Decoding returns original inner vec
    let inner_bytes = bech32str::decode(
        &bech32_str,
        bech32str::wallet_id::BECH32_PREFIX,
        bech32str::Bech32m,
    )
    .unwrap();

    assert_eq!(wallet_id.0, inner_bytes.as_slice());
    assert_eq!(WalletId::from_str(&bech32_str).unwrap(), wallet_id);
}
