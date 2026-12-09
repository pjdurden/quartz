//! Drives real transactions through the application, using the wallet
//! library to scan blocks and build transactions.
//!
//! These tests make real proofs; run them with `--release`.

use {
    self::common::{BuilderExt, ValidatorDataReadExt as _},
    anyhow::{anyhow, Context as _},
    cnidarium::TempStorage,
    common::TempStorageExt as _,
    quartz_app::{
        app::App,
        genesis::{self, AppState},
        server::consensus::Consensus,
    },
    quartz_asset::{Value, STAKING_TOKEN_ASSET_ID},
    quartz_compact_block::component::StateReadExt as _,
    quartz_fee::component::StateReadExt as _,
    quartz_keys::{keys::SpendKey, test_keys},
    quartz_mock_consensus::TestNode,
    quartz_sct::component::{
        clock::EpochRead as _,
        tree::{SctRead as _, VerificationExt as _},
    },
    quartz_stake::{component::validator_handler::ValidatorDataRead as _, DelegationToken},
    quartz_transaction::Transaction,
    quartz_wallet::{ChainContext, Planner, WalletState},
    rand_core::OsRng,
    std::sync::Arc,
};

mod common;

/// Scans every block the wallet has not seen yet, and checks that the
/// wallet's tree agrees with the chain's.
async fn sync(wallet: &mut WalletState, storage: &TempStorage) -> anyhow::Result<()> {
    let snapshot = storage.latest_snapshot();
    let tip = snapshot.get_block_height().await?;
    for height in wallet.next_height()..=tip {
        let block = snapshot
            .compact_block(height)
            .await?
            .ok_or_else(|| anyhow!("missing compact block for height {height}"))?;
        wallet.scan_block(&block.try_into()?)?;
        let anchor = snapshot
            .get_anchor_by_height(height)
            .await?
            .ok_or_else(|| anyhow!("missing anchor for height {height}"))?;
        anyhow::ensure!(
            wallet.anchor() == anchor,
            "wallet and chain disagree on the tree root at height {height}"
        );
    }
    Ok(())
}

async fn chain_context(storage: &TempStorage) -> anyhow::Result<ChainContext> {
    Ok(ChainContext {
        chain_id: TestNode::<()>::CHAIN_ID.to_string(),
        gas_prices: storage.latest_snapshot().get_gas_prices().await?,
        expiry_height: 0,
    })
}

/// Whether a node would accept the transaction on top of the latest state.
async fn accepted(storage: &TempStorage, tx: &Transaction) -> bool {
    let mut app = App::new(storage.latest_snapshot());
    app.deliver_tx(Arc::new(tx.clone())).await.is_ok()
}

#[tokio::test]
async fn app_processes_transfers() -> anyhow::Result<()> {
    let guard = common::set_tracing_subscriber();
    let storage = TempStorage::new_with_quartz_prefixes().await?;
    let mut test_node = {
        let app_state = AppState::Content(
            genesis::Content::default().with_chain_id(TestNode::<()>::CHAIN_ID.to_string()),
        );
        let consensus = Consensus::new(storage.as_ref().clone());
        TestNode::builder()
            .single_validator()
            .with_quartz_auto_app_state(app_state)?
            .init_chain(consensus)
            .await?
    };
    // A few empty blocks, so that scanning covers them too.
    for _ in 0..3 {
        test_node.block().execute().await?;
    }

    let staking = *STAKING_TOKEN_ASSET_ID;
    let alice_key = test_keys::SPEND_KEY.clone();
    let bob_key = SpendKey::new([42; 32], 0);
    let mut alice = WalletState::new(alice_key.full_viewing_key().clone());
    let mut bob = WalletState::new(bob_key.full_viewing_key().clone());
    sync(&mut alice, &storage).await?;
    sync(&mut bob, &storage).await?;

    let alice_start = alice.balance_of(staking);
    assert!(alice_start > 0, "the test wallet has a genesis allocation");
    assert_eq!(bob.balance_of(staking), 0);

    // 0. A transaction that expires at the last committed height cannot be
    //    in the next block. The mempool and proposal checks must say so too:
    //    otherwise it would get into a block, fail there, and pay nothing.
    {
        use quartz_sct::component::clock::EpochRead as _;
        let tip = storage.latest_snapshot().get_block_height().await?;
        for (expiry_height, expected) in [(tip, false), (tip + 1, true)] {
            let chain = ChainContext {
                expiry_height,
                ..chain_context(&storage).await?
            };
            let tx = Planner::new(&alice, &alice_key, chain)?
                .send(
                    &mut OsRng,
                    &bob_key.address(),
                    Value {
                        amount: 1u64.into(),
                        asset_id: staking,
                    },
                    None,
                )
                .map_err(|e| anyhow!("planning: {e:?}"))?
                .prove()?;
            let mut app = App::new(storage.latest_snapshot());
            app.check_as_of_next_height().await?;
            assert_eq!(
                app.deliver_tx(Arc::new(tx)).await.is_ok(),
                expected,
                "expiry height {expiry_height} at tip {tip}"
            );
        }
    }

    // 1. Alice pays Bob.
    let payment = 250u64;
    let tx = Planner::new(&alice, &alice_key, chain_context(&storage).await?)?
        .send(
            &mut OsRng,
            &bob_key.address(),
            Value {
                amount: payment.into(),
                asset_id: staking,
            },
            Some("for lunch".to_string()),
        )
        .map_err(|e| anyhow!("planning the payment: {e:?}"))?
        .prove()?;
    let fee = u128::from(tx.transaction_body.transaction_parameters.fee.amount());

    // 2. A copy with a changed expiry height is refused: the proofs commit
    //    to the whole transaction.
    let mut tampered = tx.clone();
    tampered
        .transaction_body
        .transaction_parameters
        .expiry_height = 1_000_000;
    assert!(
        !accepted(&storage, &tampered).await,
        "tampered transaction was accepted"
    );

    // 3. A copy that claims a smaller fee does not balance.
    let mut unbalanced = tx.clone();
    unbalanced.transaction_body.memo = None;
    assert!(
        !accepted(&storage, &unbalanced).await,
        "altered transaction was accepted"
    );

    // 4. Padding is refused, in the proof and around the transaction: fees
    //    are charged for the canonical size.
    let mut padded = tx.clone();
    for action in padded.transaction_body.actions.iter_mut() {
        if let quartz_transaction::Action::Transfer(transfer) = action {
            transfer.proof.0.push(0);
        }
    }
    assert!(
        !accepted(&storage, &padded).await,
        "a transaction with a padded proof was accepted"
    );
    let mut padded_bytes = tx.encode_to_vec();
    padded_bytes.extend_from_slice(&[0xC0, 0x3E, 0x01]); // unknown field 1000
    assert!(
        App::new(storage.latest_snapshot())
            .deliver_tx_bytes(&padded_bytes)
            .await
            .is_err(),
        "a transaction with extra bytes was accepted"
    );
    assert!(App::new(storage.latest_snapshot())
        .deliver_tx_bytes(&tx.encode_to_vec())
        .await
        .is_ok());

    assert!(
        accepted(&storage, &tx).await,
        "honest transaction was refused"
    );
    for nullifier in tx.spent_nullifiers() {
        assert!(storage
            .latest_snapshot()
            .spend_info(nullifier)
            .await?
            .is_none());
    }
    test_node
        .block()
        .with_data(vec![tx.encode_to_vec()])
        .execute()
        .await?;
    for nullifier in tx.spent_nullifiers() {
        assert!(storage
            .latest_snapshot()
            .spend_info(nullifier)
            .await?
            .is_some());
    }

    sync(&mut alice, &storage).await?;
    sync(&mut bob, &storage).await?;
    assert_eq!(bob.balance_of(staking), u128::from(payment));
    assert_eq!(
        alice.balance_of(staking),
        alice_start - u128::from(payment) - fee
    );

    // 4. The same transaction a second time is a double spend.
    assert!(!accepted(&storage, &tx).await, "double spend was accepted");
    for nullifier in tx.spent_nullifiers() {
        assert!(storage
            .latest_snapshot()
            .check_nullifier_unspent(nullifier)
            .await
            .is_err());
    }

    // 5. Bob spends what he received.
    let tx = Planner::new(&bob, &bob_key, chain_context(&storage).await?)?
        .send(
            &mut OsRng,
            &alice_key.address(),
            Value {
                amount: 100u64.into(),
                asset_id: staking,
            },
            None,
        )
        .map_err(|e| anyhow!("planning Bob's payment: {e:?}"))?
        .prove()?;
    let bob_fee = u128::from(tx.transaction_body.transaction_parameters.fee.amount());
    test_node
        .block()
        .with_data(vec![tx.encode_to_vec()])
        .execute()
        .await?;
    sync(&mut alice, &storage).await?;
    sync(&mut bob, &storage).await?;
    assert_eq!(bob.balance_of(staking), 150 - bob_fee);
    assert_eq!(
        alice.balance_of(staking),
        alice_start - u128::from(payment) - fee + 100
    );

    // 6. Alice delegates to the genesis validator and receives delegation tokens.
    let snapshot = storage.latest_snapshot();
    let identity_key = snapshot
        .validator_identity_keys()
        .await?
        .into_iter()
        .next()
        .context("there is a genesis validator")?;
    let rate_data = snapshot
        .get_validator_rate(&identity_key)
        .await?
        .context("the validator has rate data")?;
    let epoch = snapshot.get_current_epoch().await?;
    let tx = Planner::new(&alice, &alice_key, chain_context(&storage).await?)?
        .delegate(&mut OsRng, &rate_data, epoch, 200u64.into())
        .map_err(|e| anyhow!("planning the delegation: {e:?}"))?
        .prove()?;
    assert!(accepted(&storage, &tx).await, "delegation was refused");
    test_node
        .block()
        .with_data(vec![tx.encode_to_vec()])
        .execute()
        .await?;
    sync(&mut alice, &storage).await?;
    let delegation_asset = DelegationToken::from(&identity_key).id();
    assert!(
        alice.balance_of(delegation_asset) > 0,
        "no delegation tokens arrived"
    );

    drop(test_node);
    drop(storage);
    drop(guard);
    Ok(())
}
