//! End-to-end tests of the wallet against a chain simulated in memory.
//!
//! The simulated chain keeps its own commitment tree and nullifier set,
//! validates transactions the way a node does (balance, proofs, anchors,
//! double spends) and emits compact blocks, which the wallets scan.
//!
//! These tests make real proofs; run them with `--release`.

use std::collections::BTreeSet;

use quartz_asset::{asset, Value, STAKING_TOKEN_ASSET_ID};
use quartz_compact_block::{CompactBlock, StatePayload};
use quartz_crypto::encrypt::{NotePlaintext, OutputCiphertext};
use quartz_fee::GasPrices;
use quartz_keys::{Address, SpendKey};
use quartz_proto::DomainType as _;
use quartz_sct::{epoch::Epoch, CommitmentSource, Nullifier};
use quartz_shielded_pool::{Note, NotePayload};
use quartz_stake::{
    rate::RateData, validator::Validator, DelegationToken, FundingStreams, IdentityKey, Penalty,
    UnbondingToken,
};
use quartz_tct as tct;
use quartz_transaction::{gas::GasCost as _, Action, Transaction};
use quartz_txhash::EffectingData as _;
use quartz_wallet::{ChainContext, PlanError, Planner, WalletState};
use rand_core::OsRng;

const CHAIN_ID: &str = "quartz-test";

fn staking(amount: u64) -> Value {
    Value {
        amount: amount.into(),
        asset_id: *STAKING_TOKEN_ASSET_ID,
    }
}

fn gas_prices() -> GasPrices {
    GasPrices {
        asset_id: *STAKING_TOKEN_ASSET_ID,
        block_space_price: 2,
        compact_block_space_price: 3,
        verification_price: 1,
        execution_price: 5,
    }
}

/// A stand-in for the chain.
struct Chain {
    tree: tct::Tree,
    next_height: u64,
    epoch_index: u64,
    anchors: BTreeSet<tct::Root>,
    spent: BTreeSet<Nullifier>,
    gas_prices: GasPrices,
    /// Fees collected so far.
    fees: u128,
}

impl Chain {
    /// Creates the chain and its genesis block, which mints `allocations`.
    fn genesis(allocations: &[(Address, Value)]) -> (Self, CompactBlock) {
        let mut chain = Chain {
            tree: tct::Tree::new(),
            next_height: 0,
            epoch_index: 0,
            anchors: BTreeSet::new(),
            spent: BTreeSet::new(),
            gas_prices: gas_prices(),
            fees: 0,
        };
        let block = chain.block_with(&[], allocations, false);
        (chain, block)
    }

    /// A public note, the way the chain mints genesis allocations and rewards.
    fn mint(address: &Address, value: Value) -> NotePayload {
        let note = Note::generate(&mut OsRng, address.owner(), value).expect("note");
        let commitment = note.commit();
        let ciphertext = OutputCiphertext::encrypt(
            &mut OsRng,
            address.inner(),
            &[0u8; 32],
            commitment.0,
            NotePlaintext {
                value: note.amount(),
                rseed: note.rseed(),
                memo_key: [0u8; 32],
            },
        );
        NotePayload {
            note_commitment: commitment,
            ciphertext,
            asset_id: value.asset_id,
            memo: Vec::new(),
        }
    }

    /// Checks a transaction the way a node does.
    fn check(&self, tx: &Transaction) -> anyhow::Result<()> {
        tx.check_transfer_count()?;
        tx.check_balance()?;
        let fee = tx.transaction_body.transaction_parameters.fee;
        anyhow::ensure!(tx.transaction_body.transaction_parameters.chain_id == CHAIN_ID);
        anyhow::ensure!(
            fee.amount() >= self.gas_prices.fee(&tx.gas_cost()).amount(),
            "fee too low"
        );
        let effect_hash = tx.effect_hash();
        for transfer in tx.transfers() {
            transfer.verify(&effect_hash)?;
            anyhow::ensure!(
                self.anchors.contains(&transfer.body.anchor),
                "unknown anchor"
            );
            anyhow::ensure!(transfer.body.pub_in == 0 || transfer.body.pub_out == 0);
        }
        let mut seen = BTreeSet::new();
        for nullifier in tx.spent_nullifiers() {
            anyhow::ensure!(!self.spent.contains(&nullifier), "double spend");
            anyhow::ensure!(seen.insert(nullifier), "duplicate nullifier");
        }
        // Survives its wire encoding.
        let decoded = Transaction::decode(tx.encode_to_vec().as_slice())?;
        anyhow::ensure!(decoded.id() == tx.id());
        Ok(())
    }

    /// Produces the next block from transactions and minted notes.
    fn block_with(
        &mut self,
        txs: &[Transaction],
        minted: &[(Address, Value)],
        end_epoch: bool,
    ) -> CompactBlock {
        let height = self.next_height;
        let mut state_payloads: Vec<StatePayload> = Vec::new();
        let mut nullifiers = Vec::new();
        for (address, value) in minted {
            let source = if height == 0 {
                CommitmentSource::Genesis
            } else {
                CommitmentSource::FundingStreamReward {
                    epoch_index: self.epoch_index,
                }
            };
            state_payloads.push((Self::mint(address, *value), source).into());
        }
        for tx in txs {
            self.check(tx).expect("transaction is valid");
            self.fees += tx
                .transaction_body
                .transaction_parameters
                .fee
                .amount()
                .value();
            for nullifier in tx.spent_nullifiers() {
                self.spent.insert(nullifier);
                nullifiers.push(nullifier);
            }
            // The chain copies the transaction's memo next to each new note.
            let memo = tx.memo().map(|memo| memo.0.clone()).unwrap_or_default();
            for mut payload in tx.note_payloads() {
                payload.memo = memo.clone();
                state_payloads.push((payload, CommitmentSource::transaction()).into());
            }
        }
        for payload in &state_payloads {
            self.tree
                .insert(tct::Witness::Forget, *payload.commitment())
                .expect("insert");
        }
        let block_root = self.tree.end_block().expect("end block");
        let epoch_root = end_epoch.then(|| self.tree.end_epoch().expect("end epoch"));
        self.anchors.insert(self.tree.root());

        let block = CompactBlock {
            height,
            state_payloads,
            nullifiers,
            block_root,
            epoch_root,
            app_parameters_updated: height == 0,
            gas_prices: (height == 0).then_some(self.gas_prices),
            alt_gas_prices: Vec::new(),
            epoch_index: self.epoch_index,
        };
        self.next_height += 1;
        if end_epoch {
            self.epoch_index += 1;
        }
        block
    }

    fn block(&mut self, txs: &[Transaction]) -> CompactBlock {
        self.block_with(txs, &[], false)
    }

    fn epoch(&self) -> Epoch {
        // Good enough for the tests, which only read the index.
        Epoch {
            index: self.epoch_index,
            start_height: 0,
        }
    }
}

/// A wallet with its spend key.
struct Wallet {
    key: SpendKey,
    state: WalletState,
}

impl Wallet {
    fn new(seed: u8) -> Self {
        let key = SpendKey::new([seed; 32], 0);
        let state = WalletState::new(key.full_viewing_key().clone());
        Self { key, state }
    }

    fn address(&self) -> Address {
        self.key.address()
    }

    /// Scans a block and checks that the wallet's tree matches the chain's.
    fn scan(&mut self, chain: &Chain, block: &CompactBlock) {
        // The block goes through its wire encoding, as it would from a node.
        let block = CompactBlock::decode(block.encode_to_vec().as_slice()).expect("decode");
        self.state.scan_block(&block).expect("scan");
        assert_eq!(
            self.state.anchor(),
            chain.tree.root(),
            "tree root at height {}",
            block.height
        );
        assert_eq!(self.state.next_height(), chain.next_height);
    }

    fn planner(&self) -> Planner<'_> {
        Planner::new(
            &self.state,
            &self.key,
            ChainContext {
                chain_id: CHAIN_ID.to_string(),
                gas_prices: self.state.gas_prices(),
                expiry_height: 0,
            },
        )
        .expect("planner")
    }

    fn balance(&self) -> u128 {
        self.state.balance_of(*STAKING_TOKEN_ASSET_ID)
    }
}

#[test]
fn genesis_notes_are_found() {
    let mut alice = Wallet::new(1);
    let mut bob = Wallet::new(2);
    let (chain, genesis) = Chain::genesis(&[
        (alice.address(), staking(1_000_000)),
        (bob.address(), staking(5)),
        (alice.address(), staking(2_000_000)),
    ]);
    alice.scan(&chain, &genesis);
    bob.scan(&chain, &genesis);

    assert_eq!(alice.balance(), 3_000_000);
    assert_eq!(bob.balance(), 5);
    assert_eq!(alice.state.notes().len(), 2);
    assert_eq!(alice.state.last_height(), Some(0));
    assert_eq!(alice.state.gas_prices(), gas_prices());
    assert_eq!(
        alice.state.balances().into_iter().collect::<Vec<_>>(),
        vec![(*STAKING_TOKEN_ASSET_ID, 3_000_000)]
    );
    // Every unspent note can be witnessed against the current anchor.
    for record in alice.state.unspent_notes() {
        alice
            .state
            .witness(record)
            .expect("witness")
            .verify(alice.state.anchor())
            .expect("path");
        assert_eq!(record.source, CommitmentSource::Genesis);
    }
    // Blocks must come in order.
    assert!(alice.state.scan_block(&genesis).is_err());
}

#[test]
fn send_moves_funds_between_wallets() {
    let mut alice = Wallet::new(1);
    let mut bob = Wallet::new(2);
    let (mut chain, genesis) = Chain::genesis(&[(alice.address(), staking(10_000_000))]);
    alice.scan(&chain, &genesis);
    bob.scan(&chain, &genesis);

    // A few empty blocks, then a payment with a memo.
    for _ in 0..3 {
        let block = chain.block(&[]);
        alice.scan(&chain, &block);
        bob.scan(&chain, &block);
    }
    let plan = alice
        .planner()
        .send(
            &mut OsRng,
            &bob.address(),
            staking(1_234_567),
            Some("for lunch".into()),
        )
        .expect("plan");
    let fee = plan.transaction_parameters.fee.amount().value();
    assert!(fee > 0);
    let tx = plan.prove().expect("prove");
    assert_eq!(tx.transfers().count(), 1);

    // The payment is in a block that also ends an epoch.
    let block = chain.block_with(std::slice::from_ref(&tx), &[], true);
    alice.scan(&chain, &block);
    bob.scan(&chain, &block);
    assert_eq!(
        alice.state.epoch(),
        Epoch {
            index: 1,
            start_height: 5
        }
    );

    assert_eq!(bob.balance(), 1_234_567);
    assert_eq!(alice.balance(), 10_000_000 - 1_234_567 - fee);
    assert_eq!(chain.fees, fee);
    // Alice's original note is spent, and she holds one change note.
    assert_eq!(
        alice.state.notes().iter().filter(|n| n.is_spent()).count(),
        1
    );
    assert_eq!(alice.state.unspent_notes().count(), 1);

    // Bob can read the memo with the key that came with his note.
    let received = bob.state.unspent_notes().next().expect("note");
    let memo = tx
        .memo()
        .expect("memo")
        .decrypt(received.memo_key)
        .expect("decrypt");
    assert_eq!(memo.text(), "for lunch");
    assert_eq!(memo.return_address(), alice.address());

    // More empty blocks, across the epoch boundary, then Bob pays some back
    // from the note he received and Alice spends her change.
    for _ in 0..2 {
        let block = chain.block(&[]);
        alice.scan(&chain, &block);
        bob.scan(&chain, &block);
    }
    let back = bob
        .planner()
        .send(&mut OsRng, &alice.address(), staking(200_000), None)
        .expect("plan");
    let back_fee = back.transaction_parameters.fee.amount().value();
    let again = alice
        .planner()
        .send(&mut OsRng, &bob.address(), staking(1), None)
        .expect("plan");
    let block = chain.block(&[back.prove().expect("prove"), again.prove().expect("prove")]);
    alice.scan(&chain, &block);
    bob.scan(&chain, &block);

    assert_eq!(bob.balance(), 1_234_567 - 200_000 - back_fee + 1);
    assert_eq!(
        alice.balance(),
        10_000_000 - 1_234_567 - fee + 200_000 - 1 - fee
    );
    // Nothing was created or destroyed.
    assert_eq!(alice.balance() + bob.balance() + chain.fees, 10_000_000);
}

#[test]
fn roots_match_through_empty_blocks_and_epochs() {
    let mut alice = Wallet::new(1);
    let stranger = Wallet::new(9);
    let (mut chain, genesis) = Chain::genesis(&[(alice.address(), staking(7))]);
    alice.scan(&chain, &genesis);

    // Empty blocks, blocks with only other people's notes, blocks with our
    // notes, and epochs ending on each kind. `scan` compares roots each time.
    let schedule: &[(u64, u64, bool)] = &[
        (0, 0, false),
        (0, 0, true),
        (0, 3, false),
        (2, 1, true),
        (0, 0, false),
        (0, 0, false),
        (1, 0, false),
        (0, 0, true),
        (0, 0, true),
        (3, 3, false),
    ];
    let mut expected = 7u128;
    for (i, (ours, theirs, end_epoch)) in schedule.iter().enumerate() {
        let mut minted = Vec::new();
        for n in 0..*theirs {
            minted.push((stranger.address(), staking(100 + n)));
        }
        for n in 0..*ours {
            minted.push((alice.address(), staking(10 + n)));
            expected += 10 + n as u128;
        }
        // Interleave, so our notes are not always last.
        minted.reverse();
        let block = chain.block_with(&[], &minted, *end_epoch);
        alice.scan(&chain, &block);
        assert_eq!(alice.balance(), expected, "after block {i}");
        for record in alice.state.unspent_notes() {
            alice
                .state
                .witness(record)
                .expect("witness")
                .verify(chain.tree.root())
                .expect("path");
        }
    }
    assert_eq!(alice.state.epoch().index, 4);
    assert_eq!(alice.state.epoch().start_height, 10);

    // Fast-forwarding an empty block by inserting its root gives the same
    // tree as ending the block, which is what `scan_block` does.
    let mut by_root = alice.state.tree().clone();
    let mut plain = alice.state.tree().clone();
    by_root
        .insert_block(tct::Root::empty_block())
        .expect("insert block");
    plain.end_block().expect("end block");
    assert_eq!(by_root.root(), plain.root());
    assert_eq!(by_root.position(), plain.position());
}

#[test]
fn state_survives_save_and_load() {
    let mut alice = Wallet::new(1);
    let bob = Wallet::new(2);
    let (mut chain, genesis) = Chain::genesis(&[
        (alice.address(), staking(5_000_000)),
        (alice.address(), staking(6_000_000)),
    ]);
    alice.scan(&chain, &genesis);
    let block = chain.block_with(&[], &[], true);
    alice.scan(&chain, &block);
    alice.state.register_denom("udelegation_example");
    alice.state.set_chain_id(CHAIN_ID).expect("chain id");
    assert!(alice.state.set_chain_id("another-chain").is_err());

    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("wallet.json");
    alice.state.save(&path).expect("save");
    // Saving again replaces the file, and leaves no temporary file behind.
    alice.state.save(&path).expect("save");
    assert_eq!(std::fs::read_dir(dir.path()).expect("dir").count(), 1);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(&path)
            .expect("metadata")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    let loaded = WalletState::load(&path).expect("load");
    assert_eq!(loaded.notes(), alice.state.notes());
    assert_eq!(loaded.anchor(), alice.state.anchor());
    assert_eq!(loaded.tree(), alice.state.tree());
    assert_eq!(loaded.last_height(), alice.state.last_height());
    assert_eq!(loaded.epoch(), alice.state.epoch());
    assert_eq!(loaded.gas_prices(), alice.state.gas_prices());
    assert_eq!(loaded.chain_id(), Some(CHAIN_ID));
    assert_eq!(loaded.full_viewing_key(), alice.state.full_viewing_key());
    assert_eq!(
        loaded.to_json().expect("json"),
        alice.state.to_json().expect("json")
    );

    // The loaded state keeps working: it scans on, spends, and sees the spend.
    alice.state = loaded;
    let block = chain.block(&[]);
    alice.scan(&chain, &block);
    let tx = alice
        .planner()
        .send(&mut OsRng, &bob.address(), staking(5_500_000), None)
        .expect("plan")
        .prove()
        .expect("prove");
    // The planner takes the 6M note alone: it covers the amount and the fee.
    assert_eq!(tx.transfers().count(), 1);
    let fee = tx
        .transaction_body
        .transaction_parameters
        .fee
        .amount()
        .value();
    let block = chain.block(&[tx]);
    alice.scan(&chain, &block);
    assert_eq!(alice.balance(), 11_000_000 - 5_500_000 - fee);

    // A file that is not a wallet state is refused.
    std::fs::write(&path, b"{}").expect("write");
    assert!(WalletState::load(&path).is_err());
}

#[test]
fn planner_refuses_what_it_cannot_fund() {
    let mut alice = Wallet::new(1);
    let bob = Wallet::new(2);
    // Ten notes of 1M each.
    let allocations: Vec<_> = (0..10)
        .map(|_| (alice.address(), staking(1_000_000)))
        .collect();
    let (chain, genesis) = Chain::genesis(&allocations);
    alice.scan(&chain, &genesis);
    let planner = alice.planner();

    // More than the wallet holds.
    let err = planner
        .send(&mut OsRng, &bob.address(), staking(10_000_001), None)
        .err()
        .expect("refused");
    assert!(matches!(err, PlanError::InsufficientFunds { .. }), "{err}");

    // Exactly the balance leaves nothing for the fee.
    let err = planner
        .send(&mut OsRng, &bob.address(), staking(10_000_000), None)
        .err()
        .expect("refused");
    assert!(matches!(err, PlanError::InsufficientFunds { .. }), "{err}");
    assert!(err.to_string().contains("not enough funds"), "{err}");

    // Affordable, but only with nine notes: one transaction spends eight at most.
    let err = planner
        .send(&mut OsRng, &bob.address(), staking(8_500_000), None)
        .err()
        .expect("refused");
    assert!(matches!(err, PlanError::TooManyNotes { .. }), "{err}");
    assert!(err.to_string().contains("sweep"), "{err}");

    // An asset the wallet does not hold.
    let other = asset::REGISTRY.parse_denom("ucube").expect("denom").id();
    let err = planner
        .send(
            &mut OsRng,
            &bob.address(),
            Value {
                amount: 1u64.into(),
                asset_id: other,
            },
            None,
        )
        .err()
        .expect("refused");
    assert!(matches!(err, PlanError::InsufficientFunds { .. }), "{err}");

    // Zero is not a payment, and an overlong memo is refused.
    assert!(planner
        .send(&mut OsRng, &bob.address(), staking(0), None)
        .is_err());
    assert!(planner
        .send(
            &mut OsRng,
            &bob.address(),
            staking(1),
            Some("x".repeat(1000))
        )
        .is_err());

    // Seven notes' worth works, in four transfers, and the fee reflects that.
    let plan = planner
        .send(&mut OsRng, &bob.address(), staking(6_500_000), None)
        .expect("plan");
    assert_eq!(plan.actions.len(), 4);
    assert_eq!(
        plan.transaction_parameters.fee.amount(),
        gas_prices().fee(&plan.gas_cost()).amount()
    );

    // A planner needs the spend key of the wallet it plans for.
    let chain_context = ChainContext {
        chain_id: CHAIN_ID.into(),
        gas_prices: gas_prices(),
        expiry_height: 0,
    };
    assert!(Planner::new(&alice.state, &bob.key, chain_context).is_err());
}

#[test]
fn large_send_uses_several_transfers() {
    let mut alice = Wallet::new(1);
    let mut bob = Wallet::new(2);
    let allocations: Vec<_> = (0..5)
        .map(|_| (alice.address(), staking(1_000_000)))
        .collect();
    let (mut chain, genesis) = Chain::genesis(&allocations);
    alice.scan(&chain, &genesis);
    bob.scan(&chain, &genesis);

    let plan = alice
        .planner()
        .send(&mut OsRng, &bob.address(), staking(2_800_000), None)
        .expect("plan");
    let fee = plan.transaction_parameters.fee.amount().value();
    let tx = plan.prove().expect("prove");
    assert_eq!(tx.transfers().count(), 2);
    let block = chain.block(&[tx]);
    alice.scan(&chain, &block);
    bob.scan(&chain, &block);
    assert_eq!(bob.balance(), 2_800_000);
    assert_eq!(alice.balance(), 5_000_000 - 2_800_000 - fee);
}

#[test]
fn sweep_merges_notes() {
    let mut alice = Wallet::new(1);
    let cube = asset::REGISTRY.parse_denom("ucube").expect("denom").id();
    let mut allocations: Vec<_> = (0..11)
        .map(|i| (alice.address(), staking(1_000_000 + i)))
        .collect();
    for i in 0..5u64 {
        allocations.push((
            alice.address(),
            Value {
                amount: (40 + i).into(),
                asset_id: cube,
            },
        ));
    }
    let (mut chain, genesis) = Chain::genesis(&allocations);
    alice.scan(&chain, &genesis);
    let staking_before = alice.balance();
    let cube_before = alice.state.balance_of(cube);
    assert_eq!(alice.state.unspent_notes().count(), 16);

    let mut rounds = 0;
    loop {
        let plans = alice.planner().sweep(&mut OsRng).expect("sweep");
        if plans.is_empty() {
            break;
        }
        rounds += 1;
        assert!(rounds < 10, "sweeping must finish");
        // Every transaction of a round is independent of the others.
        let txs: Vec<_> = plans
            .into_iter()
            .map(|p| p.prove().expect("prove"))
            .collect();
        for tx in txs {
            let block = chain.block(&[tx]);
            alice.scan(&chain, &block);
        }
    }

    assert_eq!(
        alice.state.unspent_notes_of(*STAKING_TOKEN_ASSET_ID).len(),
        1
    );
    assert_eq!(alice.state.unspent_notes_of(cube).len(), 1);
    assert_eq!(alice.state.balance_of(cube), cube_before);
    assert!(chain.fees > 0);
    assert_eq!(alice.balance(), staking_before - chain.fees);
}

#[test]
fn staking_round_trip() {
    let mut alice = Wallet::new(1);
    let (mut chain, genesis) = Chain::genesis(&[(alice.address(), staking(50_000_000))]);
    alice.scan(&chain, &genesis);

    let validator = IdentityKey([7; 32]);
    // One delegation token is worth 1.25 staking tokens.
    let rate_data = RateData {
        identity_key: validator,
        validator_reward_rate: 0u128.into(),
        validator_exchange_rate: 1_2500_0000u128.into(),
    };
    let delegation_id = DelegationToken::new(validator).id();

    // Delegate 10M.
    let plan = alice
        .planner()
        .delegate(&mut OsRng, &rate_data, chain.epoch(), 10_000_000u64.into())
        .expect("plan");
    let fee = plan.transaction_parameters.fee.amount().value();
    let tx = plan.prove().expect("prove");
    tx.check_balance().expect("balanced");
    assert_eq!(tx.transfers().count(), 2);
    let delegate = tx.delegations().next().expect("delegate action");
    assert_eq!(delegate.unbonded_amount, 10_000_000u64.into());
    assert_eq!(delegate.delegation_amount, 8_000_000u64.into());
    // Taking the fee out makes it unbalanced, as the chain would see it.
    let mut cheat = tx.clone();
    cheat.transaction_body.transaction_parameters.fee =
        quartz_fee::Fee::from_staking_token_amount(0u64.into());
    assert!(cheat.check_balance().is_err());

    let block = chain.block(&[tx]);
    alice.scan(&chain, &block);
    assert_eq!(alice.balance(), 50_000_000 - 10_000_000 - fee);
    assert_eq!(alice.state.balance_of(delegation_id), 8_000_000);
    assert_eq!(alice.state.unnamed_assets(), vec![delegation_id]);
    alice
        .state
        .register_denom(&DelegationToken::new(validator).denom().base_denom().denom);
    assert!(alice.state.unnamed_assets().is_empty());

    // Undelegate 3M delegation tokens, in the next epoch.
    let block = chain.block_with(&[], &[], true);
    alice.scan(&chain, &block);
    let epoch = Epoch {
        index: 1,
        start_height: 3,
    };
    assert_eq!(alice.state.epoch(), epoch);
    let plan = alice
        .planner()
        .undelegate(&mut OsRng, &rate_data, epoch, 3_000_000u64.into())
        .expect("plan");
    let fee2 = plan.transaction_parameters.fee.amount().value();
    let tx = plan.prove().expect("prove");
    assert_eq!(tx.transfers().count(), 3);
    let unbonding = UnbondingToken::new(validator, epoch.start_height);
    let block = chain.block(&[tx]);
    alice.scan(&chain, &block);
    assert_eq!(alice.state.balance_of(delegation_id), 5_000_000);
    assert_eq!(alice.state.balance_of(unbonding.id()), 3_750_000);
    assert_eq!(alice.balance(), 50_000_000 - 10_000_000 - fee - fee2);

    // Undelegating more than is held is refused.
    assert!(matches!(
        alice
            .planner()
            .undelegate(&mut OsRng, &rate_data, epoch, 5_000_001u64.into()),
        Err(PlanError::InsufficientFunds { .. })
    ));

    // Claim, with a 10% penalty. The staking tokens come back less the
    // penalty, and the fee is taken out of them.
    let plan = alice
        .planner()
        .undelegate_claim(
            &mut OsRng,
            validator,
            epoch.start_height,
            Penalty::from_percent(10),
        )
        .expect("plan");
    let fee3 = plan.transaction_parameters.fee.amount().value();
    let tx = plan.prove().expect("prove");
    assert_eq!(tx.transfers().count(), 2);
    assert!(matches!(
        tx.actions().last(),
        Some(Action::UndelegateClaim(_))
    ));
    let block = chain.block(&[tx]);
    alice.scan(&chain, &block);
    assert_eq!(alice.state.balance_of(unbonding.id()), 0);
    assert_eq!(
        alice.balance(),
        50_000_000 - 10_000_000 - fee - fee2 + 3_375_000 - fee3
    );
    // Nothing left to claim.
    assert!(alice
        .planner()
        .undelegate_claim(
            &mut OsRng,
            validator,
            epoch.start_height,
            Penalty::from_percent(0)
        )
        .is_err());
}

/// A definition for the validator identity of `wallet`.
fn validator_of(wallet: &Wallet) -> Validator {
    let identity_vk = wallet.key.validator_identity_key().verification_key();
    let consensus_vk = quartz_crypto::sign::SigningKey::generate(&mut OsRng).verification_key();
    Validator {
        identity_key: IdentityKey::from_verification_key(&identity_vk),
        identity_verification_key: identity_vk,
        consensus_key: tendermint::PublicKey::from_raw_mldsa65(consensus_vk.as_bytes())
            .expect("consensus key"),
        name: "test validator".into(),
        website: String::new(),
        description: String::new(),
        enabled: true,
        funding_streams: FundingStreams::new(),
        sequence_number: 1,
    }
}

#[test]
fn validator_definition_is_signed_by_the_wallet() {
    let mut alice = Wallet::new(1);
    let (mut chain, genesis) = Chain::genesis(&[(alice.address(), staking(50_000_000))]);
    alice.scan(&chain, &genesis);

    let validator = validator_of(&alice);
    let identity_vk = validator.identity_verification_key.clone();

    let plan = alice
        .planner()
        .validator_definition(&mut OsRng, validator.clone(), Vec::new())
        .expect("plan");
    let fee = plan.transaction_parameters.fee.amount().value();
    let tx = plan.prove().expect("prove");
    let definition = tx.validator_definitions().next().expect("definition");
    // The check the chain makes.
    identity_vk
        .verify(
            &quartz_stake::validator::Definition::sign_bytes(CHAIN_ID, &definition.validator),
            &definition.auth_sig,
        )
        .expect("signature");
    let block = chain.block(&[tx]);
    alice.scan(&chain, &block);
    assert_eq!(alice.balance(), 50_000_000 - fee);

    // A definition for somebody else's validator is refused.
    let other_vk = Wallet::new(2)
        .key
        .validator_identity_key()
        .verification_key();
    let foreign = Validator {
        identity_key: IdentityKey::from_verification_key(&other_vk),
        identity_verification_key: other_vk,
        ..validator
    };
    assert!(alice
        .planner()
        .validator_definition(&mut OsRng, foreign, Vec::new())
        .is_err());
}

#[test]
fn free_gas_still_makes_a_valid_transaction() {
    // With gas prices of zero a validator definition moves no value at all,
    // but a transaction must still carry a transfer.
    let mut alice = Wallet::new(1);
    let (mut chain, genesis) = Chain::genesis(&[(alice.address(), staking(10))]);
    chain.gas_prices = GasPrices::zero();
    alice.scan(&chain, &genesis);
    let planner = Planner::new(
        &alice.state,
        &alice.key,
        ChainContext {
            chain_id: CHAIN_ID.into(),
            gas_prices: GasPrices::zero(),
            expiry_height: 0,
        },
    )
    .expect("planner");
    let plan = planner
        .validator_definition(&mut OsRng, validator_of(&alice), Vec::new())
        .expect("plan");
    assert_eq!(plan.transaction_parameters.fee.amount().value(), 0);
    let tx = plan.prove().expect("prove");
    assert_eq!(tx.transfers().count(), 1);
    let block = chain.block(&[tx]);
    alice.scan(&chain, &block);
    assert_eq!(alice.balance(), 10);

    // And a payment of the whole balance leaves nothing behind.
    let planner = Planner::new(
        &alice.state,
        &alice.key,
        ChainContext {
            chain_id: CHAIN_ID.into(),
            gas_prices: GasPrices::zero(),
            expiry_height: 0,
        },
    )
    .expect("planner");
    let bob = Wallet::new(2);
    let tx = planner
        .send(&mut OsRng, &bob.address(), staking(10), None)
        .expect("plan")
        .prove()
        .expect("prove");
    let block = chain.block(&[tx]);
    alice.scan(&chain, &block);
    assert_eq!(alice.balance(), 0);
}
