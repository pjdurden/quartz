//! A small chain driven block by block through the [`App`], for staking tests
//! that need what the mock consensus engine does not offer: evidence of
//! misbehavior, per-validator commit signatures, and validator definitions.
//!
//! Include it with `#[path = "common/stake_chain.rs"] mod stake_chain;`.
#![allow(dead_code)]

use {
    cnidarium::{Snapshot, StateDelta, TempStorage},
    cnidarium_component::ActionHandler as _,
    quartz_app::{
        app::App,
        genesis::{self, AppState},
        SUBSTORE_PREFIXES,
    },
    quartz_keys::keys::SpendKey,
    quartz_proto::quartz::core::component::stake::v1::Validator as PbValidator,
    quartz_shielded_pool::genesis::Allocation,
    quartz_stake::{validator, DelegationToken, IdentityKey},
    tendermint::{
        abci::types::{
            BlockSignatureInfo, CommitInfo, Misbehavior, MisbehaviorKind, Validator, VoteInfo,
        },
        block::{self, BlockIdFlag},
        v0_37::abci::request,
        Time,
    },
};

pub const CHAIN_ID: &str = "quartz-stake-test";

/// The delegation tokens each genesis validator starts with.
pub const GENESIS_DELEGATION: u128 = 1_000_000_000;

/// The address the consensus engine knows a consensus key by.
pub fn address_of(consensus_key: &quartz_crypto::sign::VerificationKey) -> [u8; 20] {
    let id: tendermint::account::Id =
        tendermint::PublicKey::from_raw_mldsa65(consensus_key.as_bytes())
            .expect("an ML-DSA-65 key")
            .into();
    id.as_bytes().try_into().expect("20 bytes")
}

/// A genesis validator of a [`StakeChain`].
#[derive(Clone)]
pub struct TestValidator {
    pub spend_key: SpendKey,
    pub identity: IdentityKey,
    /// The address of its genesis consensus key.
    pub address: [u8; 20],
    pub definition: PbValidator,
}

impl TestValidator {
    fn new(seed: u8) -> (Self, Allocation) {
        let spend_key = SpendKey::new([seed; 32], 0);
        let identity_vk = spend_key.validator_identity_key().verification_key();
        let identity = IdentityKey::from_verification_key(&identity_vk);
        let consensus_vk =
            quartz_crypto::sign::SigningKey::from_seed([seed.wrapping_add(100); 32])
                .verification_key();
        let definition = PbValidator {
            identity_key: Some(identity.into()),
            identity_verification_key: identity_vk.as_bytes().to_vec(),
            consensus_key: consensus_vk.as_bytes().to_vec(),
            enabled: true,
            sequence_number: 0,
            ..Default::default()
        };
        let allocation = Allocation {
            raw_amount: GENESIS_DELEGATION.into(),
            raw_denom: DelegationToken::from(identity).denom().to_string(),
            address: spend_key.address(),
        };
        let validator = Self {
            address: address_of(&consensus_vk),
            spend_key,
            identity,
            definition,
        };
        (validator, allocation)
    }

    /// Evidence that this validator signed two blocks at one height.
    pub fn equivocation(&self) -> Misbehavior {
        Misbehavior {
            kind: MisbehaviorKind::DuplicateVote,
            validator: Validator {
                address: self.address,
                power: 1000u32.into(),
            },
            height: 1u32.into(),
            time: Time::from_unix_timestamp(1_700_000_005, 0).expect("a time"),
            total_voting_power: 2000u32.into(),
        }
    }
}

pub struct StakeChain {
    pub storage: TempStorage,
    pub app: App,
    pub height: u64,
    pub validators: Vec<TestValidator>,
    /// Definitions uploaded so far per validator, for sequence numbers.
    uploads: u32,
}

impl StakeChain {
    /// Starts a chain with `n` genesis validators. `configure` adjusts the
    /// genesis parameters; the minimum validator stake is already set to 1.
    pub async fn start(
        n: u8,
        configure: impl FnOnce(&mut genesis::Content),
    ) -> anyhow::Result<Self> {
        let storage = TempStorage::new_with_prefixes(SUBSTORE_PREFIXES.to_vec()).await?;
        let mut content = genesis::Content::default().with_chain_id(CHAIN_ID.to_string());
        content.stake_content.stake_params.min_validator_stake = 1u128.into();
        let mut validators = Vec::new();
        for seed in 1..=n {
            let (validator, allocation) = TestValidator::new(seed);
            content
                .stake_content
                .validators
                .push(validator.definition.clone());
            content.shielded_pool_content.allocations.push(allocation);
            validators.push(validator);
        }
        configure(&mut content);

        let mut app = App::new(storage.latest_snapshot());
        app.init_chain(&AppState::Content(content)).await;
        app.commit(storage.as_ref().clone()).await;
        Ok(Self {
            storage,
            app,
            height: 0,
            validators,
            uploads: 0,
        })
    }

    pub fn snapshot(&self) -> Snapshot {
        self.storage.latest_snapshot()
    }

    /// Runs one block. `commit` lists the validators in the previous block's
    /// commit, by consensus address, and whether each signed.
    pub async fn block(&mut self, commit: &[([u8; 20], bool)], evidence: Vec<Misbehavior>) {
        self.height += 1;
        let votes = commit
            .iter()
            .map(|(address, signed)| VoteInfo {
                validator: Validator {
                    address: *address,
                    power: 1000u32.into(),
                },
                sig_info: BlockSignatureInfo::Flag(if *signed {
                    BlockIdFlag::Commit
                } else {
                    BlockIdFlag::Absent
                }),
            })
            .collect();
        let empty = tendermint::Hash::Sha256([0u8; 32]);
        let header = block::Header {
            version: block::header::Version { block: 11, app: 0 },
            chain_id: CHAIN_ID.parse().expect("a chain id"),
            height: self.height.try_into().expect("a height"),
            time: Time::from_unix_timestamp(1_700_000_000 + 5 * self.height as i64, 0)
                .expect("a time"),
            last_block_id: None,
            last_commit_hash: None,
            data_hash: None,
            validators_hash: empty,
            next_validators_hash: empty,
            consensus_hash: empty,
            app_hash: vec![0u8; 32].try_into().expect("an app hash"),
            last_results_hash: None,
            evidence_hash: None,
            proposer_address: self.validators[0]
                .address
                .to_vec()
                .try_into()
                .expect("an address"),
        };
        self.app
            .begin_block(&request::BeginBlock {
                hash: tendermint::Hash::None,
                header,
                last_commit_info: CommitInfo {
                    round: 0u8.into(),
                    votes,
                },
                byzantine_validators: evidence,
            })
            .await;
        self.app
            .end_block(&request::EndBlock {
                height: self.height as i64,
            })
            .await;
        self.app.commit(self.storage.as_ref().clone()).await;
    }

    /// Runs one block in which every genesis validator signed with its
    /// genesis key.
    pub async fn block_signed_by_all(&mut self) {
        let commit: Vec<_> = self.validators.iter().map(|v| (v.address, true)).collect();
        self.block(&commit, vec![]).await;
    }

    /// Uploads a new definition for validator `index`, signed by its identity
    /// key. `edit` changes the definition and returns the consensus key proof
    /// (empty if the consensus key is kept).
    ///
    /// The definition is applied to the state between two blocks rather than
    /// inside a transaction. Its checks and effects are those of the real
    /// action, except that an early end of the epoch it would trigger (when
    /// it takes a validator out of the active set) does not happen: the epoch
    /// ends on schedule instead.
    pub async fn upload_definition(
        &mut self,
        index: usize,
        edit: impl FnOnce(&mut validator::Validator) -> Vec<u8>,
    ) -> anyhow::Result<()> {
        let v = &mut self.validators[index];
        let mut definition: validator::Validator = v.definition.clone().try_into()?;
        self.uploads += 1;
        definition.sequence_number = self.uploads;
        let consensus_key_sig = edit(&mut definition);
        let auth_sig = v
            .spend_key
            .validator_identity_key()
            .sign(&validator::Definition::sign_bytes(CHAIN_ID, &definition));
        v.definition = definition.clone().into();
        let action = validator::Definition {
            validator: definition,
            auth_sig,
            consensus_key_sig,
        };
        let mut delta = StateDelta::new(self.storage.latest_snapshot());
        action.check_and_execute(&mut delta).await?;
        self.storage.as_ref().clone().commit(delta).await?;
        self.app = App::new(self.storage.latest_snapshot());
        Ok(())
    }

    /// Rotates validator `index` to a fresh consensus key made from `seed`,
    /// with a valid proof, and returns the new key's consensus address.
    pub async fn rotate_consensus_key(
        &mut self,
        index: usize,
        seed: u8,
    ) -> anyhow::Result<[u8; 20]> {
        let identity = self.validators[index].identity;
        let key = quartz_crypto::sign::SigningKey::from_seed([seed; 32]);
        let vk = key.verification_key();
        let address = address_of(&vk);
        self.upload_definition(index, |definition| {
            definition.consensus_key = tendermint::PublicKey::from_raw_mldsa65(vk.as_bytes())
                .expect("an ML-DSA-65 key");
            key.sign(&validator::Definition::consensus_key_sign_bytes(
                CHAIN_ID, &identity,
            ))
        })
        .await?;
        Ok(address)
    }
}
