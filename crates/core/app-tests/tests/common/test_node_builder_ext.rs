use {
    penumbra_sdk_app::genesis::AppState,
    penumbra_sdk_keys::keys::SpendKey,
    penumbra_sdk_mock_consensus::builder::Builder,
    penumbra_sdk_proto::penumbra::core::component::stake::v1::Validator as PenumbraValidator,
    penumbra_sdk_shielded_pool::genesis::Allocation,
    penumbra_sdk_stake::DelegationToken,
    tracing::trace,
};

/// Penumbra-specific extensions to the mock consensus builder.
pub trait BuilderExt: Sized {
    /// The error thrown by [`with_penumbra_auto_app_state`]
    type Error;
    /// Add the provided Penumbra [`AppState`] to the builder.
    ///
    /// This will inject any configured validators into the state before serializing it into bytes.
    fn with_penumbra_auto_app_state(self, app_state: AppState) -> Result<Self, Self::Error>;
}

impl BuilderExt for Builder {
    type Error = anyhow::Error;
    fn with_penumbra_auto_app_state(mut self, app_state: AppState) -> Result<Self, Self::Error> {
        let Self { keyring, .. } = &self;
        let mut content = match app_state {
            AppState::Content(c) => c,
            AppState::Checkpoint(_) => anyhow::bail!("checkpointed state is not supported"),
        };

        for (consensus_vk, _) in keyring {
            // Generate a validator with this consensus key, and a corresponding
            // allocation of delegation tokens.
            let (validator, allocation) =
                generate_validator(consensus_vk, validator_seed(consensus_vk));

            // Add the validator to the staking component's genesis content.
            trace!(?validator, "adding validator to staking genesis content");
            content.stake_content.validators.push(validator);

            // Add an allocation of delegation tokens to the shielded pool content.
            trace!(
                ?allocation,
                "adding allocation to shielded pool genesis content"
            );
            content.shielded_pool_content.allocations.push(allocation);
        }

        // Set the chain ID from the content
        if !content.chain_id.is_empty() {
            self.chain_id = Some(content.chain_id.clone());
        }

        // Serialize the app state into bytes, and add it to the builder.
        let app_state = AppState::Content(content);
        serde_json::to_vec(&app_state)
            .map_err(Self::Error::from)
            .map(|s| self.app_state(s))
    }
}

/// Generates a validator with the given consensus key, and an allocation of
/// delegation tokens to the validator's own wallet.
fn generate_validator(
    consensus_key: &quartz_crypto::sign::VerificationKey,
    seed: [u8; 32],
) -> (PenumbraValidator, Allocation) {
    let spend_key = SpendKey::new(seed, 0);
    let identity_vk = spend_key.validator_identity_key().verification_key();
    let ik = penumbra_sdk_stake::IdentityKey::from_verification_key(&identity_vk);

    let v = PenumbraValidator {
        identity_key: Some(ik.into()),
        identity_verification_key: identity_vk.as_bytes().to_vec(),
        consensus_key: consensus_key.as_bytes().to_vec(),
        enabled: true,
        sequence_number: 0,
        name: String::default(),
        website: String::default(),
        description: String::default(),
        funding_streams: Vec::default(),
        ..Default::default()
    };

    let allocation = Allocation {
        raw_amount: 1000u128.into(),
        raw_denom: DelegationToken::from(ik).denom().to_string(),
        address: spend_key.address(),
    };

    (v, allocation)
}

/// The wallet seed of the validator with the given consensus key.
///
/// Derived from the consensus key so that tests need no extra bookkeeping.
pub fn validator_seed(consensus_key: &quartz_crypto::sign::VerificationKey) -> [u8; 32] {
    quartz_crypto::field::shake::<32>("quartz.test.validator", &[consensus_key.as_bytes()])
}
