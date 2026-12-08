use anyhow::{ensure, Context, Error};
use penumbra_sdk_asset::Balance;
use penumbra_sdk_proto::{core::transaction::v1 as pbt, DomainType, Message};
use penumbra_sdk_sct::Nullifier;
use penumbra_sdk_shielded_pool::{NotePayload, Transfer};
use penumbra_sdk_stake::{validator, Delegate, Undelegate, UndelegateClaim};
use penumbra_sdk_tct::StateCommitment;
use penumbra_sdk_txhash::{EffectHash, EffectingData, TransactionId};
use serde::{Deserialize, Serialize};

use crate::{memo::MemoCiphertext, Action, TransactionParameters};

/// The most transfers one transaction may carry.
pub const MAX_TRANSFERS_PER_TRANSACTION: usize = 4;

#[derive(Clone, Debug, Default)]
pub struct TransactionBody {
    pub actions: Vec<Action>,
    pub transaction_parameters: TransactionParameters,
    pub memo: Option<MemoCiphertext>,
}

impl EffectingData for TransactionBody {
    fn effect_hash(&self) -> EffectHash {
        let mut state = blake2b_simd::Params::new()
            .personal(b"QuartzEfHs")
            .to_state();

        let parameters_hash = self.transaction_parameters.effect_hash();
        let memo_hash = self
            .memo
            .as_ref()
            .map(|memo| memo.effect_hash())
            .unwrap_or_default();

        state.update(parameters_hash.as_bytes());
        state.update(memo_hash.as_bytes());

        let num_actions = self.actions.len() as u32;
        state.update(&num_actions.to_le_bytes());
        for action in &self.actions {
            state.update(action.effect_hash().as_bytes());
        }

        EffectHash(state.finalize().as_array().clone())
    }
}

impl EffectingData for Transaction {
    fn effect_hash(&self) -> EffectHash {
        self.transaction_body.effect_hash()
    }
}

/// A Quartz transaction.
///
/// There are no signatures: the proof of every transfer is bound to the effect
/// hash of the whole transaction, so changing anything invalidates the proofs.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(try_from = "pbt::Transaction", into = "pbt::Transaction")]
pub struct Transaction {
    pub transaction_body: TransactionBody,
}

impl Transaction {
    pub fn id(&self) -> TransactionId {
        use sha2::{Digest, Sha256};
        let tx_bytes: Vec<u8> = self.clone().try_into().expect("can serialize transaction");
        let mut id_bytes = [0; 32];
        id_bytes[..].copy_from_slice(Sha256::digest(&tx_bytes).as_slice());
        TransactionId(id_bytes)
    }

    pub fn actions(&self) -> impl Iterator<Item = &Action> {
        self.transaction_body.actions.iter()
    }

    pub fn transfers(&self) -> impl Iterator<Item = &Transfer> {
        self.actions().filter_map(|action| match action {
            Action::Transfer(t) => Some(t),
            _ => None,
        })
    }

    pub fn delegations(&self) -> impl Iterator<Item = &Delegate> {
        self.actions().filter_map(|action| match action {
            Action::Delegate(d) => Some(d),
            _ => None,
        })
    }

    pub fn undelegations(&self) -> impl Iterator<Item = &Undelegate> {
        self.actions().filter_map(|action| match action {
            Action::Undelegate(d) => Some(d),
            _ => None,
        })
    }

    pub fn undelegate_claims(&self) -> impl Iterator<Item = &UndelegateClaim> {
        self.actions().filter_map(|action| match action {
            Action::UndelegateClaim(d) => Some(d),
            _ => None,
        })
    }

    pub fn validator_definitions(&self) -> impl Iterator<Item = &validator::Definition> {
        self.actions().filter_map(|action| match action {
            Action::ValidatorDefinition(d) => Some(d),
            _ => None,
        })
    }

    pub fn note_payloads(&self) -> impl Iterator<Item = NotePayload> + '_ {
        self.transfers().flat_map(|t| t.body.note_payloads())
    }

    pub fn spent_nullifiers(&self) -> impl Iterator<Item = Nullifier> + '_ {
        self.transfers().flat_map(|t| t.body.nullifiers)
    }

    pub fn state_commitments(&self) -> impl Iterator<Item = StateCommitment> + '_ {
        self.transfers()
            .flat_map(|t| t.body.outputs.clone().map(|o| o.commitment))
    }

    pub fn num_proofs(&self) -> usize {
        self.transfers().count()
    }

    pub fn memo(&self) -> Option<&MemoCiphertext> {
        self.transaction_body.memo.as_ref()
    }

    /// The public balance of the actions, before the fee is taken.
    pub fn action_balance(&self) -> Balance {
        self.actions()
            .fold(Balance::zero(), |acc, action| acc + action.balance())
    }

    /// Checks that the actions release exactly the fee and nothing else.
    pub fn check_balance(&self) -> anyhow::Result<()> {
        let leftover = self.action_balance() - self.transaction_body.transaction_parameters.fee.0;
        ensure!(
            leftover.is_zero(),
            "transaction does not balance: {leftover:?} left after the fee"
        );
        Ok(())
    }

    /// Checks that the transaction carries a permitted number of transfers.
    pub fn check_transfer_count(&self) -> anyhow::Result<()> {
        let n = self.transfers().count();
        ensure!(
            (1..=MAX_TRANSFERS_PER_TRANSACTION).contains(&n),
            "a transaction needs between one and {MAX_TRANSFERS_PER_TRANSACTION} transfers, found {n}"
        );
        Ok(())
    }

    pub fn encode_to_vec(&self) -> Vec<u8> {
        let protobuf_serialized: pbt::Transaction = self.clone().into();
        protobuf_serialized.encode_to_vec()
    }
}

impl DomainType for TransactionBody {
    type Proto = pbt::TransactionBody;
}

impl From<TransactionBody> for pbt::TransactionBody {
    fn from(msg: TransactionBody) -> Self {
        pbt::TransactionBody {
            actions: msg.actions.into_iter().map(|x| x.into()).collect(),
            transaction_parameters: Some(msg.transaction_parameters.into()),
            memo: msg.memo.map(Into::into),
            ..Default::default()
        }
    }
}

impl TryFrom<pbt::TransactionBody> for TransactionBody {
    type Error = Error;

    fn try_from(proto: pbt::TransactionBody) -> anyhow::Result<Self, Self::Error> {
        ensure!(
            proto.detection_data.is_none(),
            "detection data is not supported"
        );
        let actions = proto
            .actions
            .into_iter()
            .map(Action::try_from)
            .collect::<Result<Vec<_>, _>>()
            .context("action malformed while parsing transaction body")?;
        let memo = proto
            .memo
            .map(TryFrom::try_from)
            .transpose()
            .context("encrypted memo malformed while parsing transaction body")?;
        let transaction_parameters = proto
            .transaction_parameters
            .ok_or_else(|| anyhow::anyhow!("transaction body missing transaction parameters"))?
            .try_into()
            .context("transaction parameters malformed")?;
        Ok(TransactionBody {
            actions,
            transaction_parameters,
            memo,
        })
    }
}

impl DomainType for Transaction {
    type Proto = pbt::Transaction;
}

impl From<Transaction> for pbt::Transaction {
    fn from(msg: Transaction) -> Self {
        pbt::Transaction {
            body: Some(msg.transaction_body.into()),
            ..Default::default()
        }
    }
}

impl From<&Transaction> for pbt::Transaction {
    fn from(msg: &Transaction) -> Self {
        msg.clone().into()
    }
}

impl TryFrom<pbt::Transaction> for Transaction {
    type Error = Error;

    fn try_from(proto: pbt::Transaction) -> anyhow::Result<Self, Self::Error> {
        ensure!(
            proto.binding_sig.is_none() && proto.anchor.is_none(),
            "transactions carry no binding signature or anchor"
        );
        let transaction_body = proto
            .body
            .ok_or_else(|| anyhow::anyhow!("transaction missing body"))?
            .try_into()
            .context("transaction body malformed")?;
        Ok(Transaction { transaction_body })
    }
}

impl TryFrom<&[u8]> for Transaction {
    type Error = Error;

    fn try_from(bytes: &[u8]) -> Result<Transaction, Self::Error> {
        pbt::Transaction::decode(bytes)?.try_into()
    }
}

impl TryFrom<Vec<u8>> for Transaction {
    type Error = Error;

    fn try_from(bytes: Vec<u8>) -> Result<Transaction, Self::Error> {
        Self::try_from(&bytes[..])
    }
}

impl From<Transaction> for Vec<u8> {
    fn from(transaction: Transaction) -> Vec<u8> {
        transaction.encode_to_vec()
    }
}

impl From<&Transaction> for Vec<u8> {
    fn from(transaction: &Transaction) -> Vec<u8> {
        transaction.encode_to_vec()
    }
}
