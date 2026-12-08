use penumbra_sdk_shielded_pool::UnprovenTransfer;
use penumbra_sdk_txhash::EffectingData;

use crate::{
    gas::{transfer_gas_cost, GasCost},
    memo::MemoCiphertext,
    Action, Transaction, TransactionBody, TransactionParameters,
};
use penumbra_sdk_fee::Gas;

/// An action of a transaction that is still being built.
#[derive(Clone)]
#[allow(clippy::large_enum_variant)]
pub enum UnprovenAction {
    Transfer(UnprovenTransfer),
    /// Any action that needs no proof.
    Ready(Action),
}

impl From<UnprovenTransfer> for UnprovenAction {
    fn from(t: UnprovenTransfer) -> Self {
        Self::Transfer(t)
    }
}

impl From<Action> for UnprovenAction {
    fn from(a: Action) -> Self {
        Self::Ready(a)
    }
}

/// A complete transaction whose transfers are not yet proven.
///
/// The transfer proofs commit to the effect hash of the whole transaction, so
/// they can only be made once every action, the parameters and the memo are
/// fixed. [`UnprovenTransaction::prove`] does that last step.
#[derive(Clone, Default)]
pub struct UnprovenTransaction {
    pub actions: Vec<UnprovenAction>,
    pub transaction_parameters: TransactionParameters,
    pub memo: Option<MemoCiphertext>,
}

impl UnprovenTransaction {
    /// The gas the finished transaction will use.
    pub fn gas_cost(&self) -> Gas {
        self.actions
            .iter()
            .map(|a| match a {
                UnprovenAction::Transfer(_) => transfer_gas_cost(),
                UnprovenAction::Ready(a) => a.gas_cost(),
            })
            .sum()
    }

    /// Proves every transfer and returns the finished transaction.
    pub fn prove(self) -> anyhow::Result<Transaction> {
        // The effect hash ignores proofs, so a body with empty proofs has the
        // same effect hash as the finished one.
        let placeholder = TransactionBody {
            actions: self
                .actions
                .iter()
                .map(|a| match a {
                    UnprovenAction::Transfer(t) => Action::Transfer(t.unproven()),
                    UnprovenAction::Ready(a) => a.clone(),
                })
                .collect(),
            transaction_parameters: self.transaction_parameters.clone(),
            memo: self.memo.clone(),
        };
        let effect_hash = placeholder.effect_hash();

        let actions = self
            .actions
            .into_iter()
            .map(|a| match a {
                UnprovenAction::Transfer(t) => t.prove(&effect_hash).map(Action::Transfer),
                UnprovenAction::Ready(a) => Ok(a),
            })
            .collect::<anyhow::Result<Vec<_>>>()?;

        let transaction = Transaction {
            transaction_body: TransactionBody {
                actions,
                transaction_parameters: placeholder.transaction_parameters,
                memo: placeholder.memo,
            },
        };
        transaction.check_transfer_count()?;
        transaction.check_balance()?;
        Ok(transaction)
    }
}

#[cfg(test)]
mod tests {
    use penumbra_sdk_asset::{Value, STAKING_TOKEN_ASSET_ID};
    use penumbra_sdk_fee::Fee;
    use penumbra_sdk_proto::DomainType;
    use penumbra_sdk_shielded_pool::{
        Note, SpendAuthority, TransferInput, TransferRecipient, UnprovenTransfer,
    };
    use penumbra_sdk_tct as tct;
    use rand_core::OsRng;

    use super::*;

    fn build(fee: u64, pub_out: u64) -> anyhow::Result<Transaction> {
        let sender = quartz_crypto::SpendKey::new([1; 32], 0);
        let authority = SpendAuthority::from_spend_key(&sender);
        let asset_id = *STAKING_TOKEN_ASSET_ID;
        let note = Note::generate(
            &mut OsRng,
            sender.address().owner,
            Value {
                amount: 1_000u64.into(),
                asset_id,
            },
        )?;
        let mut tree = tct::Tree::new();
        let position = tree.insert(tct::Witness::Keep, note.commit())?;
        let transfer = UnprovenTransfer::new(
            &mut OsRng,
            &authority,
            asset_id,
            tree.root(),
            &[TransferInput {
                note,
                proof: tree.witness(position).expect("witness"),
            }],
            &[TransferRecipient {
                address: sender.address(),
                amount: 1_000 - pub_out,
            }],
            0,
            pub_out,
            [7; 32],
        )?;
        UnprovenTransaction {
            actions: vec![transfer.into()],
            transaction_parameters: TransactionParameters {
                chain_id: "quartz-test".into(),
                expiry_height: 0,
                fee: Fee::from_staking_token_amount(fee.into()),
            },
            memo: None,
        }
        .prove()
    }

    #[test]
    fn proofs_bind_to_the_whole_transaction() {
        let tx = build(10, 10).expect("build");
        let effect_hash = tx.effect_hash();
        for transfer in tx.transfers() {
            transfer.verify(&effect_hash).expect("verify");
        }

        let decoded = Transaction::decode(tx.encode_to_vec().as_slice()).expect("decode");
        assert_eq!(decoded.id(), tx.id());

        // Changing anything the effect hash covers invalidates the proofs.
        let mut tampered = tx.clone();
        tampered
            .transaction_body
            .transaction_parameters
            .expiry_height = 5;
        let effect_hash = tampered.effect_hash();
        assert!(tampered
            .transfers()
            .all(|t| t.verify(&effect_hash).is_err()));
    }

    #[test]
    fn fee_must_match_released_value() {
        assert!(build(10, 11).is_err());
        assert!(build(10, 9).is_err());
    }
}
