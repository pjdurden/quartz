//! Transfers: the private movement of one asset between notes.
//!
//! A transfer consumes two notes and creates two, all of one public asset,
//! and moves a public amount into or out of the shielded pool. Unused inputs
//! and outputs are filled with dummies that are indistinguishable on chain.

use anyhow::{anyhow, ensure, Context};
use penumbra_sdk_asset::{asset, Balance, Value};
use penumbra_sdk_proto::{core::component::shielded_pool::v1 as pb, DomainType};
use penumbra_sdk_sct::Nullifier;
use penumbra_sdk_tct as tct;
use penumbra_sdk_txhash::{EffectHash, EffectingData};
use quartz_crypto::encrypt::{NotePlaintext, OutputCiphertext};
use quartz_crypto::transfer::{
    self as proof, InputWitness, OutputWitness, TransferProof, TransferPublic, TransferWitness,
};
use quartz_crypto::{Address, Digest};
use rand_core::{CryptoRng, RngCore};
use serde::{Deserialize, Serialize};

use crate::note::{Note, NotePayload};

/// One created note: its commitment and its encryption.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransferOutput {
    pub commitment: tct::StateCommitment,
    pub ciphertext: OutputCiphertext,
}

/// The effecting data of a transfer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "pb::TransferBody", into = "pb::TransferBody")]
pub struct TransferBody {
    pub anchor: tct::Root,
    pub nullifiers: [Nullifier; 2],
    pub outputs: [TransferOutput; 2],
    pub asset_id: asset::Id,
    /// Value entering the shielded pool.
    pub pub_in: u64,
    /// Value leaving the shielded pool.
    pub pub_out: u64,
}

/// A transfer with its proof.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "pb::Transfer", into = "pb::Transfer")]
pub struct Transfer {
    pub body: TransferBody,
    pub proof: TransferProof,
}

impl TransferBody {
    /// The public values the proof is checked against, for a transaction with
    /// the given binding digest.
    pub fn public(&self, binding: Digest) -> TransferPublic {
        TransferPublic {
            anchor: self.anchor.0,
            nullifiers: [self.nullifiers[0].0, self.nullifiers[1].0],
            commitments: [self.outputs[0].commitment.0, self.outputs[1].commitment.0],
            asset: self.asset_id.0,
            pub_in: self.pub_in,
            pub_out: self.pub_out,
            binding,
        }
    }

    /// The transfer's contribution to the public balance of its transaction:
    /// value leaving the pool is provided, value entering it is required.
    pub fn balance(&self) -> Balance {
        let value = |amount: u64| Value {
            amount: amount.into(),
            asset_id: self.asset_id,
        };
        Balance::from(value(self.pub_out)) - Balance::from(value(self.pub_in))
    }

    /// The records of the created notes, as the chain stores them.
    pub fn note_payloads(&self) -> [NotePayload; 2] {
        self.outputs.clone().map(|output| NotePayload {
            note_commitment: output.commitment,
            ciphertext: output.ciphertext,
            asset_id: self.asset_id,
        })
    }
}

impl Transfer {
    /// Verifies the proof for a transaction with the given effect hash.
    pub fn verify(&self, effect_hash: &EffectHash) -> anyhow::Result<()> {
        proof::verify(&self.body.public(effect_hash.binding()), &self.proof)
            .map_err(|e| anyhow!("transfer proof: {e}"))
    }

    pub fn balance(&self) -> Balance {
        self.body.balance()
    }
}

impl EffectingData for TransferBody {
    fn effect_hash(&self) -> EffectHash {
        EffectHash::from_proto_effecting_data(&self.to_proto())
    }
}

impl EffectingData for Transfer {
    fn effect_hash(&self) -> EffectHash {
        // The proof is authorizing data: it is bound to the effect hash, not part of it.
        self.body.effect_hash()
    }
}

impl DomainType for TransferBody {
    type Proto = pb::TransferBody;
}

impl From<TransferBody> for pb::TransferBody {
    fn from(body: TransferBody) -> Self {
        Self {
            anchor: body.anchor.to_bytes().to_vec(),
            nullifiers: body
                .nullifiers
                .iter()
                .map(|n| n.to_bytes().to_vec())
                .collect(),
            outputs: body
                .outputs
                .iter()
                .map(|output| pb::TransferOutput {
                    commitment: output.commitment.to_bytes().to_vec(),
                    ciphertext: output.ciphertext.to_bytes(),
                })
                .collect(),
            asset_id: Some(body.asset_id.into()),
            pub_in: body.pub_in,
            pub_out: body.pub_out,
        }
    }
}

impl TryFrom<pb::TransferBody> for TransferBody {
    type Error = anyhow::Error;

    fn try_from(msg: pb::TransferBody) -> Result<Self, Self::Error> {
        let nullifiers: Vec<Nullifier> = msg
            .nullifiers
            .iter()
            .map(|bytes| Nullifier::try_from(&bytes[..]))
            .collect::<Result<_, _>>()
            .context("invalid nullifier")?;
        let outputs: Vec<TransferOutput> = msg
            .outputs
            .iter()
            .map(|output| {
                Ok(TransferOutput {
                    commitment: tct::StateCommitment::try_from(&output.commitment[..])
                        .context("invalid note commitment")?,
                    ciphertext: OutputCiphertext::from_bytes(&output.ciphertext)
                        .ok_or_else(|| anyhow!("note ciphertext has the wrong length"))?,
                })
            })
            .collect::<anyhow::Result<_>>()?;
        Ok(Self {
            anchor: tct::Root::try_from(&msg.anchor[..]).context("invalid anchor")?,
            nullifiers: nullifiers
                .try_into()
                .map_err(|_| anyhow!("a transfer has exactly two nullifiers"))?,
            outputs: outputs
                .try_into()
                .map_err(|_| anyhow!("a transfer has exactly two outputs"))?,
            asset_id: msg
                .asset_id
                .ok_or_else(|| anyhow!("missing asset id"))?
                .try_into()?,
            pub_in: msg.pub_in,
            pub_out: msg.pub_out,
        })
    }
}

impl DomainType for Transfer {
    type Proto = pb::Transfer;
}

impl From<Transfer> for pb::Transfer {
    fn from(transfer: Transfer) -> Self {
        Self {
            body: Some(transfer.body.into()),
            proof: transfer.proof.0,
        }
    }
}

impl TryFrom<pb::Transfer> for Transfer {
    type Error = anyhow::Error;

    fn try_from(msg: pb::Transfer) -> Result<Self, Self::Error> {
        ensure!(
            msg.proof.len() <= proof::MAX_PROOF_SIZE,
            "transfer proof is too large"
        );
        Ok(Self {
            body: msg
                .body
                .ok_or_else(|| anyhow!("missing transfer body"))?
                .try_into()?,
            proof: TransferProof(msg.proof),
        })
    }
}

/// A note to spend in a transfer, with its authentication path.
#[derive(Clone, Debug)]
pub struct TransferInput {
    pub note: Note,
    pub proof: tct::Proof,
}

/// A note to create in a transfer.
#[derive(Clone, Debug)]
pub struct TransferRecipient {
    pub address: Address,
    pub amount: u64,
}

/// The secrets needed to spend notes and to keep a readable copy of outputs.
#[derive(Clone)]
pub struct SpendAuthority {
    pub ask: Digest,
    pub nk: Digest,
    pub ovk: [u8; 32],
}

impl SpendAuthority {
    pub fn from_spend_key(sk: &quartz_crypto::SpendKey) -> Self {
        let fvk = sk.full_viewing_key();
        Self {
            ask: sk.ask(),
            nk: fvk.nk,
            ovk: fvk.ovk,
        }
    }
}

/// A transfer whose public part is fixed but which is not yet proven.
///
/// The proof can only be made once the effect hash of the whole transaction is
/// known, and that hash covers the public part of every transfer in it.
#[derive(Clone)]
pub struct UnprovenTransfer {
    pub body: TransferBody,
    witness: TransferWitness,
}

impl UnprovenTransfer {
    /// Builds the public part and the witness of a transfer.
    ///
    /// Takes up to two inputs and up to two recipients; the rest are dummies.
    /// The inputs, `pub_in`, the recipients and `pub_out` must balance.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        rng: &mut (impl RngCore + CryptoRng),
        authority: &SpendAuthority,
        asset_id: asset::Id,
        anchor: tct::Root,
        inputs: &[TransferInput],
        recipients: &[TransferRecipient],
        pub_in: u64,
        pub_out: u64,
        memo_key: [u8; 32],
    ) -> anyhow::Result<Self> {
        ensure!(inputs.len() <= 2, "a transfer has at most two inputs");
        ensure!(recipients.len() <= 2, "a transfer has at most two outputs");
        let total_in: u128 =
            inputs.iter().map(|i| i.note.amount() as u128).sum::<u128>() + pub_in as u128;
        let total_out: u128 =
            recipients.iter().map(|r| r.amount as u128).sum::<u128>() + pub_out as u128;
        ensure!(
            total_in == total_out,
            "transfer does not balance: {total_in} in, {total_out} out"
        );

        let mut input_witnesses = Vec::with_capacity(2);
        for input in inputs {
            ensure!(
                input.note.asset_id() == asset_id,
                "input note has a different asset"
            );
            input
                .proof
                .verify(anchor)
                .context("input note is not in the tree under this anchor")?;
            input_witnesses.push(InputWitness {
                ask: authority.ask,
                nk: authority.nk,
                value: input.note.amount(),
                rseed: input.note.rseed(),
                position: input.proof.position().into(),
                path: input.proof.path(),
                dummy: false,
            });
        }
        while input_witnesses.len() < 2 {
            input_witnesses.push(InputWitness::dummy(rng));
        }

        let mut output_witnesses = Vec::with_capacity(2);
        let mut outputs = Vec::with_capacity(2);
        for recipient in recipients {
            let witness = OutputWitness {
                owner: recipient.address.owner,
                value: recipient.amount,
                rseed: Digest::random(rng),
            };
            let commitment = witness.commitment(asset_id.0);
            let ciphertext = OutputCiphertext::encrypt(
                rng,
                &recipient.address,
                &authority.ovk,
                commitment,
                NotePlaintext {
                    value: witness.value,
                    rseed: witness.rseed,
                    memo_key,
                },
            );
            output_witnesses.push(witness);
            outputs.push(TransferOutput {
                commitment: tct::StateCommitment(commitment),
                ciphertext,
            });
        }
        while output_witnesses.len() < 2 {
            // A zero-value note nobody can spend, with a ciphertext nobody can read.
            let witness = OutputWitness {
                owner: Digest::random(rng),
                value: 0,
                rseed: Digest::random(rng),
            };
            outputs.push(TransferOutput {
                commitment: tct::StateCommitment(witness.commitment(asset_id.0)),
                ciphertext: OutputCiphertext::random(rng),
            });
            output_witnesses.push(witness);
        }

        let witness = TransferWitness {
            inputs: input_witnesses.try_into().expect("two inputs"),
            outputs: output_witnesses.try_into().expect("two outputs"),
        };
        let body = TransferBody {
            anchor,
            nullifiers: [
                Nullifier(witness.inputs[0].nullifier(asset_id.0)),
                Nullifier(witness.inputs[1].nullifier(asset_id.0)),
            ],
            outputs: outputs.try_into().expect("two outputs"),
            asset_id,
            pub_in,
            pub_out,
        };
        Ok(Self { body, witness })
    }

    /// The transfer with an empty proof, for computing effect hashes.
    pub fn unproven(&self) -> Transfer {
        Transfer {
            body: self.body.clone(),
            proof: TransferProof(Vec::new()),
        }
    }

    /// Proves the transfer for a transaction with the given effect hash.
    pub fn prove(self, effect_hash: &EffectHash) -> anyhow::Result<Transfer> {
        let public = self.body.public(effect_hash.binding());
        let proof = proof::prove(&public, &self.witness).map_err(|e| anyhow!("{e}"))?;
        Ok(Transfer {
            body: self.body,
            proof,
        })
    }
}

#[cfg(test)]
mod tests {
    use penumbra_sdk_asset::STAKING_TOKEN_ASSET_ID;
    use rand_core::OsRng;

    use super::*;

    #[test]
    fn build_prove_verify_and_scan() {
        let sender = quartz_crypto::SpendKey::new([1; 32], 0);
        let recipient = quartz_crypto::SpendKey::new([2; 32], 0);
        let authority = SpendAuthority::from_spend_key(&sender);
        let asset_id = *STAKING_TOKEN_ASSET_ID;
        let value = |amount: u64| Value {
            amount: amount.into(),
            asset_id,
        };

        let note = Note::generate(&mut OsRng, sender.address().owner, value(1_000)).expect("note");
        let mut tree = tct::Tree::new();
        let position = tree
            .insert(tct::Witness::Keep, note.commit())
            .expect("insert");
        tree.end_block().expect("end block");

        let unproven = UnprovenTransfer::new(
            &mut OsRng,
            &authority,
            asset_id,
            tree.root(),
            &[TransferInput {
                note,
                proof: tree.witness(position).expect("witness"),
            }],
            &[
                TransferRecipient {
                    address: recipient.address(),
                    amount: 700,
                },
                TransferRecipient {
                    address: sender.address(),
                    amount: 290,
                },
            ],
            0,
            10,
            [7; 32],
        )
        .expect("build");
        assert_eq!(
            unproven.body.nullifiers[0],
            note.nullifier(authority.nk, position)
        );

        let effect_hash = EffectHash([3; 64]);
        let transfer = unproven.prove(&effect_hash).expect("prove");
        transfer.verify(&effect_hash).expect("verify");
        assert!(transfer.verify(&EffectHash([4; 64])).is_err());

        // Encoding round trip.
        let decoded = Transfer::decode(transfer.encode_to_vec().as_slice()).expect("decode");
        assert_eq!(decoded, transfer);

        // The fee leaves the pool.
        assert_eq!(transfer.balance(), Balance::from(value(10)));

        // The recipient finds exactly its note; the sender finds its change
        // and can also read what it sent.
        let payloads = transfer.body.note_payloads();
        let scan = |sk: &quartz_crypto::SpendKey| -> Vec<u64> {
            let ivk = sk.full_viewing_key().incoming();
            let dk = ivk.decapsulation_key();
            payloads
                .iter()
                .filter_map(|p| p.decrypt_incoming(&ivk, &dk))
                .map(|(note, memo_key)| {
                    assert_eq!(memo_key, [7; 32]);
                    note.amount()
                })
                .collect()
        };
        assert_eq!(scan(&recipient), vec![700]);
        assert_eq!(scan(&sender), vec![290]);
        let sent: Vec<u64> = payloads
            .iter()
            .filter_map(|p| p.decrypt_outgoing(&authority.ovk))
            .map(|(note, _)| note.amount())
            .collect();
        assert_eq!(sent, vec![700, 290]);
    }

    #[test]
    fn unbalanced_transfer_is_refused() {
        let sender = quartz_crypto::SpendKey::new([1; 32], 0);
        let result = UnprovenTransfer::new(
            &mut OsRng,
            &SpendAuthority::from_spend_key(&sender),
            *STAKING_TOKEN_ASSET_ID,
            tct::Tree::new().root(),
            &[],
            &[TransferRecipient {
                address: sender.address(),
                amount: 5,
            }],
            0,
            0,
            [0; 32],
        );
        assert!(result.is_err());
    }
}
