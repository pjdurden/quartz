//! Tests guard against drift in the current constraints versus the provided
//! proving/verification key.

use decaf377::{Fq, Fr};
use decaf377_rdsa::{SigningKey, SpendAuth, VerificationKey};
use penumbra_sdk_asset::{asset, Balance, Value};
use penumbra_sdk_keys::keys::{Bip44Path, SeedPhrase, SpendKey};
use penumbra_sdk_num::Amount;
use penumbra_sdk_proof_params::{
    CONVERT_PROOF_PROVING_KEY,
    CONVERT_PROOF_VERIFICATION_KEY,
    NULLIFIER_DERIVATION_PROOF_PROVING_KEY,
    NULLIFIER_DERIVATION_PROOF_VERIFICATION_KEY,
    OUTPUT_PROOF_PROVING_KEY,
    OUTPUT_PROOF_VERIFICATION_KEY,
    SPEND_PROOF_PROVING_KEY,
    SPEND_PROOF_VERIFICATION_KEY,
};
use penumbra_sdk_sct::Nullifier;
use penumbra_sdk_shielded_pool::output::{OutputProofPrivate, OutputProofPublic};
use penumbra_sdk_shielded_pool::Note;
use penumbra_sdk_shielded_pool::{
    NullifierDerivationProof, NullifierDerivationProofPrivate, NullifierDerivationProofPublic,
    OutputProof, SpendProof, SpendProofPrivate, SpendProofPublic,
};
use penumbra_sdk_stake::undelegate_claim::{
    UndelegateClaimProofPrivate, UndelegateClaimProofPublic,
};
use penumbra_sdk_stake::{IdentityKey, Penalty, UnbondingToken, UndelegateClaimProof};
use penumbra_sdk_tct as tct;
use rand_core::OsRng;

#[test]
fn spend_proof_parameters_vs_current_spend_circuit() {
    let pk = &*SPEND_PROOF_PROVING_KEY;
    let vk = &*SPEND_PROOF_VERIFICATION_KEY;

    let seed_phrase = SeedPhrase::generate(OsRng);
    let sk_sender = SpendKey::from_seed_phrase_bip44(seed_phrase, &Bip44Path::new(0));
    let fvk_sender = sk_sender.full_viewing_key();
    let ivk_sender = fvk_sender.incoming();
    let (sender, _dtk_d) = ivk_sender.payment_address(0u32.into());

    let value_to_send = Value {
        amount: 1u64.into(),
        asset_id: asset::Cache::with_known_assets()
            .get_unit("upenumbra")
            .unwrap()
            .id(),
    };

    let note = Note::generate(&mut OsRng, &sender, value_to_send);
    let note_commitment = note.commit();
    let spend_auth_randomizer = Fr::rand(&mut OsRng);
    let rsk = sk_sender.spend_auth_key().randomize(&spend_auth_randomizer);
    let nk = *sk_sender.nullifier_key();
    let ak: VerificationKey<SpendAuth> = sk_sender.spend_auth_key().into();
    let mut sct = tct::Tree::new();
    sct.insert(tct::Witness::Keep, note_commitment).unwrap();
    let anchor = sct.root();
    let state_commitment_proof = sct.witness(note_commitment).unwrap();
    let v_blinding = Fr::rand(&mut OsRng);
    let balance_commitment = value_to_send.commit(v_blinding);
    let rk: VerificationKey<SpendAuth> = rsk.into();
    let nullifier = Nullifier::derive(&nk, 0.into(), &note_commitment);

    // Random elements to provide ZK (see Section 3.2 Groth16 paper, bottom of page 17)
    let blinding_r = Fq::rand(&mut OsRng);
    let blinding_s = Fq::rand(&mut OsRng);
    let public = SpendProofPublic {
        anchor,
        balance_commitment,
        nullifier,
        rk,
    };
    let private = SpendProofPrivate {
        state_commitment_proof,
        note,
        v_blinding,
        spend_auth_randomizer,
        ak,
        nk,
    };
    let proof = SpendProof::prove(blinding_r, blinding_s, pk, public.clone(), private)
        .expect("can create proof");

    let proof_result = proof.verify(vk, public);
    assert!(proof_result.is_ok());
}

#[test]
fn output_proof_parameters_vs_current_output_circuit() {
    let pk = &*OUTPUT_PROOF_PROVING_KEY;
    let vk = &*OUTPUT_PROOF_VERIFICATION_KEY;

    let (public, private) = {
        let mut rng = OsRng;

        let seed_phrase = SeedPhrase::generate(OsRng);
        let sk_recipient = SpendKey::from_seed_phrase_bip44(seed_phrase, &Bip44Path::new(0));
        let fvk_recipient = sk_recipient.full_viewing_key();
        let ivk_recipient = fvk_recipient.incoming();
        let (dest, _dtk_d) = ivk_recipient.payment_address(0u32.into());

        let value_to_send = Value {
            amount: 1u64.into(),
            asset_id: asset::Cache::with_known_assets()
                .get_unit("upenumbra")
                .unwrap()
                .id(),
        };
        let balance_blinding = Fr::rand(&mut OsRng);

        let note = Note::generate(&mut rng, &dest, value_to_send);
        let note_commitment = note.commit();
        let balance_commitment = (-Balance::from(value_to_send)).commit(balance_blinding);

        let public = OutputProofPublic {
            balance_commitment,
            note_commitment,
        };
        let private = OutputProofPrivate {
            note,
            balance_blinding,
        };

        (public, private)
    };

    let blinding_r = Fq::rand(&mut OsRng);
    let blinding_s = Fq::rand(&mut OsRng);
    let proof = OutputProof::prove(blinding_r, blinding_s, pk, public.clone(), private)
        .expect("can create proof");

    let proof_result = proof.verify(vk, public);

    assert!(proof_result.is_ok());
}

#[test]
fn nullifier_derivation_parameters_vs_current_nullifier_derivation_circuit() {
    let pk = &*NULLIFIER_DERIVATION_PROOF_PROVING_KEY;
    let vk = &*NULLIFIER_DERIVATION_PROOF_VERIFICATION_KEY;

    let mut rng = OsRng;

    let seed_phrase = SeedPhrase::generate(OsRng);
    let sk_sender = SpendKey::from_seed_phrase_bip44(seed_phrase, &Bip44Path::new(0));
    let fvk_sender = sk_sender.full_viewing_key();
    let ivk_sender = fvk_sender.incoming();
    let (sender, _dtk_d) = ivk_sender.payment_address(0u32.into());

    let value_to_send = Value {
        amount: 1u128.into(),
        asset_id: asset::Cache::with_known_assets()
            .get_unit("upenumbra")
            .unwrap()
            .id(),
    };

    let note = Note::generate(&mut rng, &sender, value_to_send);
    let note_commitment = note.commit();
    let nk = *sk_sender.nullifier_key();
    let mut sct = tct::Tree::new();

    sct.insert(tct::Witness::Keep, note_commitment).unwrap();
    let state_commitment_proof = sct.witness(note_commitment).unwrap();
    let position = state_commitment_proof.position();
    let nullifier = Nullifier::derive(&nk, state_commitment_proof.position(), &note_commitment);

    let public = NullifierDerivationProofPublic {
        position,
        note_commitment,
        nullifier,
    };
    let private = NullifierDerivationProofPrivate { nk };
    let proof = NullifierDerivationProof::prove(&mut rng, pk, public.clone(), private)
        .expect("can create proof");

    let proof_result = proof.verify(vk, public);

    assert!(proof_result.is_ok());
}

#[test]
fn undelegate_claim_parameters_vs_current_undelegate_claim_circuit() {
    let pk = &*CONVERT_PROOF_PROVING_KEY;
    let vk = &*CONVERT_PROOF_VERIFICATION_KEY;

    let mut rng = OsRng;

    let (public, private) = {
        let sk = SigningKey::new_from_field(Fr::from(1u8));
        let balance_blinding = Fr::from(1u8);
        let value1_amount = 1u64;
        let penalty_amount = 1u64;
        let validator_identity = IdentityKey(VerificationKey::from(&sk).into());
        let unbonding_amount = Amount::from(value1_amount);

        let start_height = 1;
        let unbonding_token = UnbondingToken::new(validator_identity, start_height);
        let unbonding_id = unbonding_token.id();
        let penalty = Penalty::from_bps_squared(penalty_amount);
        let balance = penalty.balance_for_claim(unbonding_id, unbonding_amount);
        let balance_commitment = balance.commit(balance_blinding);

        (
            UndelegateClaimProofPublic {
                balance_commitment,
                unbonding_id,
                penalty,
            },
            UndelegateClaimProofPrivate {
                unbonding_amount,
                balance_blinding,
            },
        )
    };

    let blinding_r = Fq::rand(&mut rng);
    let blinding_s = Fq::rand(&mut rng);

    let proof = UndelegateClaimProof::prove(blinding_r, blinding_s, pk, public.clone(), private)
        .expect("can create proof");

    let proof_result = proof.verify(vk, public);

    assert!(proof_result.is_ok());
}
