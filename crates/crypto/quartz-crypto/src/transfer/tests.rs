use rand_core::OsRng;

use super::*;
use crate::keys::SpendKey;
use crate::note::{asset_id, Note};
use crate::tree::Tree;

struct Fixture {
    public: TransferPublic,
    witness: TransferWitness,
}

/// Two real inputs owned by one key in a tree that also holds other notes,
/// a payment output, a change output and a fee leaving the pool.
fn fixture() -> Fixture {
    let rng = &mut OsRng;
    let sk = SpendKey::new([3; 32], 0);
    let fvk = sk.full_viewing_key();
    let asset = asset_id("uquartz");
    let values = [700_000_000_123u64, 65_535_999_877u64];

    let mut tree = Tree::new();
    let mut inputs = Vec::new();
    tree.insert(Digest::random(rng), false).unwrap();
    tree.end_block();
    for value in values {
        tree.insert(Digest::random(rng), false).unwrap();
        let note = Note {
            owner: fvk.owner(),
            asset,
            value,
            rseed: Digest::random(rng),
        };
        let position = tree.insert(note.commit(), true).unwrap();
        inputs.push((note, position));
        tree.end_block();
        tree.end_epoch();
    }
    tree.insert(Digest::random(rng), false).unwrap();

    let fee = 2_500u64;
    let pay = 123_456_789_012u64;
    let witness = TransferWitness {
        inputs: core::array::from_fn(|i| {
            let (note, position) = inputs[i];
            InputWitness {
                ask: sk.ask(),
                nk: sk.nk(),
                value: note.value,
                rseed: note.rseed,
                position,
                path: tree.witness(position).unwrap().1,
                dummy: false,
            }
        }),
        outputs: [
            OutputWitness {
                owner: SpendKey::new([4; 32], 0).full_viewing_key().owner(),
                value: pay,
                rseed: Digest::random(rng),
            },
            OutputWitness {
                owner: fvk.owner(),
                value: values[0] + values[1] - fee - pay,
                rseed: Digest::random(rng),
            },
        ],
    };
    let public = witness.public(tree.root(), asset, 0, fee, Digest::from_limbs(&[9, 9, 9]));
    Fixture { public, witness }
}

fn accepts(public: &TransferPublic, witness: &TransferWitness) -> bool {
    match prove_unchecked(public, witness) {
        Ok(proof) => verify(public, &proof).is_ok(),
        Err(_) => false,
    }
}

/// Recomputes nullifiers and commitments after the witness was changed.
fn republish(f: &mut Fixture) {
    let p = f.public;
    f.public = f
        .witness
        .public(p.anchor, p.asset, p.pub_in, p.pub_out, p.binding);
}

#[test]
fn honest_transfer_verifies() {
    let f = fixture();
    let start = std::time::Instant::now();
    let proof = prove(&f.public, &f.witness).unwrap();
    let prove_time = start.elapsed();
    let start = std::time::Instant::now();
    verify(&f.public, &proof).unwrap();
    let verify_time = start.elapsed();
    println!(
        "proof size: {} bytes; prove {prove_time:?}, verify {verify_time:?}; security bits (proven, conjectured): {:?}",
        proof.0.len(),
        security_bits()
    );
    assert!(proof.0.len() < MAX_PROOF_SIZE);
}

#[test]
fn parameters_meet_the_security_target() {
    let (proven, conjectured) = security_bits();
    assert!(proven >= 115, "proven security is {proven} bits");
    assert!(
        conjectured >= 128,
        "conjectured security is {conjectured} bits"
    );
}

#[test]
fn value_can_enter_the_pool() {
    let mut f = fixture();
    f.witness.outputs[1].value += 1_000_000 + 2_500;
    f.public.pub_in = 1_000_000;
    f.public.pub_out = 0;
    republish(&mut f);
    assert!(prove(&f.public, &f.witness).is_ok());
    assert!(accepts(&f.public, &f.witness));
}

#[test]
fn dummy_inputs_need_no_membership_and_carry_no_value() {
    let mut f = fixture();
    let removed = f.witness.inputs[1].value;
    f.witness.inputs[1] = InputWitness::dummy(&mut OsRng);
    f.witness.outputs[1].value -= removed;
    republish(&mut f);
    assert!(prove(&f.public, &f.witness).is_ok());
    assert!(accepts(&f.public, &f.witness));

    f.witness.inputs[1].value = removed;
    f.witness.outputs[1].value += removed;
    republish(&mut f);
    assert_eq!(prove(&f.public, &f.witness), Err(ProveError::DummyValue(1)));
    assert!(!accepts(&f.public, &f.witness));
}

#[test]
fn creating_money_fails() {
    let mut f = fixture();
    f.witness.outputs[0].value += 1;
    republish(&mut f);
    assert_eq!(prove(&f.public, &f.witness), Err(ProveError::Balance));
    assert!(!accepts(&f.public, &f.witness));
}

#[test]
fn overflowing_balance_fails() {
    // Outputs exceed inputs by exactly 2^64: equal mod 2^64, unequal as integers.
    let mut f = fixture();
    let total = f.witness.inputs[0].value + f.witness.inputs[1].value - f.public.pub_out;
    f.witness.outputs[0].value = u64::MAX;
    f.witness.outputs[1].value = total + 1;
    republish(&mut f);
    assert!(!accepts(&f.public, &f.witness));
}

#[test]
fn note_not_in_tree_fails() {
    let mut f = fixture();
    f.witness.inputs[0].path[20] = Digest::from_limbs(&[1]);
    assert_eq!(prove(&f.public, &f.witness), Err(ProveError::NotInTree(0)));
    assert!(!accepts(&f.public, &f.witness));
}

#[test]
fn wrong_spend_key_fails() {
    let mut f = fixture();
    f.witness.inputs[0].ask = SpendKey::new([5; 32], 0).ask();
    republish(&mut f);
    assert!(!accepts(&f.public, &f.witness));
}

#[test]
fn wrong_nullifier_key_fails() {
    // A different nk would give a fresh nullifier for an already-spent note.
    let mut f = fixture();
    f.witness.inputs[0].nk = Digest::random(&mut OsRng);
    republish(&mut f);
    assert!(!accepts(&f.public, &f.witness));
}

#[test]
fn wrong_position_fails() {
    let mut f = fixture();
    f.witness.inputs[0].position ^= 1;
    republish(&mut f);
    assert!(!accepts(&f.public, &f.witness));
}

#[test]
fn tampered_public_values_fail() {
    let f = fixture();
    let proof = prove(&f.public, &f.witness).unwrap();
    let bump = |d: &mut Digest| d.0[3] += F::ONE;
    let mut cases: Vec<TransferPublic> = Vec::new();
    for edit in 0..9 {
        let mut p = f.public;
        match edit {
            0 => bump(&mut p.anchor),
            1 => bump(&mut p.nullifiers[0]),
            2 => bump(&mut p.nullifiers[1]),
            3 => bump(&mut p.commitments[0]),
            4 => bump(&mut p.commitments[1]),
            5 => bump(&mut p.asset),
            6 => p.pub_in += 1,
            7 => p.pub_out -= 1,
            _ => bump(&mut p.binding),
        }
        cases.push(p);
    }
    for (i, public) in cases.iter().enumerate() {
        assert_eq!(
            verify(public, &proof),
            Err(VerifyError::Invalid),
            "case {i}"
        );
    }
}

#[test]
fn spending_the_same_note_twice_in_one_transfer_fails() {
    let mut f = fixture();
    f.witness.inputs[1] = f.witness.inputs[0].clone();
    republish(&mut f);
    assert_eq!(
        prove(&f.public, &f.witness),
        Err(ProveError::DuplicateNullifier)
    );
}

#[test]
fn garbage_proofs_are_rejected_without_panicking() {
    let f = fixture();
    assert!(verify(&f.public, &TransferProof(vec![])).is_err());
    assert!(verify(&f.public, &TransferProof(vec![0xff; 5000])).is_err());
    assert_eq!(
        verify(&f.public, &TransferProof(vec![0; MAX_PROOF_SIZE + 1])),
        Err(VerifyError::TooLarge)
    );
    let mut proof = prove(&f.public, &f.witness).unwrap();
    let middle = proof.0.len() / 2;
    proof.0[middle] ^= 1;
    assert!(verify(&f.public, &proof).is_err());
    proof.0.truncate(middle);
    assert!(verify(&f.public, &proof).is_err());
}
