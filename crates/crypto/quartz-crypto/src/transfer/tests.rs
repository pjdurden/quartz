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

/// Builds a proof over a trace of twice the proper height for a statement
/// that creates money: the schedule repeats, and the second repetition's
/// running balance starts wherever the forger likes.
fn tall_forgery() -> (TransferPublic, Proof) {
    use p3_field::PrimeCharacteristicRing;
    use p3_matrix::dense::RowMajorMatrix;

    use super::layout::{COL_ACC, COL_BITS, NUM_COLS, ROWS};

    let mut f = fixture();
    f.witness.outputs[0].value += 1_000_000;
    republish(&mut f);
    let single = trace::build(&f.public, &f.witness).values;
    let mut second = single.clone();
    let last = (ROWS - 1) * NUM_COLS;
    // No carries on the last row, and a balance that is whatever makes the
    // final equation hold.
    for bit in 0..15 {
        second[last + COL_BITS + bit] = F::ZERO;
    }
    let lane = |v: u64, limb: usize| F::from_u32(((v >> (16 * limb)) & 0xffff) as u32);
    for limb in 0..4 {
        let target = lane(f.public.pub_out, limb) - lane(f.public.pub_in, limb);
        let delta = target - second[last + COL_ACC + limb];
        for row in 0..ROWS {
            second[row * NUM_COLS + COL_ACC + limb] += delta;
        }
    }
    let mut values = single;
    values.extend(second);
    let trace = RowMajorMatrix::new(values, NUM_COLS);
    let proof = p3_uni_stark::prove(&config(), &TransferAir::new(), trace, &f.public.values())
        .expect("the prover runs");
    (f.public, proof)
}

/// The statement is only meaningful for a trace of exactly the scheduled
/// height; a proof over a taller trace must be refused.
#[test]
fn a_proof_over_a_taller_trace_is_refused() {
    let (public, proof) = tall_forgery();
    let bytes = postcard::to_allocvec(&proof).unwrap();
    assert!(bytes.len() < MAX_PROOF_SIZE);
    assert_eq!(
        verify(&public, &TransferProof(bytes)),
        Err(VerifyError::Invalid)
    );
}

/// Independently of the height check, the constraints themselves do not let
/// a repetition of the schedule start with a non-zero balance.
#[test]
fn the_constraints_alone_refuse_a_repeated_schedule() {
    let (public, proof) = tall_forgery();
    assert!(p3_uni_stark::verify(
        &verifier_config(),
        &TransferAir::new(),
        &proof,
        &public.values()
    )
    .is_err());
}

#[test]
fn a_re_encoded_proof_is_refused() {
    // postcard reads overlong varints; find places where stretching one byte
    // into two still decodes to the same proof, and check each is refused.
    let f = fixture();
    let public = f.public.clone();
    let proof = prove(&f.public, &f.witness).expect("honest proof");
    verify(&public, &proof).expect("honest proof verifies");
    let mut tried = 0;
    for at in 0..proof.0.len() {
        let byte = proof.0[at];
        if byte >= 0x80 {
            continue;
        }
        let mut bytes = proof.0.clone();
        bytes[at] = byte | 0x80;
        bytes.insert(at + 1, 0);
        let same = postcard::from_bytes::<Proof>(&bytes)
            .ok()
            .and_then(|decoded| postcard::to_allocvec(&decoded).ok())
            .is_some_and(|canonical| canonical == proof.0);
        if same {
            tried += 1;
            assert!(verify(&public, &TransferProof(bytes)).is_err());
            if tried == 8 {
                break;
            }
        }
    }
    assert!(tried > 0, "no alternative encoding found to test");
}
