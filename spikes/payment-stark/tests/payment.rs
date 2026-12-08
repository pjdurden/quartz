use p3_field::PrimeCharacteristicRing;
use p3_uni_stark::{prove, verify};
use payment_stark_spike::F;
use payment_stark_spike::air::PaymentAir;
use payment_stark_spike::config::{Params, config};
use payment_stark_spike::layout::*;
use payment_stark_spike::witness::{Payment, sample_payment};
use rand::SeedableRng;
use rand::rngs::StdRng;

// Small parameters: these tests check the constraint system, not soundness margins.
const FAST: Params = Params { log_blowup: 2, num_queries: 20, query_pow_bits: 0, max_log_arity: 1 };

fn sample() -> Payment {
    sample_payment(&mut StdRng::seed_from_u64(7))
}

/// Proves with the payment's own trace and verifies against `public`.
fn round_trip(payment: &Payment, public: &[F]) -> bool {
    let air = PaymentAir::new(MIN_ROWS);
    let cfg = config(FAST);
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        match prove(&cfg, &air, payment.trace(MIN_ROWS), public) {
            Ok(proof) => verify(&cfg, &air, &proof, public).is_ok(),
            Err(_) => false,
        }
    }));
    result.unwrap_or(false)
}

fn accepts(payment: &Payment) -> bool {
    round_trip(payment, &payment.public_values())
}

#[test]
fn honest_payment_verifies() {
    assert!(accepts(&sample()));
}

#[test]
fn zero_fee_and_extreme_values_verify() {
    let mut p = sample();
    p.fee = 0;
    p.outputs[1].value += 2_500;
    assert!(accepts(&p));
}

#[test]
fn dummy_input_verifies_without_membership() {
    let mut p = sample();
    let removed = p.inputs[1].value;
    p.inputs[1].value = 0;
    p.inputs[1].dummy = true;
    p.inputs[1].path = [[F::from_u32(9); DIGEST]; DEPTH]; // not in the tree
    p.outputs[1].value -= removed;
    assert!(accepts(&p));
}

#[test]
fn dummy_input_cannot_carry_value() {
    let mut p = sample();
    p.inputs[1].dummy = true;
    p.inputs[1].path = [[F::from_u32(9); DIGEST]; DEPTH];
    assert!(!accepts(&p));
}

#[test]
fn creating_money_fails() {
    let mut p = sample();
    p.outputs[0].value += 1;
    assert!(!accepts(&p));
}

#[test]
fn overflowing_balance_fails() {
    // Outputs exceed inputs by exactly 2^64: equal mod 2^64, unequal as integers.
    let mut p = sample();
    let total = p.inputs[0].value + p.inputs[1].value - p.fee;
    p.outputs[0].value = u64::MAX;
    p.outputs[1].value = total + 1;
    assert!(!accepts(&p));
}

#[test]
fn note_not_in_tree_fails() {
    let mut p = sample();
    p.inputs[0].path[3][0] += F::ONE;
    assert!(!accepts(&p));
}

#[test]
fn wrong_spend_key_fails() {
    let mut p = sample();
    p.inputs[0].sk[0] += F::ONE;
    assert!(!accepts(&p));
}

#[test]
fn wrong_position_fails() {
    // Same path, different claimed position: the direction bits no longer match.
    let mut p = sample();
    p.inputs[0].position ^= 1;
    assert!(!accepts(&p));
}

#[test]
fn tampered_public_values_fail() {
    let p = sample();
    for index in [PUB_ANCHOR, PUB_NF[0], PUB_NF[1] + 3, PUB_CM[0], PUB_CM[1] + 7, PUB_FEE, PUB_ASSET] {
        let mut public = p.public_values();
        public[index] += F::ONE;
        assert!(!round_trip(&p, &public), "public value {index} is not bound");
    }
}

#[test]
fn proof_is_bound_to_the_proving_public_values() {
    // The transaction hash has no constraint; it is bound through the transcript.
    let p = sample();
    let air = PaymentAir::new(MIN_ROWS);
    let cfg = config(FAST);
    let public = p.public_values();
    let proof = prove(&cfg, &air, p.trace(MIN_ROWS), &public).unwrap();
    assert!(verify(&cfg, &air, &proof, &public).is_ok());
    let mut other = public.clone();
    other[PUB_TXHASH] += F::ONE;
    assert!(verify(&cfg, &air, &proof, &other).is_err());
}

#[test]
fn padded_trace_verifies_and_still_rejects() {
    let p = sample();
    let air = PaymentAir::new(512);
    let cfg = config(Params { num_queries: 100, ..FAST });
    let public = p.public_values();
    let proof = prove(&cfg, &air, p.trace(512), &public).unwrap();
    assert!(verify(&cfg, &air, &proof, &public).is_ok());

    let mut bad = p.clone();
    bad.outputs[0].value += 1;
    let public = bad.public_values();
    let ok = match prove(&cfg, &air, bad.trace(512), &public) {
        Ok(proof) => verify(&cfg, &air, &proof, &public).is_ok(),
        Err(_) => false,
    };
    assert!(!ok);
}
