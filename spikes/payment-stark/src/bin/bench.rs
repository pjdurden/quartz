//! Measures proof size, proving time, verification time and estimated security
//! of the payment proof across FRI parameter sets.

use std::time::Instant;

use p3_field::PrimeCharacteristicRing;
use p3_field::coset::TwoAdicMultiplicativeCoset;
use p3_uni_stark::{AirLayout, OpeningShape, StarkSecurityParams, prove, verify};
use payment_stark_spike::air::PaymentAir;
use payment_stark_spike::config::{CHALLENGE_BITS, Challenge, EXT, Params, Val, config, fri_params, min_rows};
use payment_stark_spike::layout::{MIN_ROWS, NUM_COLS};
use payment_stark_spike::witness::sample_payment;
use rand::SeedableRng;
use rand::rngs::StdRng;

const RUNS: u32 = 10;

fn main() {
    let payment = sample_payment(&mut StdRng::seed_from_u64(1));
    let public = payment.public_values();
    println!("statement: {MIN_ROWS} rows x {NUM_COLS} columns (padded as the hiding budget requires)\n");
    println!(
        "{:>5} {:>6} {:>7} {:>5} {:>5} | {:>9} {:>9} {:>9} | {:>6} {:>6}",
        "rows", "blowup", "queries", "pow", "arity", "size", "prove", "verify", "proven", "conj."
    );

    let sets = [
        // (log_blowup, queries, query pow bits, max log arity)
        (2, 118, 16, 1),
        (2, 118, 16, 3),
        (2, 118, 20, 3),
        (2, 246, 16, 3),
        (3, 54, 16, 3),
        (3, 54, 20, 3),
        (3, 80, 16, 3),
        (3, 118, 16, 3),
        (4, 54, 16, 3),
        (4, 54, 20, 3),
        (4, 60, 16, 3),
        (4, 118, 16, 3),
        (5, 54, 20, 3),
        (5, 118, 16, 3),
        (6, 54, 20, 3),
    ];
    for (log_blowup, num_queries, query_pow_bits, max_log_arity) in sets {
        let params = Params { log_blowup, num_queries, query_pow_bits, max_log_arity };
        let cfg = config(params);
        let rows = min_rows(num_queries).max(MIN_ROWS);
        let air = PaymentAir::new(rows);

        let mut prove_time = 0.0;
        let mut verify_time = 0.0;
        let mut size = 0;
        let mut proven = 0;
        let mut conjectured = 0;
        for _ in 0..RUNS {
            let trace = payment.trace(rows);
            let start = Instant::now();
            let proof = prove(&cfg, &air, trace, &public).expect("prove");
            prove_time += start.elapsed().as_secs_f64();

            let start = Instant::now();
            verify(&cfg, &air, &proof, &public).expect("verify");
            verify_time += start.elapsed().as_secs_f64();

            size = postcard::to_allocvec(&proof).expect("serialize").len();

            let fri = fri_params(params);
            let security = StarkSecurityParams::from_air::<Val, Challenge, _>(
                fri.security_regime(),
                &air,
                AirLayout::from_air::<Val>(&air),
                TwoAdicMultiplicativeCoset::new(Val::ONE, proof.degree_bits).unwrap(),
                CHALLENGE_BITS,
                128,
                2,
                OpeningShape::hiding(EXT),
                fri.grinding_sites(),
            );
            proven = proof.proven_security(&security).security_bits();
            conjectured = proof.conjectured_security(&security).security_bits;
        }
        println!(
            "{:>5} {:>6} {:>7} {:>5} {:>5} | {:>7.1}kB {:>7.1}ms {:>7.2}ms | {:>6} {:>6}",
            rows,
            1 << log_blowup,
            num_queries,
            query_pow_bits,
            1 << max_log_arity,
            size as f64 / 1024.0,
            prove_time / RUNS as f64 * 1e3,
            verify_time / RUNS as f64 * 1e3,
            proven,
            conjectured,
        );
    }
}
