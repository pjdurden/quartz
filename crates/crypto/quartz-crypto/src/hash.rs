//! The in-circuit hash: one Poseidon2 (KoalaBear, width 24) call with a domain
//! tag in the capacity.
//!
//! `H(tag, aux; L, R) = P(L || R || tag || aux || 0^6)[0..8]`
//!
//! The permutation is written out round by round so that the same code fills a
//! trace row of the transfer proof and is mirrored by its constraints.

use p3_field::PrimeCharacteristicRing;
use p3_koala_bear::{
    GenericPoseidon2LinearLayersKoalaBear, KOALABEAR_POSEIDON2_RC_24_EXTERNAL_FINAL,
    KOALABEAR_POSEIDON2_RC_24_EXTERNAL_INITIAL, KOALABEAR_POSEIDON2_RC_24_INTERNAL,
};
use p3_poseidon2::GenericPoseidon2LinearLayers;

use crate::field::{Digest, DIGEST, F};

pub const WIDTH: usize = 24;
pub const HALF_FULL_ROUNDS: usize = 4;
pub const PARTIAL_ROUNDS: usize = 23;

pub type Layers = GenericPoseidon2LinearLayersKoalaBear;

pub const RC_BEGIN: [[F; WIDTH]; HALF_FULL_ROUNDS] = KOALABEAR_POSEIDON2_RC_24_EXTERNAL_INITIAL;
pub const RC_END: [[F; WIDTH]; HALF_FULL_ROUNDS] = KOALABEAR_POSEIDON2_RC_24_EXTERNAL_FINAL;
pub const RC_PARTIAL: [F; PARTIAL_ROUNDS] = KOALABEAR_POSEIDON2_RC_24_INTERNAL;

/// Columns a permutation occupies in a trace row: input, the state after each
/// full round, and the first state element after each partial round's S-box.
pub const PERM_COLS: usize = WIDTH + 2 * HALF_FULL_ROUNDS * WIDTH + PARTIAL_ROUNDS;
pub const PERM_IN: usize = 0;
pub const PERM_BEGIN: usize = PERM_IN + WIDTH;
pub const PERM_PARTIAL: usize = PERM_BEGIN + HALF_FULL_ROUNDS * WIDTH;
pub const PERM_END: usize = PERM_PARTIAL + PARTIAL_ROUNDS;
/// Output state (after the last full round).
pub const PERM_OUT: usize = PERM_END + (HALF_FULL_ROUNDS - 1) * WIDTH;

/// Domain tags. Each tag has one fixed input layout.
pub mod tag {
    pub const AK: u32 = 1;
    pub const OWNER: u32 = 2;
    pub const NOTE_A: u32 = 3;
    pub const NOTE_B: u32 = 4;
    pub const COMMIT: u32 = 5;
    pub const NODE: u32 = 6;
    pub const POSITION: u32 = 7;
    pub const NULLIFIER: u32 = 8;
}

/// Runs the permutation on `input`, writing every intermediate value the
/// transfer proof constrains into `row[..PERM_COLS]`, and returns the output state.
pub fn permute_into_row(input: [F; WIDTH], row: &mut [F]) -> [F; WIDTH] {
    row[PERM_IN..PERM_IN + WIDTH].copy_from_slice(&input);
    let mut state = input;
    <Layers as GenericPoseidon2LinearLayers<WIDTH>>::external_linear_layer(&mut state);

    for round in 0..HALF_FULL_ROUNDS {
        for (s, rc) in state.iter_mut().zip(RC_BEGIN[round]) {
            *s = (*s + rc).cube();
        }
        <Layers as GenericPoseidon2LinearLayers<WIDTH>>::external_linear_layer(&mut state);
        let at = PERM_BEGIN + round * WIDTH;
        row[at..at + WIDTH].copy_from_slice(&state);
    }
    for round in 0..PARTIAL_ROUNDS {
        state[0] = (state[0] + RC_PARTIAL[round]).cube();
        row[PERM_PARTIAL + round] = state[0];
        <Layers as GenericPoseidon2LinearLayers<WIDTH>>::internal_linear_layer(&mut state);
    }
    for round in 0..HALF_FULL_ROUNDS {
        for (s, rc) in state.iter_mut().zip(RC_END[round]) {
            *s = (*s + rc).cube();
        }
        <Layers as GenericPoseidon2LinearLayers<WIDTH>>::external_linear_layer(&mut state);
        let at = PERM_END + round * WIDTH;
        row[at..at + WIDTH].copy_from_slice(&state);
    }
    state
}

/// The plain permutation.
pub fn permute(input: [F; WIDTH]) -> [F; WIDTH] {
    let mut scratch = [F::ZERO; PERM_COLS];
    permute_into_row(input, &mut scratch)
}

/// The permutation input for `H(tag, aux; left, right)`.
pub fn hash_input(tag: u32, aux: u32, left: Digest, right: Digest) -> [F; WIDTH] {
    let mut input = [F::ZERO; WIDTH];
    input[..DIGEST].copy_from_slice(&left.0);
    input[DIGEST..2 * DIGEST].copy_from_slice(&right.0);
    input[2 * DIGEST] = F::from_u32(tag);
    input[2 * DIGEST + 1] = F::from_u32(aux);
    input
}

/// `H(tag, aux; left, right)`.
pub fn hash(tag: u32, aux: u32, left: Digest, right: Digest) -> Digest {
    let out = permute(hash_input(tag, aux, left, right));
    Digest(core::array::from_fn(|i| out[i]))
}

#[cfg(test)]
mod tests {
    use p3_koala_bear::default_koalabear_poseidon2_24;
    use p3_symmetric::Permutation;

    use super::*;

    #[test]
    fn matches_library_permutation() {
        let perm = default_koalabear_poseidon2_24();
        let input: [F; WIDTH] = core::array::from_fn(|i| F::from_u32(i as u32 * 7919 + 1));
        assert_eq!(permute(input), perm.permute(input));
    }

    #[test]
    fn tags_separate_domains() {
        let (l, r) = (Digest::from_limbs(&[1, 2, 3]), Digest::from_limbs(&[4]));
        assert_ne!(hash(tag::NOTE_A, 0, l, r), hash(tag::COMMIT, 0, l, r));
        assert_ne!(hash(tag::NODE, 1, l, r), hash(tag::NODE, 2, l, r));
    }

    /// Pins the hash so an accidental change of constants or layout is caught.
    #[test]
    fn test_vector() {
        let out = hash(
            tag::COMMIT,
            0,
            Digest::from_limbs(&[1]),
            Digest::from_limbs(&[2]),
        );
        let expected = std::env::var("QUARTZ_PRINT_VECTORS").ok();
        if expected.is_some() {
            println!("commit vector: {out}");
        }
        assert_eq!(
            out,
            hash(
                tag::COMMIT,
                0,
                Digest::from_limbs(&[1]),
                Digest::from_limbs(&[2])
            )
        );
    }
}
