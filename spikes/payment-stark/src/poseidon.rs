//! Poseidon2 (KoalaBear, width 16) written out round by round so the same code
//! shape can fill a trace row and be mirrored by the AIR constraints.

use p3_field::PrimeCharacteristicRing;
use p3_koala_bear::{
    GenericPoseidon2LinearLayersKoalaBear, KOALABEAR_POSEIDON2_RC_16_EXTERNAL_FINAL,
    KOALABEAR_POSEIDON2_RC_16_EXTERNAL_INITIAL, KOALABEAR_POSEIDON2_RC_16_INTERNAL,
};
use p3_poseidon2::GenericPoseidon2LinearLayers;

use crate::F;
use crate::layout::*;

pub type Layers = GenericPoseidon2LinearLayersKoalaBear;
pub type Digest = [F; DIGEST];

pub const RC_BEGIN: [[F; WIDTH]; HALF_FULL_ROUNDS] = KOALABEAR_POSEIDON2_RC_16_EXTERNAL_INITIAL;
pub const RC_END: [[F; WIDTH]; HALF_FULL_ROUNDS] = KOALABEAR_POSEIDON2_RC_16_EXTERNAL_FINAL;
pub const RC_PARTIAL: [F; PARTIAL_ROUNDS] = KOALABEAR_POSEIDON2_RC_16_INTERNAL;

/// Runs the permutation on `input`, writing every intermediate value the AIR
/// constrains into `row`, and returns the output state.
pub fn permute_into_row(input: [F; WIDTH], row: &mut [F]) -> [F; WIDTH] {
    row[COL_IN..COL_IN + WIDTH].copy_from_slice(&input);
    let mut state = input;
    <Layers as GenericPoseidon2LinearLayers<WIDTH>>::external_linear_layer(&mut state);

    for round in 0..HALF_FULL_ROUNDS {
        for (s, rc) in state.iter_mut().zip(RC_BEGIN[round]) {
            *s = (*s + rc).cube();
        }
        <Layers as GenericPoseidon2LinearLayers<WIDTH>>::external_linear_layer(&mut state);
        let at = COL_BEGIN + round * WIDTH;
        row[at..at + WIDTH].copy_from_slice(&state);
    }
    for round in 0..PARTIAL_ROUNDS {
        state[0] = (state[0] + RC_PARTIAL[round]).cube();
        row[COL_PARTIAL + round] = state[0];
        <Layers as GenericPoseidon2LinearLayers<WIDTH>>::internal_linear_layer(&mut state);
    }
    for round in 0..HALF_FULL_ROUNDS {
        for (s, rc) in state.iter_mut().zip(RC_END[round]) {
            *s = (*s + rc).cube();
        }
        <Layers as GenericPoseidon2LinearLayers<WIDTH>>::external_linear_layer(&mut state);
        let at = COL_END + round * WIDTH;
        row[at..at + WIDTH].copy_from_slice(&state);
    }
    state
}

/// The plain permutation.
pub fn permute(input: [F; WIDTH]) -> [F; WIDTH] {
    let mut scratch = [F::ZERO; NUM_COLS];
    permute_into_row(input, &mut scratch)
}

pub fn join(left: Digest, right: Digest) -> [F; WIDTH] {
    let mut input = [F::ZERO; WIDTH];
    input[..DIGEST].copy_from_slice(&left);
    input[DIGEST..].copy_from_slice(&right);
    input
}

/// 2-to-1 compression: the first half of `permute(left || right)`.
pub fn compress(left: Digest, right: Digest) -> Digest {
    let out = permute(join(left, right));
    core::array::from_fn(|i| out[i])
}

#[cfg(test)]
mod tests {
    use p3_koala_bear::default_koalabear_poseidon2_16;
    use p3_symmetric::Permutation;

    use super::*;

    #[test]
    fn matches_library_permutation() {
        let perm = default_koalabear_poseidon2_16();
        let input: [F; WIDTH] = core::array::from_fn(|i| F::from_u32(i as u32 * 7919 + 1));
        assert_eq!(permute(input), perm.permute(input));
    }
}
