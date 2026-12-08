//! Execution trace of the transfer statement.

use p3_field::PrimeCharacteristicRing;
use p3_matrix::dense::RowMajorMatrix;

use super::layout::*;
use super::{TransferPublic, TransferWitness};
use crate::field::{Digest, DIGEST, F};
use crate::hash::{hash_input, permute_into_row, tag};
use crate::note::{position_limbs, value_limbs, TREE_HEIGHT};

/// Builds the trace. It is produced even for a false statement (and then fails
/// the constraints), which the tests rely on.
pub fn build(public: &TransferPublic, witness: &TransferWitness) -> RowMajorMatrix<F> {
    let schedule = schedule();
    let mut values = vec![F::ZERO; ROWS * NUM_COLS];
    let mut hash_row = |row: usize, t: u32, aux: u32, left: Digest, right: Digest| -> Digest {
        let slice = &mut values[row * NUM_COLS..(row + 1) * NUM_COLS];
        let out = permute_into_row(hash_input(t, aux, left, right), slice);
        Digest(core::array::from_fn(|i| out[i]))
    };
    let mut bits: Vec<(usize, usize)> = Vec::new(); // (row, bit index) set to 1
    let mut dummy_rows: Vec<usize> = Vec::new();
    let value_digest = |value: u64| Digest::from_limbs(&value_limbs(value));
    let value_bits = |row: usize, value: u64| {
        (0..64)
            .filter(move |b| (value >> b) & 1 == 1)
            .map(move |b| (row, b))
    };

    for (input, note) in witness.inputs.iter().enumerate() {
        let base = input * INPUT_ROWS;
        let ak = hash_row(base + IN_AK, tag::AK, 0, note.ask, Digest::ZERO);
        let owner = hash_row(base + IN_OWNER, tag::OWNER, 0, ak, note.nk);
        let a = hash_row(base + IN_NOTE_A, tag::NOTE_A, 0, owner, public.asset);
        let b = hash_row(
            base + IN_NOTE_B,
            tag::NOTE_B,
            0,
            note.rseed,
            value_digest(note.value),
        );
        bits.extend(value_bits(base + IN_NOTE_B, note.value));
        let cm = hash_row(base + IN_COMMIT, tag::COMMIT, 0, a, b);

        let mut current = cm;
        for k in 0..TREE_HEIGHT {
            let row = base + IN_NODE + k;
            let sibling = note.path[k];
            current = if (note.position >> k) & 1 == 0 {
                hash_row(row, tag::NODE, k as u32 + 1, current, sibling)
            } else {
                bits.push((row, 0));
                hash_row(row, tag::NODE, k as u32 + 1, sibling, current)
            };
        }
        let q = hash_row(
            base + IN_POSITION,
            tag::POSITION,
            0,
            cm,
            Digest::from_limbs(&position_limbs(note.position)),
        );
        let _nf = hash_row(base + IN_NULLIFIER, tag::NULLIFIER, 0, note.nk, q);

        if note.dummy {
            dummy_rows.extend(base + IN_NOTE_B..base + IN_POSITION);
        }
    }

    for (output, note) in witness.outputs.iter().enumerate() {
        let base = OUTPUT_BASE + output * OUTPUT_ROWS;
        let a = hash_row(base, tag::NOTE_A, 0, note.owner, public.asset);
        let b = hash_row(
            base + 1,
            tag::NOTE_B,
            0,
            note.rseed,
            value_digest(note.value),
        );
        bits.extend(value_bits(base + 1, note.value));
        let _cm = hash_row(base + 2, tag::COMMIT, 0, a, b);
    }

    for row in OUTPUT_BASE + 2 * OUTPUT_ROWS..ROWS {
        let _ = hash_row(row, 0, 0, Digest::ZERO, Digest::ZERO);
    }

    for (row, bit) in bits {
        values[row * NUM_COLS + COL_BITS + bit] = F::ONE;
    }
    for row in dummy_rows {
        values[row * NUM_COLS + COL_DUMMY] = F::ONE;
    }

    // Registers, balance and position follow the fixed schedule.
    for row in 0..ROWS - 1 {
        let (head, tail) = values.split_at_mut((row + 1) * NUM_COLS);
        let local = &head[row * NUM_COLS..];
        let next = &mut tail[..NUM_COLS];
        for i in 0..DIGEST {
            next[COL_REG_A + i] = if schedule[P_LOAD_A][row] == F::ONE {
                local[COL_O + i]
            } else {
                local[COL_REG_A + i]
            };
            next[COL_REG_B + i] = if schedule[P_LOAD_B][row] == F::ONE {
                local[COL_R + i]
            } else {
                local[COL_REG_B + i]
            };
        }
        for limb in 0..4 {
            next[COL_ACC + limb] =
                local[COL_ACC + limb] + schedule[P_VSIGN][row] * local[COL_R + limb];
        }
        for k in 0..3 {
            next[COL_POS + k] = schedule[P_POS_KEEP][row] * local[COL_POS + k]
                + schedule[P_W[k]][row] * local[COL_BITS];
        }
    }

    // Carries of the limb-wise balance equation, on the last row.
    let last = (ROWS - 1) * NUM_COLS;
    let mut carry: i64 = 0;
    for limb in 0..3 {
        let lane = |v: u64| ((v >> (16 * limb)) & 0xffff) as i64;
        let diff =
            lane(witness.inputs[0].value) + lane(witness.inputs[1].value) + lane(public.pub_in)
                - lane(witness.outputs[0].value)
                - lane(witness.outputs[1].value)
                - lane(public.pub_out)
                + carry;
        carry = diff.div_euclid(1 << 16).clamp(-3, 2);
        let at = last + COL_BITS + 5 * limb;
        for i in 0..carry.max(0) as usize {
            values[at + i] = F::ONE;
        }
        for i in 0..(-carry).max(0) as usize {
            values[at + 2 + i] = F::ONE;
        }
    }

    RowMajorMatrix::new(values, NUM_COLS)
}
