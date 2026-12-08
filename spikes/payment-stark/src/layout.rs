//! Trace layout and the fixed (periodic) schedule that wires rows together.
//!
//! Every row of the trace is one Poseidon2 permutation of width 16. The first 8
//! input elements are the left half `L`, the last 8 the right half `R`, and the
//! first 8 output elements are the digest `O = compress(L, R)`.
//!
//! The circuit is static, so which row feeds which is described by periodic
//! columns that the verifier evaluates itself; nothing about the wiring is committed.

use p3_field::PrimeCharacteristicRing;

use crate::F;

pub const WIDTH: usize = 16;
pub const DIGEST: usize = 8;
pub const HALF_FULL_ROUNDS: usize = 4;
pub const PARTIAL_ROUNDS: usize = 20;

/// Depth of the note commitment tree (binary).
pub const DEPTH: usize = 32;
/// Trace height.
/// Rows the statement itself needs. The trace may be padded to a larger power
/// of two: the hiding commitment needs `2 * (queries + 8)` rows.
pub const MIN_ROWS: usize = 128;
/// Rows used per input note.
pub const INPUT_ROWS: usize = 40;
/// Rows used per output note.
pub const OUTPUT_ROWS: usize = 3;
pub const OUTPUT_BASE: usize = 2 * INPUT_ROWS;

// ---- main trace columns ----
pub const COL_IN: usize = 0;
pub const COL_BEGIN: usize = COL_IN + WIDTH;
pub const COL_PARTIAL: usize = COL_BEGIN + HALF_FULL_ROUNDS * WIDTH;
pub const COL_END: usize = COL_PARTIAL + PARTIAL_ROUNDS;
/// Output state of the permutation (the last full round).
pub const COL_OUT: usize = COL_END + (HALF_FULL_ROUNDS - 1) * WIDTH;
/// 64 boolean helper columns: value bits on value rows, the Merkle direction bit
/// (index 0) on Merkle rows, and carry bits on the last row.
pub const COL_BITS: usize = COL_END + HALF_FULL_ROUNDS * WIDTH;
pub const NUM_BITS: usize = 64;
/// Two digest-sized registers carrying a value across non-adjacent rows.
pub const COL_REG_A: usize = COL_BITS + NUM_BITS;
pub const COL_REG_B: usize = COL_REG_A + DIGEST;
/// Limb-wise running balance: inputs minus outputs, four 16-bit limbs.
pub const COL_ACC: usize = COL_REG_B + DIGEST;
/// Leaf position accumulated from the Merkle direction bits, two 16-bit limbs.
pub const COL_POS: usize = COL_ACC + 4;
/// 1 if the current input note is a zero-value dummy (its Merkle root is not checked).
pub const COL_DUMMY: usize = COL_POS + 2;
pub const NUM_COLS: usize = COL_DUMMY + 1;

// ---- public values ----
pub const PUB_ANCHOR: usize = 0;
pub const PUB_NF: [usize; 2] = [8, 16];
pub const PUB_CM: [usize; 2] = [24, 32];
pub const PUB_FEE: usize = 40;
pub const PUB_ASSET: usize = 44;
/// Hash of the rest of the transaction. Not constrained; it is bound to the
/// proof through the Fiat-Shamir transcript.
pub const PUB_TXHASH: usize = 52;
pub const NUM_PUBLIC: usize = 60;

// ---- periodic (fixed) columns ----
/// next.L = local.O
pub const P_T_L_O: usize = 0;
/// next.R = local.O
pub const P_T_R_O: usize = 1;
/// next.L = local.L
pub const P_T_L_L: usize = 2;
/// next row is a Merkle step whose running node is local.O
pub const P_T_MERKLE: usize = 3;
/// next.A = local.O (otherwise A is kept)
pub const P_LOAD_A: usize = 4;
/// next.B = local.O (otherwise B is kept)
pub const P_LOAD_B: usize = 5;
/// next.acc = local.acc + VSIGN * local.R[0..4]
pub const P_VSIGN: usize = 6;
/// next.pos = POS_KEEP * local.pos + (W_LO, W_HI) * local.bit0
pub const P_POS_KEEP: usize = 7;
pub const P_W_LO: usize = 8;
pub const P_W_HI: usize = 9;
/// next.dummy = local.dummy
pub const P_DUMMY_KEEP: usize = 10;
/// L = A
pub const P_S_L_A: usize = 11;
/// L = B
pub const P_S_L_B: usize = 12;
/// R = [DOM, 0, ..., 0]
pub const P_S_R_DOM: usize = 13;
pub const P_DOM: usize = 14;
/// R = public asset id
pub const P_S_R_ASSET: usize = 15;
/// R = [value limbs, 0, 0, 0, 0], limbs range-checked through the bit columns
pub const P_S_R_VAL: usize = 16;
/// R = [pos_lo, pos_hi, DOM, 0, ..., 0]
pub const P_S_R_POS: usize = 17;
/// O = public anchor (unless the note is a dummy)
pub const P_S_O_ANCHOR: usize = 18;
pub const P_S_O_NF: [usize; 2] = [19, 20];
pub const P_S_O_CM: [usize; 2] = [21, 22];
/// 1 on every row but the last
pub const P_NOT_LAST: usize = 23;
pub const NUM_PERIODIC: usize = 24;

/// Domain separators placed in the right half of key-derivation and nullifier hashes.
pub const DOM_AK: u32 = 1;
pub const DOM_NK: u32 = 2;
pub const DOM_NF: u32 = 3;

// Row offsets inside an input segment.
pub const IN_AK: usize = 0;
pub const IN_NK: usize = 1;
pub const IN_OWNER: usize = 2;
pub const IN_H1: usize = 3;
pub const IN_H2: usize = 4;
pub const IN_CM: usize = 5;
pub const IN_MERKLE: usize = 6;
pub const IN_CMPOS: usize = IN_MERKLE + DEPTH;
pub const IN_NF: usize = IN_CMPOS + 1;

/// The fixed schedule: `NUM_PERIODIC` columns of `rows` values each.
pub fn schedule(rows: usize) -> Vec<Vec<F>> {
    assert!(rows.is_power_of_two() && rows >= MIN_ROWS);
    let mut s = vec![vec![F::ZERO; rows]; NUM_PERIODIC];
    let one = F::ONE;

    for input in 0..2 {
        let base = input * INPUT_ROWS;

        // ak = H(sk, DOM_AK); keep it in A.
        s[P_S_R_DOM][base + IN_AK] = one;
        s[P_DOM][base + IN_AK] = F::from_u32(DOM_AK);
        s[P_LOAD_A][base + IN_AK] = one;
        s[P_T_L_L][base + IN_AK] = one;

        // nk = H(sk, DOM_NK); keep it in B until the nullifier row.
        s[P_S_R_DOM][base + IN_NK] = one;
        s[P_DOM][base + IN_NK] = F::from_u32(DOM_NK);
        s[P_LOAD_B][base + IN_NK] = one;
        s[P_T_R_O][base + IN_NK] = one;

        // owner = H(ak, nk)
        s[P_S_L_A][base + IN_OWNER] = one;
        s[P_T_L_O][base + IN_OWNER] = one;

        // h1 = H(owner, asset); keep it in A.
        s[P_S_R_ASSET][base + IN_H1] = one;
        s[P_LOAD_A][base + IN_H1] = one;

        // h2 = H(rseed, value)
        s[P_S_R_VAL][base + IN_H2] = one;
        s[P_VSIGN][base + IN_H2] = one;
        s[P_T_R_O][base + IN_H2] = one;
        s[P_DUMMY_KEEP][base + IN_H2] = one;

        // cm = H(h1, h2); keep it in A and start the Merkle path from it.
        s[P_S_L_A][base + IN_CM] = one;
        s[P_LOAD_A][base + IN_CM] = one;
        s[P_T_MERKLE][base + IN_CM] = one;
        s[P_DUMMY_KEEP][base + IN_CM] = one;

        for k in 0..DEPTH {
            let row = base + IN_MERKLE + k;
            s[P_POS_KEEP][row] = one;
            if k < 16 {
                s[P_W_LO][row] = F::from_u32(1 << k);
            } else {
                s[P_W_HI][row] = F::from_u32(1 << (k - 16));
            }
            if k + 1 < DEPTH {
                s[P_T_MERKLE][row] = one;
                s[P_DUMMY_KEEP][row] = one;
            } else {
                s[P_S_O_ANCHOR][row] = one;
            }
        }

        // cmpos = H(cm, [pos, DOM_NF])
        s[P_S_L_A][base + IN_CMPOS] = one;
        s[P_S_R_POS][base + IN_CMPOS] = one;
        s[P_DOM][base + IN_CMPOS] = F::from_u32(DOM_NF);
        s[P_T_R_O][base + IN_CMPOS] = one;

        // nf = H(nk, cmpos)
        s[P_S_L_B][base + IN_NF] = one;
        s[P_S_O_NF[input]][base + IN_NF] = one;
    }

    for output in 0..2 {
        let base = OUTPUT_BASE + output * OUTPUT_ROWS;

        // h1 = H(owner, asset); keep it in A.
        s[P_S_R_ASSET][base] = one;
        s[P_LOAD_A][base] = one;

        // h2 = H(rseed, value)
        s[P_S_R_VAL][base + 1] = one;
        s[P_VSIGN][base + 1] = -one;
        s[P_T_R_O][base + 1] = one;

        // cm = H(h1, h2), exposed publicly.
        s[P_S_L_A][base + 2] = one;
        s[P_S_O_CM[output]][base + 2] = one;
    }

    for row in 0..rows - 1 {
        s[P_NOT_LAST][row] = one;
    }
    s
}
