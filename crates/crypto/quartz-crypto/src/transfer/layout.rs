//! Trace layout and the fixed schedule of the transfer proof.
//!
//! Every row is one Poseidon2 call `H(tag, aux; L, R)`: the first 8 input
//! elements are `L`, the next 8 are `R`, the last 8 are the capacity
//! `[tag, aux, 0, ...]`, and the first 8 output elements are the digest `O`.
//!
//! The circuit is static. Which row feeds which is described by periodic
//! columns that the verifier evaluates itself.

use p3_field::PrimeCharacteristicRing;

use crate::field::{DIGEST, F};
use crate::hash::{tag, PERM_COLS, PERM_IN, PERM_OUT};
use crate::note::TREE_HEIGHT;

/// Trace height.
pub const ROWS: usize = 128;
/// Rows per input note: 5 for keys and commitment, the Merkle path, 2 for the nullifier.
pub const INPUT_ROWS: usize = 5 + TREE_HEIGHT + 2;
pub const OUTPUT_ROWS: usize = 3;
pub const OUTPUT_BASE: usize = 2 * INPUT_ROWS;

// Row offsets inside an input segment.
pub const IN_AK: usize = 0;
pub const IN_OWNER: usize = 1;
pub const IN_NOTE_A: usize = 2;
pub const IN_NOTE_B: usize = 3;
pub const IN_COMMIT: usize = 4;
pub const IN_NODE: usize = 5;
pub const IN_POSITION: usize = IN_NODE + TREE_HEIGHT;
pub const IN_NULLIFIER: usize = IN_POSITION + 1;

// ---- main trace columns ----
pub const COL_L: usize = PERM_IN;
pub const COL_R: usize = PERM_IN + DIGEST;
pub const COL_CAP: usize = PERM_IN + 2 * DIGEST;
pub const COL_O: usize = PERM_OUT;
/// 64 boolean helper columns: value bits on value rows, the Merkle direction
/// bit (index 0) on node rows, and carry bits on the last row.
pub const COL_BITS: usize = PERM_COLS;
pub const NUM_BITS: usize = 64;
/// Register A carries a digest loaded from `O`; register B one loaded from `R`.
pub const COL_REG_A: usize = COL_BITS + NUM_BITS;
pub const COL_REG_B: usize = COL_REG_A + DIGEST;
/// Limb-wise running balance: inputs minus outputs, four 16-bit limbs.
pub const COL_ACC: usize = COL_REG_B + DIGEST;
/// Leaf position accumulated from the direction bits, three 16-bit limbs.
pub const COL_POS: usize = COL_ACC + 4;
/// 1 if the current input is a zero-value dummy whose membership is not checked.
pub const COL_DUMMY: usize = COL_POS + 3;
pub const NUM_COLS: usize = COL_DUMMY + 1;

// ---- public values ----
pub const PUB_ANCHOR: usize = 0;
pub const PUB_NF: [usize; 2] = [8, 16];
pub const PUB_CM: [usize; 2] = [24, 32];
pub const PUB_ASSET: usize = 40;
pub const PUB_IN: usize = 48;
pub const PUB_OUT: usize = 52;
/// Hash of the transaction. Not constrained; bound through the transcript.
pub const PUB_BINDING: usize = 56;
pub const NUM_PUBLIC: usize = 64;

// ---- periodic (fixed) columns ----
/// next.L = local.O
pub const P_T_L_O: usize = 0;
/// next.R = local.O
pub const P_T_R_O: usize = 1;
/// the next row is a tree node whose running child is local.O
pub const P_T_MERKLE: usize = 2;
/// next.A = local.O (otherwise A is kept)
pub const P_LOAD_A: usize = 3;
/// next.B = local.R (otherwise B is kept)
pub const P_LOAD_B: usize = 4;
/// next.acc = local.acc + VSIGN * local.R[0..4]
pub const P_VSIGN: usize = 5;
/// next.pos[k] = POS_KEEP * local.pos[k] + W[k] * local.bit0
pub const P_POS_KEEP: usize = 6;
pub const P_W: [usize; 3] = [7, 8, 9];
/// next.dummy = local.dummy
pub const P_DUMMY_KEEP: usize = 10;
/// L = A
pub const P_S_L_A: usize = 11;
/// L = B
pub const P_S_L_B: usize = 12;
/// R = 0
pub const P_S_R_ZERO: usize = 13;
/// R = public asset id
pub const P_S_R_ASSET: usize = 14;
/// R = [value limbs, 0, 0, 0, 0], limbs range-checked through the bit columns
pub const P_S_R_VAL: usize = 15;
/// R = [pos limbs, 0, 0, 0, 0, 0]
pub const P_S_R_POS: usize = 16;
/// O = public anchor (unless the input is a dummy)
pub const P_S_O_ANCHOR: usize = 17;
pub const P_S_O_NF: [usize; 2] = [18, 19];
pub const P_S_O_CM: [usize; 2] = [20, 21];
/// 1 on every row but the last
pub const P_NOT_LAST: usize = 22;
/// The capacity of the row's hash: domain tag and auxiliary value.
pub const P_TAG: usize = 23;
pub const P_AUX: usize = 24;
pub const NUM_PERIODIC: usize = 25;

/// The fixed schedule: `NUM_PERIODIC` columns of `ROWS` values each.
pub fn schedule() -> Vec<Vec<F>> {
    let mut s = vec![vec![F::ZERO; ROWS]; NUM_PERIODIC];
    let one = F::ONE;
    let set_tag = |s: &mut Vec<Vec<F>>, row: usize, t: u32, aux: u32| {
        s[P_TAG][row] = F::from_u32(t);
        s[P_AUX][row] = F::from_u32(aux);
    };

    for input in 0..2 {
        let base = input * INPUT_ROWS;

        // ak = H(AK; ask, 0)
        set_tag(&mut s, base + IN_AK, tag::AK, 0);
        s[P_S_R_ZERO][base + IN_AK] = one;
        s[P_T_L_O][base + IN_AK] = one;

        // owner = H(OWNER; ak, nk); keep nk in B until the nullifier row.
        set_tag(&mut s, base + IN_OWNER, tag::OWNER, 0);
        s[P_LOAD_B][base + IN_OWNER] = one;
        s[P_T_L_O][base + IN_OWNER] = one;

        // a = H(NOTE_A; owner, asset); keep it in A.
        set_tag(&mut s, base + IN_NOTE_A, tag::NOTE_A, 0);
        s[P_S_R_ASSET][base + IN_NOTE_A] = one;
        s[P_LOAD_A][base + IN_NOTE_A] = one;

        // b = H(NOTE_B; rseed, value)
        set_tag(&mut s, base + IN_NOTE_B, tag::NOTE_B, 0);
        s[P_S_R_VAL][base + IN_NOTE_B] = one;
        s[P_VSIGN][base + IN_NOTE_B] = one;
        s[P_T_R_O][base + IN_NOTE_B] = one;
        s[P_DUMMY_KEEP][base + IN_NOTE_B] = one;

        // cm = H(COMMIT; a, b); keep it in A and start the Merkle path from it.
        set_tag(&mut s, base + IN_COMMIT, tag::COMMIT, 0);
        s[P_S_L_A][base + IN_COMMIT] = one;
        s[P_LOAD_A][base + IN_COMMIT] = one;
        s[P_T_MERKLE][base + IN_COMMIT] = one;
        s[P_DUMMY_KEEP][base + IN_COMMIT] = one;

        for k in 0..TREE_HEIGHT {
            let row = base + IN_NODE + k;
            set_tag(&mut s, row, tag::NODE, k as u32 + 1);
            s[P_POS_KEEP][row] = one;
            s[P_W[k / 16]][row] = F::from_u32(1 << (k % 16));
            if k + 1 < TREE_HEIGHT {
                s[P_T_MERKLE][row] = one;
                s[P_DUMMY_KEEP][row] = one;
            } else {
                s[P_S_O_ANCHOR][row] = one;
            }
        }

        // q = H(POSITION; cm, pos)
        set_tag(&mut s, base + IN_POSITION, tag::POSITION, 0);
        s[P_S_L_A][base + IN_POSITION] = one;
        s[P_S_R_POS][base + IN_POSITION] = one;
        s[P_T_R_O][base + IN_POSITION] = one;

        // nf = H(NULLIFIER; nk, q)
        set_tag(&mut s, base + IN_NULLIFIER, tag::NULLIFIER, 0);
        s[P_S_L_B][base + IN_NULLIFIER] = one;
        s[P_S_O_NF[input]][base + IN_NULLIFIER] = one;
    }

    for output in 0..2 {
        let base = OUTPUT_BASE + output * OUTPUT_ROWS;

        // a = H(NOTE_A; owner, asset); keep it in A.
        set_tag(&mut s, base, tag::NOTE_A, 0);
        s[P_S_R_ASSET][base] = one;
        s[P_LOAD_A][base] = one;

        // b = H(NOTE_B; rseed, value)
        set_tag(&mut s, base + 1, tag::NOTE_B, 0);
        s[P_S_R_VAL][base + 1] = one;
        s[P_VSIGN][base + 1] = -one;
        s[P_T_R_O][base + 1] = one;

        // cm = H(COMMIT; a, b), exposed publicly.
        set_tag(&mut s, base + 2, tag::COMMIT, 0);
        s[P_S_L_A][base + 2] = one;
        s[P_S_O_CM[output]][base + 2] = one;
    }

    for row in 0..ROWS - 1 {
        s[P_NOT_LAST][row] = one;
    }
    s
}

const _: () = assert!(OUTPUT_BASE + 2 * OUTPUT_ROWS < ROWS);
