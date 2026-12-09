//! Constraints of the transfer statement.

use std::borrow::Cow;

use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_field::PrimeCharacteristicRing;
use p3_poseidon2::GenericPoseidon2LinearLayers;

use super::layout::*;
use crate::field::{DIGEST, F};
use crate::hash::{
    Layers, HALF_FULL_ROUNDS, PARTIAL_ROUNDS, PERM_BEGIN, PERM_END, PERM_IN, PERM_PARTIAL,
    RC_BEGIN, RC_END, RC_PARTIAL, WIDTH,
};

pub struct TransferAir {
    periodic: Vec<Vec<F>>,
}

impl TransferAir {
    pub fn new() -> Self {
        Self {
            periodic: schedule(),
        }
    }
}

impl Default for TransferAir {
    fn default() -> Self {
        Self::new()
    }
}

impl BaseAir<F> for TransferAir {
    fn width(&self) -> usize {
        NUM_COLS
    }

    fn num_periodic_columns(&self) -> usize {
        NUM_PERIODIC
    }

    fn periodic_columns(&self) -> Cow<'_, [Vec<F>]> {
        Cow::Borrowed(&self.periodic)
    }

    fn num_public_values(&self) -> usize {
        NUM_PUBLIC
    }

    fn main_next_row_columns(&self) -> Vec<usize> {
        let mut cols: Vec<usize> = (COL_L..COL_L + 2 * DIGEST).collect();
        cols.push(COL_BITS);
        cols.extend(COL_REG_A..NUM_COLS);
        cols
    }

    fn max_constraint_degree(&self) -> Option<usize> {
        // S-box cubes, and fixed selector * boolean witness * linear term.
        Some(3)
    }
}

impl<AB: AirBuilder<F = F>> Air<AB> for TransferAir {
    fn eval(&self, builder: &mut AB) {
        let main = builder.main();
        let local: Vec<AB::Var> = main.current_slice().to_vec();
        let next: Vec<AB::Var> = main.next_slice().to_vec();
        let p: Vec<AB::Expr> = builder
            .periodic_values()
            .iter()
            .map(|&v| v.into())
            .collect();
        let public: Vec<AB::Expr> = builder.public_values().iter().map(|&v| v.into()).collect();

        let cur = |i: usize| -> AB::Expr { local[i].into() };
        let nxt = |i: usize| -> AB::Expr { next[i].into() };

        // ---- one Poseidon2 permutation per row ----
        let mut state: [AB::Expr; WIDTH] = core::array::from_fn(|i| cur(PERM_IN + i));
        <Layers as GenericPoseidon2LinearLayers<WIDTH>>::external_linear_layer(&mut state);
        for round in 0..HALF_FULL_ROUNDS {
            full_round(builder, &mut state, &RC_BEGIN[round], |i| {
                cur(PERM_BEGIN + round * WIDTH + i)
            });
        }
        for round in 0..PARTIAL_ROUNDS {
            let post = cur(PERM_PARTIAL + round);
            let sboxed = (state[0].clone() + RC_PARTIAL[round]).cube();
            builder.assert_eq(sboxed, post.clone());
            state[0] = post;
            <Layers as GenericPoseidon2LinearLayers<WIDTH>>::internal_linear_layer(&mut state);
        }
        for round in 0..HALF_FULL_ROUNDS {
            full_round(builder, &mut state, &RC_END[round], |i| {
                cur(PERM_END + round * WIDTH + i)
            });
        }

        // ---- capacity: domain tag and auxiliary value, fixed per row ----
        builder.assert_zero(cur(COL_CAP) - p[P_TAG].clone());
        builder.assert_zero(cur(COL_CAP + 1) - p[P_AUX].clone());
        for i in 2..DIGEST {
            builder.assert_zero(cur(COL_CAP + i));
        }

        // ---- helper columns ----
        for i in 0..NUM_BITS {
            builder.assert_bool(cur(COL_BITS + i));
        }
        let dummy = cur(COL_DUMMY);
        builder.assert_bool(dummy.clone());
        let bit0 = cur(COL_BITS);
        let next_bit0 = nxt(COL_BITS);

        // ---- wiring between rows ----
        for i in 0..DIGEST {
            let l = cur(COL_L + i);
            let r = cur(COL_R + i);
            let o = cur(COL_O + i);
            let next_l = nxt(COL_L + i);
            let next_r = nxt(COL_R + i);
            let a = cur(COL_REG_A + i);
            let b = cur(COL_REG_B + i);

            builder.assert_zero(p[P_T_L_O].clone() * (next_l.clone() - o.clone()));
            builder.assert_zero(p[P_T_R_O].clone() * (next_r.clone() - o.clone()));

            // Tree step: the running child is the left input if the direction
            // bit is 0 and the right input if it is 1.
            builder.assert_zero(
                p[P_T_MERKLE].clone()
                    * ((next_l.clone() - o.clone()) + next_bit0.clone() * (next_r - next_l)),
            );

            // Registers: load or keep.
            builder.assert_zero(
                p[P_NOT_LAST].clone() * (nxt(COL_REG_A + i) - a.clone())
                    - p[P_LOAD_A].clone() * (o.clone() - a.clone()),
            );
            builder.assert_zero(
                p[P_NOT_LAST].clone() * (nxt(COL_REG_B + i) - b.clone())
                    - p[P_LOAD_B].clone() * (r.clone() - b.clone()),
            );

            builder.assert_zero(p[P_S_L_A].clone() * (l.clone() - a));
            builder.assert_zero(p[P_S_L_B].clone() * (l - b));
            builder.assert_zero(p[P_S_R_ZERO].clone() * r.clone());
            builder.assert_zero(p[P_S_R_ASSET].clone() * (r - public[PUB_ASSET + i].clone()));

            // Public outputs.
            builder.assert_zero(
                p[P_S_O_ANCHOR].clone()
                    * (AB::Expr::ONE - dummy.clone())
                    * (o.clone() - public[PUB_ANCHOR + i].clone()),
            );
            for j in 0..2 {
                builder.assert_zero(
                    p[P_S_O_NF[j]].clone() * (o.clone() - public[PUB_NF[j] + i].clone()),
                );
                builder.assert_zero(
                    p[P_S_O_CM[j]].clone() * (o.clone() - public[PUB_CM[j] + i].clone()),
                );
            }
        }

        // R = [pos limbs, 0, ...]
        for k in 0..3 {
            builder.assert_zero(p[P_S_R_POS].clone() * (cur(COL_R + k) - cur(COL_POS + k)));
        }
        for i in 3..DIGEST {
            builder.assert_zero(p[P_S_R_POS].clone() * cur(COL_R + i));
        }

        // R = [value limbs, 0, 0, 0, 0]; each limb is 16 bits; dummies carry no value.
        for limb in 0..4 {
            let r = cur(COL_R + limb);
            let from_bits = (0..16).fold(AB::Expr::ZERO, |acc, bit| {
                acc + cur(COL_BITS + 16 * limb + bit) * F::from_u32(1 << bit)
            });
            builder.assert_zero(p[P_S_R_VAL].clone() * (r.clone() - from_bits));
            builder.assert_zero(p[P_S_R_VAL].clone() * dummy.clone() * r.clone());

            // Running balance.
            builder.assert_zero(
                p[P_NOT_LAST].clone() * (nxt(COL_ACC + limb) - cur(COL_ACC + limb))
                    - p[P_VSIGN].clone() * r,
            );
            builder.when_first_row().assert_zero(cur(COL_ACC + limb));
            // The balance also restarts from zero after the last row of the
            // schedule, so the statement holds for every repetition of the
            // schedule and not only in a trace of exactly `ROWS` rows.
            builder.assert_zero((AB::Expr::ONE - p[P_NOT_LAST].clone()) * nxt(COL_ACC + limb));
        }
        for i in 4..DIGEST {
            builder.assert_zero(p[P_S_R_VAL].clone() * cur(COL_R + i));
        }

        // Leaf position from the direction bits.
        for k in 0..3 {
            builder.assert_zero(
                nxt(COL_POS + k)
                    - p[P_POS_KEEP].clone() * cur(COL_POS + k)
                    - p[P_W[k]].clone() * bit0.clone(),
            );
        }

        builder.assert_zero(p[P_DUMMY_KEEP].clone() * (nxt(COL_DUMMY) - dummy));

        // ---- balance: inputs + pub_in = outputs + pub_out, as integers ----
        // On the last row the bit columns hold the carries between 16-bit limbs.
        // Each carry lies in [-3, 2] and is written as b0 + b1 - b2 - b3 - b4.
        let carry = |limb: usize| -> AB::Expr {
            let at = COL_BITS + 5 * limb;
            cur(at) + cur(at + 1) - cur(at + 2) - cur(at + 3) - cur(at + 4)
        };
        let two_16 = F::from_u32(1 << 16);
        let mut carry_in = AB::Expr::ZERO;
        for limb in 0..4 {
            let carry_out = if limb < 3 {
                carry(limb)
            } else {
                AB::Expr::ZERO
            };
            // Checked on the last row of the schedule (and so of every
            // repetition of it), not merely on the last row of the trace.
            builder.assert_zero(
                (AB::Expr::ONE - p[P_NOT_LAST].clone())
                    * (cur(COL_ACC + limb) + public[PUB_IN + limb].clone()
                        - public[PUB_OUT + limb].clone()
                        + carry_in
                        - carry_out.clone() * two_16),
            );
            carry_in = carry_out;
        }
    }
}

fn full_round<AB: AirBuilder<F = F>>(
    builder: &mut AB,
    state: &mut [AB::Expr; WIDTH],
    constants: &[F; WIDTH],
    post: impl Fn(usize) -> AB::Expr,
) {
    for (s, rc) in state.iter_mut().zip(constants) {
        *s = (s.clone() + *rc).cube();
    }
    <Layers as GenericPoseidon2LinearLayers<WIDTH>>::external_linear_layer(state);
    for (i, s) in state.iter_mut().enumerate() {
        let committed = post(i);
        builder.assert_eq(s.clone(), committed.clone());
        *s = committed;
    }
}
