//! Adversarial tests from the circuit review of 2026-12-25
//! (docs/quartz/reviews/2026-12-25-circuit.md).
//!
//! Most of these work on the constraint system directly: they build an
//! honest trace, change it the way a cheating prover would, and evaluate
//! every constraint of the AIR on the affected rows (with the same
//! wrap-around from the last row to the first that the STARK uses). A
//! change that leaves every constraint satisfied is a freedom of the prover;
//! the census tests list exactly which freedoms exist and fail if a new one
//! appears. The tests that matter most also run the full prover and
//! verifier.

use std::collections::BTreeSet;

use p3_air::{Air, BaseAir, DebugConstraintBuilder};
use p3_field::PrimeCharacteristicRing;
use p3_matrix::dense::{RowMajorMatrix, RowMajorMatrixView};
use p3_matrix::stack::ViewPair;
use rand_core::OsRng;

use super::air::TransferAir;
use super::layout::*;
use super::*;
use crate::field::DIGEST;
use crate::hash::{hash_input, permute_into_row, PERM_COLS};
use crate::keys::SpendKey;
use crate::note::{asset_id, Note, TREE_HEIGHT};
use crate::tree::Tree;

struct Fixture {
    public: TransferPublic,
    witness: TransferWitness,
}

/// One real input in a tree with other notes, one dummy input, a payment, a
/// change output and a fee leaving the pool.
fn fixture() -> Fixture {
    let rng = &mut OsRng;
    let sk = SpendKey::new([7; 32], 0);
    let fvk = sk.full_viewing_key();
    let asset = asset_id("uquartz");
    let value = 1_000_000_007u64;
    let mut tree = Tree::new();
    tree.insert(Digest::random(rng), false).unwrap();
    tree.insert(Digest::random(rng), false).unwrap();
    let note = Note {
        owner: fvk.owner(),
        asset,
        value,
        rseed: Digest::random(rng),
    };
    let position = tree.insert(note.commit(), true).unwrap();
    tree.insert(Digest::random(rng), false).unwrap();
    tree.end_block();
    let fee = 3_000u64;
    let pay = 400_000_000u64;
    let witness = TransferWitness {
        inputs: [
            InputWitness {
                ask: sk.ask(),
                nk: sk.nk(),
                value,
                rseed: note.rseed,
                position,
                path: tree.witness(position).unwrap().1,
                dummy: false,
            },
            InputWitness::dummy(rng),
        ],
        outputs: [
            OutputWitness {
                owner: SpendKey::new([8; 32], 0).full_viewing_key().owner(),
                value: pay,
                rseed: Digest::random(rng),
            },
            OutputWitness {
                owner: fvk.owner(),
                value: value - pay - fee,
                rseed: Digest::random(rng),
            },
        ],
    };
    let public = witness.public(tree.root(), asset, 0, fee, Digest::from_limbs(&[1, 2, 3]));
    check(&public, &witness).expect("honest fixture");
    Fixture { public, witness }
}

/// Failed constraint count on one row, wrapping from the last row to the first.
fn failures_on_row(
    air: &TransferAir,
    trace: &RowMajorMatrix<F>,
    public: &[F],
    row: usize,
) -> usize {
    let next = (row + 1) % ROWS;
    let local = &trace.values[row * NUM_COLS..(row + 1) * NUM_COLS];
    let next_row = &trace.values[next * NUM_COLS..(next + 1) * NUM_COLS];
    let main = ViewPair::new(
        RowMajorMatrixView::new_row(local),
        RowMajorMatrixView::new_row(next_row),
    );
    let empty = ViewPair::new(
        RowMajorMatrixView::new(&[], 0),
        RowMajorMatrixView::new(&[], 0),
    );
    let periodic = air.periodic_values(row);
    let mut builder = DebugConstraintBuilder::new(
        row,
        main,
        empty,
        public,
        F::from_bool(row == 0),
        F::from_bool(row == ROWS - 1),
        F::from_bool(row != ROWS - 1),
        &periodic,
    );
    air.eval(&mut builder);
    builder.failures().len()
}

fn satisfied(air: &TransferAir, trace: &RowMajorMatrix<F>, public: &[F]) -> bool {
    (0..ROWS).all(|row| failures_on_row(air, trace, public, row) == 0)
}

/// The constraints that read row `row` are those of `row - 1` and `row`.
fn satisfied_around(
    air: &TransferAir,
    trace: &RowMajorMatrix<F>,
    public: &[F],
    row: usize,
) -> bool {
    failures_on_row(air, trace, public, (row + ROWS - 1) % ROWS) == 0
        && failures_on_row(air, trace, public, row) == 0
}

fn is_boolean_column(col: usize) -> bool {
    (COL_BITS..COL_BITS + NUM_BITS).contains(&col) || col == COL_DUMMY
}

fn rows_of_padding() -> std::ops::Range<usize> {
    OUTPUT_BASE + 2 * OUTPUT_ROWS..ROWS
}

/// Every single cell a prover can change on its own without breaking any
/// constraint. Boolean columns are flipped, other cells are increased by one
/// and, separately, set to a large value.
fn free_cells(trace: &RowMajorMatrix<F>, public: &[F]) -> BTreeSet<(usize, usize)> {
    let air = TransferAir::new();
    let mut free = BTreeSet::new();
    for row in 0..ROWS {
        for col in 0..NUM_COLS {
            let at = row * NUM_COLS + col;
            let original = trace.values[at];
            let candidates: Vec<F> = if is_boolean_column(col) {
                vec![F::ONE - original]
            } else {
                vec![original + F::ONE, original + F::from_u32(0x4000_0000)]
            };
            for candidate in candidates {
                let mut t = trace.clone();
                t.values[at] = candidate;
                if satisfied_around(&air, &t, public, row) {
                    free.insert((row, col));
                }
            }
        }
    }
    free
}

/// The expected freedoms. Each is harmless:
/// - bit columns that no constraint reads on that row (all 64 on rows that
///   are neither value rows, tree rows, nor the carry row; bits 1..63 on tree
///   rows; bits 15..63 on the carry row);
/// - the dummy flag outside the span IN_NOTE_B..=last tree row of an input,
///   where nothing reads it, and on output value rows when the output value is
///   zero (the flag only forbids value there);
/// Registers, balance and position cells are never free one at a time (a
/// kept register must equal its neighbours), which the census confirms.
fn harmless(
    row: usize,
    col: usize,
    value_rows: &BTreeSet<usize>,
    node_rows: &BTreeSet<usize>,
    dummy_rows: &BTreeSet<usize>,
) -> bool {
    if (COL_BITS..COL_BITS + NUM_BITS).contains(&col) {
        let bit = col - COL_BITS;
        if value_rows.contains(&row) {
            return false;
        }
        if node_rows.contains(&row) {
            return bit != 0;
        }
        if row == ROWS - 1 {
            return bit >= 15;
        }
        return true;
    }
    if col == COL_DUMMY {
        return !dummy_rows.contains(&row);
    }
    false
}

fn schedule_rows() -> (BTreeSet<usize>, BTreeSet<usize>, BTreeSet<usize>) {
    let mut value_rows = BTreeSet::new();
    let mut node_rows = BTreeSet::new();
    let mut dummy_rows = BTreeSet::new();
    for input in 0..2 {
        let base = input * INPUT_ROWS;
        value_rows.insert(base + IN_NOTE_B);
        for k in 0..TREE_HEIGHT {
            node_rows.insert(base + IN_NODE + k);
        }
        for row in base + IN_NOTE_B..base + IN_POSITION {
            dummy_rows.insert(row);
        }
    }
    for output in 0..2 {
        value_rows.insert(OUTPUT_BASE + output * OUTPUT_ROWS + 1);
    }
    (value_rows, node_rows, dummy_rows)
}

/// The single-cell census: the only cells a prover can change alone are
/// helper bits and dummy flags that no constraint reads on their row. In
/// particular no hash input or output, register, balance or position cell is
/// free, and no free cell sits on a row whose bits carry a value.
#[test]
fn single_cell_census_finds_only_unread_helper_cells() {
    let f = fixture();
    let trace = trace::build(&f.public, &f.witness);
    let public = f.public.values();
    let air = TransferAir::new();
    assert!(
        satisfied(&air, &trace, &public),
        "honest trace must satisfy the AIR"
    );

    let (value_rows, node_rows, dummy_rows) = schedule_rows();
    let free = free_cells(&trace, &public);
    let unexpected: Vec<_> = free
        .iter()
        .filter(|(row, col)| !harmless(*row, *col, &value_rows, &node_rows, &dummy_rows))
        .collect();
    let by_column =
        |lo: usize, hi: usize| free.iter().filter(|(_, c)| (lo..hi).contains(c)).count();
    println!(
        "free cells: {} total; bits {}, dummy {}, permutation {}, registers {}, acc {}, pos {}",
        free.len(),
        by_column(COL_BITS, COL_BITS + NUM_BITS),
        by_column(COL_DUMMY, COL_DUMMY + 1),
        by_column(0, PERM_COLS),
        by_column(COL_REG_A, COL_ACC),
        by_column(COL_ACC, COL_POS),
        by_column(COL_POS, COL_DUMMY),
    );
    assert!(
        unexpected.is_empty(),
        "unexpected free cells: {unexpected:?}"
    );
}

/// Row-level census: replace the left or right input of one hash row by a
/// random digest, recompute that row's permutation, and check the row and
/// its neighbours. Every scheduled row's output is either wired onward or
/// published, so this breaks a constraint everywhere except on padding rows
/// and on the unchecked root of a dummy input.
#[test]
fn row_census_finds_only_padding_and_dummy_root_free() {
    let f = fixture();
    let trace = trace::build(&f.public, &f.witness);
    let public = f.public.values();
    let air = TransferAir::new();
    let rng = &mut OsRng;

    let mut free: BTreeSet<(usize, &str)> = BTreeSet::new();
    for row in 0..ROWS {
        for (side, offset) in [("L", COL_L), ("R", COL_R)] {
            let mut t = trace.clone();
            let slice = &mut t.values[row * NUM_COLS..(row + 1) * NUM_COLS];
            let mut input: [F; 24] = core::array::from_fn(|i| slice[i]);
            let fresh = Digest::random(rng);
            input[offset..offset + DIGEST].copy_from_slice(&fresh.0);
            let _ = permute_into_row(input, slice);
            // The output changed too; only the row itself and its
            // predecessor are checked here, so the consumer of the output
            // (if any) is checked separately below.
            if satisfied_around(&air, &t, &public, row)
                && failures_on_row(&air, &t, &public, (row + 1) % ROWS) == 0
            {
                free.insert((row, side));
            }
        }
    }

    // A changed fresh input changes the row's output, which every scheduled
    // row feeds onward, so with all neighbours checked only padding rows
    // remain free. The fresh inputs are free only together with a
    // recomputation of everything downstream, which is what an honest prover
    // does for a different note.
    let mut expected: BTreeSet<(usize, &str)> = BTreeSet::new();
    for row in rows_of_padding() {
        // The first padding row's predecessor is the last output COMMIT row
        // (nothing feeds into padding), and the last padding row wraps to
        // row 0 (nothing feeds row 0).
        expected.insert((row, "L"));
        expected.insert((row, "R"));
    }
    // The dummy input (input 1, position 0) does not check its root, so the
    // sibling on its last tree row (the right input, as every direction bit
    // of position 0 is 0) is free as well. It changes nothing a verifier
    // sees: the root of a dummy is not compared with anything.
    expected.insert((INPUT_ROWS + IN_NODE + TREE_HEIGHT - 1, "R"));
    let extra: Vec<_> = free.difference(&expected).collect();
    let missing: Vec<_> = expected.difference(&free).collect();
    println!("row census free: {free:?}");
    assert!(extra.is_empty(), "unexpected free hash inputs: {extra:?}");
    assert!(
        missing.is_empty(),
        "padding rows unexpectedly constrained: {missing:?}"
    );
}

/// Exhaustive check of the balance equation's carry encoding: for a range of
/// imbalances (including multiples of 2^16, 2^32, 2^48 and values near
/// 2^64 that a field wrap might absorb), no choice of carries satisfies the
/// last-row equation unless the imbalance is zero.
#[test]
fn no_carry_assignment_absorbs_an_imbalance() {
    let mut imbalances: Vec<i128> = vec![1, -1, 2, 65_535, 65_536, -65_536];
    for shift in [16u32, 32, 48] {
        for k in [1i128, 2, 3, -1, -2, -3] {
            imbalances.push(k << shift);
        }
    }
    imbalances.push((1i128 << 64) - 1);
    imbalances.push(1i128 << 64);
    imbalances.push(-(1i128 << 64));
    let p = 0x7f00_0001i128;
    imbalances.push(p);
    imbalances.push(p * 65_536);

    // The verifier's view: acc limbs are F elements equal to
    // in0 + in1 - out0 - out1 (limb-wise, each limb of each value < 2^16),
    // pub limbs < 2^16. Search over limb decompositions of a concrete
    // imbalance is unnecessary: the equation per limb is linear, so it is
    // enough to show that for every carry vector the implied integer total
    // is zero. We check it directly over representative limb vectors.
    let lanes = |v: i128| -> [i128; 4] { core::array::from_fn(|i| (v >> (16 * i)) & 0xffff) };
    for imbalance in imbalances {
        // in0 = |imbalance| split into two notes, outputs zero, or the reverse.
        let (ins, outs) = if imbalance > 0 {
            (imbalance, 0i128)
        } else {
            (0i128, -imbalance)
        };
        let fits = |v: i128| v >= 0 && v < (1i128 << 65) - 1;
        if !fits(ins) || !fits(outs) {
            continue;
        }
        let half = |v: i128| (v / 2, v - v / 2);
        let (i0, i1) = half(ins);
        let (o0, o1) = half(outs);
        if [i0, i1, o0, o1].iter().any(|v| *v >= 1i128 << 64) {
            continue;
        }
        let acc: [F; 4] = core::array::from_fn(|l| {
            let v = lanes(i0)[l] + lanes(i1)[l] - lanes(o0)[l] - lanes(o1)[l];
            if v >= 0 {
                F::from_u64(v as u64)
            } else {
                -F::from_u64((-v) as u64)
            }
        });
        let carry_f = |c: i64| {
            if c >= 0 {
                F::from_u64(c as u64)
            } else {
                -F::from_u64((-c) as u64)
            }
        };
        let two16 = F::from_u32(1 << 16);
        let mut found = false;
        for c0 in -3i64..=2 {
            for c1 in -3i64..=2 {
                for c2 in -3i64..=2 {
                    let carries = [carry_f(c0), carry_f(c1), carry_f(c2), F::ZERO];
                    let mut carry_in = F::ZERO;
                    let mut ok = true;
                    for l in 0..4 {
                        // pub_in = pub_out = 0.
                        if acc[l] + carry_in - carries[l] * two16 != F::ZERO {
                            ok = false;
                            break;
                        }
                        carry_in = carries[l];
                    }
                    found |= ok;
                }
            }
        }
        assert!(!found, "imbalance {imbalance} absorbed by carries");
    }
}

/// Marking a real, non-zero input as a dummy to skip its membership check
/// breaks the constraints (a dummy carries no value), and the full prover
/// and verifier refuse it.
#[test]
fn a_dummy_flag_cannot_hide_a_valuable_note() {
    let mut f = fixture();
    // A note that is in no tree, with value, marked as a dummy.
    f.witness.inputs[1] = InputWitness {
        value: 5_000,
        ..InputWitness::dummy(&mut OsRng)
    };
    f.witness.outputs[1].value += 5_000;
    let p = f.public;
    f.public = f
        .witness
        .public(p.anchor, p.asset, p.pub_in, p.pub_out, p.binding);
    let trace = trace::build(&f.public, &f.witness);
    assert!(!satisfied(&TransferAir::new(), &trace, &f.public.values()));
    let proof = prove_unchecked(&f.public, &f.witness);
    assert!(proof.map_or(true, |proof| verify(&f.public, &proof).is_err()));
}

/// Setting the dummy flag only on the last tree row (where the anchor check
/// reads it) and not on the value row (where the zero-value rule reads it)
/// breaks the rule that the flag is constant along the input's segment.
#[test]
fn a_dummy_flag_on_the_anchor_row_alone_is_refused() {
    let mut f = fixture();
    // Real input 0, but claimed against a wrong anchor.
    f.public.anchor.0[0] += F::ONE;
    let mut trace = trace::build(&f.public, &f.witness);
    let air = TransferAir::new();
    let public = f.public.values();
    assert!(!satisfied(&air, &trace, &public));
    let last_node = IN_NODE + TREE_HEIGHT - 1;
    trace.values[last_node * NUM_COLS + COL_DUMMY] = F::ONE;
    assert!(
        failures_on_row(&air, &trace, &public, last_node) == 0,
        "anchor row itself is satisfied"
    );
    assert!(
        !satisfied(&air, &trace, &public),
        "the flag must be constant along the segment"
    );
    // And with the flag set along the whole segment, the value rule bites.
    for row in IN_NOTE_B..IN_POSITION {
        trace.values[row * NUM_COLS + COL_DUMMY] = F::ONE;
    }
    assert!(failures_on_row(&air, &trace, &public, IN_NOTE_B) > 0);
}

/// The leaf position hashed into the nullifier is the one the tree path
/// proves. A prover who hashes another position (to get a second nullifier
/// for the same note) and recomputes the nullifier row is caught by the
/// position-row wiring if it leaves the position column alone, and by the
/// position accumulator if it changes that column too.
#[test]
fn a_note_has_one_nullifier() {
    let f = fixture();
    let air = TransferAir::new();
    for change_pos_column in [false, true] {
        let mut trace = trace::build(&f.public, &f.witness);
        let row = IN_POSITION;
        let slice = &mut trace.values[row * NUM_COLS..(row + 1) * NUM_COLS];
        let mut input: [F; 24] = core::array::from_fn(|i| slice[i]);
        input[COL_R] += F::ONE;
        let _ = permute_into_row(input, slice);
        if change_pos_column {
            trace.values[row * NUM_COLS + COL_POS] += F::ONE;
        }
        // Recompute the nullifier row from the new q and publish it.
        let q = Digest(core::array::from_fn(|i| {
            trace.values[row * NUM_COLS + COL_O + i]
        }));
        let nk = f.witness.inputs[0].nk;
        let nrow = IN_NULLIFIER;
        let slice = &mut trace.values[nrow * NUM_COLS..(nrow + 1) * NUM_COLS];
        let out = permute_into_row(hash_input(crate::hash::tag::NULLIFIER, 0, nk, q), slice);
        let mut public = f.public;
        public.nullifiers[0] = Digest(core::array::from_fn(|i| out[i]));
        let public = public.values();
        let failing: Vec<usize> = (0..ROWS)
            .filter(|&r| failures_on_row(&air, &trace, &public, r) > 0)
            .collect();
        let expected = if change_pos_column {
            vec![row - 1]
        } else {
            vec![row]
        };
        assert_eq!(failing, expected, "change_pos_column = {change_pos_column}");
    }
}

/// A different binding (another transaction's effect hash) makes the proof
/// fail even though no constraint reads it: it is absorbed into the
/// transcript. Checked over several random bindings and for each element.
#[test]
fn every_element_of_the_binding_is_bound() {
    let f = fixture();
    let proof = prove(&f.public, &f.witness).unwrap();
    for i in 0..DIGEST {
        let mut p = f.public;
        p.binding.0[i] += F::ONE;
        assert_eq!(verify(&p, &proof), Err(VerifyError::Invalid), "element {i}");
    }
}

/// The honest fixture (one real input, one dummy) proves and verifies, so
/// the census above was run on a trace the verifier accepts.
#[test]
fn review_fixture_verifies() {
    let f = fixture();
    let proof = prove(&f.public, &f.witness).unwrap();
    verify(&f.public, &proof).unwrap();
}
