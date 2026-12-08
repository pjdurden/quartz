//! Witness types, the hash relations of the statement, and trace generation.

use std::collections::BTreeMap;

use p3_field::PrimeCharacteristicRing;
use p3_matrix::dense::RowMajorMatrix;
use rand::RngExt;

use crate::F;
use crate::layout::*;
use crate::poseidon::{Digest, compress, join, permute_into_row};

#[derive(Clone)]
pub struct InputNote {
    /// Spend key seed.
    pub sk: Digest,
    pub value: u64,
    pub rseed: Digest,
    pub position: u32,
    pub path: [Digest; DEPTH],
    /// A dummy input has value 0 and its Merkle root is not checked.
    pub dummy: bool,
}

#[derive(Clone)]
pub struct OutputNote {
    pub owner: Digest,
    pub value: u64,
    pub rseed: Digest,
}

#[derive(Clone)]
pub struct Payment {
    pub inputs: [InputNote; 2],
    pub outputs: [OutputNote; 2],
    pub fee: u64,
    pub asset: Digest,
    pub anchor: Digest,
    pub tx_hash: Digest,
}

fn tagged(elements: &[F]) -> Digest {
    let mut out = [F::ZERO; DIGEST];
    out[..elements.len()].copy_from_slice(elements);
    out
}

fn limbs(value: u64) -> [u32; 4] {
    core::array::from_fn(|i| ((value >> (16 * i)) & 0xffff) as u32)
}

fn value_digest(value: u64) -> Digest {
    tagged(&limbs(value).map(F::from_u32))
}

pub fn spend_auth_key(sk: Digest) -> Digest {
    compress(sk, tagged(&[F::from_u32(DOM_AK)]))
}

pub fn nullifier_key(sk: Digest) -> Digest {
    compress(sk, tagged(&[F::from_u32(DOM_NK)]))
}

/// The value a note is addressed to.
pub fn owner(sk: Digest) -> Digest {
    compress(spend_auth_key(sk), nullifier_key(sk))
}

pub fn note_commitment(owner: Digest, asset: Digest, value: u64, rseed: Digest) -> Digest {
    compress(compress(owner, asset), compress(rseed, value_digest(value)))
}

fn position_digest(position: u32) -> Digest {
    tagged(&[
        F::from_u32(position & 0xffff),
        F::from_u32(position >> 16),
        F::from_u32(DOM_NF),
    ])
}

pub fn nullifier(sk: Digest, commitment: Digest, position: u32) -> Digest {
    compress(
        nullifier_key(sk),
        compress(commitment, position_digest(position)),
    )
}

/// A sparse binary Merkle tree of depth `DEPTH` with all-zero empty leaves.
#[derive(Default)]
pub struct SparseTree {
    leaves: BTreeMap<u64, Digest>,
}

impl SparseTree {
    pub fn insert(&mut self, position: u32, commitment: Digest) {
        self.leaves.insert(position as u64, commitment);
    }

    /// Returns the root and the authentication path of each requested position.
    pub fn root_and_paths(&self, positions: &[u32]) -> (Digest, Vec<[Digest; DEPTH]>) {
        let mut paths = vec![[[F::ZERO; DIGEST]; DEPTH]; positions.len()];
        let mut level = self.leaves.clone();
        let mut empty = [F::ZERO; DIGEST];
        for depth in 0..DEPTH {
            for (path, &position) in paths.iter_mut().zip(positions) {
                let sibling = ((position as u64) >> depth) ^ 1;
                path[depth] = level.get(&sibling).copied().unwrap_or(empty);
            }
            let mut parents = BTreeMap::new();
            for &index in level.keys() {
                let parent = index >> 1;
                parents.entry(parent).or_insert_with(|| {
                    let left = level.get(&(2 * parent)).copied().unwrap_or(empty);
                    let right = level.get(&(2 * parent + 1)).copied().unwrap_or(empty);
                    compress(left, right)
                });
            }
            level = parents;
            empty = compress(empty, empty);
        }
        (level.get(&0).copied().unwrap_or(empty), paths)
    }
}

impl Payment {
    pub fn nullifiers(&self) -> [Digest; 2] {
        core::array::from_fn(|i| {
            let note = &self.inputs[i];
            let cm = note_commitment(owner(note.sk), self.asset, note.value, note.rseed);
            nullifier(note.sk, cm, note.position)
        })
    }

    pub fn output_commitments(&self) -> [Digest; 2] {
        core::array::from_fn(|i| {
            let note = &self.outputs[i];
            note_commitment(note.owner, self.asset, note.value, note.rseed)
        })
    }

    pub fn public_values(&self) -> Vec<F> {
        let mut public = vec![F::ZERO; NUM_PUBLIC];
        public[PUB_ANCHOR..PUB_ANCHOR + DIGEST].copy_from_slice(&self.anchor);
        for (i, nf) in self.nullifiers().iter().enumerate() {
            public[PUB_NF[i]..PUB_NF[i] + DIGEST].copy_from_slice(nf);
        }
        for (i, cm) in self.output_commitments().iter().enumerate() {
            public[PUB_CM[i]..PUB_CM[i] + DIGEST].copy_from_slice(cm);
        }
        for (i, limb) in limbs(self.fee).into_iter().enumerate() {
            public[PUB_FEE + i] = F::from_u32(limb);
        }
        public[PUB_ASSET..PUB_ASSET + DIGEST].copy_from_slice(&self.asset);
        public[PUB_TXHASH..PUB_TXHASH + DIGEST].copy_from_slice(&self.tx_hash);
        public
    }

    /// Builds the execution trace. The trace is produced even for a false
    /// statement (it will then fail the constraints), which the tests rely on.
    pub fn trace(&self, rows: usize) -> RowMajorMatrix<F> {
        let schedule = schedule(rows);
        let mut values = vec![F::ZERO; rows * NUM_COLS];
        let mut hash_row = |row: usize, left: Digest, right: Digest| -> Digest {
            let slice = &mut values[row * NUM_COLS..(row + 1) * NUM_COLS];
            let out = permute_into_row(join(left, right), slice);
            core::array::from_fn(|i| out[i])
        };
        let mut bits: Vec<(usize, usize)> = Vec::new(); // (row, bit index) set to 1
        let mut dummy_rows: Vec<usize> = Vec::new();

        for (input, note) in self.inputs.iter().enumerate() {
            let base = input * INPUT_ROWS;
            let ak = hash_row(base + IN_AK, note.sk, tagged(&[F::from_u32(DOM_AK)]));
            let nk = hash_row(base + IN_NK, note.sk, tagged(&[F::from_u32(DOM_NK)]));
            let owner = hash_row(base + IN_OWNER, ak, nk);
            let h1 = hash_row(base + IN_H1, owner, self.asset);
            let h2 = hash_row(base + IN_H2, note.rseed, value_digest(note.value));
            bits.extend((0..64).filter(|b| (note.value >> b) & 1 == 1).map(|b| (base + IN_H2, b)));
            let cm = hash_row(base + IN_CM, h1, h2);

            let mut node = cm;
            for depth in 0..DEPTH {
                let row = base + IN_MERKLE + depth;
                let sibling = note.path[depth];
                node = if (note.position >> depth) & 1 == 0 {
                    hash_row(row, node, sibling)
                } else {
                    bits.push((row, 0));
                    hash_row(row, sibling, node)
                };
            }
            let cmpos = hash_row(base + IN_CMPOS, cm, position_digest(note.position));
            let _nf = hash_row(base + IN_NF, nk, cmpos);

            if note.dummy {
                dummy_rows.extend(base + IN_H2..base + IN_CMPOS);
            }
        }

        for (output, note) in self.outputs.iter().enumerate() {
            let base = OUTPUT_BASE + output * OUTPUT_ROWS;
            let h1 = hash_row(base, note.owner, self.asset);
            let h2 = hash_row(base + 1, note.rseed, value_digest(note.value));
            bits.extend((0..64).filter(|b| (note.value >> b) & 1 == 1).map(|b| (base + 1, b)));
            let _cm = hash_row(base + 2, h1, h2);
        }

        for row in OUTPUT_BASE + 2 * OUTPUT_ROWS..rows {
            let _ = hash_row(row, [F::ZERO; DIGEST], [F::ZERO; DIGEST]);
        }

        for (row, bit) in bits {
            values[row * NUM_COLS + COL_BITS + bit] = F::ONE;
        }
        for row in dummy_rows {
            values[row * NUM_COLS + COL_DUMMY] = F::ONE;
        }

        // Registers, balance and position follow the fixed schedule.
        for row in 0..rows - 1 {
            let (head, tail) = values.split_at_mut((row + 1) * NUM_COLS);
            let local = &head[row * NUM_COLS..];
            let next = &mut tail[..NUM_COLS];
            for i in 0..DIGEST {
                let out = local[COL_OUT + i];
                next[COL_REG_A + i] = if schedule[P_LOAD_A][row] == F::ONE {
                    out
                } else {
                    local[COL_REG_A + i]
                };
                next[COL_REG_B + i] = if schedule[P_LOAD_B][row] == F::ONE {
                    out
                } else {
                    local[COL_REG_B + i]
                };
            }
            for limb in 0..4 {
                next[COL_ACC + limb] = local[COL_ACC + limb]
                    + schedule[P_VSIGN][row] * local[COL_IN + DIGEST + limb];
            }
            next[COL_POS] = schedule[P_POS_KEEP][row] * local[COL_POS]
                + schedule[P_W_LO][row] * local[COL_BITS];
            next[COL_POS + 1] = schedule[P_POS_KEEP][row] * local[COL_POS + 1]
                + schedule[P_W_HI][row] * local[COL_BITS];
        }

        // Carries of the limb-wise balance equation, on the last row.
        let fee = limbs(self.fee);
        let last = (rows - 1) * NUM_COLS;
        let mut carry: i64 = 0;
        for limb in 0..3 {
            let shift = 16 * limb;
            let lane = |v: u64| ((v >> shift) & 0xffff) as i64;
            let diff = lane(self.inputs[0].value) + lane(self.inputs[1].value)
                - lane(self.outputs[0].value)
                - lane(self.outputs[1].value)
                - fee[limb] as i64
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
}

/// A random valid payment: two real inputs in a tree that also holds other
/// notes, two outputs, and a fee.
pub fn sample_payment(rng: &mut impl rand::Rng) -> Payment {
    let mut digest = || -> Digest { core::array::from_fn(|_| F::from_u32(rng.random::<u32>() >> 2)) };
    let asset = digest();
    let sks = [digest(), digest()];
    let rseeds = [digest(), digest()];
    let values = [700_000_000_123u64, 65_535_999_877u64];
    let positions = [5u32, 0x8001_0003u32];

    let mut tree = SparseTree::default();
    for filler in [0u32, 1, 4, 6, 77, 0x8001_0002, 0xffff_ffff] {
        tree.insert(filler, digest());
    }
    for i in 0..2 {
        tree.insert(
            positions[i],
            note_commitment(owner(sks[i]), asset, values[i], rseeds[i]),
        );
    }
    let (anchor, paths) = tree.root_and_paths(&positions);

    let fee = 2_500u64;
    let pay = 123_456_789_012u64;
    let change = values[0] + values[1] - fee - pay;
    Payment {
        inputs: core::array::from_fn(|i| InputNote {
            sk: sks[i],
            value: values[i],
            rseed: rseeds[i],
            position: positions[i],
            path: paths[i],
            dummy: false,
        }),
        outputs: [
            OutputNote { owner: owner(digest()), value: pay, rseed: digest() },
            OutputNote { owner: owner(sks[0]), value: change, rseed: digest() },
        ],
        fee,
        asset,
        anchor,
        tx_hash: digest(),
    }
}
