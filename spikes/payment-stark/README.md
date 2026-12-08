# Payment proof spike

A standalone zero-knowledge STARK for the v1 payment statement (2 inputs, 2 outputs,
one asset), built to decide the proof stack. It is not wired into the chain and its
hash layout is not the final note format.

## Statement

Public: Merkle anchor, two nullifiers, two output commitments, fee, asset id, transaction hash.

The proof shows, without revealing notes, keys or positions:

- each input note commitment opens to `(owner, asset, value, rseed)` and sits in the
  depth-32 commitment tree under the anchor (skipped for a dummy input, which must have value 0);
- the prover knows the spend key behind each input's owner;
- each nullifier is derived from that key's nullifier key, the commitment and its position;
- each output commitment is well formed;
- all values are 64-bit and `inputs = outputs + fee` as integers (no wrap-around).

The transaction hash has no constraint; it is bound by the Fiat-Shamir transcript, so a
proof cannot be moved to another transaction.

## Construction

- Plonky3 `uni-stark` at a pinned revision, KoalaBear field, degree-5 challenge field (155 bits).
- One Poseidon2 (width 16) permutation per row, 91 rows used out of 128; 251 columns;
  a fixed schedule in periodic columns wires the rows together. Constraint degree 3.
- Hiding FRI (`HidingFriPcs` + salted Merkle trees) with Keccak, randomness from the OS.

## Results

Apple-silicon laptop, release build, mean of 10 runs (`cargo run --release --bin bench`).
"Proven" and "conj." are the security bits Plonky3's own estimator reports for the instance.

| rows | blowup | queries | grinding bits | proof size | prove | verify | proven | conj. |
|-----:|-------:|--------:|--------------:|-----------:|------:|-------:|-------:|------:|
| 128 | 8  | 54  | 16 | 146 kB | 18 ms | 6.4 ms | 96  | 128 |
| 128 | 16 | 54  | 16 | 153 kB | 30 ms | 6.4 ms | 119 | 128 |
| 256 | 16 | 60  | 16 | 183 kB | 44 ms | 6.5 ms | 121 | 128 |
| 256 | 8  | 80  | 16 | 220 kB | 30 ms | 6.7 ms | 122 | 128 |
| 256 | 4  | 118 | 16 | 296 kB | 23 ms | 6.7 ms | 122 | 128 |
| 256 | 32 | 118 | 16 | 349 kB | 73 ms | 6.9 ms | 128 | 128 |
| 512 | 4  | 246 | 16 | 612 kB | 32 ms | 7.7 ms | 128 | 128 |

Findings:

- A degree-4 challenge field (124 bits) caps security near 100 bits whatever the FRI
  parameters; degree 5 is needed.
- The hiding commitment needs `2 * (queries + 10)` trace rows, so 128 rows allow at most
  54 queries. More queries mean padding the trace, which roughly doubles the proof.
- Proving and verifying are fast. Proof size is the cost: about 150 kB per transaction
  against a few hundred bytes for the Groth16 proofs it replaces.

## Limits of this spike

- Hash layout is provisional: no domain separation between leaves and tree nodes, no
  address diversification, asset id is public.
- Fee limbs are public values; the verifier must check each is below 2^16.
- Keccak Merkle trees make the proof cheap to verify natively but not to recurse.
- Plonky3's hiding FRI is recent and we have not established that it has been audited.
  The zero-knowledge property here rests on it and on OS randomness.
- Not constant-time; no side-channel review.

## Run

    cargo test --release
    cargo run --release --bin bench
