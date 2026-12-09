# Quartz v1 protocol specification

Status: draft. This document replaces the cryptographic parts of the Penumbra protocol
spec (`docs/protocol`) for this fork. Where it is silent, the stripped Penumbra code is
the reference. Items marked **Open** are undecided; items marked **Deferred** are
deliberately left out of v1.

## 1. Scope and security goals

Quartz v1 is a proof-of-stake chain with one native staking token, private transfers,
and open delegation. Validators check every transfer without learning sender, receiver
or amount.

Every cryptographic mechanism must resist an attacker with a large quantum computer,
including one who records traffic and chain data today and attacks it later. Targets:

| Property | Target |
|---|---|
| Proof soundness | 128 bits conjectured, at least 115 bits proven |
| Hash collision resistance (in-circuit) | 124 bits classical |
| Note confidentiality | NIST level 3 KEM, hybrid with X25519 |
| Validator and identity signatures | NIST level 3 (ML-DSA-65) |
| Symmetric encryption | 256-bit keys |

Nothing in the protocol relies on discrete logarithms, pairings or factoring for
security. X25519 appears only inside a hybrid whose security holds if either half does.

## 2. Primitives

### 2.1 Field and digests

`F` is the KoalaBear field, `p = 2^31 - 2^24 + 1`. A **digest** is 8 elements of `F`.
On the wire a digest is 32 bytes: each element as 4 bytes little-endian, canonical
(`< p`). Decoders reject non-canonical elements.

`to_field(bytes32)`: read 8 little-endian `u32` words, clear the top bit of each, reduce
mod `p`. Used only on outputs of a cryptographic hash.

### 2.2 In-circuit hash

`P` is the Poseidon2 permutation over `F` with width 24, S-box `x^3`, 8 full and 23
partial rounds, with the round constants and matrices of Plonky3 at the pinned revision
(`KOALABEAR_POSEIDON2_RC_24_*`). The constants are part of consensus and will be
vendored with test vectors.

Every in-circuit hash is one call to `P`, with a domain tag in the capacity:

    H(tag, aux; L, R) = P(L || R || tag || aux || 0^6)[0..8]

`L` and `R` are digests; shorter inputs are zero-padded to 8 elements, and each tag has
one fixed input layout. `aux` is 0 unless stated.

| Tag | Name | Use |
|---:|---|---|
| 1 | `AK` | `ak = H(1; ask, 0)` |
| 2 | `OWNER` | `owner = H(2; ak, nk)` |
| 3 | `NOTE_A` | `a = H(3; owner, asset)` |
| 4 | `NOTE_B` | `b = H(4; rseed, [v0, v1, v2, v3])` |
| 5 | `COMMIT` | `cm = H(5; a, b)` |
| 6 | `NODE` | tree node at height `aux` (1 to 48) |
| 7 | `POSITION` | `q = H(7; cm, [p0, p1, p2])` |
| 8 | `NULLIFIER` | `nf = H(8; nk, q)` |

`v0..v3` and `p0..p2` are 16-bit little-endian limbs of the value and position.

The proof spike used width 16 with no tags and measured 153 kB. The circuit as built,
with width 24 and 48 tree levels, produces proofs of about 177 kB (section 6.2).

### 2.3 Other primitives

| Purpose | Primitive |
|---|---|
| Key derivation, byte hashing | SHAKE256 with a label prefix |
| Transaction and effect hashing | BLAKE2b-512, personalised, as in Penumbra |
| Note key encapsulation | X-Wing (ML-KEM-768 + X25519) |
| Payload and memo encryption | ChaCha20-Poly1305 |
| Validator consensus and identity signatures | ML-DSA-65 (FIPS 204) |
| Proof system | STARK, section 6 |

Removed from Penumbra: decaf377, decaf377-rdsa, decaf377-ka, Groth16 over BLS12-377,
Poseidon377, Pedersen value commitments, the binding signature, fuzzy message detection.

## 3. Keys and addresses

All keys of an account derive from a 32-byte `seed` and an account index (BIP-39
mnemonic handling is unchanged from Penumbra).

    ask  = to_field(SHAKE256("quartz.ask" || seed || index))     spend secret
    nk   = to_field(SHAKE256("quartz.nk"  || seed || index))     nullifier key
    ovk  =          SHAKE256("quartz.ovk" || seed || index)[..32] outgoing viewing key
    (dk, ek) = XWing.KeyGen(SHAKE256("quartz.kem" || seed || index)[..32])
    ak    = H(AK; ask, 0)
    owner = H(OWNER; ak, nk)

| Key | Contents | Can do |
|---|---|---|
| Spend key | `seed` | everything |
| Full viewing key | `ak, nk, ovk, dk` | see incoming and outgoing notes, see which notes are spent |
| Incoming viewing key | `owner, dk` | see incoming notes only |
| Address | `owner, ek` | receive |

An address is 1248 bytes (32 for `owner`, 1216 for `ek`), encoded in Bech32m with prefix
`quartz`. This is about 2000 characters: addresses are copied or scanned, never typed.

Spend authority in v1 is knowledge of `ask`, proven inside the transfer proof. The
device that builds the proof therefore holds the spend secret.

- **Deferred**: diversified addresses. One account has one address; use several accounts
  for unlinkable addresses, at a scanning cost linear in the number of accounts.
- **Deferred**: separating proving from signing (hardware wallets, multisig). The
  `OWNER` hash leaves room for `ak` to become a commitment to a spend policy.

## 4. Notes, commitments and nullifiers

A note is `(owner, asset, value, rseed)`:

- `asset`: digest, `to_field(SHAKE256("quartz.asset" || denom))`;
- `value`: unsigned 64-bit integer. Amounts elsewhere in the code stay 128-bit; anything
  entering or leaving the shielded pool must fit in 64 bits;
- `rseed`: digest, uniformly random, chosen by the sender.

Commitment: `cm = H(COMMIT; H(NOTE_A; owner, asset), H(NOTE_B; rseed, value))`.

Nullifier of a note at tree position `pos`:
`nf = H(NULLIFIER; nk, H(POSITION; cm, pos))`.

The position makes nullifiers unique even if two notes have identical contents. Only the
holder of `nk` can link a nullifier to a note.

## 5. Commitment tree

The tree keeps the shape and semantics of Penumbra's tiered commitment tree: three tiers
(epoch, block, commitment), 16 bits of index each, so a position is 48 bits
`epoch || block || commitment`. Each tier is a **binary** tree of height 16, for a total
height of 48, instead of Penumbra's quaternary tiers of height 8.

- Leaf: the commitment `cm` itself.
- Node at height `h` (1 to 48): `H(NODE, h; left, right)`.
- Empty subtree: `E_0 = 0^8`, `E_h = H(NODE, h; E_{h-1}, E_{h-1})`.

Block and epoch roots, anchors, and the wallet's ability to skip whole blocks or epochs
by inserting their roots are unchanged. A transfer may use the root after any past block
as its anchor.

The tree is implemented in `quartz-crypto` as a sparse binary tree that keeps only the
paths the wallet asked to witness; the `quartz-tct` crate is now a thin layer over
it.

## 6. Transfer proof

### 6.1 Statement

A **transfer** moves value of a single asset: 2 inputs, 2 outputs, and a public amount
entering or leaving the shielded pool.

Public inputs:

| Name | Size | Meaning |
|---|---|---|
| `anchor` | digest | commitment tree root |
| `nf[0], nf[1]` | 2 digests | nullifiers of the inputs |
| `cm[0], cm[1]` | 2 digests | commitments of the outputs |
| `asset` | digest | the asset of all four notes |
| `pub_in` | 4 limbs | value entering the pool |
| `pub_out` | 4 limbs | value leaving the pool |
| `binding` | digest | `to_field` of the transaction's effect hash (section 8) |

Witness: for each input `ask, nk, value, rseed, pos`, the Merkle path and a `dummy`
flag; for each output `owner, value, rseed`.

The proof establishes:

1. For each input, `ak = H(AK; ask, 0)`, `owner = H(OWNER; ak, nk)`, and `cm` is the
   commitment of `(owner, asset, value, rseed)`.
2. For each input, either `dummy = 0` and `cm` is the leaf at `pos` under `anchor`, or
   `dummy = 1` and `value = 0`.
3. For each input, `nf[i]` is the nullifier of `cm` at `pos` under `nk`.
4. For each output, `cm[j]` is the commitment of `(owner, asset, value, rseed)`.
5. All values are below `2^64` and, as integers,
   `in[0] + in[1] + pub_in = out[0] + out[1] + pub_out`.

`binding` has no constraint. It is absorbed into the Fiat-Shamir transcript with the
other public inputs, so a proof is valid for exactly one transaction.

The verifier additionally checks that every digest is canonical and every limb of
`pub_in` and `pub_out` is below `2^16`.

Unused inputs are dummies with fresh random `ask` and `nk` (so their nullifiers are
random and unique). Unused outputs are zero-value notes to a freshly generated address.
Both are indistinguishable from real ones on chain.

### 6.2 Proof system

- Univariate STARK with FRI (Plonky3 `uni-stark`, pinned revision), over `F`, with
  challenges in the degree-5 extension (155 bits).
- Zero knowledge from Plonky3's hiding FRI: randomised trace polynomials and salted
  Merkle leaves. Prover randomness comes from the operating system.
- Merkle trees and Fiat-Shamir use Keccak-256.
- Trace: 128 rows, one Poseidon2 call per row (116 used), constraint degree 3.
- Parameters: blowup 16, 54 queries, 16 bits of query grinding, folding arity 8. The
  trace has 327 columns.
- Measured: proofs of 176 to 178 kB (the size varies slightly from proof to proof),
  about 40 ms to prove and 16 ms to verify on a laptop, 119 bits of proven and 128 bits
  of conjectured soundness. Verifiers refuse proofs
  larger than 200 kB before parsing them.
- The trace height is part of the statement. A proof names its height, and verifiers
  accept only the scheduled one (128 rows, 256 with the zero-knowledge rows). The
  constraints also restart the balance at the end of every repetition of the schedule,
  so a taller trace would gain nothing even without that check.
- The verifier uses no randomness.

A fixed string naming the statement version and the parameters is absorbed into the
transcript first, followed by the trace shape and the public values. The constraints
and the Poseidon2 constants are not themselves hashed in: they are fixed by the
software version. Changing any of them is a consensus change and must change the string.

**Open**: an independent review of Plonky3's hiding FRI. Zero knowledge of every transfer
rests on it. This must be resolved before any network with real value.

**Deferred**: proof aggregation or recursion to shrink blocks; this would require moving
the proof's own Merkle hashing from Keccak to an in-field hash.

## 7. Note encryption

Each output carries:

| Field | Bytes | Contents |
|---|---:|---|
| `cm` | 32 | note commitment |
| `kem_ct` | 1120 | X-Wing ciphertext to the recipient's `ek` |
| `payload` | 88 | AEAD of `value (8) || rseed (32) || memo_key (32)` |
| `ovk_wrap` | 80 | AEAD of `ss (32) || owner (32)`, for the sender |

    (kem_ct, ss)  = XWing.Encaps(ek)
    payload_key   = SHAKE256("quartz.payload" || ss || cm)[..32]
    ovk_wrap_key  = SHAKE256("quartz.ovkwrap" || ovk || cm || kem_ct)[..32]

Both AEADs are ChaCha20-Poly1305 with a zero nonce; each key is used once.

Receiving: for every output on chain, decapsulate `kem_ct` with `dk`, derive
`payload_key`, and try to open `payload`. On success, recompute the commitment from the
wallet's own `owner`, the transfer's public `asset`, and the decrypted `value` and
`rseed`, and **discard the note unless it equals `cm`**. ML-KEM never reports failure, so
a wrong key is detected only by the AEAD tag.

The sender recovers its own outputs by opening `ovk_wrap`, which yields the shared
secret and the recipient's `owner`, and then `payload`.

An unused output slot carries a commitment to a zero-value note with a random owner and
a ciphertext of random bytes of the same length (with a well-formed KEM ciphertext to a
throwaway key), so observers cannot tell how many real outputs a transfer has.

A transaction has at most one memo: a fixed 1696-byte ciphertext (1248-byte return
address, 432 bytes of text, 16-byte tag) under a random `memo_key`. Transactions without
a memo omit it.

Scanning cost is one decapsulation per output on chain. Fuzzy message detection is
removed.

Recipient privacy relies on X-Wing ciphertexts not revealing the public key they were
made for. This holds for ML-KEM under its standard assumptions; it is listed in
section 11 as a property to confirm against current literature.

## 8. Transactions

A transaction is:

- body: chain id, expiry height, fee, a list of **transfers**, a list of **public
  actions**, optional memo ciphertext;
- one proof per transfer.

A transfer is the public inputs of section 6.1 (without `binding`) plus its two
encrypted outputs.

The **effect hash** is the BLAKE2b-512 hash of the body, computed as in Penumbra. It
excludes the proofs. Every proof takes it as `binding`. There are no spend authorization
signatures and no binding signature: the proofs authorize the transaction.

Validity:

1. Every proof verifies against its transfer and the effect hash.
2. Every `anchor` is a past root. No nullifier is already spent, and no nullifier
   appears twice in the transaction.
3. **Balance**, per asset: the sum of `pub_out - pub_in` over the transfers of that asset
   equals what the public actions consume minus what they produce, plus the fee for the
   staking token. All of these amounts are public.
4. The fee is paid in the staking token and meets the gas price. Every transaction
   contains at least one transfer and at most four.
5. Within one transfer the two nullifiers differ, and at most one of `pub_in` and
   `pub_out` is non-zero.
6. Each public action is valid on its own terms.

An ordinary payment is one transfer with `pub_in = 0` and `pub_out = fee`.

An unused input slot is a dummy: a zero-value note whose tree membership is not checked.
Its nullifier is still derived inside the proof from the prover's own secrets and is
recorded like any other, so a dummy cannot be used to mark someone else's note as spent,
and a transaction cannot be replayed.

Gas: a transfer is charged for 180,000 bytes of block space regardless of its exact
encoding, so that the fee is known before the proof is made.

The asset of a transfer is public. For ordinary payments this reveals nothing, since
they all use the staking token. Transfers of delegation tokens are visible as such.

**Deferred**: hiding the asset inside the proof (private multi-asset), swaps, IBC.

Encoding rules that fees depend on: a transaction is accepted only in its canonical
protobuf encoding (re-encoding the decoded transaction must give the same bytes), a
proof must decode with no bytes left over and is at most 200 kB, and the amounts in
Delegate, Undelegate and UndelegateClaim actions are at most 2^64 - 1. A claim's
penalty (the fraction kept) is at most 1.

## 9. Staking

Staking rules, rates, unbonding and slashing are unchanged from Penumbra. Delegation and
unbonding tokens remain separate assets held as shielded notes. What changes is how
value crosses between public actions and the pool, since there are no homomorphic value
commitments:

| Action | Public effect | Typical transfers |
|---|---|---|
| Delegate | consumes staking tokens, produces delegation tokens | one transfer out of the pool (staking token), one into it (delegation token) |
| Undelegate | consumes delegation tokens, produces unbonding tokens | one out, one in |
| UndelegateClaim | consumes unbonding tokens, produces staking tokens | one out, one in |
| ValidatorDefinition | none | fee transfer only |

Amounts and validators in these actions are public, as they already are in Penumbra.
The Penumbra proofs attached to `UndelegateClaim` are removed; the conversion is checked
in the clear.

Validator identity keys and consensus keys are ML-DSA-65 (public key 1952 bytes,
signature 3309 bytes). A validator definition is signed by its identity key. Governance
keys are removed with governance.

## 10. Consensus and networking

The consensus engine is CometBFT v0.37.18 with the patches in `consensus/patches`
(details and measured sizes in `consensus/README.md`). It is not wire compatible with
upstream CometBFT.

- Validator consensus keys and node keys are ML-DSA-65 (FIPS 204): 32-byte seed,
  1952-byte public key, 3309-byte signature. Addresses and node ids are the first 20
  bytes of SHA-256 of the public key. In protobuf the key is `PublicKey.mldsa65`, field 4.
- The genesis consensus parameters allow only `mldsa65` validator keys, and the
  application rejects validator definitions with any other consensus key type.
- A validator's identity key (which signs its definition) is also ML-DSA-65 and is
  derived from its wallet's spend key.
- Peer-to-peer handshake: both sides exchange ephemeral X25519 and ML-KEM-768 keys;
  the session keys are derived with HKDF-SHA256 from the X25519 shared secret and both
  ML-KEM shared secrets, bound to all public handshake values. Each side then signs
  the transcript challenge with its ML-DSA-65 node key. There is no negotiation, so no
  downgrade to X25519 alone.
- A block commit carries one signature per validator, at most 3358 bytes each (about
  336 kB for 100 validators).

Limits:

| Parameter | Value |
|---|---|
| Maximum transaction size | 1 MB |
| Transaction payload per block | 4 MB |
| Block size (`block.max_bytes`) | 6 MB, leaving 2 MB for the commit and evidence |
| Evidence per block (`evidence.max_bytes`) | 1 MB |
| Transfers per transaction | at most 4 |

At about 178 kB per payment this is roughly 20 payments per block. Throughput is bounded
by proof size, not by verification time (about 16 ms per proof).

Known limits of the consensus layer: light-client-attack evidence stops fitting in the
evidence limit at roughly 190 validators; vote gossip is about 30 times larger than with
Ed25519 and was only run on small local networks; external signers (tmkms, Horcrux) do
not support these keys.

## 11. Open questions and deferred work

Open, to resolve before a public testnet:

1. Review status of Plonky3's hiding FRI (section 6.2).
2. Confirm the key-anonymity claim for X-Wing ciphertexts (section 7).
3. Independent review of the transfer circuit and of the consensus patches; neither
   has had one.
4. Load testing with a realistic validator count (signature and vote sizes, section 10).

Deferred beyond v1: diversified addresses, hardware-wallet spending, private
multi-asset, selective disclosure of single transactions, swaps, bridges, proof
aggregation, on-chain governance. Upgrades are coordinated halts: validators stop at an
agreed height (`pd start --halt-height`) and restart on the new version.
