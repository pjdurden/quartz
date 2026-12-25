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
security. X25519 appears only inside hybrids. Confidentiality of notes and of peer
connections holds if either ML-KEM-768 or X25519 holds. Recipient anonymity (section 7)
rests on ML-KEM-768 alone.

Against a quantum attacker, generic collision search on a digest costs about 2^83 and
preimage search about 2^124. Consensus addresses and node ids are 160 bits (inherited
from CometBFT): collisions cost 2^80 classically, so they are below the targets above;
a collision lets a validator pick two of its own keys with one address, which the
application refuses, and does not let it take over another validator's address (that
needs a second preimage, 2^160).

## 2. Primitives

### 2.1 Field and digests

`F` is the KoalaBear field, `p = 2^31 - 2^24 + 1`. A **digest** is 8 elements of `F`.
On the wire a digest is 32 bytes: each element as 4 bytes little-endian, canonical
(`< p`). Decoders reject non-canonical elements.

`to_field(bytes32)`: read 8 little-endian `u32` words, clear the top bit of each, reduce
mod `p`. Used only on outputs of a cryptographic hash.

`shake(label, part_1, …, part_n)` is SHAKE256 over
`le32(len(label)) ‖ label ‖ le64(len(part_1)) ‖ part_1 ‖ … ‖ le64(len(part_n)) ‖ part_n`,
with 32 bytes of output unless stated. Every byte-level hash below is written this way;
nothing is concatenated without a length.

### 2.2 In-circuit hash

`P` is the Poseidon2 permutation over `F` with width 24, S-box `x^3`, 8 full and 23
partial rounds, with the round constants and matrices of Plonky3 at the pinned revision
(`KOALABEAR_POSEIDON2_RC_24_*`). The constants are part of consensus. A known-answer
test pins `H(COMMIT; [1], [2])`.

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
with width 24 and 48 tree levels, produces proofs of about 179 kB (section 6.2).

### 2.3 Other primitives

| Purpose | Primitive |
|---|---|
| Key derivation, byte hashing | SHAKE256 over a length-prefixed label and parts (`shake`, section 2.1) |
| Transaction and effect hashing | BLAKE2b-512, section 8 |
| Note key encapsulation | X-Wing (ML-KEM-768 + X25519) |
| Payload and memo encryption | ChaCha20-Poly1305 |
| Validator consensus and identity signatures | ML-DSA-65 (FIPS 204) |
| Proof system | STARK, section 6 |

Labels in use: `quartz.account`, `quartz.ask`, `quartz.nk`, `quartz.ovk`, `quartz.kem`,
`quartz.walletid`, `quartz.asset`, `quartz.payload`, `quartz.ovkwrap`, `quartz.memo`,
`quartz.mint`, `quartz.address.checksum`, `quartz.validator.identity` (signing seed),
`quartz.validator.identity_key` (hash of the verification key), and the two signature
labels of section 9.

Removed from Penumbra: decaf377, decaf377-rdsa, decaf377-ka, Groth16 over BLS12-377,
Poseidon377, Pedersen value commitments, the binding signature, fuzzy message detection.

## 3. Keys and addresses

All keys of an account derive from a 32-byte account seed.

    root_seed    = first 32 bytes of the BIP-39 seed
                   (PBKDF2-HMAC-SHA512, 2048 rounds, salt "mnemonic", no passphrase)
    account_seed = shake("quartz.account", root_seed, le32(index))
    ask  = to_field(shake("quartz.ask", account_seed))     spend secret
    nk   = to_field(shake("quartz.nk",  account_seed))     nullifier key
    ovk  =          shake("quartz.ovk", account_seed)      outgoing viewing key
    (dk, ek) = XWing.KeyGen(shake("quartz.kem", account_seed))
    ak    = H(AK; ask, 0)
    owner = H(OWNER; ak, nk)

The spend key of an account is its `account_seed`. It does not contain `root_seed`, so
a leaked or exported spend key exposes one account only. The account's validator
identity key (section 9) is ML-DSA-65 with seed
`shake("quartz.validator.identity", account_seed)`.

| Key | Contents | Can do |
|---|---|---|
| Spend key | `account_seed` (32 bytes, prefix `quartzspendkey`) | everything, for this account |
| Full viewing key | `ak, nk, ovk, dk` (128 bytes, prefix `quartzfullviewingkey`) | see incoming and outgoing notes, see which notes are spent |
| Incoming viewing key | `owner, dk` | see incoming notes only |
| Address | `owner, ek` | receive |

An address is 1248 bytes (32 for `owner`, 1216 for `ek`). Its text form is Bech32m with
prefix `quartz` over `address ‖ shake("quartz.address.checksum", address)[..4]`, about
2000 characters: addresses are copied or scanned, never typed. Bech32m's own checksum
only guarantees to catch small errors in strings up to 1023 characters; the inner
checksum covers longer ones. It detects accidents (a damaged address passes with
probability 2^-32); it is not a defence against a substituted address. Decoders reject
a wrong length, a wrong checksum, a non-canonical `owner` and an `ek` that X-Wing
rejects. Viewing keys and spend keys are plain Bech32m.

Seed phrases are BIP-39. The wallet generates 24 words (256 bits). It accepts 12-word
phrases on import with a warning: 128 bits is below the symmetric target and nominally
64 bits against a quantum search.

The reference wallet stores the spend key encrypted: ChaCha20-Poly1305 with a random
12-byte nonce, under a key from Argon2id (64 MiB, 3 passes, 1 lane, 16-byte random
salt) of the password, stored as `v1:` + hex(`salt ‖ nonce ‖ ciphertext`). The full
viewing key is stored in the clear: anyone who reads the wallet's files sees every
incoming and outgoing note but cannot spend.

Spend authority in v1 is knowledge of `ask`, proven inside the transfer proof. The
device that builds the proof therefore holds the spend secret.

- **Deferred**: diversified addresses. One account has one address; use several accounts
  for unlinkable addresses, at a scanning cost linear in the number of accounts.
- **Deferred**: separating proving from signing (hardware wallets, multisig). The
  `OWNER` hash leaves room for `ak` to become a commitment to a spend policy.

## 4. Notes, commitments and nullifiers

A note is `(owner, asset, value, rseed)`:

- `asset`: digest, `to_field(shake("quartz.asset", denom))`, `denom` being the UTF-8 base
  denomination;
- `value`: unsigned 64-bit integer. Amounts elsewhere in the code stay 128-bit; anything
  entering or leaving the shielded pool must fit in 64 bits;
- `rseed`: digest, uniformly random, chosen by the sender.

Commitment: `cm = H(COMMIT; H(NOTE_A; owner, asset), H(NOTE_B; rseed, value))`.

Nullifier of a note at tree position `pos`:
`nf = H(NULLIFIER; nk, H(POSITION; cm, pos))`.

Notes created by the chain itself (genesis allocations) take all their randomness,
`rseed` and the encapsulation randomness, from ChaCha20 seeded with
`shake("quartz.mint", le64(position))`, with `ovk` and `memo_key` zero. Their owner,
value and `rseed` are public; only their spending is private. This derivation is
consensus-critical.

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
| `binding` | digest | `to_field` of the first 32 bytes of the transaction's effect hash (section 8) |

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
random and unique). Unused outputs are zero-value notes with a uniformly random `owner`
digest (nobody can spend them) and the ciphertext of section 7.
Both are indistinguishable from real ones on chain.

### 6.2 Proof system

- Univariate STARK with FRI (Plonky3 `uni-stark`, pinned revision), over `F`, with
  challenges in the degree-5 extension (155 bits).
- Zero knowledge from Plonky3's hiding FRI: randomised trace polynomials and salted
  Merkle leaves (4 field elements of salt, about 124 bits). Prover randomness comes
  from the operating system.
- Merkle trees and Fiat-Shamir use Keccak-256.
- Trace: 128 rows, one Poseidon2 call per row (116 used), constraint degree 3.
- Parameters: blowup 16, 54 queries, 16 bits of query grinding, folding arity 8. The
  trace has 327 columns.
- Measured: proofs of about 179 kB (the size varies slightly from proof to proof),
  about 40 ms to prove and 16 ms to verify on a laptop.
- Soundness, as estimated by the proof library for these parameters: 118 bits proven
  (list-decoding regime, for the 256-row trace a proof actually commits to) and 128
  bits conjectured. Both include the 16 bits of query grinding. The conjectured figure
  is capped at 128 by the collision resistance of Keccak-256. These are classical
  figures. Against a quantum attacker, collisions in the 256-bit Merkle hash cost about
  2^85, and no quantum soundness estimate has been made.
- Verifiers refuse proofs larger than 204,800 bytes (200 KiB) before parsing them.
- The trace height is part of the statement. A proof names its height, and verifiers
  accept only the scheduled one (128 rows, 256 with the zero-knowledge rows). The
  constraints also restart the balance at the end of every repetition of the schedule,
  so a taller trace would gain nothing even without that check.
- The verifier draws nothing from the operating system. The proof library's verifier
  types hold random generators that verification never reads; they are seeded with a
  constant, so verification is deterministic. A panic inside verification is a
  rejection.

A fixed string naming the statement version and the parameters is absorbed into the
transcript first, followed by the trace shape, the trace commitment and the public
values. The string is
`quartz.transfer.v2/koalabear-quintic/poseidon2-24/keccak256/rows=128/degree-bits=8/tree=48/blowup=16/arity=8/queries=54/pow=16`. The constraints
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
    payload_key   = shake("quartz.payload", ss, cm)
    ovk_wrap_key  = shake("quartz.ovkwrap", ovk, cm, kem_ct)
    memo_aead_key = shake("quartz.memo", memo_key)

Both AEADs are ChaCha20-Poly1305 with a zero nonce; each key is used once.

Receiving: for every output on chain, decapsulate `kem_ct` with `dk`, derive
`payload_key`, and try to open `payload`. On success, recompute the commitment from the
wallet's own `owner`, the transfer's public `asset`, and the decrypted `value` and
`rseed`, and **discard the note unless it equals `cm`**. ML-KEM never reports failure, so
a wrong key is detected only by the AEAD tag. Wallets ignore zero-value notes.

A sender can recover its own outputs by opening `ovk_wrap`, which yields the shared
secret and the recipient's `owner`, and then `payload`. The reference wallet does not
use this yet: it records what it sent locally.

An unused output slot carries a commitment to a zero-value note with a random owner and
a ciphertext of random bytes of the same length (with a well-formed KEM ciphertext to a
throwaway key), so observers cannot tell how many real outputs a transfer has.

Every transaction carries one memo ciphertext: 1696 bytes (1248-byte return address,
432 bytes of UTF-8 text padded with zeros, 16-byte tag), ChaCha20-Poly1305 with a zero
nonce under `memo_aead_key`. `memo_key` is 32 random bytes chosen per transaction and
carried in every real output's payload, so every recipient of the transaction can read
the memo. The memo is required by consensus, so that transactions with and without a
message look alike: with no text, the memo is blank and its return address belongs to
a key generated for the purpose and discarded. The return address is whatever the
sender wrote; nothing proves it is the payer's. The chain copies the memo ciphertext
into each of the transaction's outputs in the compact block (`Output.memo`), so wallets
read memos while scanning and never ask a node for a specific transaction.

Scanning cost is one decapsulation per output on chain. Fuzzy message detection is
removed.

Recipient privacy relies on the ML-KEM-768 part of the X-Wing ciphertext not revealing
the key it was made for. The X25519 part is an ephemeral key and adds nothing here:
unlike confidentiality, this property is not hybrid. Section 11 lists it as a property
to confirm against current literature.

## 8. Transactions

A transaction is:

- body: chain id, expiry height, fee, a list of **transfers**, a list of **public
  actions**, a memo ciphertext (section 7);
- one proof per transfer.

A transfer is the public inputs of section 6.1 (without `binding`) plus its two
encrypted outputs.

The **effect hash**: for a protobuf message `m` of type `T`, `EH(m)` is BLAKE2b-512
over `le64(len(url)) ‖ url ‖ encode(m)`, where `url` is `T`'s type URL. The effect hash
of a transaction is BLAKE2b-512, personalisation `QuartzEfHs`, over
`EH(parameters) ‖ EH(memo) ‖ le32(number of actions) ‖ EH(action_1) ‖ …`. A transfer
contributes the `EH` of its body without the proof; every other action contributes the
`EH` of the whole action, including a validator definition's signatures. Every proof
takes `to_field` of the first 32 bytes as `binding`. There are no spend authorization
signatures and no binding signature: the proofs authorize the transaction.

Validity:

1. Every proof verifies against its transfer and the effect hash.
2. Every `anchor` is the root after a past block, or the root of the empty tree (usable
   only by transfers whose inputs are all dummies). No nullifier is already spent, and no nullifier
   appears twice in the transaction.
3. **Balance**, per asset: the sum of `pub_out - pub_in` over the transfers of that asset
   equals what the public actions consume minus what they produce, plus the fee for the
   staking token. All of these amounts are public.
4. The transaction has a memo and at most 8 public actions. The fee is paid in the staking token (the chain parameters can list other fee
   assets; the genesis that `pd network generate` writes lists none) and meets the gas
   price. Every transaction
   contains at least one transfer and at most four.
5. Within one transfer the two nullifiers differ, and at most one of `pub_in` and
   `pub_out` is non-zero.
6. Each public action is valid on its own terms.

The mempool and proposal checks judge a transaction as of the block it would enter
(committed height plus one), so a transaction that would fail in the block for its
expiry height or epoch is never proposed. Before any proof is verified, the fee is
compared with the gas price and the nullifiers with the spent set. A node's mempool
also refuses a transaction that spends a note another pending transaction spends.

Wallets set an expiry height a few hundred blocks ahead, rounded to a multiple of 100.
When several transfers of a transaction share a public amount, the wallet splits it
between them at random, so that no transfer publishes the sum of its two input notes.

An ordinary payment is one transfer with `pub_in = 0` and `pub_out = fee`.

An unused input slot is a dummy: a zero-value note whose tree membership is not checked.
Its nullifier is still derived inside the proof from the prover's own secrets and is
recorded like any other, so a dummy cannot be used to mark someone else's note as spent,
and a transaction cannot be replayed.

Gas: a transfer is charged 180,000 units of block space regardless of its exact
encoding, so that the fee is known before the proof is made, plus 6,186 of compact-block
space (which includes a copy of the memo per output), 10,000 of verification and 20 of
execution (196,206 in total). The genesis
written by `pd network generate` sets a gas price of 0.1 uquartz per unit unless told
otherwise (about 0.02 quartz per payment); a price of zero makes block space free.

The asset of a transfer is public. For ordinary payments this reveals nothing, since
they all use the staking token. Transfers of delegation tokens are visible as such.

**Deferred**: hiding the asset inside the proof (private multi-asset), swaps, IBC.

Encoding rules that fees depend on: a transaction is accepted only in its canonical
protobuf encoding (re-encoding the decoded transaction must give the same bytes), a
proof must be the canonical encoding of what it decodes to (no bytes left over, no
overlong integers) and is at most 204,800 bytes, and the amounts in
Delegate, Undelegate and UndelegateClaim actions are at most 2^64 - 1. A claim's
penalty (the fraction kept) is at most 1. A panic while decoding a transaction is a
rejection.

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
Amounts are at least 1. A validator definition is charged like a payment (180,000 units
of execution), since it leaves a permanent record.

Differences from Penumbra in slashing and rewards:

- A validator is slashed for double-signing in whatever state it is (also jailed or
  disabled). The slash ends the epoch, so the penalty reaches the exchange rate in the
  same block, and the validator's pool is processed at that epoch end even though it is
  outside the consensus set.
- A claim against a pool that is already unbonded includes the penalty of the current
  epoch, unless the token's own unbonding delay had already run out, in which case it
  is judged as of the height at which that delay ended.
- Uptime is counted against whichever of the validator's consensus keys appears in the
  commit, so a key rotation (which the consensus engine applies only after the epoch
  ends) is not counted as downtime.
- Commission is paid at each epoch end by minting a public note to the address in the
  validator's funding stream. Fees are burned.
- The genesis sets the evidence age limit to the unbonding delay less one epoch, and
  `pd network generate` refuses a supply above 2^59 of the smallest unit (the consensus
  engine caps total voting power at 2^60 - 1).
The Penumbra proofs attached to `UndelegateClaim` are removed; the conversion is checked
in the clear.

Validator identity keys and consensus keys are ML-DSA-65 (public key 1952 bytes,
signature 3309 bytes). Governance keys are removed with governance.

A validator is named by its identity key, the 32 bytes
`shake("quartz.validator.identity_key", verification_key)`; the definition carries the
1952-byte verification key and is rejected if the two do not match. A definition
carries two ML-DSA-65 signatures:

- `auth_sig`, by the identity key, over
  `"quartz.validator.definition\0" ‖ le32(len(chain_id)) ‖ chain_id ‖ encode(validator)`;
- `consensus_key_sig`, by the consensus key, over
  `"quartz.validator.consensus_key\0" ‖ le32(len(chain_id)) ‖ chain_id ‖ identity_key`.

The second is required whenever the definition names a consensus key the validator
does not already have, so nobody can register a consensus key they do not hold; it may
be empty otherwise. The chain id stops a definition being replayed on another network.
A consensus key already used by another validator is refused, and the sequence number
must increase.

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

At about 179 kB per payment this is roughly 20 payments per block. Throughput is bounded
by proof size, not by verification time (about 16 ms per proof).

Known limits of the consensus layer:

- Light-client-attack evidence carries the false block's commit and validator set and
  names the guilty validators again with their keys. It is certain to fit in the 1 MB
  evidence limit only up to 142 validators (the worst case: all signed and all are
  guilty). Evidence that does not fit cannot be put in a block, so that attack is not
  slashed.
  The default limit of 80 active validators is below this; raising
  `active_validator_limit` above 142 also needs a larger evidence limit.
- Vote gossip is about 30 times larger than with Ed25519. Sizes, and measurements on
  networks inside one computer, are in `docs/quartz/load-test.md`. No network with real
  delays between validators has been measured.
- External signers (tmkms, Horcrux) do not support these keys.

## 11. Open questions and deferred work

Open, to resolve before a public testnet:

1. Review status of Plonky3's hiding FRI (section 6.2).
2. Confirm the key-anonymity claim for X-Wing ciphertexts (section 7).
3. Independent review of the transfer circuit and of the consensus patches; neither
   has had one.
4. Load testing with a realistic validator count. Sizes are settled: a model checked
   byte for byte against the engine (`docs/quartz/load-test.md`). Still open: block times
   with many validators on separate machines, with real network delay.

Deferred beyond v1: diversified addresses, hardware-wallet spending, private
multi-asset, selective disclosure of single transactions, swaps, bridges, proof
aggregation, on-chain governance. Upgrades are coordinated halts: validators stop at an
agreed height (`pd start --halt-height`), install the new version, run `pd migrate`
and restart.
