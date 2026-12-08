# Vendored crates

`tendermint` and `tendermint-proto` are copies of the 0.40.3 releases from
crates.io with one change: an ML-DSA-65 public key type.

- `tendermint-proto`: `crypto.PublicKey` gains `mldsa65 = 4` (field 3 is left
  unused, matching the Quartz consensus engine in `consensus/`).
- `tendermint`: `PublicKey::MlDsa65`, with JSON type name
  `tendermint/PubKeyMlDsa65`, address `SHA256(key)[..20]`, key-type string
  `mldsa65`, and signatures of 3309 bytes accepted.

Signature verification for this key type is not implemented in these crates;
the consensus engine verifies validator signatures.

The root `Cargo.toml` applies them with `[patch.crates-io]`.
