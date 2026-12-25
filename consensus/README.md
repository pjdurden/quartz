# Quartz consensus engine: post-quantum CometBFT fork

A patch series on top of CometBFT `v0.37.18` (ABCI 1.0) that removes the
dependency on elliptic-curve signatures for validators and node identities.

- `patches/` — `git format-patch v0.37.18..quartz`, three commits
- `build.sh` — clones CometBFT at `v0.37.18`, applies the patches, builds
- `loadtest/` — size model of commits, votes, blocks and evidence, and a check
  of it against sizes encoded by the patched engine

The fork is **not** wire compatible with upstream CometBFT nodes.

## What changes

1. **New key type `mldsa65`** (ML-DSA-65, FIPS 204), package `crypto/mldsa65`,
   implemented with the Go standard library (`crypto/mldsa`, Go 1.27).
   Hedged signing (library default), empty context string.
   Address = first 20 bytes of SHA-256(public key).
   JSON names `tendermint/PubKeyMlDsa65` / `tendermint/PrivKeyMlDsa65`.
2. **Validators**: default consensus params are
   `validator.pub_key_types = ["mldsa65"]`. Genesis validation now rejects a
   validator whose key type is not listed there (upstream does not check).
   `cometbft init`, `gen-validator` and `testnet` generate mldsa65 keys.
3. **Node keys / P2P**: node keys are mldsa65; a `node_key.json` of another
   type is refused at startup. Node ID is still the hex address of the node
   public key. The SecretConnection handshake is hybrid post-quantum (below).
   The remote signer (privval) TCP transport uses the same connection.
4. **Size limits** raised for 3309-byte signatures (below).
5. **ABCI** is unchanged; `ValidatorUpdate.pub_key` carries the new
   `PublicKey` variant. `abci/types` gains `MlDsa65ValidatorUpdate`.

ed25519, secp256k1 and sr25519 remain compiled. ed25519/secp256k1 validators
are only possible if a genesis explicitly lists them in `pub_key_types`;
ed25519 node keys are never accepted.

## Wire format

`proto/tendermint/crypto/keys.proto`:

```proto
message PublicKey {
  reserved 3;
  oneof sum {
    bytes ed25519   = 1;
    bytes secp256k1 = 2;
    bytes mldsa65   = 4;   // 1952 bytes
  }
}
```

**The field number is 4.** In `v0.37.18` only fields 1 and 2 exist; 3 is
unused there but is sr25519 (Tendermint 0.35) or bls12381 (CometBFT 1.x)
elsewhere, so it is reserved. Encoding of a key: `0x22 0xA0 0x0F` followed by
the 1952 key bytes. `keys.pb.go` was regenerated with buf + gogofaster.

## Sizes

| Item | Size |
| --- | --- |
| Private key (seed) | 32 bytes (44 chars base64 in JSON) |
| Public key | 1952 bytes (2604 chars base64 in JSON) |
| Signature | 3309 bytes |
| `types.MaxSignatureSize` | 3309 (was 64) |
| `types.MaxCommitSigBytes` | 3355 (was 109) |
| Commit overhead per validator (`MaxCommitBytes`) | 3358 bytes (was 111) |
| Duplicate vote evidence | 6864 bytes (was 372) |
| Empty block, 4 validators (measured) | 13873 bytes; 312 bytes at height 1 |

`MaxBlockSizeBytes` (100 MB), the default `block.max_bytes` (22020096) and the
64 kB block part size are unchanged: a 100-validator commit is at most
335.8 kB, 1.5 % of the default block size. `MaxHeaderBytes`, the consensus,
WAL and privval message limits (1 MB, 1 MB, 10 kB) did not need to change.

## Handshake

No version or algorithm negotiation exists, so a downgrade to X25519 only is
not possible; a peer speaking the upstream handshake is rejected in step 1.

1. Each side generates an ephemeral X25519 key pair and an ephemeral
   ML-KEM-768 key pair (`crypto/mlkem`) and sends one message:
   `x25519_pub (32) || mlkem768_encapsulation_key (1184)`. Any other length
   is an error; the ML-KEM key encoding is validated.
2. Each side encapsulates to the peer's ML-KEM key and sends the ciphertext
   (1088 bytes), then decapsulates the ciphertext it received.
3. The side with the lexicographically lower X25519 public key is `lo`, the
   other `hi`. `kemLo`/`kemHi` are the secrets encapsulated to the lo/hi
   side's key. With `H = SHA-256` over the length-prefixed public values
   (`loX25519, hiX25519, loKemKey, hiKemKey, loKemCt, hiKemCt`):
   `HKDF-SHA256(ikm = dh || kemLo || kemHi, salt = none,
   info = "QUARTZ_SECRET_CONNECTION_X25519_MLKEM768_KEY_GEN" || H)` yields
   64 bytes; the first 32 are the key `lo` receives with, the last 32 the key
   `lo` sends with.
4. A Merlin transcript
   (`QUARTZ_SECRET_CONNECTION_X25519_MLKEM768_TRANSCRIPT_HASH`) absorbs the
   six public values and then `dh`, `kemLo`, `kemHi`, and outputs a 32-byte
   challenge. Each side signs it with its ML-DSA-65 node key and sends
   `AuthSigMessage{pub_key, sig}` over the encrypted connection. Only
   mldsa65 keys are accepted.

Framing and AEAD (ChaCha20-Poly1305, 1024-byte frames) are unchanged. Each
side sends 2314 plaintext handshake bytes plus 6 encrypted frames.

Messages in steps 1 and 2 are length-delimited `google.protobuf.BytesValue`.

## Build

```sh
./build.sh [OUTPUT]          # default ./cometbft-quartz, works from any cwd
QUARTZ_COMETBFT_SRC=/path/to/checkout ./build.sh [OUTPUT]   # keep/reuse source
```

Requires git and Go >= 1.27. `cometbft-quartz version` prints
`0.37.16+quartz.<patch-set id>` (`0.37.16` is the version constant upstream
ships at tag `v0.37.18`; it and the P2P/block protocol versions are unchanged).

## Operator-visible differences

- `priv_validator_key.json`, `node_key.json` and genesis validators use the
  `tendermint/PubKeyMlDsa65` / `tendermint/PrivKeyMlDsa65` types. Existing
  ed25519 key files and genesis files do not work; there is no migration.
- `genesis.json`: `consensus_params.validator.pub_key_types` is `["mldsa65"]`.
- `config.toml` is unchanged.

## Known limitations

- The application has to use the same `PublicKey` field 4 and produce mldsa65
  keys in genesis and validator updates. Quartz does (`vendor/tendermint`,
  `vendor/tendermint-proto`).
- Light client attack evidence contains a commit, a validator set and the guilty
  validators once more: about 7.4 kB per validator if all are guilty, 6 kB if a
  third are (measured, see `loadtest/`). With `evidence.max_bytes` of 1 MB, as
  in the Quartz genesis, and the 1 MB evidence message limit it is sure to
  fit up to 142 validators. If fewer signed or fewer are guilty it is smaller
  and fits somewhat further. Blocks, commits and duplicate vote
  evidence are not affected.
- Vote gossip is about 30 times larger per vote. Results of local load tests are
  in `docs/quartz/load-test.md`; networks with real delays were not measured.
- External remote signers (tmkms, Horcrux) do not support this key type or
  handshake.
- Signatures are randomized, so two signatures of the same vote differ.
  FilePV double-sign protection is unchanged.
- `crypto/mldsa` is not available with the Go FIPS 140-3 module v1.0.0.
- No test vectors from an independent ML-DSA implementation were run; the
  implementation is the Go standard library's.
- The documentation, spec and RPC OpenAPI files in the CometBFT tree were not
  updated. The Docker based `test/e2e` suite was not run.
