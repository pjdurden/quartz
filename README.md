# Quartz

Quartz is a shielded proof-of-stake chain built from [Penumbra]'s code with
its public-key cryptography replaced by post-quantum constructions:

| Part | Penumbra | Quartz |
|---|---|---|
| Payment proofs | Groth16 over BLS12-377 | hash-based STARK (Plonky3, Poseidon2 and Keccak) |
| Note encryption | decaf377 key agreement | X-Wing (ML-KEM-768 with X25519) |
| Spend authorization | randomizable signatures | knowledge of a hash preimage, proven in the STARK |
| Validator and node keys | Ed25519 | ML-DSA-65 |
| Peer-to-peer handshake | X25519 | X25519 with ML-KEM-768 |

Version 1 does one thing: private payments in a single native token, with
open staking. Amounts, senders and recipients of payments are hidden from
validators (fees, staking amounts and the asset type are public);
double spends are prevented with nullifiers. Swaps, governance and bridges
were removed.

- Protocol: [docs/quartz/spec.md](docs/quartz/spec.md)
- Building, running a node, becoming a validator, using the wallet:
  [docs/quartz/running-a-node.md](docs/quartz/running-a-node.md)
- Consensus engine changes: [consensus/README.md](consensus/README.md)

## Status

Experimental. The software runs end to end on local multi-validator
networks, but the cryptographic design has not been independently reviewed
and one of its building blocks (hiding FRI in Plonky3) is itself unaudited.
It must not hold real value yet. The open items are listed in section 11 of
the spec.

## Layout

| Path | Contents |
|---|---|
| `crates/crypto/quartz-crypto` | keys, note encryption, commitment tree, transfer proof |
| `crates/core` | chain logic: shielded pool, staking, fees, transactions, app |
| `crates/bin/pd` | the node |
| `crates/bin/pcli`, `crates/wallet` | the command-line wallet |
| `consensus` | patches that turn CometBFT v0.37.18 into `cometbft-quartz` |
| `vendor` | tendermint-rs with the ML-DSA-65 key type |
| `deployments` | local network scripts, systemd units, container build |

## Tests

    ./x test --release --workspace
    deployments/scripts/devnet-smoke-test.sh
    deployments/scripts/devnet-join-test.sh
    deployments/scripts/devnet-upgrade-test.sh

## License

MIT or Apache-2.0, at your option, as for Penumbra.

[Penumbra]: https://github.com/penumbra-zone/penumbra
