# Project Quartz

Project Quartz is a post-quantum private-payments chain. It is a fork of
[Penumbra]: a shielded proof-of-stake chain built from Penumbra's code, with
Penumbra's public-key cryptography replaced by post-quantum constructions:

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

## Testnet

A test network, `quartz-testnet-1`, is running with two validators on two
machines. Its tokens have no value and it can be reset at any time.

| | |
|---|---|
| Chain id | `quartz-testnet-1` |
| Block time | about 5 seconds |
| Epoch | 200 blocks |
| Unbonding delay | 600 blocks |
| Public endpoint | not published yet |

To look at a network you run yourself, start the small block explorer and
open http://127.0.0.1:8090:

    python3 deployments/explorer/explorer.py --rpc http://127.0.0.1:26657

It shows blocks, validators and transaction sizes. Payments are private, so
it cannot show who paid whom or how much.

## Status

Experimental. The software runs end to end on local multi-validator
networks and on the two-machine testnet above, but the cryptographic design has not been independently reviewed
and one of its building blocks (hiding FRI in Plonky3) is itself unaudited.
It must not hold real value yet. The open items are listed in section 11 of
the spec.

## Next steps

1. Launch a public testnet: at least four validators on cloud servers with
   fixed public addresses, a separate public node for wallets and the
   explorer, a faucet, and a published genesis file with join instructions.
   Slashing and upgrades are to be exercised live there, and outside
   operators invited to run validators. A testnet does not wait for review:
   its tokens have no value and it can be reset.
2. Publish the specification ([docs/quartz/spec.md](docs/quartz/spec.md))
   alongside the testnet and ask for review, from cryptographers and from
   the Penumbra and Plonky3 communities. Run a bug bounty on the testnet.
3. Independent expert review, required before any network with real value.
   So far the design has only been checked by automated reviewers and
   tests. In order of importance:
   - the transfer proof: the circuit and how the verifier uses it (a flaw
     here means counterfeit money nobody can see);
   - Plonky3's hiding FRI, on which the privacy of every payment rests and
     which is unaudited upstream;
   - the consensus patches: post-quantum signatures and the handshake;
   - key derivation and note encryption.
4. Pinned test vectors for every consensus-critical derivation, starting
   with a stored transfer proof.
5. Operations: run the nodes as services, publish container images, and
   run the CI workflow (it has never been run).
6. Launch tooling: let genesis validators supply their own keys instead of
   having them generated on one machine; enforce the upgrade height.
7. Throughput: a block holds about 23 payments today because proofs are
   about 180 kB each. Proof aggregation is the route to more.
8. Later: diversified addresses, hardware-wallet signing, more than one
   private asset.

## Layout

| Path | Contents |
|---|---|
| `crates/crypto/quartz-crypto` | keys, note encryption, commitment tree, transfer proof |
| `crates/core` | chain logic: shielded pool, staking, fees, transactions, app |
| `crates/bin/pd` | the node |
| `crates/bin/pcli`, `crates/wallet` | the command-line wallet |
| `consensus` | patches that turn CometBFT v0.37.18 into `cometbft-quartz` |
| `vendor` | tendermint-rs with the ML-DSA-65 key type |
| `deployments` | local network scripts, systemd units, container build, block explorer |

## Tests

    ./x test --release --workspace
    deployments/scripts/devnet-smoke-test.sh
    deployments/scripts/devnet-join-test.sh
    deployments/scripts/devnet-upgrade-test.sh

## License

MIT or Apache-2.0, at your option, as for Penumbra.

[Penumbra]: https://github.com/penumbra-zone/penumbra
