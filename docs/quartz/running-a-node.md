# Running Quartz

A Quartz node is two processes on one machine:

- `pd` — the application: validates transactions, holds the chain state, and
  serves wallets over gRPC (port 8080).
- `cometbft-quartz` — the consensus engine: talks to other nodes (port 26656)
  and drives `pd` over a local socket (port 26658). Its RPC is on port 26657.

`pcli` is the command-line wallet. It talks to a node's gRPC port.

## Build

Needs Rust 1.95, a C compiler with libclang, Go 1.27 or newer, and git.

    cargo build --release -p pd -p pcli          # or ./x build ... (uses pixi)
    consensus/build.sh consensus/bin/cometbft-quartz

`consensus/build.sh` downloads CometBFT v0.37.18 and applies the patches in
`consensus/patches`. A container build of all three programs:

    docker build -f deployments/containerfiles/Dockerfile -t quartz .

## Try it on one machine

    deployments/scripts/devnet-smoke-test.sh      # starts a network, makes payments, delegates
    deployments/scripts/devnet-join-test.sh       # a new node becomes a validator
    deployments/scripts/devnet-upgrade-test.sh    # coordinated halt and restart
    deployments/scripts/run-local-testnet.sh 4    # just run four validators; Ctrl-C to stop
    deployments/scripts/devnet-load-test.py 4 10  # block times and sizes with 4, then 10 validators

A small block explorer shows a node's blocks, validators and transaction
sizes (payments are private, so not who paid whom or how much):

    python3 deployments/explorer/explorer.py --rpc http://127.0.0.1:26657

Then open http://127.0.0.1:8090 on the same machine.

## Start a new network

On the machine that prepares the launch:

    pcli init                                  # prints a seed phrase: write it down
    pcli view address > my-address.txt
    pd network generate \
        --chain-id quartz-1 --preserve-chain-id \
        --validators-input-file validators.json \
        --allocations-input-file allocations.csv \
        --external-addresses 203.0.113.1:26656,203.0.113.2:26656

- `validators.json` lists the first validators (see
  `testnets/001-quartz-devnet/validators.json`); one entry per validator.
- `allocations.csv` has the columns `amount,denom,address`. Amounts are in
  `uquartz` (one millionth of a quartz). A single note holds at most
  2^64 - 1 `uquartz`; split larger allocations over several lines.
- Without `--preserve-chain-id` a random suffix is added to the chain id.
- Useful settings: `--epoch-duration` (blocks), `--unbonding-delay` (blocks),
  `--active-validator-limit`, `--gas-price-simple`, `--timeout-commit`.
- `--gas-price-simple` sets the fee level, in thousandths of a `uquartz` per
  unit of gas. A payment uses 190,000 gas, so the default of 100 makes a
  payment cost about 0.02 quartz. With 0, transactions are free and anyone can
  fill blocks at no cost.

The result is one directory per validator under `~/.quartz/network_data`
(`node0`, `node1`, ...). Copy each to its machine. Every directory contains
that validator's secrets.

`pd network generate` makes every validator's keys on the machine it runs
on, so whoever runs it could sign for the whole initial set. That is fine
for a test network. For a network that matters, generate it with a single
validator you control and have the other validators join afterwards
("Become a validator" below): their keys then never leave their machines.

The genesis supply is limited to about 576 billion whole tokens (2^59 of the
smallest unit), because the consensus engine caps total voting power.

| File | What it is |
|---|---|
| `cometbft/config/priv_validator_key.json` | consensus key; signs blocks. Never run two nodes with the same one. |
| `cometbft/config/node_key.json` | peer-to-peer identity |
| `cometbft/config/validator_spend_key.txt` | the validator's wallet: its identity key and its own stake |

`validator_spend_key.txt` is an unencrypted spend key. Each validator operator
imports it into a wallet and then deletes it from the node machine:

    pcli init import-spend-key validator_spend_key.txt   # asks for a new wallet password

Start a node (systemd units are in `deployments/systemd`):

    pd start --home ~/.quartz/network_data/node0/pd
    cometbft-quartz start --home ~/.quartz/network_data/node0/cometbft

Start `pd` first. To let wallets on other machines connect, add
`--grpc-bind 0.0.0.0:8080`, or `--grpc-auto-https your.domain` for HTTPS.

## Join an existing network

    pd network join --moniker my-node --external-address 203.0.113.9:26656 \
        http://203.0.113.1:26657
    pd start &
    cometbft-quartz start --home ~/.quartz/network_data/node0/cometbft

The argument is the consensus RPC address of any node of the network. If the
node does not find peers, put one in `persistent_peers` in
`cometbft/config/config.toml` as `<node id>@<host>:26656`; a node prints its
id with `cometbft-quartz show-node-id --home <dir>/cometbft`.

## Become a validator

Anyone can. On a synced node made with `pd network join`:

    pcli init import-spend-key ~/.quartz/network_data/node0/cometbft/config/validator_spend_key.txt
    pcli view address                # have some quartz sent here, for fees
    pcli validator definition template \
        --consensus-key-file ~/.quartz/network_data/node0/cometbft/config/priv_validator_key.json \
        --file validator.toml
    # edit validator.toml: name, website, commission, enabled = true
    pcli validator definition upload --file validator.toml
    pcli validator identity          # delegators need this

The validator joins the active set at the next epoch boundary once it has
enough stake delegated to rank within the active validator limit:

    pcli tx delegate 1000 --to quartzvalid1...

To change the definition later, edit the file, increase `sequence_number`,
and upload it again.

To change the consensus key, upload a definition made with the new
`priv_validator_key.json`, but keep the node signing with the old key until
the epoch ends: the chain hands the new key to the consensus engine at the
epoch boundary, and it takes effect two blocks later. Switch the node's key
file then. Never run both keys at once on two nodes.

A validator that signs two different blocks at one height is slashed and
removed for good, whatever state it is in when the proof arrives. Evidence
is accepted for as long as stake can still be unbonding (the unbonding delay
less one epoch).

## Wallet

    pcli init                         # new wallet; --seed-phrase-stdin to restore
    pcli password set                 # change the wallet password
    pcli view address | balance | notes | sync
    pcli tx send 12.5 --to quartz1... --memo "thanks"
    pcli tx sweep                     # merge many small notes
    pcli tx delegate 100 --to quartzvalid1...
    pcli tx undelegate 100 --from quartzvalid1...
    pcli tx undelegate-claim          # after the unbonding delay
    pcli query validator list

Addresses are long (about 2,000 characters) because they contain a
post-quantum encryption key; `--to-file` reads one from a file.

`pcli init` asks for a password and stores the spend key encrypted under it
(Argon2id and ChaCha20-Poly1305) in `config.toml`. Commands that spend ask for
the password; viewing the balance does not need it. For use without a
terminal, give `--password-file <file>` (or set `PCLI_PASSWORD_FILE`). A
forgotten password cannot be recovered: restore the wallet from its seed
phrase instead. `pcli init --unencrypted` stores the key without a password,
for tests and scripts only.

The viewing key is stored unencrypted in `config.toml`. Someone who copies the
wallet directory can see your balance and history, though not spend. Restoring
accepts 12- or 24-word phrases; `pcli init` generates 24, which is what you
should use.

A transaction spends at most eight notes of an asset; `tx sweep` merges notes
when a payment needs more.

## Upgrading a running network

Rule changes are made by stopping every validator at the same block and
restarting them on the new version. There is no on-chain vote: validators
agree on the version and the height among themselves.

1. Agree on a halt height `H` comfortably in the future, and on the release
   to switch to.
2. Every node operator restarts `pd` with `--halt-height H` (or
   `QUARTZ_PD_HALT_HEIGHT=H`) before the chain gets there. Each node commits
   block `H`, then stops and refuses to start again while that setting is
   present. `cometbft-quartz` stops making progress; stop it too.
3. Install the new `pd` (and `cometbft-quartz`, if it changed).
4. Run `pd migrate --home <dir>/pd`. It brings the node's data to the new
   version, or reports that nothing needs doing.
5. Start `pd` without `--halt-height`, then `cometbft-quartz`. The chain
   continues from block `H + 1` once validators with more than two thirds of
   the stake are back.

Do not start the new version before the node has stopped at `H`: `pd` does
not check the height, and a node that applies new rules to an earlier block
disagrees with the rest and has to resync.

A validator that does not set the halt height keeps running the old rules
and will disagree with the others from `H + 1`; it must then stop, upgrade
and resync. A node that syncs from the first block later has to run the old
version up to `H` (with `--halt-height H`) and the new one afterwards.
`deployments/scripts/devnet-upgrade-test.sh` runs the whole procedure on a
local network.

## Limits to know about

- Transactions are about 180 kB per payment. A block carries at most 4 MB of
  transactions, about 20 payments.
- A validator's signature is 3.3 kB, so blocks grow with the validator set
  (about 340 kB per 100 validators).
- Keep `--active-validator-limit` at 142 or below: with more validators, evidence of
  an attack on light clients may be too large to be put in a block. The default is 80.
- External signers such as tmkms do not support these keys.
- Upgrades are coordinated between validators off-chain (see above); there
  is no on-chain governance. An upgrade can change the rules from a given
  height, but not rewrite balances or other existing consensus state.
- See `docs/quartz/spec.md`, section 11, for cryptographic review items that
  are still open. Do not put real value on a network before they are closed.
