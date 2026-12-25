# Load test of consensus

How large do commits, votes and blocks get as validators are added, and what does that
cost? This covers signature and vote traffic (specification, section 11, item 4).
Raising the number of payments per block is a separate matter and not covered.

Three kinds of figures appear below, and each table says which it holds:

- **Exact**: computed by a model that was compared byte for byte with the engine.
- **Measured**: observed on validators running on one computer.
- **Extrapolated**: calculated from the other two for networks that were not run.

## Summary

- The size model is exact. It agreed with the engine on all 264 encoded sizes (1 to 300
  validators) and on every block of the local networks.
- Commits grow by 3,353 bytes per validator: 268 kB at 80 validators, 335 kB at 100.
- Evidence of an attack on light clients is certain to fit in a block only up to **142
  validators**, not about 190 as estimated before. The default limit is 80 validators.
- Each vote reaches a node about 0.65 times per peer it has, so traffic depends on the
  number of peers as much as on the number of validators.
- Up to 40 validators on one computer kept making empty blocks without extra rounds.
- With blocks full of transactions, ten validators on this busy computer took 7 and 12 s
  per block and often needed extra rounds. See "Full blocks".
- Not measured: anything with real network delay or limited bandwidth, and more than 40
  validators.

## Sizes (exact)

Bytes. Upper bounds: variable-length fields are taken at their longest.

| Validators | Commit | Empty block | Vote message | Votes per height | Light client attack, 1/3 / all guilty |
|---:|---:|---:|---:|---:|---:|
| 4 | 13,491 | 13,902 | 3,437 | 27,496 | 27,973 / 31,981 |
| 10 | 33,609 | 34,021 | 3,437 | 68,740 | 64,111 / 76,129 |
| 25 | 83,904 | 84,316 | 3,437 | 171,850 | 154,466 / 186,514 |
| 50 | 167,729 | 168,141 | 3,437 | 343,700 | 304,390 / 370,489 |
| 80 | 268,319 | 268,731 | 3,437 | 549,920 | 485,100 / 591,259 |
| 100 | 335,379 | 335,791 | 3,437 | 687,400 | 606,241 / 738,439 |
| 142 | 476,205 | 476,617 | 3,438 | 976,392 | 859,235 / 1,047,517 |
| 200 | 670,679 | 671,091 | 3,438 | 1,375,200 | 1,207,940 / 1,474,339 |

"Votes per height" is one prevote and one precommit from every validator, each once.
Light client attack evidence is given for a false block that every validator signed,
with just over a third or all of them guilty; the limit is 1,048,576 bytes.

The commit limit is not a concern: 4 MiB of transactions, 1 MiB of evidence and the
commit fit in the 6 MiB block up to 312 validators.

To reproduce:

    python3 consensus/loadtest/model.py table 4 10 80 100
    consensus/loadtest/check-sizes.sh       # encodes real messages and compares

`check-sizes.sh` also times the verification of a commit. On an Apple M2 Pro, shared with
other heavy work, the fastest of seven runs took 0.11 to 0.21 ms per signature, and 13 to
16 ms for a commit of 80 validators.

## Local networks (measured)

Apple M2 Pro, 10 cores, 16 GB, 2026-12-25. All validators on this one computer, over the
loopback interface, with a pause of 1 s after each block (`timeout_commit`; the network
default is 5 s), empty blocks, 16 to 26 blocks per row.

**The computer was busy with unrelated work** (load average 23 to 119 on 10 cores). Sizes
and byte counts do not depend on that. Block times do: read them as "no worse than", and
do not read a trend into them.

| Nodes | Validators | Peers | Block time, mean / max (s) | Commit (bytes) | Votes received per node and block (kB) | Times each vote arrived | Block store per block (kB) | Load average |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| pd | 4 | 3 | 1.48 / 1.66 | 13,488 | 48 | 2.3 | 38 | 37 |
| pd | 4 | 3 | 1.38 / 1.49 | 13,488 | 49 | 2.4 | 38 | 23 |
| pd | 7 | 6 | 1.53 / 1.71 | 23,547 | 177 | 4.3 | 65 | 31 |
| pd | 7 | 6 | 1.42 / 1.54 | 23,547 | 177 | 4.3 | 65 | 29 |
| pd | 10 | 9 | 1.61 / 1.80 | 33,606 | 386 | 6.2 | 92 | 42 |
| pd | 10 | 9 | 1.52 / 1.69 | 33,606 | 382 | 6.2 | 92 | 33 |
| engine | 4 | 3 | 1.35 / 1.44 | 13,488 | 50 | 2.4 | 38 | 40 |
| engine | 10 | 9 | 1.47 / 1.58 | 33,606 | 381 | 6.2 | 92 | 45 |
| engine | 10 | 9 | 1.38 / 1.45 | 33,606 | 361 | 5.8 | 92 | 30 |
| engine | 20 | 10 | 1.79 / 2.07 | 67,136 | 826 | 6.3 | 179 | 63 |
| engine | 20 | 19 | 1.72 / 1.91 | 67,136 | 1,604 | 12.3 | 182 | 66 |
| engine | 40 | 10 | 2.89 / 3.99 | 134,196 | 1,613 | 6.0 | 365 | 119 |
| engine | 40 | 10 | 2.11 / 3.70 | 134,196 | 1,544 | 5.8 | 354 | 51 |

"pd" rows are complete nodes. "engine" rows run the consensus engine with its built-in
key-value application in place of `pd`, which uses less memory. No row needed an extra
round. In the two 40-validator runs 2 to 3 % of the signatures were missing from commits probably
because they came after the pause ended; every other row had all signatures.

What the figures show:

- A vote arrives 0.58 to 0.81 times per peer, about 0.65 with ten peers or more. Block
  parts are repeated in the same way, 0.72 to 0.85 times per peer.
- The block store grew by 2.7 to 2.8 times the commit size per empty block: the engine
  stores each commit three times (in the block, as the block's commit, and as seen).
- Processor time was 0.1 to 0.6 s per node and block, with no clear trend.

## Full blocks (measured)

The same, with the engine only and every block filled with 23 dummy transactions of 180 kB
(a real payment measured 179,637 bytes). The dummies cost nothing to verify, so this shows
the cost of moving bytes only.

| Validators | Peers | Block time, mean / max (s) | Commits after an extra round | Missing signatures | Received per node and block (MB) | Load average |
|---:|---:|---:|---:|---:|---:|---:|
| 4 | 3 | 4.1 / 10.2 | 1 of 16 | 11% | 18 | 39 |
| 4 | 3 | 3.0 / 6.5 | 0 of 21 | 6% | 17 | 74 |
| 10 | 9 | 11.6 / 21.5 | 12 of 13 | 27% | 83 | 91 |
| 10 | 9 | 6.9 / 18.1 | 4 of 13 | 25% | 64 | 27 |

Full blocks are where trouble showed. Commits missed 6 to 27 % of the signatures, and
with ten validators 12 of 13 blocks in one run and 4 of 13 in the other needed an extra
round. Each node received 64 to 83 MB per block of 4 MB: the transactions arrive from
several peers before the block, and then the block itself arrives several times.

It is not known how much of this is the busy computer. The byte counts do point to a
bandwidth need: 64 MB in the 3 s in which a proposal should arrive is about 170 Mbit/s,
though part of it is sent between blocks. This needs a test on separate machines before
full blocks can be relied on.

## Larger networks (extrapolated)

Nobody has run these. They assume 5 s between blocks, empty blocks, and the repetition
measured above (votes 0.65 and block parts 0.8 times per peer), which may differ where
messages take time to travel.

| Validators | Commit (kB) | Block store per day (GB) | Received per node with 10 peers (Mbit/s) | The same with every validator a peer (Mbit/s) |
|---:|---:|---:|---:|---:|
| 50 | 168 | 8 | 6 | 28 |
| 80 | 268 | 13 | 9 | 72 |
| 100 | 335 | 16 | 11 | 113 |

- With the default configuration a node accepts up to 100 incoming and 50 outgoing
  peers, so in a network of 80 validators most would be connected to most others: the
  last column. Lowering `max_num_inbound_peers` and `max_num_outbound_peers` saves most
  of this traffic.
- `pd` never tells the engine to delete old blocks (`retain_height` is 0), so the disk
  use accumulates.

## To reproduce

    deployments/scripts/devnet-load-test.py 4 7 10
    deployments/scripts/devnet-load-test.py --engine-only --peers 10 20 40
    deployments/scripts/devnet-load-test.py --engine-only --fill 4 10

It uses ports from 21000 up and temporary directories, so it can run beside another
local network. It fails if any block's size differs from the model. The results used here
are in `consensus/loadtest/results/2026-12-25.jsonl`.

## Still open

A run with validators on separate machines in several places, ideally 50 or more, to
measure block times with real delays, and whether full blocks finish within the 3 s
proposal timeout.
