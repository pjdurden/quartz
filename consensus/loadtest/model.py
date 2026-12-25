#!/usr/bin/env python3
"""Size model of Quartz consensus messages as a function of the validator count.

    model.py check SIZES.jsonl   compare with sizes encoded by the engine
    model.py table [N ...]       print the model for the given validator counts

The model follows the protobuf encoding field by field, so it is meant to be
exact, not a fit. `check` fails on a difference of one byte. In `table`, every
variable-length field that depends on the moment (nanoseconds, proposer
priorities) is taken at its longest, so the figures are upper bounds, a few
bytes per validator above what a running chain produces.
"""
import json
import sys

SIGNATURE = 3309  # ML-DSA-65
PUBLIC_KEY = 1952
ADDRESS = 20
HASH = 32
BLOCK_PROTOCOL = 11
BLOCK_PART = 65536
MAX_NANOS = 999_999_999

# Limits written into the genesis by `pd network generate`.
BLOCK_MAX = 6 * 1024 * 1024
TX_PAYLOAD_MAX = 4 * 1024 * 1024
EVIDENCE_MAX = 1024 * 1024
SUPPLY_MAX = 1 << 59


def varint(value):
    if value < 0:
        return 10
    return max(1, (value.bit_length() + 6) // 7)


def integer(value):
    """An integer field (tag below 16). Zero is not written."""
    return 0 if value == 0 else 1 + varint(value)


def nested(size):
    """A message or byte-string field (tag below 16) that is always written."""
    return 1 + varint(size) + size


def data(size):
    """A byte-string field; an empty one is not written."""
    return nested(size) if size else 0


def timestamp(seconds, nanos):
    return integer(seconds) + integer(nanos)


def block_id(parts, hash_size=HASH):
    return data(hash_size) + nested(integer(parts) + data(hash_size))


def commit_sig(seconds, nanos, flag=2):
    if flag == 1:  # absent: only the flag and the zero time, year 1
        return integer(1) + nested(timestamp(-62135596800, 0))
    return integer(flag) + data(ADDRESS) + nested(timestamp(seconds, nanos)) + data(SIGNATURE)


def commit(height, round_, parts, sigs):
    """`sigs` lists the size of each signature entry."""
    return (integer(height) + integer(round_) + nested(block_id(parts))
            + sum(nested(s) for s in sigs))


def header(chain_id, height, seconds, nanos, parts, app_version=0, hashes=8 * (HASH,)):
    version = integer(BLOCK_PROTOCOL) + integer(app_version)
    return (nested(version) + data(len(chain_id)) + integer(height)
            + nested(timestamp(seconds, nanos)) + nested(block_id(parts))
            + sum(data(h) for h in hashes) + data(ADDRESS))


def block(header_size, commit_size, txs=(), evidence=0):
    return (nested(header_size) + nested(sum(nested(t) for t in txs))
            + nested(evidence) + nested(commit_size))


def vote(height, round_, parts, seconds, nanos, index):
    return (integer(1) + integer(height) + integer(round_) + nested(block_id(parts))
            + nested(timestamp(seconds, nanos)) + data(ADDRESS) + integer(index)
            + data(SIGNATURE))


def vote_message(vote_size):
    """A vote as gossiped: Message{Vote{vote}}."""
    return nested(nested(vote_size))


def validator(power, priority=-1):
    # The key is field 4 of PublicKey, which is a field of Validator.
    return data(ADDRESS) + nested(nested(PUBLIC_KEY)) + integer(power) + integer(priority)


def validator_set(validators):
    return sum(nested(v) for v in validators) + nested(validators[0])


def duplicate_vote(vote_size, total_power, power, seconds, nanos):
    return (2 * nested(vote_size) + integer(total_power) + integer(power)
            + nested(timestamp(seconds, nanos)))


def light_attack(header_size, commit_size, validators, guilty, common_height, total_power,
                 seconds, nanos):
    """An evidence list with one light client attack naming `guilty` validators."""
    signed_header = nested(header_size) + nested(commit_size)
    light_block = nested(signed_header) + nested(validator_set(validators))
    attack = (nested(light_block) + integer(common_height)
              + sum(nested(v) for v in validators[:guilty]) + integer(total_power)
              + nested(timestamp(seconds, nanos)))
    return nested(nested(attack))


def sizes(n, chain_id="quartz-1", height=10_000_000, seconds=1_800_000_000, nanos=MAX_NANOS,
          power=None, tx_bytes=(), parts=100):
    power = SUPPLY_MAX // n if power is None else power
    h = header(chain_id, height, seconds, nanos, parts)
    c = commit(height - 1, 0, parts, n * [commit_sig(seconds, nanos)])
    v = vote(height, 0, parts, seconds, nanos, n - 1)
    vals = n * [validator(power)]
    full = block(h, c, tx_bytes)

    def attack(guilty):
        return light_attack(h, c, vals, guilty, height - 1, n * power, seconds, nanos)

    return {
        "header": h,
        "commit": c,
        "max_commit": 94 + 3358 * n,
        "block": block(h, c),
        "block_with_txs": full,
        "block_parts": -(-(full + varint(full)) // BLOCK_PART),
        "vote": v,
        "vote_message": vote_message(v),
        "validator_set": validator_set(vals),
        "duplicate_vote_evidence": duplicate_vote(v, n * power, power, seconds, nanos),
        "light_attack_third": attack(n // 3 + 1),
        "light_attack_all": attack(n),
    }


def largest(fits):
    """The largest validator count for which `fits` holds."""
    low, high = 1, 100_000
    while low < high:
        middle = (low + high + 1) // 2
        low, high = (middle, high) if fits(middle) else (low, middle - 1)
    return low


def check(path):
    rows = [json.loads(line) for line in open(path)]
    if not rows:
        sys.exit("no rows to check")
    wrong = 0
    for row in rows:
        model = sizes(row["validators"], row["chain_id"], row["height"], row["seconds"],
                      row["nanos"], row["power"], row["tx_bytes"])
        for name, expected in model.items():
            if row[name] != expected:
                wrong += 1
                print(f"MISMATCH {row['validators']} validators, height {row['height']}: "
                      f"{name} is {row[name]}, model says {expected}")
    fields = len(model)
    if wrong:
        sys.exit(f"FAIL: {wrong} of {len(rows) * fields} sizes differ from the model")
    print(f"OK: {len(rows)} cases, {len(rows) * fields} sizes, all equal to the model")
    print("\nTime to verify one commit on this machine (measured, fastest of 7):")
    for row in rows:
        ms = row["verify_commit_micros"] / 1000
        print(f"  {row['validators']:4d} validators  {ms:8.2f} ms  {ms / row['validators'] * 1000:6.0f} us each")


def table(counts):
    print("| Validators | Commit | Empty block | Vote message | Votes per height | "
          "Light client attack, 1/3 / all guilty |")
    print("|---:|---:|---:|---:|---:|---:|")
    for n in counts:
        s = sizes(n)
        print(f"| {n} | {s['commit']:,} | {s['block']:,} | {s['vote_message']:,} | "
              f"{2 * n * s['vote_message']:,} | {s['light_attack_third']:,} / {s['light_attack_all']:,} |")
    print()
    print("Largest validator count at which")
    for text, fits in [
        ("light client attack evidence naming every validator fits in the 1 MiB limit",
         lambda n: sizes(n)["light_attack_all"] <= EVIDENCE_MAX),
        ("the same evidence fits when all signed but just over a third is guilty",
         lambda n: sizes(n)["light_attack_third"] <= EVIDENCE_MAX),
        ("4 MiB of transactions, 1 MiB of evidence and the commit fit in a block",
         lambda n: max_data(n, EVIDENCE_MAX) >= TX_PAYLOAD_MAX),
        ("4 MiB of transactions and the commit fit in a block without evidence",
         lambda n: max_data(n, 0) >= TX_PAYLOAD_MAX),
    ]:
        print(f"  {text}: {largest(fits)}")


def max_data(n, evidence):
    """What the engine leaves for transactions (types.MaxDataBytes)."""
    return BLOCK_MAX - 11 - 626 - (94 + 3358 * n) - evidence


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "check":
        check(sys.argv[2])
    elif len(sys.argv) >= 2 and sys.argv[1] == "table":
        table([int(a) for a in sys.argv[2:]] or [4, 10, 25, 50, 80, 100, 150, 200])
    else:
        sys.exit(__doc__)
