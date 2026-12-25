#!/usr/bin/env python3
"""Load test of consensus with many validators, all on this machine.

Starts N validators, lets them make blocks, and reports block times, commit and
block sizes, vote traffic, processor time and disk use. Every block's size, as
the engine reports it, is compared with the size model in
consensus/loadtest/model.py; a difference of one byte fails the test.

    devnet-load-test.py 4 7 10                 full nodes: pd + consensus engine
    devnet-load-test.py --engine-only 20 40    consensus engine with its built-in
                                               key-value application, without pd:
                                               lighter, so more validators fit
    devnet-load-test.py --engine-only --fill 10
                                               also keeps blocks full with 4 MiB
                                               of payment-sized (180 kB) dummy
                                               transactions

What this cannot show: all nodes share one computer's processors and talk over
the loopback interface, so there is no network delay and no bandwidth limit,
and processor time is contended.

Needs `pd` and `cometbft-quartz`, found like in run-local-testnet.sh (set PD and
COMETBFT to use others). Ports: --base-port + 10 per validator, on 127.0.0.1.
Data goes to a temporary directory, removed at the end unless the run fails or --keep is given.
"""
import argparse
import base64
import calendar
import json
import os
import re
import resource
import shutil
import signal
import socket
import statistics
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.dont_write_bytecode = True
sys.path.insert(0, str(ROOT / "consensus" / "loadtest"))
import model  # noqa: E402

PD = os.environ.get("PD", str(ROOT / "target/release/pd"))
COMETBFT = os.environ.get("COMETBFT", str(ROOT / "consensus/bin/cometbft-quartz"))
P2P, RPC, ABCI, ENGINE_METRICS, PD_METRICS, GRPC = range(6)
PAYMENT_BYTES = 180_000


class Network:
    def __init__(self, n, args):
        self.n, self.args = n, args
        self.dir = Path(tempfile.mkdtemp(prefix=f"quartz-load-{n}-"))
        self.processes = []  # (node, name, Popen)

    def port(self, node, which):
        return self.args.base_port + 10 * node + which

    def home(self, node):
        return self.dir / "network" / f"node{node}"

    def engine_home(self, node):
        return self.home(node) if self.args.engine_only else self.home(node) / "cometbft"

    def run(self, *command):
        done = subprocess.run([str(c) for c in command], capture_output=True, text=True)
        if done.returncode:
            raise RuntimeError(f"{command[0]} failed: {done.stderr or done.stdout}")
        return done.stdout

    def generate(self):
        for node in range(self.n):
            for which in range(6):
                with socket.socket() as s:
                    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                    s.bind(("127.0.0.1", self.port(node, which)))  # fails if in use
        if self.args.engine_only:
            self.run(COMETBFT, "testnet", "--v", self.n, "--o", self.dir / "network")
        else:
            validators = [{"name": f"validator {i}", "website": "", "description": "",
                           "funding_streams": [], "sequence_number": 0} for i in range(self.n)]
            (self.dir / "validators.json").write_text(json.dumps(validators))
            self.run(PD, "network", "--network-dir", self.dir / "network", "generate",
                     "--chain-id", "quartz-load", "--epoch-duration", 50, "--unbonding-delay", 50,
                     "--active-validator-limit", self.n,
                     "--validators-input-file", self.dir / "validators.json")
        ids = [self.run(COMETBFT, "show-node-id", "--home", self.engine_home(i)).split()[-1]
               for i in range(self.n)]
        for i in range(self.n):
            self.configure(i, ids)

    def configure(self, i, ids):
        # A ring in which each validator dials the next few, so everybody has
        # about --peers peers; with few validators everybody knows everybody.
        dial = min((self.args.peers + 1) // 2, self.n - 1)
        others = {(i + k) % self.n for k in range(1, dial + 1)}
        peers = ",".join(f"{ids[j]}@127.0.0.1:{self.port(j, P2P)}" for j in sorted(others))
        settings = {
            "": {"proxy_app": "kvstore" if self.args.engine_only
                 else f"tcp://127.0.0.1:{self.port(i, ABCI)}", "log_level": "error"},
            "rpc": {"laddr": f"tcp://127.0.0.1:{self.port(i, RPC)}", "pprof_laddr": ""},
            # The rates are those of the Quartz configuration template.
            "p2p": {"laddr": f"tcp://127.0.0.1:{self.port(i, P2P)}", "external_address": "",
                    "seeds": "", "persistent_peers": peers, "pex": False,
                    "addr_book_strict": False, "allow_duplicate_ip": True,
                    "max_num_inbound_peers": 200, "max_num_outbound_peers": 200,
                    "send_rate": 20480000, "recv_rate": 20480000},
            "consensus": {"timeout_commit": f"{self.args.timeout_commit}s"},
            "instrumentation": {"prometheus": True,
                                "prometheus_listen_addr": f"127.0.0.1:{self.port(i, ENGINE_METRICS)}"},
        }
        path = self.engine_home(i) / "config/config.toml"
        section, lines, seen = "", [], set()
        for line in path.read_text().splitlines():
            if header := re.match(r"\[(.+)\]$", line):
                section = header[1]
            key = line.split(" = ")[0] if " = " in line else None
            if key in settings.get(section, {}):
                line = f"{key} = {json.dumps(settings[section][key])}"
                seen.add((section, key))
            lines.append(line)
        missing = {(s, k) for s in settings for k in settings[s]} - seen
        if missing - {("p2p", "external_address"), ("rpc", "pprof_laddr")}:
            raise RuntimeError(f"settings not found in {path}: {missing}")
        path.write_text("\n".join(lines) + "\n")

        if self.args.engine_only:
            path = self.engine_home(i) / "config/genesis.json"
            genesis = json.loads(path.read_text())
            genesis["chain_id"] = "quartz-load"
            # `pd` caps the transactions of a block at 4 MiB. The key-value
            # application has no cap, so the block limit is set to leave 4 MiB.
            room = model.BLOCK_MAX - model.max_data(self.n, 0)
            genesis["consensus_params"]["block"]["max_bytes"] = str(model.TX_PAYLOAD_MAX + room)
            path.write_text(json.dumps(genesis))

    def spawn(self, node, name, *command):
        log = open(self.dir / f"{name}-{node}.log", "w")
        process = subprocess.Popen([str(c) for c in command], stdout=log, stderr=log)
        self.processes.append((node, name, process))

    def start(self):
        if not self.args.engine_only:
            for i in range(self.n):
                self.spawn(i, "pd", PD, "start", "--home", self.home(i) / "pd",
                           "--grpc-bind", f"127.0.0.1:{self.port(i, GRPC)}",
                           "--metrics-bind", f"127.0.0.1:{self.port(i, PD_METRICS)}",
                           "--abci-bind", f"127.0.0.1:{self.port(i, ABCI)}",
                           "--cometbft-addr", f"http://127.0.0.1:{self.port(i, RPC)}")
            time.sleep(4)
        for i in range(self.n):
            self.spawn(i, "engine", COMETBFT, "start", "--home", self.engine_home(i))

    def stop(self, keep):
        for _, _, process in reversed(self.processes):
            process.terminate()
        for _, _, process in self.processes:
            try:
                process.wait(20)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
        if keep:
            print(f"kept {self.dir}", file=sys.stderr)
        else:
            shutil.rmtree(self.dir, ignore_errors=True)

    def rpc(self, node, path):
        url = f"http://127.0.0.1:{self.port(node, RPC)}/{path}"
        with urllib.request.urlopen(url, timeout=30) as reply:
            return json.load(reply)["result"]

    def height(self, node=0):
        return int(self.rpc(node, "status")["sync_info"]["latest_block_height"])

    def wait_for(self, height, timeout):
        deadline = time.time() + timeout
        while time.time() < deadline:
            for node, name, process in self.processes:
                if process.poll() is not None:
                    log = (self.dir / f"{name}-{node}.log").read_text()[-2000:]
                    raise RuntimeError(f"{name} {node} exited: {log}")
            try:
                if all(self.height(i) >= height for i in (0, self.n // 2, self.n - 1)):
                    return
            except OSError:
                pass
            time.sleep(0.5)
        raise RuntimeError(f"height {height} not reached in {timeout} s; see {self.dir}")

    def metrics(self, node):
        """Totals of the engine's counters, by metric name and message type."""
        url = f"http://127.0.0.1:{self.port(node, ENGINE_METRICS)}/metrics"
        with urllib.request.urlopen(url, timeout=30) as reply:
            text = reply.read().decode()
        totals = {}
        for line in text.splitlines():
            m = re.match(r"(?:cometbft|tendermint)_(\w+?)(?:\{(.*)\})? (\S+)$", line)
            if m:
                kind = re.search(r'message_type="(\w+)"', m[2] or "")
                key = (m[1], kind[1] if kind else "")
                totals[key] = totals.get(key, 0) + float(m[3])
        return totals

    def snapshot(self):
        cpu, memory = {}, {}
        for _, name, process in self.processes:
            out = self.run("ps", "-o", "time=,rss=", "-p", process.pid).split()
            seconds = 0.0
            for part in out[0].replace("-", ":").split(":"):
                seconds = seconds * 60 + float(part)
            cpu[name] = cpu.get(name, 0) + seconds
            memory[name] = memory.get(name, 0) + int(out[1]) / 1024
        return {"time": time.time(), "cpu": cpu, "memory": memory,
                "metrics": [self.metrics(i) for i in range(self.n)],
                "blockstore": disk_use(self.engine_home(0) / "data/blockstore.db")}


def disk_use(path):
    total = 0
    for file in path.rglob("*"):
        try:
            total += file.stat().st_size
        except FileNotFoundError:
            pass  # compacted away
    return total


def keep_full(network, stop):
    """Keep at least one more block's worth of dummy transactions waiting."""
    counter, target = 0, 2 * model.TX_PAYLOAD_MAX // PAYMENT_BYTES
    while not stop.is_set():
        try:
            waiting = int(network.rpc(0, "num_unconfirmed_txs")["n_txs"])
            for _ in range(target - waiting):
                counter += 1
                # One key, so the application's memory stays small.
                tx = b"k=" + base64.b16encode(os.urandom(PAYMENT_BYTES // 2 - 1))
                body = json.dumps({"jsonrpc": "2.0", "id": counter, "method": "broadcast_tx_sync",
                                   "params": {"tx": base64.b64encode(tx).decode()}}).encode()
                request = urllib.request.Request(
                    f"http://127.0.0.1:{network.port(counter % network.n, RPC)}", body,
                    {"Content-Type": "application/json"})
                urllib.request.urlopen(request, timeout=30).read()
        except OSError:
            pass
        stop.wait(0.1)


def parse_time(text):
    """RFC 3339 time as (seconds, nanoseconds)."""
    whole, _, fraction = text.rstrip("Z").partition(".")
    seconds = calendar.timegm(time.strptime(whole, "%Y-%m-%dT%H:%M:%S"))
    return seconds, int(fraction.ljust(9, "0")) if fraction else 0


def modelled_block(block):
    """Commit and block size, computed by the model from the block's contents."""
    h, last = block["header"], block["last_commit"]
    sigs = []
    for s in last["signatures"]:
        flag = s["block_id_flag"]
        sigs.append(model.commit_sig(*(parse_time(s["timestamp"]) if flag != 1 else (0, 0)), flag))
        if flag != 1:
            assert len(base64.b64decode(s["signature"])) == model.SIGNATURE
    commit = model.commit(int(last["height"]), last["round"], last["block_id"]["parts"]["total"], sigs)
    hashes = [len(h[k]) // 2 for k in (
        "last_commit_hash", "data_hash", "validators_hash", "next_validators_hash",
        "consensus_hash", "app_hash", "last_results_hash", "evidence_hash")]
    header = model.header(h["chain_id"], int(h["height"]), *parse_time(h["time"]),
                          h["last_block_id"]["parts"]["total"], int(h["version"].get("app", 0)), hashes)
    txs = [len(base64.b64decode(t)) for t in block["data"]["txs"] or []]
    assert not block["evidence"]["evidence"], "unexpected evidence"
    return commit, model.block(header, commit, txs), sum(txs)


def rounded(value):
    if isinstance(value, dict):
        return {k: rounded(v) for k, v in value.items()}
    return round(value, 4) if isinstance(value, float) else value


def measure(network):
    args, n = network.args, network.n
    network.wait_for(args.warmup, 180)
    before = network.snapshot()
    first = network.height()
    network.wait_for(first + args.blocks, args.blocks * (args.timeout_commit + 20))
    after = network.snapshot()
    last = network.height()

    commits, blocks, payload, times, rounds, absent, wrong = [], [], [], [], 0, 0, 0
    for height in range(first, last + 1):
        reply = network.rpc(0, f"block?height={height}")
        meta = network.rpc(0, f"blockchain?minHeight={height}&maxHeight={height}")["block_metas"][0]
        commit, size, txs = modelled_block(reply["block"])
        if size != int(meta["block_size"]):
            wrong += 1
            print(f"MISMATCH at height {height}: engine {meta['block_size']}, model {size}")
        seconds, nanos = parse_time(reply["block"]["header"]["time"])
        times.append(seconds + nanos / 1e9)
        commits.append(commit)
        blocks.append(int(meta["block_size"]))
        payload.append(txs)
        rounds += reply["block"]["last_commit"]["round"] > 0
        absent += sum(s["block_id_flag"] == 1 for s in reply["block"]["last_commit"]["signatures"])
    intervals = [b - a for a, b in zip(times, times[1:])]

    # Traffic per node and block, averaged over all nodes.
    def received(kind=None):
        total = blocks_seen = 0
        for a, b in zip(before["metrics"], after["metrics"]):
            blocks_seen += b["consensus_height", ""] - a["consensus_height", ""]
            total += sum(v - a.get(k, 0) for k, v in b.items()
                         if k[0] == "p2p_message_receive_bytes_total" and kind in (None, k[1]))
        return total / blocks_seen

    kinds = {k[1] for m in after["metrics"] for k in m if k[0] == "p2p_message_receive_bytes_total"}
    # Every vote but the node's own has to arrive once.
    needed = 2 * (n - 1) * model.sizes(n, height=last)["vote_message"]
    count = last - first
    result = {
        "mode": "engine-only" if args.engine_only else "pd",
        "filled": args.fill, "validators": n, "peers": min(2 * ((args.peers + 1) // 2), n - 1),
        "timeout_commit_s": args.timeout_commit, "blocks": len(blocks),
        "size_mismatches": wrong,
        "block_time_mean_s": statistics.mean(intervals),
        "block_time_median_s": statistics.median(intervals),
        "block_time_max_s": max(intervals),
        "commit_bytes_mean": statistics.mean(commits), "commit_bytes_max": max(commits),
        "block_bytes_mean": statistics.mean(blocks), "block_bytes_max": max(blocks),
        "tx_bytes_mean": statistics.mean(payload),
        "commits_after_extra_round": rounds,
        "absent_signature_share": absent / (n * len(blocks)),
        "vote_bytes_received_per_node_block": received("consensus_Vote"),
        "vote_duplication": received("consensus_Vote") / needed,
        "all_bytes_received_per_node_block": received(),
        "bytes_received_by_type": {k: round(v) for k, v in sorted(
            ((k, received(k)) for k in kinds), key=lambda item: -item[1]) if v >= 1},
        "cpu_s_per_node_block": {k: (after["cpu"][k] - v) / n / count for k, v in before["cpu"].items()},
        "cores_busy": sum(after["cpu"][k] - v for k, v in before["cpu"].items())
        / (after["time"] - before["time"]),
        "memory_mb_per_node": {k: v / n for k, v in after["memory"].items()},
        "blockstore_growth_per_block": (after["blockstore"] - before["blockstore"]) / count,
        "machine_load_average": os.getloadavg()[0], "machine_cores": os.cpu_count(),
    }
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("validators", type=int, nargs="+")
    parser.add_argument("--engine-only", action="store_true")
    parser.add_argument("--fill", action="store_true", help="only with --engine-only")
    parser.add_argument("--blocks", type=int, default=30, help="blocks to measure (default 30)")
    parser.add_argument("--warmup", type=int, default=5, help="height at which measuring starts")
    parser.add_argument("--timeout-commit", type=float, default=1.0, metavar="SECONDS",
                        help="pause after each block (default 1; the network default is 5)")
    parser.add_argument("--peers", type=int, default=10, help="peers per validator (default 10)")
    parser.add_argument("--base-port", type=int, default=21000)
    parser.add_argument("--out", help="append results to this file, one JSON object per line")
    parser.add_argument("--keep", action="store_true", help="keep data directories and logs")
    args = parser.parse_args()
    if args.fill and not args.engine_only:
        parser.error("--fill needs --engine-only")
    if min(args.validators) < 2:
        parser.error("at least two validators are needed")
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    if soft < 8192:
        resource.setrlimit(resource.RLIMIT_NOFILE, (8192 if hard == resource.RLIM_INFINITY else min(8192, hard), hard))
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(1))

    failed = False
    for n in args.validators:
        network, stop, result = Network(n, args), threading.Event(), None
        filler = threading.Thread(target=keep_full, args=(network, stop), daemon=True)
        try:
            network.generate()
            network.start()
            if args.fill:
                filler.start()
            result = measure(network)
        finally:
            stop.set()
            if filler.is_alive():
                filler.join(60)
            network.stop(keep=args.keep or result is None)
        failed |= result["size_mismatches"] > 0
        line = json.dumps({k: rounded(v) for k, v in result.items()})
        print(line, flush=True)
        if args.out:
            with open(args.out, "a") as out:
                out.write(line + "\n")
    if failed:
        sys.exit("FAIL: block sizes differ from the model")
    print("PASS: every block has the size the model predicts")


if __name__ == "__main__":
    main()
