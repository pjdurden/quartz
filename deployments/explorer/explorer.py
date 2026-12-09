#!/usr/bin/env python3
"""A very small block explorer for a Quartz node.

Serves one web page and forwards its queries to the node's consensus RPC, so
the browser needs no special settings.

    python3 explorer.py [--rpc http://127.0.0.1:26657] [--port 8090]

Then open http://127.0.0.1:8090. Payments are private: the page shows blocks,
validators and transaction sizes, not who paid whom or how much.
"""
import argparse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PAGE = r"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Quartz explorer</title>
<style>
  :root { color-scheme: light dark; --line: #8884; --dim: #888; --accent: #4a7dff; }
  body { font: 15px/1.5 system-ui, sans-serif; margin: 0 auto; max-width: 960px; padding: 24px 16px; }
  h1 { font-size: 20px; margin: 0 0 4px; }
  h2 { font-size: 15px; margin: 28px 0 8px; }
  .dim { color: var(--dim); }
  .stats { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 12px; margin-top: 16px; }
  .stat { border: 1px solid var(--line); border-radius: 8px; padding: 10px 12px; }
  .stat b { display: block; font-size: 20px; font-variant-numeric: tabular-nums; }
  table { border-collapse: collapse; width: 100%; font-variant-numeric: tabular-nums; }
  th, td { text-align: left; padding: 6px 8px; border-bottom: 1px solid var(--line); }
  th { font-weight: 600; color: var(--dim); font-size: 13px; }
  td.num, th.num { text-align: right; }
  code { font: 13px ui-monospace, monospace; word-break: break-all; }
  tr.block { cursor: pointer; }
  tr.block:hover { background: #8881; }
  #error { color: #c33; margin-top: 12px; }
  .ok { color: #2a9d4b; } .bad { color: #c33; }
</style>
</head>
<body>
<h1>Quartz explorer</h1>
<div class="dim" id="chain">connecting…</div>
<div id="error"></div>
<div class="stats">
  <div class="stat"><span class="dim">Latest block</span><b id="height">–</b></div>
  <div class="stat"><span class="dim">Block age</span><b id="age">–</b></div>
  <div class="stat"><span class="dim">Peers</span><b id="peers">–</b></div>
  <div class="stat"><span class="dim">Validators</span><b id="nvals">–</b></div>
  <div class="stat"><span class="dim">Transactions</span><b id="ntxs">–</b></div>
</div>

<h2>Validators</h2>
<table><thead><tr><th>Address</th><th class="num">Voting power</th><th class="num">Share</th><th>Signed last block</th></tr></thead>
<tbody id="validators"></tbody></table>

<h2>Recent transactions</h2>
<table><thead><tr><th class="num">Block</th><th>Transaction id</th><th class="num">Size</th><th>Result</th></tr></thead>
<tbody id="txs"></tbody></table>

<h2>Recent blocks <span class="dim">(click a block or a transaction for details)</span></h2>
<table><thead><tr><th class="num">Height</th><th>Time</th><th class="num">Transactions</th><th>Proposer</th></tr></thead>
<tbody id="blocks"></tbody></table>

<h2 id="detail-title"></h2>
<div id="detail"></div>

<script>
const rpc = async (path) => {
  const r = await fetch('/rpc/' + path);
  const j = await r.json();
  if (j.error) throw new Error(j.error.data || j.error.message);
  return j.result;
};
const $ = (id) => document.getElementById(id);
const esc = (s) => String(s).replace(/[&<>]/g, (c) => ({'&': '&amp;', '<': '&lt;', '>': '&gt;'}[c]));
const short = (s) => s.length > 16 ? s.slice(0, 8) + '…' + s.slice(-6) : s;
const fmt = (n) => Number(n).toLocaleString('en-US');
const sha256hex = async (b64) => {
  const bytes = Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
  if (!crypto.subtle) return {id: '(needs localhost or https)', size: bytes.length};
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', bytes));
  return {id: [...digest].map((b) => b.toString(16).padStart(2, '0')).join(''), size: bytes.length};
};

async function showBlock(height) {
  $('detail-title').textContent = 'Block ' + fmt(height);
  $('detail').textContent = 'loading…';
  try {
    const {block, block_id} = await rpc('block?height=' + height);
    const txs = block.data.txs || [];
    const rows = await Promise.all(txs.map(sha256hex));
    $('detail').innerHTML =
      '<p>Hash <code>' + esc(block_id.hash) + '</code><br>Time ' + esc(block.header.time) +
      '<br>Proposer <code>' + esc(block.header.proposer_address) + '</code></p>' +
      (rows.length
        ? '<table><thead><tr><th>Transaction id</th><th class="num">Size</th></tr></thead><tbody>' +
          rows.map((t) => '<tr><td><code>' + esc(t.id) + '</code></td><td class="num">' + fmt(t.size) + ' bytes</td></tr>').join('') +
          '</tbody></table>'
        : '<p class="dim">No transactions in this block.</p>');
  } catch (e) { $('detail').textContent = 'Could not load the block: ' + e.message; }
}

async function refresh() {
  try {
    const [status, net] = await Promise.all([rpc('status'), rpc('net_info')]);
    const height = Number(status.sync_info.latest_block_height);
    $('chain').textContent = 'Chain ' + status.node_info.network + ' · node ' + status.node_info.moniker +
      (status.sync_info.catching_up ? ' · syncing' : '');
    $('height').textContent = fmt(height);
    $('peers').textContent = net.n_peers;
    const age = (Date.now() - Date.parse(status.sync_info.latest_block_time)) / 1000;
    $('age').textContent = height ? (age < 120 ? Math.round(age) + ' s' : Math.round(age / 60) + ' min') : '–';

    const vals = (await rpc('validators?per_page=100')).validators;
    $('nvals').textContent = vals.length;
    const total = vals.reduce((sum, v) => sum + Number(v.voting_power), 0);
    let signed = {};
    if (height > 0) {
      const {block} = await rpc('block?height=' + height);
      for (const s of block.last_commit.signatures || []) if (s.validator_address) signed[s.validator_address] = s.block_id_flag === 2;
    }
    $('validators').innerHTML = vals.map((v) =>
      '<tr><td><code>' + esc(v.address) + '</code></td><td class="num">' + fmt(v.voting_power) +
      '</td><td class="num">' + (total ? (100 * v.voting_power / total).toFixed(1) : 0) + '%</td><td>' +
      (height < 2 ? '<span class="dim">–</span>' : signed[v.address] ? '<span class="ok">yes</span>' : '<span class="bad">no</span>') +
      '</td></tr>').join('');

    const found = await rpc('tx_search?query=' + encodeURIComponent('"tx.height>0"') +
      '&order_by=' + encodeURIComponent('"desc"') + '&per_page=20');
    $('ntxs').textContent = fmt(found.total_count);
    $('txs').innerHTML = found.txs.length ? found.txs.map((t) =>
      '<tr class="block" data-h="' + t.height + '"><td class="num">' + fmt(t.height) + '</td><td><code>' +
      esc(t.hash.toLowerCase()) + '</code></td><td class="num">' + fmt(Math.floor(t.tx.length * 3 / 4)) +
      ' bytes</td><td>' + (t.tx_result.code ? '<span class="bad">failed</span>' : '<span class="ok">ok</span>') +
      '</td></tr>').join('') : '<tr><td colspan="4" class="dim">No transactions yet.</td></tr>';

    if (height > 0) {
      const min = Math.max(1, height - 19);
      const metas = (await rpc('blockchain?minHeight=' + min + '&maxHeight=' + height)).block_metas;
      $('blocks').innerHTML = metas.map((m) =>
        '<tr class="block" data-h="' + m.header.height + '"><td class="num">' + fmt(m.header.height) + '</td><td>' +
        esc(new Date(m.header.time).toLocaleString()) + '</td><td class="num">' + m.num_txs + '</td><td><code>' +
        esc(short(m.header.proposer_address)) + '</code></td></tr>').join('');
    } else {
      $('blocks').innerHTML = '<tr><td colspan="4" class="dim">No blocks yet.</td></tr>';
    }
    $('error').textContent = '';
  } catch (e) {
    $('error').textContent = 'Cannot reach the node: ' + e.message;
  }
}
for (const id of ['blocks', 'txs']) $(id).addEventListener('click', (e) => {
  const row = e.target.closest('tr.block');
  if (row) showBlock(row.dataset.h).then(() => $('detail-title').scrollIntoView({behavior: 'smooth'}));
});
refresh();
setInterval(refresh, 5000);
</script>
</body>
</html>
"""

# The only RPC methods the page may call.
ALLOWED = {"status", "net_info", "validators", "block", "blockchain", "tx_search"}


class Handler(BaseHTTPRequestHandler):
    rpc = "http://127.0.0.1:26657"

    def do_GET(self):
        if self.path in ("/", "/index.html"):
            return self.reply(200, "text/html; charset=utf-8", PAGE.encode())
        if self.path.startswith("/rpc/"):
            query = self.path[len("/rpc/"):]
            if query.split("?", 1)[0] not in ALLOWED:
                return self.reply(403, "text/plain", b"not allowed")
            try:
                with urllib.request.urlopen(f"{self.rpc}/{query}", timeout=10) as response:
                    return self.reply(200, "application/json", response.read())
            except Exception as error:  # the node is down or refused the query
                body = '{"error": {"message": "%s"}}' % str(error).replace('"', "'")
                return self.reply(502, "application/json", body.encode())
        self.reply(404, "text/plain", b"not found")

    def reply(self, code, content_type, body):
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="A very small Quartz block explorer.")
    parser.add_argument("--rpc", default="http://127.0.0.1:26657", help="the node's consensus RPC address")
    parser.add_argument("--port", type=int, default=8090)
    parser.add_argument("--bind", default="127.0.0.1")
    args = parser.parse_args()
    Handler.rpc = args.rpc.rstrip("/")
    print(f"Quartz explorer on http://{args.bind}:{args.port} (node RPC {Handler.rpc})")
    ThreadingHTTPServer((args.bind, args.port), Handler).serve_forever()
