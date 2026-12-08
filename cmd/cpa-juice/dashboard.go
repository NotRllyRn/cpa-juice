package main

import (
	"crypto/sha256"
	"encoding/base64"
	"fmt"
)

const dashboardScript = `
const keyEl = document.getElementById('key');
const msgEl = document.getElementById('msg');
const cardsEl = document.getElementById('cards');
const rowsEl = document.getElementById('rows');
function authHeaders() {
  const k = keyEl.value.trim();
  return k ? { 'Authorization': 'Bearer ' + k } : {};
}
function render(p) {
  cardsEl.innerHTML = '';
  const stats = [
    ['Pool Available', '$' + (p.total_available_usd || 0).toFixed(2)],
    ['Pool Balance', '$' + (p.total_balance_usd || 0).toFixed(2)],
    ['Designs Left', String(p.total_designs_left || 0)],
    ['Accounts Ready', (p.available_accounts || 0) + ' / ' + (p.total_accounts || 0)],
    ['Active Jobs', String(p.total_active_jobs || 0)],
    ['Strategy', p.routing_strategy || 'drain_lowest']
  ];
  for (const [k, v] of stats) {
    const c = document.createElement('div'); c.className = 'card';
    const kd = document.createElement('div'); kd.className = 'k'; kd.textContent = k;
    const vd = document.createElement('div'); vd.className = 'v'; vd.textContent = v;
    c.append(kd, vd); cardsEl.append(c);
  }
  rowsEl.innerHTML = '';
  for (const a of (p.accounts || [])) {
    const tr = document.createElement('tr');
    const cells = [
      a.label || a.auth_id,
      a.key_prefix || '-',
      null,
      '$' + (a.available_usd || 0).toFixed(2),
      '$' + (a.balance_usd || 0).toFixed(2),
      '$' + (a.held_usd || 0).toFixed(2),
      String(a.designs_left || 0),
      (a.active_jobs || 0) + (a.max_active_jobs ? ' / ' + a.max_active_jobs : '')
    ];
    cells.forEach((val, idx) => {
      const td = document.createElement('td');
      if (idx === 2) {
        const span = document.createElement('span');
        span.className = 'pill ' + (a.state || 'unknown');
        span.textContent = a.state || 'unknown';
        td.append(span);
      } else {
        td.textContent = val;
      }
      tr.append(td);
    });
    rowsEl.append(tr);
  }
}
async function fetchStatus(method, url) {
  msgEl.textContent = 'Loading...';
  try {
    const res = await fetch(url, { method, headers: authHeaders() });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || ('HTTP ' + res.status));
    render(data.pool || data);
    msgEl.textContent = data.errors && data.errors.length ? ('Warnings: ' + data.errors.join('; ')) : '';
  } catch (e) {
    msgEl.textContent = e.message;
  }
}
document.getElementById('load').onclick = () => fetchStatus('GET', '/v0/management/cpa-juice/status');
document.getElementById('refresh').onclick = () => fetchStatus('POST', '/v0/management/cpa-juice/refresh');
`

var (
	dashboardCSP  string
	dashboardHTML []byte
)

func init() {
	sum := sha256.Sum256([]byte(dashboardScript))
	hash := base64.StdEncoding.EncodeToString(sum[:])
	dashboardCSP = fmt.Sprintf(
		"default-src 'none'; style-src 'unsafe-inline'; script-src 'sha256-%s'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
		hash,
	)
	dashboardHTML = []byte(`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>CPA Juice Pool</title>
<style>
  :root { color-scheme: dark; font-family: system-ui, -apple-system, sans-serif; }
  body { margin: 0; padding: 24px; background: #0f1115; color: #e6e9ef; }
  h1 { margin: 0 0 12px; font-size: 20px; }
  .bar { display: flex; gap: 8px; flex-wrap: wrap; margin-bottom: 16px; }
  input, button { background: #1a1e26; color: #e6e9ef; border: 1px solid #2e3440; border-radius: 6px; padding: 8px 12px; font-size: 14px; }
  button { cursor: pointer; background: #e86f2c; border-color: #e86f2c; color: #fff; font-weight: 600; }
  button.secondary { background: #242a35; border-color: #363e4f; }
  .cards { display: grid; grid-template-columns: repeat(auto-fit, minmax(160px, 1fr)); gap: 12px; margin-bottom: 20px; }
  .card { background: #161920; border: 1px solid #262b36; border-radius: 8px; padding: 14px; }
  .card .k { font-size: 12px; color: #9aa4b2; text-transform: uppercase; letter-spacing: 0.04em; }
  .card .v { font-size: 22px; font-weight: 700; margin-top: 4px; }
  table { width: 100%; border-collapse: collapse; background: #161920; border: 1px solid #262b36; border-radius: 8px; overflow: hidden; }
  th, td { padding: 10px 12px; text-align: left; border-bottom: 1px solid #232833; font-size: 13px; }
  th { color: #9aa4b2; font-weight: 600; }
  .pill { display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 11px; font-weight: 600; }
  .available { background: #183629; color: #5bd694; }
  .held, .concurrency_limited { background: #3b2f16; color: #f4c152; }
  .exhausted, .disabled, .unauthorized { background: #3b1c1f; color: #f27474; }
  .unknown { background: #262b36; color: #9aa4b2; }
  #msg { margin-bottom: 12px; font-size: 13px; color: #f4c152; }
</style>
</head>
<body>
  <h1>CPA Juice Credit Pool</h1>
  <div class="bar">
    <input id="key" type="password" placeholder="CPA Management Key" autocomplete="off">
    <button id="load">Load Status</button>
    <button id="refresh" class="secondary">Refresh Live Balances</button>
  </div>
  <div id="msg"></div>
  <div class="cards" id="cards"></div>
  <table>
    <thead>
      <tr>
        <th>Account</th><th>Prefix</th><th>State</th><th>Available</th><th>Balance</th><th>Held</th><th>Designs Left</th><th>Active Jobs</th>
      </tr>
    </thead>
    <tbody id="rows"></tbody>
  </table>
<script>` + dashboardScript + `</script>
</body>
</html>
`)
}
