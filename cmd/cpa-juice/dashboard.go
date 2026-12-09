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
const poolView = document.getElementById('pool-view');
const connectView = document.getElementById('connect-view');
const connectKeyEl = document.getElementById('connect-key');
const connectLabelEl = document.getElementById('connect-label');
const connectMsgEl = document.getElementById('connect-msg');
const connectBtn = document.getElementById('connect-submit');
const addKeyEl = document.getElementById('add-key');
const addLabelEl = document.getElementById('add-label');
const addProxyEl = document.getElementById('add-proxy');
const addBtn = document.getElementById('add-submit');
const keyPattern = /^ms_live_[A-Za-z0-9_-]{8,240}$/;
const statePattern = /^[0-9a-f]{64}$/;

let loginState = '';
(function initMode() {
  const hash = window.location.hash || '';
  const m = hash.match(/^#login=([0-9a-f]{64})$/);
  if (m) {
    loginState = m[1];
    try { history.replaceState(null, '', window.location.pathname); } catch (_) {}
    poolView.style.display = 'none';
    connectView.style.display = 'block';
  }
})();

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
async function fetchStatus(method, url, preserveMsg) {
  if (!preserveMsg) msgEl.textContent = 'Loading...';
  try {
    const res = await fetch(url, { method, headers: authHeaders() });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || ('HTTP ' + res.status));
    render(data.pool || data);
    if (!preserveMsg) {
      msgEl.textContent = data.errors && data.errors.length ? ('Warnings: ' + data.errors.join('; ')) : '';
    }
  } catch (e) {
    if (!preserveMsg) msgEl.textContent = e.message;
  }
}
document.getElementById('load').onclick = () => fetchStatus('GET', '/v0/management/cpa-juice/status', false);
document.getElementById('refresh').onclick = () => fetchStatus('POST', '/v0/management/cpa-juice/refresh', false);

addBtn.onclick = async () => {
  const apiKey = addKeyEl.value.trim();
  const label = addLabelEl.value.trim();
  const proxyURL = addProxyEl.value.trim();
  if (!keyPattern.test(apiKey)) {
    msgEl.textContent = 'API key must match TryJuice format (ms_live_...)';
    return;
  }
  msgEl.textContent = 'Verifying and adding Juice API key...';
  addBtn.disabled = true;
  try {
    const body = { api_key: apiKey };
    if (label) body.label = label;
    if (proxyURL) body.proxy_url = proxyURL;
    const res = await fetch('/v0/management/cpa-juice/accounts', {
      method: 'POST',
      headers: Object.assign({ 'Content-Type': 'application/json' }, authHeaders()),
      body: JSON.stringify(body)
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || ('HTTP ' + res.status));
    addKeyEl.value = '';
    addLabelEl.value = '';
    addProxyEl.value = '';
    msgEl.textContent = data.already_exists ? ('Key already exists in ' + data.file) : ('Added ' + data.file);
    await fetchStatus('GET', '/v0/management/cpa-juice/status', true);
  } catch (e) {
    msgEl.textContent = e.message;
  } finally {
    addBtn.disabled = false;
  }
};

connectBtn.onclick = async () => {
  const apiKey = connectKeyEl.value.trim();
  const label = connectLabelEl.value.trim();
  if (!statePattern.test(loginState)) {
    connectMsgEl.textContent = 'Invalid or missing login session. Reopen + in CPA.';
    return;
  }
  if (!keyPattern.test(apiKey)) {
    connectMsgEl.textContent = 'API key must match TryJuice format (ms_live_...)';
    return;
  }
  connectMsgEl.textContent = 'Submitting to CPA...';
  connectBtn.disabled = true;
  try {
    const codeObj = { api_key: apiKey };
    if (label) codeObj.label = label;
    const res = await fetch('/v0/management/oauth-callback', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        provider: 'juice',
        state: loginState,
        code: JSON.stringify(codeObj)
      })
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || ('HTTP ' + res.status));
    connectKeyEl.value = '';
    connectLabelEl.value = '';
    connectMsgEl.textContent = 'Submitted to CPA — return to the CPA OAuth modal to confirm verification.';
  } catch (e) {
    connectMsgEl.textContent = e.message;
    connectBtn.disabled = false;
  }
};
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
  h2 { margin: 20px 0 10px; font-size: 15px; color: #c5cdd9; }
  .bar { display: flex; gap: 8px; flex-wrap: wrap; margin-bottom: 16px; }
  input, button { background: #1a1e26; color: #e6e9ef; border: 1px solid #2e3440; border-radius: 6px; padding: 8px 12px; font-size: 14px; }
  input.wide { min-width: 280px; }
  button { cursor: pointer; background: #e86f2c; border-color: #e86f2c; color: #fff; font-weight: 600; }
  button:disabled { opacity: 0.6; cursor: default; }
  button.secondary { background: #242a35; border-color: #363e4f; }
  .panel { max-width: 480px; background: #161920; border: 1px solid #262b36; border-radius: 10px; padding: 20px; }
  .field { display: flex; flex-direction: column; gap: 6px; margin-bottom: 12px; }
  .field label { font-size: 12px; color: #9aa4b2; }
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
  #msg, #connect-msg { margin-bottom: 12px; font-size: 13px; color: #f4c152; }
</style>
</head>
<body>
  <div id="connect-view" style="display:none">
    <div class="panel">
      <h1>Connect Juice API Key</h1>
      <p style="font-size:13px;color:#9aa4b2;margin:0 0 14px">Enter your TryJuice Platform API key (<code>ms_live_...</code>) to verify and save it to CPA.</p>
      <div id="connect-msg"></div>
      <div class="field">
        <label for="connect-key">TryJuice API Key</label>
        <input id="connect-key" type="password" placeholder="ms_live_..." autocomplete="off">
      </div>
      <div class="field">
        <label for="connect-label">Label (optional)</label>
        <input id="connect-label" type="text" placeholder="e.g. main-wallet" autocomplete="off">
      </div>
      <button id="connect-submit">Verify &amp; Connect</button>
    </div>
  </div>
  <div id="pool-view">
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
    <h2>Add Juice Account</h2>
    <div class="bar">
      <input id="add-key" class="wide" type="password" placeholder="TryJuice API Key (ms_live_...)" autocomplete="off">
      <input id="add-label" type="text" placeholder="Label (optional)" autocomplete="off">
      <input id="add-proxy" type="text" placeholder="Proxy URL (optional)" autocomplete="off">
      <button id="add-submit">Add Account</button>
    </div>
  </div>
<script>` + dashboardScript + `</script>
</body>
</html>
`)
}
