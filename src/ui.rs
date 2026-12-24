/// Minimal, self-contained Control Plane Web UI served at `GET /ui`.
/// - Zero external CDN dependencies, zero inline `onclick` attributes, nonce-gated `<script>`
/// - Bearer token is entered by the user in the browser (stored only in `sessionStorage`, never in HTML)
/// - Every mutating action (Approve, Deny, Revoke Lease, Kill Switch / Lock) goes through Bearer-authenticated `/api/v1/*`
pub const UI_HTML_TEMPLATE: &str = r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>password-manager-mcp Control Plane</title>
<style>
  :root { color-scheme: dark; --bg:#0d1117; --card:#161b22; --border:#30363d; --text:#e6edf3; --muted:#8b949e; --green:#238636; --red:#da3633; --blue:#1f6feb; --amber:#d29922; }
  * { box-sizing: border-box; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }
  body { margin: 0; background: var(--bg); color: var(--text); padding: 20px; max-width: 1180px; margin-inline: auto; }
  h1, h2 { margin: 0 0 12px; font-weight: 600; }
  h1 { font-size: 1.25rem; display: flex; align-items: center; justify-content: space-between; gap: 12px; }
  h2 { font-size: 1rem; color: var(--muted); text-transform: uppercase; letter-spacing: .04em; }
  .card { background: var(--card); border: 1px solid var(--border); border-radius: 8px; padding: 16px; margin-bottom: 16px; }
  .row { display: flex; gap: 8px; flex-wrap: wrap; align-items: center; }
  input { background: var(--bg); color: var(--text); border: 1px solid var(--border); border-radius: 6px; padding: 6px 10px; min-width: 260px; }
  button { background: var(--card); color: var(--text); border: 1px solid var(--border); border-radius: 6px; padding: 6px 12px; cursor: pointer; font-size: .85rem; }
  button.primary { background: var(--blue); border-color: var(--blue); }
  button.approve { background: var(--green); border-color: var(--green); }
  button.danger { background: var(--red); border-color: var(--red); }
  button.warn { background: var(--amber); border-color: var(--amber); color: #000; }
  table { width: 100%; border-collapse: collapse; font-size: .85rem; }
  th, td { text-align: left; padding: 8px 6px; border-bottom: 1px solid var(--border); vertical-align: top; }
  th { color: var(--muted); }
  .pill { display: inline-block; padding: 2px 8px; border-radius: 99px; font-size: .75rem; border: 1px solid var(--border); }
  .ok { color: #3fb950; border-color: #238636; }
  .bad { color: #f85149; border-color: #da3633; }
  .pending { color: #e3b341; border-color: #d29922; }
  .muted { color: var(--muted); font-size: .85rem; }
</style>
</head>
<body>
  <h1>
    <span>password-manager-mcp Control Plane</span>
    <span class="row">
      <button id="refreshBtn">Refresh</button>
      <button id="lockBtn" class="danger">Kill Switch (Lock Now)</button>
    </span>
  </h1>

  <div class="card row">
    <label for="tok" class="muted">Bearer Token (OP1_API_TOKEN):</label>
    <input id="tok" type="password" placeholder="(optional if unauthenticated loopback)" />
    <button id="connectBtn" class="primary">Connect</button>
    <span id="statusPill" class="pill muted">connecting...</span>
  </div>

  <div class="card">
    <h2>Pending Approvals</h2>
    <div id="pendingBox" class="muted">Loading...</div>
  </div>

  <div class="card">
    <div class="row" style="justify-content:space-between;margin-bottom:8px;">
      <h2 style="margin:0;">Active Session Leases</h2>
      <button id="revokeAllBtn" class="warn">Revoke All Leases</button>
    </div>
    <div id="leasesBox" class="muted">Loading...</div>
  </div>

  <div class="card">
    <h2>Recent Audit Log (Hash-Chained, Zero Secrets)</h2>
    <div id="auditBox" class="muted">Loading...</div>
  </div>

<script nonce="__CSP_NONCE__">
const tokInput = document.getElementById('tok');
tokInput.value = sessionStorage.getItem('op1_token') || '';

function headers() {
  const h = { 'Content-Type': 'application/json' };
  const t = tokInput.value.trim();
  if (t) h['Authorization'] = 'Bearer ' + t;
  return h;
}

async function api(path, opts = {}) {
  const res = await fetch(path, { ...opts, headers: { ...headers(), ...(opts.headers || {}) } });
  if (!res.ok) throw new Error('HTTP ' + res.status);
  return res.json();
}

function el(tag, text, cls) {
  const node = document.createElement(tag);
  if (text !== undefined && text !== null) node.textContent = String(text);
  if (cls) node.className = cls;
  return node;
}

function riskClass(level) {
  if (level === 'critical' || level === 'high') return 'pill bad';
  if (level === 'medium') return 'pill pending';
  return 'pill ok';
}

async function approve(reqId, session, ttl) {
  await api('/api/v1/approvals/' + encodeURIComponent(reqId) + '/approve', {
    method: 'POST', body: JSON.stringify({ session, ttl_secs: ttl })
  });
  refreshAll();
}

async function deny(reqId) {
  await api('/api/v1/approvals/' + encodeURIComponent(reqId) + '/deny', { method: 'POST' });
  refreshAll();
}

async function revokeLease(id) {
  await api('/api/v1/leases/revoke', { method: 'POST', body: JSON.stringify({ id }) });
  refreshAll();
}

async function revokeAllLeases() {
  await api('/api/v1/leases/revoke', { method: 'POST', body: JSON.stringify({ all: true }) });
  refreshAll();
}

async function lockBroker() {
  await api('/api/v1/lock', { method: 'POST' });
  refreshAll();
}

async function refreshAll() {
  const pill = document.getElementById('statusPill');
  try {
    const [status, pending, leases, audit] = await Promise.all([
      api('/api/v1/status'),
      api('/api/v1/approvals'),
      api('/api/v1/leases'),
      api('/api/v1/audit?limit=40'),
    ]);

    pill.textContent = status.unlocked
      ? `UNLOCKED | ${status.vault_count} vaults | ${status.item_count} items`
      : 'LOCKED';
    pill.className = 'pill ' + (status.unlocked ? 'ok' : 'bad');

    const pBox = document.getElementById('pendingBox');
    pBox.replaceChildren();
    if (!pending.length) {
      pBox.appendChild(el('span', 'No pending approval requests.', 'muted'));
    } else {
      const tbl = el('table');
      const thead = el('thead');
      const hr = el('tr');
      for (const col of ['Req ID', 'Caller', 'Mode', 'Risk', 'Target', 'Actions']) hr.appendChild(el('th', col));
      thead.appendChild(hr);
      tbl.appendChild(thead);
      const tbody = el('tbody');
      for (const p of pending) {
        const tr = el('tr');
        tr.appendChild(el('td', p.req_id));
        tr.appendChild(el('td', p.caller));
        const mtd = el('td');
        mtd.appendChild(el('span', p.mode, 'pill pending'));
        tr.appendChild(mtd);
        const rtd = el('td');
        rtd.appendChild(el('span', `${p.risk_level || 'low'} (${p.risk_score ?? 0})`, riskClass(p.risk_level)));
        tr.appendChild(rtd);
        tr.appendChild(el('td', [p.vault, p.item, p.field].filter(Boolean).join(' / ') || '*'));
        const atd = el('td', '', 'row');
        const bSess = el('button', 'Approve Session', 'approve');
        bSess.addEventListener('click', () => approve(p.req_id, true, Number(p.suggested_ttl_secs) || 3600));
        const bOnce = el('button', 'Approve Once', 'primary');
        bOnce.addEventListener('click', () => approve(p.req_id, false, 0));
        const bDeny = el('button', 'Deny', 'danger');
        bDeny.addEventListener('click', () => deny(p.req_id));
        atd.append(bSess, bOnce, bDeny);
        tr.appendChild(atd);
        tbody.appendChild(tr);
      }
      tbl.appendChild(tbody);
      pBox.appendChild(tbl);
    }

    const lBox = document.getElementById('leasesBox');
    lBox.replaceChildren();
    if (!leases.length) {
      lBox.appendChild(el('span', 'No active session leases.', 'muted'));
    } else {
      const tbl = el('table');
      const thead = el('thead');
      const hr = el('tr');
      for (const col of ['Lease ID', 'Caller', 'Vaults', 'Items', 'Modes', 'Expires (Unix)', '']) hr.appendChild(el('th', col));
      thead.appendChild(hr);
      tbl.appendChild(thead);
      const tbody = el('tbody');
      for (const l of leases) {
        const tr = el('tr');
        tr.appendChild(el('td', l.id));
        tr.appendChild(el('td', l.caller));
        tr.appendChild(el('td', (l.vaults || []).join(',')));
        tr.appendChild(el('td', (l.items || []).join(',')));
        tr.appendChild(el('td', (l.modes || []).join(',')));
        tr.appendChild(el('td', l.expires_at_unix));
        const atd = el('td');
        const btn = el('button', 'Revoke', 'danger');
        btn.addEventListener('click', () => revokeLease(l.id));
        atd.appendChild(btn);
        tr.appendChild(atd);
        tbody.appendChild(tr);
      }
      tbl.appendChild(tbody);
      lBox.appendChild(tbl);
    }

    const aBox = document.getElementById('auditBox');
    aBox.replaceChildren();
    if (!audit.length) {
      aBox.appendChild(el('span', 'No audit entries yet.', 'muted'));
    } else {
      const tbl = el('table');
      const thead = el('thead');
      const hr = el('tr');
      for (const col of ['Time', 'Caller', 'Action', 'Mode', 'Risk', 'Target', 'Decision', 'Rule']) hr.appendChild(el('th', col));
      thead.appendChild(hr);
      tbl.appendChild(thead);
      const tbody = el('tbody');
      for (const a of [...audit].reverse()) {
        const tr = el('tr');
        tr.appendChild(el('td', a.ts));
        tr.appendChild(el('td', a.caller));
        tr.appendChild(el('td', a.action));
        tr.appendChild(el('td', a.mode));
        const rtd = el('td');
        if (a.risk_level) {
          rtd.appendChild(el('span', `${a.risk_level} (${a.risk_score ?? 0})`, riskClass(a.risk_level)));
        } else {
          rtd.textContent = '-';
        }
        tr.appendChild(rtd);
        tr.appendChild(el('td', [a.vault, a.item, a.field].filter(Boolean).join(' / ') || '*'));
        const dtd = el('td');
        dtd.appendChild(el('span', a.decision, 'pill ' + (a.decision === 'denied' ? 'bad' : 'ok')));
        tr.appendChild(dtd);
        tr.appendChild(el('td', a.policy_rule));
        tbody.appendChild(tr);
      }
      tbl.appendChild(tbody);
      aBox.appendChild(tbl);
    }
  } catch (err) {
    pill.textContent = 'AUTH / ERROR: ' + err.message;
    pill.className = 'pill bad';
  }
}

document.getElementById('refreshBtn').addEventListener('click', refreshAll);
document.getElementById('lockBtn').addEventListener('click', lockBroker);
document.getElementById('revokeAllBtn').addEventListener('click', revokeAllLeases);
document.getElementById('connectBtn').addEventListener('click', () => {
  sessionStorage.setItem('op1_token', tokInput.value.trim());
  refreshAll();
});

refreshAll();
setInterval(refreshAll, 3000);
</script>
</body>
</html>
"#;

pub fn render_ui_html(nonce: &str) -> String {
    UI_HTML_TEMPLATE.replace("__CSP_NONCE__", nonce)
}
