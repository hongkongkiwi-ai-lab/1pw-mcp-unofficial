/// Lightweight self-hosted Web Audit, Pending Approvals, Active Leases & Kill-Switch UI.
///
/// Security properties:
/// - Never renders or fetches raw secret values (only metadata, audit entries, leases, and pending approvals).
/// - Requires the user to enter the `OP1_API_TOKEN` in the browser (stored only in `sessionStorage`, never in HTML).
/// - Every mutating action (Approve, Deny, Revoke Lease, Kill Switch / Lock) goes through Bearer-authenticated `/api/v1/*`.
pub const UI_HTML: &str = r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>1pw-mcp Control Plane</title>
<style>
  :root { color-scheme: dark; --bg:#0d1117; --card:#161b22; --border:#30363d; --text:#e6edf3; --muted:#8b949e; --green:#238636; --red:#da3633; --blue:#1f6feb; --amber:#d29922; }
  * { box-sizing: border-box; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }
  body { margin: 0; background: var(--bg); color: var(--text); padding: 20px; max-width: 1100px; margin-inline: auto; }
  h1, h2 { margin: 0 0 12px; font-weight: 600; }
  h1 { font-size: 1.25rem; display: flex; align-items: center; justify-content: space-between; gap: 12px; }
  h2 { font-size: 1rem; color: var(--muted); text-transform: uppercase; letter-spacing: .04em; }
  .card { background: var(--card); border: 1px solid var(--border); border-radius: 8px; padding: 16px; margin-bottom: 16px; }
  .row { display: flex; gap: 8px; flex-wrap: wrap; align-items: center; }
  input { background: var(--bg); color: var(--text); border: 1px solid var(--border); border-radius: 6px; padding: 7px 10px; min-width: 260px; }
  button { border: 1px solid var(--border); border-radius: 6px; padding: 7px 12px; cursor: pointer; font-weight: 600; color: #fff; background: #21262d; }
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
    <span>1pw-mcp Control Plane</span>
    <span class="row">
      <button class="primary" onclick="refreshAll()">Refresh</button>
      <button class="danger" onclick="lockBroker()">KILL SWITCH (Lock &amp; Revoke All)</button>
    </span>
  </h1>

  <div class="card row">
    <label for="tok" class="muted">Bearer Token (OP1_API_TOKEN):</label>
    <input id="tok" type="password" placeholder="Optional if unauthenticated loopback" />
    <button class="primary" onclick="saveToken()">Connect</button>
    <span id="statusPill" class="pill muted">connecting...</span>
  </div>

  <div class="card">
    <h2>Pending Approvals</h2>
    <div id="pendingBox" class="muted">None</div>
  </div>

  <div class="card">
    <div class="row" style="justify-content:space-between;margin-bottom:8px;">
      <h2 style="margin:0;">Active Session Leases</h2>
      <button class="warn" onclick="revokeAllLeases()">Revoke All Leases</button>
    </div>
    <div id="leasesBox" class="muted">None</div>
  </div>

  <div class="card">
    <h2>Recent Audit Log (Hash-Chained, Zero Secrets)</h2>
    <div id="auditBox" class="muted">Loading...</div>
  </div>

<script>
const tokInput = document.getElementById('tok');
tokInput.value = sessionStorage.getItem('op1_token') || '';

function saveToken() {
  sessionStorage.setItem('op1_token', tokInput.value.trim());
  refreshAll();
}

function headers() {
  const t = (sessionStorage.getItem('op1_token') || '').trim();
  const h = { 'Content-Type': 'application/json' };
  if (t) h['Authorization'] = 'Bearer ' + t;
  return h;
}

async function api(path, opts = {}) {
  const res = await fetch(path, { ...opts, headers: { ...headers(), ...(opts.headers || {}) } });
  if (!res.ok) throw new Error('HTTP ' + res.status);
  return res.json();
}

function esc(s) {
  return String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
}

async function approve(reqId, session, ttl) {
  await api('/api/v1/approvals/' + encodeURIComponent(reqId) + '/approve', {
    method: 'POST',
    body: JSON.stringify({ session, ttl_secs: ttl })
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
  if (!confirm('Lock broker, zeroize all keys, and revoke all leases immediately?')) return;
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
      api('/api/v1/audit?limit=40')
    ]);
    pill.textContent = status.unlocked
      ? `UNLOCKED | ${status.vault_count} vaults | ${status.item_count} items`
      : 'LOCKED';
    pill.className = 'pill ' + (status.unlocked ? 'ok' : 'bad');

    const pBox = document.getElementById('pendingBox');
    if (!pending.length) {
      pBox.innerHTML = '<span class="muted">No pending approval requests.</span>';
    } else {
      pBox.innerHTML = `<table><thead><tr><th>Req ID</th><th>Caller</th><th>Mode</th><th>Target</th><th>Actions</th></tr></thead><tbody>` +
        pending.map(p => `<tr>
          <td>${esc(p.req_id)}</td>
          <td>${esc(p.caller)}</td>
          <td><span class="pill pending">${esc(p.mode)}</span></td>
          <td>${esc(p.vault || '*')} / ${esc(p.item || '*')} / ${esc(p.field || '*')}</td>
          <td class="row">
            <button class="approve" onclick="approve('${esc(p.req_id)}', true, ${Number(p.suggested_ttl_secs)||3600})">Approve Session</button>
            <button class="primary" onclick="approve('${esc(p.req_id)}', false, 0)">Approve Once</button>
            <button class="danger" onclick="deny('${esc(p.req_id)}')">Deny</button>
          </td>
        </tr>`).join('') + '</tbody></table>';
    }

    const lBox = document.getElementById('leasesBox');
    if (!leases.length) {
      lBox.innerHTML = '<span class="muted">No active session leases.</span>';
    } else {
      lBox.innerHTML = `<table><thead><tr><th>Lease ID</th><th>Caller</th><th>Vaults</th><th>Modes</th><th>Expires (Unix)</th><th></th></tr></thead><tbody>` +
        leases.map(l => `<tr>
          <td>${esc(l.id)}</td>
          <td>${esc(l.caller)}</td>
          <td>${esc((l.vaults||[]).join(', '))}</td>
          <td>${esc((l.modes||[]).join(', '))}</td>
          <td>${esc(l.expires_at_unix)}</td>
          <td><button class="danger" onclick="revokeLease('${esc(l.id)}')">Revoke</button></td>
        </tr>`).join('') + '</tbody></table>';
    }

    const aBox = document.getElementById('auditBox');
    if (!audit.length) {
      aBox.innerHTML = '<span class="muted">No audit entries yet.</span>';
    } else {
      const rows = [...audit].reverse();
      aBox.innerHTML = `<table><thead><tr><th>Time</th><th>Caller</th><th>Action</th><th>Mode</th><th>Target</th><th>Decision</th><th>Rule</th></tr></thead><tbody>` +
        rows.map(a => `<tr>
          <td>${esc(a.ts)}</td>
          <td>${esc(a.caller)}</td>
          <td>${esc(a.action)}</td>
          <td>${esc(a.mode)}</td>
          <td>${esc([a.vault, a.item, a.field].filter(Boolean).join(' / ') || '-')}</td>
          <td><span class="pill ${a.decision === 'denied' ? 'bad' : 'ok'}">${esc(a.decision)}</span></td>
          <td>${esc(a.policy_rule)}</td>
        </tr>`).join('') + '</tbody></table>';
    }
  } catch (err) {
    pill.textContent = 'AUTH / ERROR: ' + err.message;
    pill.className = 'pill bad';
  }
}

refreshAll();
setInterval(refreshAll, 3000);
</script>
</body>
</html>
"#;
