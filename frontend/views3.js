/* NYXARA console views — agents, coverage, deception, compliance, reports, users, audit, settings, help */
(function () {
  'use strict';
  const N = window.N; const V = N.views;
  const esc = N.esc, api = N.api, badge = N.badge, empty = N.empty, pre = N.pre, fmtTime = N.fmtTime, fmtAgo = N.fmtAgo, on = N.on;

  // ---------------- agents ----------------
  const agentsView = V.agents = { title: 'Agents', async render(root) {
    const data = await api('/agents');
    root.innerHTML = N.pageHead('Endpoint agents', 'Enrolled hosts, version drift, and last-seen health. Offline agents are flagged after 15 minutes.', `<button class="btn" id="ag-install">Install agent</button><button class="btn primary" id="ag-enroll">Create enrollment token</button>`) + `
      <div class="card"><div class="table-wrap"><table><thead><tr><th>Host</th><th>Site</th><th>Version</th><th>Enrollment</th><th>Health</th><th>Last seen</th><th>Policy</th><th></th></tr></thead><tbody>
        ${data.agents.length ? data.agents.map((a) => `<tr><td class="mono">${esc(a.hostname)}</td><td class="small">${esc(a.site || '—')}</td><td class="mono small">${esc(a.version || '—')}</td>
          <td><span class="chip ${a.status === 'online' ? 'cyan' : ''}">${a.status === 'online' ? 'enrolled' : esc(a.status)}</span></td>
          <td>${a.health === 'online' ? '<span class="dot"></span> online' : `<span class="dot warn"></span> ${esc(a.health)}`}</td>
          <td class="small muted">${a.last_seen ? fmtAgo(a.last_seen) : 'never'}</td>
          <td class="small mono">${esc((a.policy.collect || []).join(', '))}</td>
          <td>${a.status !== 'revoked' ? `<button class="btn tiny danger" data-revoke="${esc(a.id)}">Revoke</button>` : ''}</td></tr>`).join('')
        : `<tr><td colspan="8">${empty('No agents enrolled', 'Create an enrollment token, then run the agent on the host with that token.')}</td></tr>`}
      </tbody></table></div></div>
      <div class="card" style="margin-top:14px"><div class="spread"><h3>Install the agent</h3><button class="btn tiny primary" id="ag-install2">Build installer</button></div>
        <p class="small muted">Use Build installer to issue a single-use credential. Choose Custom to limit collection or change the server address.</p>
        <p class="hint-inline">The agent retries buffered events. Verify the new heartbeat before relying on telemetry.</p></div>`;
    document.getElementById('ag-enroll').addEventListener('click', agentsView.openEnroll);
    document.getElementById('ag-install').addEventListener('click', () => N.openAgentInstall());
    document.getElementById('ag-install2').addEventListener('click', () => N.openAgentInstall());
    on(root, '[data-revoke]', (e) => {
      const targetId = e.currentTarget.dataset.revoke;
      N.confirm('Revoke agent?', '<p>This clears the agent token. The host must enrol again to send telemetry.</p>', 'Revoke', async () => {
        try { await api('/agents/' + encodeURIComponent(targetId) + '/revoke', { method: 'POST', body: {} }); N.toast('Agent revoked', 'ok'); N.reload(); }
        catch (err) { N.toast(err.message, 'bad'); }
      });
    });
  } };
  agentsView.openEnroll = function () {
    api('/agents/enroll-token', { method: 'POST', body: { ttl_seconds: 3600 } }).then((d) => {
      N.modal('Agent enrollment token', `<p class="small muted">This token is valid for one hour and can enroll one host. It is shown once.</p>
        ${pre(d.token)}<p class="hint">Set NYX4R4_ENROLL_TOKEN to this value and run the agent on the host.</p>`, [
        { label: 'Copy token', onClick: () => { N.copy(d.token); return true; } },
        { label: 'Close', kind: 'primary' },
      ]);
    }).catch((e) => N.toast(e.message, 'bad'));
  };

  // ---------------- coverage ----------------
  V.coverage = { title: 'Detection coverage', async render(root) {
    const cov = await api('/coverage');
    const s = cov.summary;
    const tactics = [];
    cov.techniques.forEach((t) => {
      let col = tactics.find((c) => c.name === t.tactic);
      if (!col) { col = { name: t.tactic, items: [] }; tactics.push(col); }
      col.items.push(t);
    });
    root.innerHTML = N.pageHead('Detection coverage', 'Compare published rules with ATT&CK techniques. A mapping alone cannot prove a match.') + `
      <div class="grid cols-4">
        <div class="card kpi"><div class="label">Coverage</div><div class="value">${s.coverage_percent}%</div><div class="sub">${s.covered} of ${s.total} catalog entries</div></div>
        <div class="card kpi"><div class="label">Covered</div><div class="value">${s.covered}</div><div class="sub">mapped and replayed</div></div>
        <div class="card kpi amber"><div class="label">Partial</div><div class="value">${s.partial}</div><div class="sub">needs review</div></div>
        <div class="card kpi red"><div class="label">Gaps</div><div class="value">${s.gap}</div><div class="sub">no detection mapped</div></div>
      </div>
      <div class="callout">${esc(cov.note)} <a href="#/detections">Open Detection studio for local replay</a></div>
      <div class="card" style="margin-top:14px"><div class="spread"><h3>ATT&amp;CK coverage matrix</h3><span class="hint-inline">green covered · amber partial · red gap</span></div>
        <div class="matrix">${tactics.map((col) => `<div class="matrix-col"><div class="matrix-head">${esc(col.name)}</div>
          ${col.items.map((t) => `<div class="matrix-cell ${esc(t.status)}" title="${esc(t.id + ' — ' + t.name)}"><span class="mono">${esc(t.id)}</span><span class="matrix-name">${esc(t.name)}</span></div>`).join('')}</div>`).join('')}</div></div>
      <div class="split" style="margin-top:14px"><div class="card"><div class="spread"><h3>Technique catalog</h3><span class="hint-inline">${COV_HINT}</span></div>
        <div class="grid cols-2" style="margin-top:10px">${cov.techniques.map((t) => `<label class="tech ${esc(t.status)}" style="cursor:pointer"><div class="spread"><span class="mono small">${esc(t.id)}</span>${badge(t.status === 'covered' ? 'ok' : t.status === 'partial' ? 'high' : 'bad')}<span class="small">${esc(t.status)}</span></div>
          <div class="small" style="margin-top:4px">${esc(t.name)}</div><div class="hint-inline">${esc(t.tactic)} · rules: ${esc(t.rules.join(', ') || 'none')}</div>
          <input type="checkbox" data-tech="${esc(t.id)}" style="display:inline"></label>`).join('')}</div></div>
        <div class="card"><h3>Build a validation checklist</h3>
          <p class="small muted">Select techniques and describe your authorized local test scope. This checklist does not execute steps.</p>
          <label>Selected techniques</label><input id="pl-tech" placeholder="T1059.004, T1110.003" class="mono">
          <label>Authorised scope statement</label><textarea id="pl-scope" placeholder="Test window 02:00–04:00 UTC; targets demo-ws-01, demo-web-01; owner: security lead; ref: RT-2026-01"></textarea>
          <button class="btn primary" id="pl-go">Generate checklist</button>
          <div id="pl-out" style="margin-top:10px"></div></div></div>`;
    root.querySelectorAll("[data-tech]").forEach(box => box.onchange = () => { document.getElementById("pl-tech").value = Array.from(root.querySelectorAll("[data-tech]:checked"), el => el.dataset.tech).join(", "); });
    document.getElementById('pl-go').addEventListener('click', async () => {
      try {
        const ids = document.getElementById('pl-tech').value.split(',').map((s) => s.trim()).filter(Boolean);
        const r = await api('/coverage/plan', { method: 'POST', body: { technique_ids: ids, scope: document.getElementById('pl-scope').value } });
        document.getElementById('pl-out').innerHTML = `<div class="callout">Checklist only. Use synthetic events in your own instance.</div>
          ${r.steps.map((x, i) => `<div class="card" style="margin-top:8px;padding:10px"><div class="spread"><strong class="small">${i + 1}. ${esc(x.technique)} ${esc(x.name)}</strong>${badge(x.coverage === 'covered' ? 'ok' : 'high')}</div>
            <div class="small muted" style="margin-top:4px">Safe action: ${esc(x.safe_action)}</div>
            <div class="small muted">Expected telemetry: ${esc(x.expected_telemetry)}</div>
            <div class="small">Detections: ${esc(x.detections.join(', ') || 'none — coverage gap')}</div></div>`).join('')}
          <div class="callout" style="margin-top:8px">${r.safety.map(esc).join('<br>')}</div>`;
      } catch (e) { N.toast(e.message, 'bad'); }
    });
  } };
  const COV_HINT = 'Select a technique to add it to your checklist';

  // ---------------- deception ----------------
  V.deception = { title: 'Deception', async render(root) {
    const [data, modes] = await Promise.all([api('/deception/tokens'), api('/modes')]);
    root.innerHTML = N.pageHead('Deception', 'Honeytokens, canary files, and canary URLs. Any touch raises a high-confidence alert through the detection pipeline.', data.can_manage ? `<button class="btn primary" id="tkn-add">New token</button>` : "") + `
      <div class="card"><div class="table-wrap"><table><thead><tr><th>Label</th><th>Kind</th><th>Access marker</th><th>Hits</th><th>Created</th><th></th></tr></thead><tbody>
        ${data.tokens.length ? data.tokens.map((t) => `<tr><td>${esc(t.label)}<br><small>${esc(t.host || "")} ${esc(t.location || "")}</small></td><td class="mono small">${esc(t.kind)}</td>
          <td class="mono small">${t.url ? `<button class="link" data-copy="${esc(t.kind === 'dns' || t.kind === 'fake_credential' ? t.token : t.url)}">Copy ${t.kind === 'dns' ? 'DNS label' : t.kind === 'fake_credential' ? 'decoy key' : 'URL'}</button>` : 'Restricted'}</td><td class="mono">${t.hits}</td>
          <td class="small muted">${fmtTime(t.created_at)}</td><td>${data.can_manage ? `<button class="btn tiny danger" data-del-token="${esc(t.id)}">Remove</button>` : ''}</td></tr>`).join('')
        : `<tr><td colspan="6">${empty('No deception assets', 'Create a canary URL and place it in a file, document, or vault that only an intruder would touch.')}</td></tr>`}
      </tbody></table></div></div>
      <div class="callout" style="margin-top:12px">Use synthetic data only. Link previews can count as hits. DNS observations require an authorized log import. When anyone opens it, NYXARA records a <span class="mono">honeytoken_access</span> event and raises the honeytoken rule.</div>`;
    document.getElementById('tkn-add')?.addEventListener('click', () => {
      N.modal('New deception token', `<label>Label</label><input id="tk-label" placeholder="finance-share-vault">
        <label>Placement host<input id="tk-host" maxlength="120"></label><label>File or record location<input id="tk-location" maxlength="240"></label><label>Kind</label><select id="tk-kind"><option value="canary_url">Canary URL</option><option value="canary_file">Document link</option><option value="fake_credential">Fake API key</option><option value="decoy_service">Decoy link</option><option value="dns">DNS log marker</option></select>`, [
        { label: 'Cancel', kind: 'ghost' },
        { label: 'Create', kind: 'primary', onClick: async () => {
          try { await api('/deception/tokens', { method: 'POST', body: { host: document.getElementById('tk-host').value,location:document.getElementById('tk-location').value,label: document.getElementById('tk-label').value, kind: document.getElementById('tk-kind').value } }); N.toast('Token created', 'ok'); N.reload(); }
          catch (e) { N.toast(e.message, 'bad'); return true; }
        } },
      ]);
    });
    on(root, '[data-copy]', (e) => N.copy(e.currentTarget.dataset.copy));
    on(root, '[data-del-token]', async (e) => { await api('/deception/tokens/' + e.currentTarget.dataset.delToken, { method: 'DELETE' }); N.reload(); });
  } };

  // ---------------- compliance ----------------
  V.compliance = { title: 'Compliance', async render(root) {
    const data = await api('/compliance');
    root.innerHTML = N.pageHead('Compliance evidence', 'Control mappings with live evidence from this tenant. These are informational aids, not certifications or audit opinions.') + `
      <div class="grid cols-4">${data.frameworks.map((f) => `<div class="card kpi"><div class="label">${esc(f.framework)}</div><div class="value">${f.percent}%</div>
        <div class="sub">${f.supported} of ${f.controls} controls supported</div><div class="progress" style="margin-top:8px"><span style="width:${f.percent}%"></span></div></div>`).join('')}</div>
      <div class="card" style="margin-top:14px"><div class="table-wrap"><table><thead><tr><th>Framework</th><th>Control</th><th>Requirement</th><th>Evidence in NYXARA</th><th>Status</th></tr></thead><tbody>
        ${data.rows.map((r) => `<tr><td class="small">${esc(r.framework)}</td><td class="mono small">${esc(r.control)}</td><td class="small">${esc(r.title)}</td>
          <td class="small muted">${esc(r.evidence)}</td><td><span class="chip ${r.status === 'supported' ? 'cyan' : ''}">${esc(r.status)}</span></td></tr>`).join('')}
      </tbody></table></div>
      <div class="callout warn" style="margin-top:12px">${esc(data.disclaimer)}</div></div>`;
  } };

  // ---------------- reports ----------------
  V.reports = { title: 'Reports', async render(root) {
    const data = await api('/reports');
    const download = id => `<a class="btn tiny" href="/api/reports/${encodeURIComponent(id)}/download" download>Download</a>`;
    const preview = text => pre(text.slice(0, 16000)) + (text.length > 16000
      ? '<p class="hint-inline">Preview shortened. Download the full report for all rows.</p>' : '');
    const kinds = [['posture', 'Security posture summary'], ['executive', 'Executive brief'], ['soc_shift', 'SOC shift handover'], ['host_onboarding', 'Host onboarding posture'], ['network', 'Network and honeypot summary'], ['incident', 'Incident report'], ['purple_coverage', 'Detection coverage'], ['ai_security', 'AI & MCP security'], ['compliance', 'Compliance evidence'], ['audit', 'Audit trail extract']];
    root.innerHTML = N.pageHead('Report center', 'Save a snapshot of this tenant’s evidence. Download a report to keep the complete file.') + `
      <div class="split"><div class="card"><h3>Generate</h3>
        <label for="rp-kind">Report</label><select id="rp-kind">${kinds.map(([k, l]) => `<option value="${k}">${esc(l)}</option>`).join('')}</select>
        <label for="rp-fmt">Format</label><select id="rp-fmt"><option value="markdown">Markdown</option><option value="html">HTML</option><option value="json">JSON</option><option value="csv">CSV</option></select>
        <button class="btn primary" id="rp-go" style="margin-top:10px">Generate report</button>
        <p class="hint-inline" style="margin-top:8px">Reports may include account names, addresses and security findings. Store downloads in an approved location.</p></div>
        <div class="card"><h3>History</h3>
          ${data.reports.length ? `<div class="table-wrap"><table><thead><tr><th>Report</th><th>Format</th><th>By</th><th>When</th><th></th></tr></thead><tbody>
            ${data.reports.map((r) => `<tr><td class="small">${esc(r.title)}</td><td class="mono small">${esc(r.fmt)}</td><td class="small">${esc(r.created_by || '')}</td>
              <td class="small muted">${fmtAgo(r.created_at)}</td><td><button class="btn tiny" data-report="${esc(r.id)}">Open</button> ${download(r.id)}</td></tr>`).join('')}</tbody></table></div>`
            : '<p class="small muted">No reports generated yet.</p>'}</div></div>
      <div id="rp-out" style="margin-top:14px"></div>`;
    document.getElementById('rp-go').addEventListener('click', async () => {
      try {
        const r = await api('/reports', { method: 'POST', body: { kind: document.getElementById('rp-kind').value, format: document.getElementById('rp-fmt').value } });
        document.getElementById('rp-out').innerHTML = `<div class="card"><div class="spread"><h3>${esc(r.title)}</h3>
          <div class="row"><span class="chip mono">${esc(r.format)}</span><a class="btn tiny" href="/api/reports/${esc(r.id)}" target="_blank" rel="noopener">Raw JSON</a> ${download(r.id)}</div></div>
          ${preview(r.content)}</div>`;
        N.toast('Report generated', 'ok');
      } catch (e) { N.toast(e.message, 'bad'); }
    });
    on(root, '[data-report]', async (e) => {
      try {
        const r = await api('/reports/' + e.currentTarget.dataset.report);
        N.drawer(r.title, `<div class="row"><span class="chip mono">${esc(r.fmt)}</span><span class="hint-inline">${fmtTime(r.created_at)} · ${esc(r.created_by || '')}</span></div>
          <div style="margin-top:10px">${preview(r.content)}</div>`);
      } catch (err) { N.toast(err.message, 'bad'); }
    });
  } };

  // ---------------- users ----------------
  V.users = { title: 'Users & roles', async render(root) {
    const [data, modes] = await Promise.all([api('/users'), api('/modes')]);
    const roles = Object.keys(modes.roles);
    root.innerHTML = N.pageHead('Users & roles', 'Role-based access: super admin, security admin, SOC manager, threat hunter, IR lead, compliance officer, endpoint admin, network analyst, responder, analyst, auditor, read-only, and coverage reviewer.', `<button class="btn primary" id="usr-add">Add user</button>`) + `
      <div class="card"><div class="table-wrap"><table><thead><tr><th>Email</th><th>Username</th><th>Role</th><th>Status</th><th>MFA</th><th>Last login</th><th></th></tr></thead><tbody>
        ${data.users.map((u) => `<tr><td>${esc(u.email)}</td><td class="mono small">${esc(u.username)}</td>
          <td><select data-role="${esc(u.id)}">${roles.map((r) => `<option value="${r}" ${r === u.role ? 'selected' : ''}>${esc(r === 'red_operator' ? 'coverage reviewer' : r.replace('_', ' '))}</option>`).join('')}</select></td>
          <td><span class="chip ${u.status === 'active' ? 'cyan' : ''}">${esc(u.status)}</span></td>
          <td>${u.mfa_enabled ? badge('ok') : badge('high')}<span class="small"> ${u.mfa_enabled ? 'on' : 'off'}</span></td>
          <td class="small muted">${u.last_login ? fmtAgo(u.last_login) : 'never'}</td>
          <td><button class="btn tiny" data-reset="${esc(u.id)}">Reset password</button>
            ${u.status === 'active' ? `<button class="btn tiny danger" data-disable="${esc(u.id)}">Disable</button>` : `<button class="btn tiny" data-enable="${esc(u.id)}">Enable</button>`}</td></tr>`).join('')}
      </tbody></table></div></div>
      <div class="callout" style="margin-top:12px">Capabilities: read · investigate · respond · approve · admin · manage_users · manage_tenants · manage_agents · audit. A second user must approve high-impact actions.</div>`;
    document.getElementById('usr-add').addEventListener('click', () => {
      N.modal('Add user', `<label>Email</label><input id="nu-email" type="email"><label>Username</label><input id="nu-name">
        <label>Role</label><select id="nu-role">${roles.map((r) => `<option value="${r}" ${r === 'analyst' ? 'selected' : ''}>${esc(r === 'red_operator' ? 'coverage reviewer' : r.replace('_', ' '))}</option>`).join('')}</select>`, [
        { label: 'Cancel', kind: 'ghost' },
        { label: 'Create user', kind: 'primary', onClick: async () => {
          try {
            const r = await api('/users', { method: 'POST', body: { email: document.getElementById('nu-email').value, username: document.getElementById('nu-name').value, role: document.getElementById('nu-role').value } });
            N.modal('User created', `<p class="small muted">Give this temporary password to the user out of band. They must change it at first login.</p>${pre(r.temporary_password)}`, [{ label: 'Close', kind: 'primary' }]);
            N.reload();
          } catch (e) { N.toast(e.message, 'bad'); return true; }
        } },
      ]);
    });
    root.querySelectorAll('[data-role]').forEach((sel) => sel.addEventListener('change', async () => {
      try { await api('/users/' + sel.dataset.role, { method: 'PATCH', body: { role: sel.value } }); N.toast('Role updated', 'ok'); }
      catch (e) { N.toast(e.message, 'bad'); N.reload(); }
    }));
    on(root, '[data-reset]', (e) => {
      const targetId = e.currentTarget.dataset.reset;
      N.confirm('Reset password?', '<p>The user is signed out and must set a new password at next login.</p>', 'Reset', async () => {
        try { const r = await api('/users/' + encodeURIComponent(targetId) + '/reset', { method: 'POST', body: {} }); N.modal('Temporary password', `${pre(r.temporary_password)}<p class="small muted">Give it to the user out of band.</p>`, [{ label: 'Close', kind: 'primary' }]); }
        catch (err) { N.toast(err.message, 'bad'); }
      });
    });
    on(root, '[data-disable]', async (e) => { await api('/users/' + e.currentTarget.dataset.disable, { method: 'PATCH', body: { status: 'disabled' } }); N.toast('User disabled', 'ok'); N.reload(); });
    on(root, '[data-enable]', async (e) => { await api('/users/' + e.currentTarget.dataset.enable, { method: 'PATCH', body: { status: 'active' } }); N.toast('User enabled', 'ok'); N.reload(); });
  } };

  // ---------------- audit ----------------
  V.audit = { title: 'Audit log', async render(root) {
    const data = await api('/audit?limit=300');
    root.innerHTML = N.pageHead('Audit log', 'Append-only, hash-chained record of every security-relevant action. Verify the chain at any time.',
      `<button class="btn ghost" id="au-export">Export CSV</button><button class="btn" id="au-verify">Verify chain</button>`) + `
      <div id="au-out"></div>
      <div class="card"><div class="table-wrap"><table><thead><tr><th>#</th><th>Time</th><th>Actor</th><th>Action</th><th>Target</th><th>Outcome</th><th>Hash</th></tr></thead><tbody>
        ${data.events.map((e) => `<tr><td class="mono small faint">${e.id}</td><td class="mono small">${fmtTime(e.ts)}</td><td class="small">${esc(e.actor || 'system')}</td>
          <td class="mono small">${esc(e.action)} ${e.major ? '<span class="chip" style="border-color:#ed1b2e;color:#ff8a95">major</span>' : ''}</td><td class="small mono">${esc((e.target || '').slice(0, 24))}</td>
          <td><span class="chip ${e.outcome === 'success' ? 'cyan' : ''}">${esc(e.outcome)}</span></td>
          <td class="mono small faint">${esc(e.hash.slice(0, 12))}…</td></tr>`).join('')}
      </tbody></table></div></div>`;
    document.getElementById('au-export').addEventListener('click', () => N.download('/export/audit.csv', 'nyx4r4-audit.csv'));
    document.getElementById('au-verify').addEventListener('click', async () => {
      try {
        const r = await api('/audit/verify');
        document.getElementById('au-out').innerHTML = `<div class="callout ${r.valid ? '' : 'bad'}" style="margin-bottom:10px"><strong>Chain ${r.valid ? 'valid' : 'BROKEN'}</strong> — ${r.records} records · ${esc(r.message)}</div>`;
      } catch (e) { N.toast(e.message, 'bad'); }
    });
  } };

  // ---------------- settings ----------------
  V.settings = { title: 'Settings', async render(root) {
    const [st, sys, keys, tenants, backups, sessions, aiRt, health, net] = await Promise.all([
      api('/settings'), api('/system'), api('/api-keys'), api('/tenants').catch(() => ({ tenants: [] })),
      N.state.user.role !== 'super_admin' ? { backups: [], directory: '' } : api('/backups').catch(() => ({ backups: [], directory: '' })), api('/sessions').catch(() => ({ sessions: [] })),
      api('/ai/runtime').catch(() => ({})), api('/health').catch(() => ({})), api('/network').catch(() => ({}))]);
    const t = st.settings; const nc = net.config || {};
    const serverControl = N.state.user.role === 'super_admin' ? '' : 'disabled title="Super administrator required"';
    root.innerHTML = N.pageHead('Settings & operations', 'Tenant configuration, API keys for ingestion, agent fleet, system health, and update status.') + `
      <div class="split"><div class="stack">
        <div class="card"><h3>Tenant</h3>
          <label>Organization name</label><input id="set-name" ${serverControl} value="${esc(st.tenant.name)}" maxlength="80">
          <div class="spread small"><span class="muted">Tenant ID</span><span class="mono">${esc(st.tenant.id)}</span></div>
          <div class="spread small"><span class="muted">Profile</span><span>${esc(st.runtime.profile)}</span></div>
          <div class="spread small"><span class="muted">TLS</span><span>${st.runtime.tls ? 'enabled' : 'not configured (loopback only)'}</span></div>
          <label style="margin-top:12px">Retention (days)</label><input id="set-ret" type="number" min="1" max="3650" value="${esc(t.retention_days || 90)}">
          <label>Backup schedule label</label><input id="set-bksched" value="${esc(t.backup_schedule || '')}" placeholder="Daily at 02:30 (system backup timer)">
          <label>Cold backup folder to monitor (optional)</label><input id="set-cold" ${serverControl} value="${esc(t.cold_backup_dir || '')}" placeholder="/mnt/usb-backup/nyx4r4">
          <label class="row" style="margin-top:10px;gap:8px"><input type="checkbox" id="set-ueba" ${t.ueba_enabled !== false ? 'checked' : ''} style="width:auto"> Behavior analytics (UEBA-lite)</label>
          <label class="row" style="margin-top:6px;gap:8px"><input type="checkbox" id="set-aipro" ${t.ai_proactive_hunting !== false ? 'checked' : ''} style="width:auto"> AI proactive hunting (review suggestions only)</label>
          <button class="btn primary" id="set-save" style="margin-top:10px">Save settings</button>
          <p class="hint-inline" style="margin-top:6px">Hot backups stay on the server for quick restore. The cold folder is monitored only. Configure encrypted copies separately. The schedule label does not change the service timer. The scheduler purges events and closed alerts older than the retention period. Legal hold is manual in this build.</p></div>
        <div class="card"><div class="spread"><h3>Network &amp; LAN reachability</h3><span class="chip ${net.lan_reachable ? 'cyan' : ''}">${net.lan_reachable ? 'LAN reachable' : (net.bind && net.bind.loopback_only ? 'loopback only' : 'LAN disabled')}</span></div>
          <div class="spread small"><span class="muted">Bind address</span><span class="mono">${esc((net.bind || {}).host || '—')}:${esc((net.bind || {}).port || '')}</span></div>
          <div class="spread small"><span class="muted">Detected address</span><span class="mono">${esc((net.detected || {}).primary_ip || '—')} · ${esc((net.detected || {}).subnet || '')}</span></div>
          <div class="spread small"><span class="muted">Suggested server URL</span><span class="mono">${esc(net.server_url || '—')}</span></div>
          <label class="row" style="margin-top:10px;gap:8px"><input type="checkbox" id="net-lan" ${nc.lan_enabled ? 'checked' : ''} style="width:auto"> Allow LAN reachability</label>
          <label class="row" style="margin-top:6px;gap:8px"><input type="checkbox" id="net-allow" ${nc.allowlist_enabled ? 'checked' : ''} style="width:auto"> Enforce IP allowlist (block other source addresses)</label>
          <label>Allowed CIDRs (comma separated)</label><input id="net-cidrs" value="${esc((nc.allowed_cidrs || []).join(', '))}" placeholder="127.0.0.1/32, ::1/128, 192.168.1.0/24">
          <label>Server URL shown to agents (auto-detected if empty)</label><input id="net-url" value="${esc(nc.server_url || '')}" placeholder="${esc(net.server_url || 'http://192.168.1.10:9999')}">
          <div class="row" style="margin-top:10px"><button class="btn primary" id="net-save" ${serverControl}>Save network</button><button class="btn tiny" id="net-detect">Detect now</button></div>
          ${net.restart_hint ? `<div class="callout warn" style="margin-top:8px">${esc(net.restart_hint)}</div>` : ''}
          <p class="hint-inline" style="margin-top:6px">The server must listen on 0.0.0.0 for LAN access. If it is set to loopback only, change NYX4R4_HOST and NYX4R4_ALLOW_PUBLIC_BIND in /etc/nyx4r4.env and restart. Use the allowlist on untrusted networks.</p></div>
        <div class="card"><h3>API keys for ingestion</h3>
          ${keys.keys.length ? `<div class="table-wrap"><table><thead><tr><th>Name</th><th>Created</th><th>Last used</th><th></th></tr></thead><tbody>
            ${keys.keys.map((k) => `<tr><td>${esc(k.name)}</td><td class="small muted">${fmtTime(k.created_at)}</td><td class="small muted">${k.last_used ? fmtAgo(k.last_used) : 'never'}</td>
              <td>${k.revoked ? '<span class="faint">revoked</span>' : `<button class="btn tiny danger" data-key="${esc(k.id)}">Revoke</button>`}</td></tr>`).join('')}</tbody></table></div>` : '<p class="small muted">No API keys yet.</p>'}
          <button class="btn tiny" id="key-add" style="margin-top:10px">Create API key</button></div>
        <div class="card"><h3>System &amp; updates</h3>
          <div class="spread small"><span class="muted">Version</span><span class="mono">${esc(sys.version)}</span></div>
          <div class="spread small"><span class="muted">Disk</span><span>${sys.disk.percent}% used · ${(sys.disk.free / 1e9).toFixed(1)} GB free</span></div>
          <div class="spread small"><span class="muted">Events DB</span><span>${(sys.database_bytes / 1e6).toFixed(1)} MB</span></div>
          <div class="spread small"><span class="muted">Metrics</span><span class="mono">${esc(JSON.stringify(sys.metrics))}</span></div>
          <div class="callout ${sys.updates.status === 'error' ? 'bad' : 'warn'}" style="margin-top:10px"><strong>Updates:</strong> ${esc(sys.updates.status)} — ${esc(sys.updates.note || '')}</div>
          <p class="hint-inline" style="margin-top:8px">Metrics endpoint: <span class="mono">/api/metrics</span> · Health: <span class="mono">/healthz</span></p></div>
        <div class="card"><div class="spread"><h3>AI runtime</h3><span class="chip ${aiRt.reachable ? 'cyan' : ''}">${aiRt.reachable ? 'reachable' : 'offline'}</span></div>
          <div class="spread small"><span class="muted">Endpoint</span><span class="mono">${esc(aiRt.endpoint || '—')}</span></div>
          <div class="spread small"><span class="muted">Model</span><span class="mono">${esc(aiRt.configured_model || 'none')}</span></div>
          <div class="spread small"><span class="muted">Scheduler</span><span class="small">${health.scheduler && health.scheduler.enabled ? 'on · every ' + health.scheduler.interval + 's' : 'off'}</span></div>
          <p class="hint-inline" style="margin-top:8px">Optional, free, local by default. Set the model and test it in <a href="#/ai">AI &amp; MCP</a>.</p></div>
        <div class="card"><div class="spread"><h3>Backups</h3><button class="btn tiny primary" id="bk-create" ${serverControl}>Create backup</button></div>
          ${backups.backups.length ? `<div class="table-wrap"><table><thead><tr><th>Name</th><th>Size</th><th>Created</th><th></th></tr></thead><tbody>
            ${backups.backups.map((b) => `<tr><td class="mono small">${esc(b.name)}</td><td class="small">${(b.size / 1e6).toFixed(1)} MB</td><td class="small muted">${fmtTime(b.created_at)}</td>
              <td><button class="btn tiny" data-bk="${esc(b.name)}">Download</button></td></tr>`).join('')}</tbody></table></div>` : '<p class="small muted">' + (serverControl ? 'Only super administrators can manage server backups.' : 'No backups yet. Create one before upgrades.') + '</p>'}
          <p class="hint-inline" style="margin-top:8px">Archive contains a consistent SQLite copy, the application secret, reports, and a SHA-256 manifest. Encrypt it before moving it off the host.</p></div>
        <div class="card"><div class="spread"><h3>Active sessions</h3><span class="hint-inline">${sessions.sessions.length} session(s)</span></div>
          ${sessions.sessions.length ? `<div class="table-wrap"><table><thead><tr><th>IP</th><th>Started</th><th>Last seen</th><th></th></tr></thead><tbody>
            ${sessions.sessions.map((s) => `<tr><td class="mono small">${esc(s.ip || '—')}</td><td class="small muted">${fmtTime(s.created_at)}</td><td class="small muted">${fmtAgo(s.last_seen)}</td>
              <td>${s.current ? '<span class="chip cyan">this session</span>' : `<button class="btn tiny danger" data-sess="${esc(s.id)}">Revoke</button>`}</td></tr>`).join('')}</tbody></table></div>` : '<p class="small muted">No active sessions.</p>'}</div>
        <div class="card"><h3>Exports &amp; maintenance</h3>
          <div class="row"><button class="btn tiny" data-exp="alerts">Alerts CSV</button><button class="btn tiny" data-exp="events">Events CSV</button>
            <button class="btn tiny" data-exp="cases">Cases CSV</button><button class="btn tiny" data-exp="audit">Audit CSV</button></div>
          <div class="row" style="margin-top:10px"><button class="btn tiny ghost" id="mt-run" ${serverControl}>Run maintenance now</button></div>
          <div id="mt-out" style="margin-top:8px"></div>
          <p class="hint-inline" style="margin-top:8px">Maintenance applies retention, and clears expired sessions. The scheduler runs it every ${esc(String((health.scheduler || {}).interval || 300))} seconds when enabled.</p></div>
        <div class="card"><h3>Tenants</h3>
          ${tenants.tenants.map((x) => `<div class="spread small"><span>${esc(x.name)} <span class="mono faint">${esc(x.slug)}</span></span><span class="chip">${esc(x.status)}</span></div>`).join('')}
          <p class="hint-inline" style="margin-top:8px">Super admins can add tenants through the API (POST /api/tenants) and switch context with the X-Tenant-Id header.</p></div>
      </div>
      <div class="stack">
        <div class="card"><h3>Notifications</h3>
          <p class="small muted">The in-app alert queue is always on. Email and chat channels need an outbound connector and are not configured in this build.</p>
          <div class="row"><button class="btn tiny" disabled>Email (not configured)</button><button class="btn tiny" disabled>Webhook (not configured)</button></div></div>
        <div class="card"><h3>Security posture</h3>
          <ul class="small muted" style="padding-left:18px;margin:0">
            <li>Argon2id password hashing, TOTP MFA, secure session cookies</li>
            <li>CSRF token on every state change, strict CSP, no inline scripts</li>
            <li>Hash-chained audit log with verification</li>
            <li>Tenant isolation enforced on every query</li>
            <li>Backup: see docs/runbooks/backup-restore.md (SQLite copy + evidence directory)</li>
          </ul></div>
        <div class="card"><h3>Help</h3><p class="small muted">The complete user manual ships in the repository at <span class="mono">docs/user-manual.md</span> and in the Manual view.</p>
          <button class="btn tiny" id="go-help">Open manual</button></div>
      </div></div>`;
    document.getElementById('set-save').addEventListener('click', async () => {
      try {
        const retention = document.getElementById('set-ret');
        if (!retention.reportValidity() || !Number.isInteger(retention.valueAsNumber)) {
          N.toast('Enter a whole retention period from 1 to 3650 days.', 'bad');
          return;
        }
        const changes = {
          retention_days: retention.valueAsNumber,
          ueba_enabled: document.getElementById('set-ueba').checked,
          backup_schedule: document.getElementById('set-bksched').value.trim(),
          ai_proactive_hunting: document.getElementById('set-aipro').checked
        };
        if (N.state.user.role === 'super_admin') {
          changes.cold_backup_dir = document.getElementById('set-cold').value.trim();
          await api('/tenants/' + encodeURIComponent(st.tenant.id), {method:'PATCH',
            body:{name:document.getElementById('set-name').value.trim(), settings:changes}});
        } else {
          await api('/settings', {method:'PATCH', body:changes});
        }
        if (document.getElementById('set-name') && !document.getElementById('set-name').disabled)
          document.getElementById('org-name').textContent = document.getElementById('set-name').value.trim();
        N.toast('Settings saved', 'ok'); N.loadTelemetry();
      } catch (e) { N.toast(e.message, 'bad'); }
    });
    document.getElementById('net-save').addEventListener('click', async () => {
      try {
        await api('/network', { method: 'PATCH', body: { lan_enabled: document.getElementById('net-lan').checked,
          allowlist_enabled: document.getElementById('net-allow').checked,
          allowed_cidrs: document.getElementById('net-cidrs').value.split(',').map((s) => s.trim()).filter(Boolean),
          server_url: document.getElementById('net-url').value.trim() } });
        N.toast('Network settings saved', 'ok'); N.reload(); N.loadTelemetry();
      } catch (e) { N.toast(e.message, 'bad'); }
    });
    document.getElementById('net-detect').addEventListener('click', async () => {
      try { const d = await api('/network/detect'); N.toast('Detected ' + d.primary_ip + ' · ' + d.subnet + ' · ' + d.suggested_server_url, 'ok'); N.reload(); }
      catch (e) { N.toast(e.message, 'bad'); }
    });
    document.getElementById('bk-create').addEventListener('click', async () => {
      const btn = document.getElementById('bk-create'); btn.disabled = true; btn.textContent = 'Creating…';
      try { const r = await api('/backups', { method: 'POST', body: {} }); N.toast('Backup created: ' + r.name, 'ok'); N.reload(); }
      catch (e) { N.toast(e.message, 'bad'); btn.disabled = false; btn.textContent = 'Create backup'; }
    });
    on(root, '[data-bk]', (e) => N.download('/backups/' + encodeURIComponent(e.currentTarget.dataset.bk), e.currentTarget.dataset.bk));
    on(root, '[data-sess]', async (e) => {
      try { await api('/sessions/' + encodeURIComponent(e.currentTarget.dataset.sess), { method: 'DELETE' }); N.toast('Session revoked', 'ok'); N.reload(); }
      catch (err) { N.toast(err.message, 'bad'); }
    });
    on(root, '[data-exp]', (e) => N.download('/export/' + e.currentTarget.dataset.exp + '.csv', 'nyx4r4-' + e.currentTarget.dataset.exp + '.csv'));
    document.getElementById('mt-run').addEventListener('click', async () => {
      const out = document.getElementById('mt-out'); out.innerHTML = '<span class="muted small">Running…</span>';
      try { const r = await api('/maintenance/run', { method: 'POST', body: {} });
        out.innerHTML = `<div class="callout">${Object.entries(r.summary).map(([k, v]) => esc(k) + ': ' + esc(v)).join(' · ')}</div>`;
        N.toast('Maintenance complete', 'ok'); } catch (e) { out.innerHTML = `<div class="callout bad">${esc(e.message)}</div>`; }
    });
    document.getElementById('key-add').addEventListener('click', () => {
      N.modal('Create API key', `<label>Name</label><input id="ak-name" placeholder="syslog-forwarder">`, [
        { label: 'Cancel', kind: 'ghost' },
        { label: 'Create', kind: 'primary', onClick: async () => {
          try { const r = await api('/api-keys', { method: 'POST', body: { name: document.getElementById('ak-name').value } });
            N.modal('API key created', `<p class="small muted">Shown once. Send it as <span class="mono">X-API-Key</span> to <span class="mono">/api/ingest</span> or <span class="mono">/api/ai/calls</span>.</p>${pre(r.key)}`, [{ label: 'Copy', onClick: () => { N.copy(r.key); return true; } }, { label: 'Close', kind: 'primary' }]);
            N.reload();
          } catch (e) { N.toast(e.message, 'bad'); return true; }
        } },
      ]);
    });
    on(root, '[data-key]', async (e) => { await api('/api-keys/' + e.currentTarget.dataset.key, { method: 'DELETE' }); N.toast('Key revoked', 'ok'); N.reload(); });
    document.getElementById('go-help').addEventListener('click', () => { location.hash = '#/help'; });
  } };

  // ---------------- help ----------------
  V.help = { title: 'Manual', async render(root) {
    const sections = [
      ['Defensive signals', [
        ['Fusion Center','Select a fingerprint to see reported hosts and IPs. Correlation links show incident numbers and score inputs. CVE and EPSS values come from local imports.'],
        ['Baseline','Review recent traffic before training by site and device type. A rise in false-positive share warrants investigation before retraining.'],
        ['Canaries and DLP','Record where a decoy was placed. Only observed callbacks are visible. DLP accepts an offline suffix range and produces SARIF. See docs/defensive-signals.md for API examples.']
      ]],
      ['Start', [
        ['Workspace','Click Advanced to simplify navigation. Click Basic to restore all permitted views. This preference never grants access.'],
        ['Emergency pause','Super admins can pause automatic response for all tenants. Safety shows recent local blocks for this tenant. Undo only restores an unchanged policy. Manual actions remain available.'],
        ['First run', 'Sign in with the one-time password from data/initial-admin.txt, set a strong password, enrol TOTP MFA, confirm your organization, and install the first agent with the Agent Install button on the sign-in screen.'],
        ['Agent setup', 'Open Agents, choose Build installer and select a platform. Verify the signature using the trusted server key. Windows uses PowerShell.'],
        ['Multi-monitor', 'Use Displays in the top bar to open one view or a preset wall on another monitor. Each window opens in presentation mode (no sidebar) and scales for large screens. The telemetry strip shows disk, memory, data size, hot/cold backups, AI status, and honeypot hits.'],
        ['API key onboarding', 'Settings → Create API key. Send it as X-API-Key to /api/ingest. Cloud and threat-intel connectors are documented in docs/api.md; no paid dependency is required.'],
        ['Offline / air-gap', 'Install from the offline bundle and use the local update mirror. No outbound network call is made by default.'],
      ]],
      ['Detect', [
        ['Events', 'Raw payloads are preserved and normalized to an ECS-style view. Backpressure rejects with 429 rather than dropping silently.'],
        ['Detections', 'Sigma-style YAML with thresholds and sequences. Publishing requires a positive and a negative test event.'],
        ['Hunting', 'field=value, field~substring, severity>=5, -field=value, free text. Save queries for repeat use.'],
        ['Risk scores', 'Base severity × confidence × asset criticality × identity privilege × exposure × threat-intel × corroboration. Every alert shows its factors.'],
        ['Behavior analytics', 'Deterministic checks: new source IP, off-hours login, dormant account, one user on many hosts, first-seen process, and event-rate spike. Each finding explains itself.'],
        ['Artifact import', 'Choose a supported capture or scanner report. Auto checks for a known format. Choose the parser if detection fails. The drop folder requires a single active tenant and a maintenance run. NYXARA parses the data and runs the normal detections. It never runs those tools.'],
      ]],
      ['Respond', [
        ['Cases', 'Tasks, evidence hashes with chain of custody, a shared timeline, comments, and closure with lessons learned.'],
        ['SOAR', 'Run playbooks in dry-run first. High-impact actions need approval by a different authorised user. The requester cannot self-approve.'],
        ['Deception', 'Canary URLs and tokens raise a high-confidence alert on first touch. The built-in Honeypot view hosts fake decoy files for the selected scenario.'],
        ['Alerts & sound', 'Critical and high alerts play a short browser tone (toggle with the bell in the top bar) and flash the screen edge. Browsers block audio until you click the page once.'],
      ]],
      ['AI and validation', [
        ['AI & MCP', 'AI-BOM with owner and data class; MCP allowlist with per-tool permissions; guardrail verdicts list the exact patterns that fired. Blocked AI output raises an AI guardrail alert so misbehaviour is never silent. AI proactive hunt summarizes the open queue; AI playbook generation drafts typed-action YAML.'],
        ['Network monitor', 'Submit flow records as JSON. Deterministic checks find beaconing, port scans, DNS tunneling/DGA, and large outbound transfers. Raw packet capture is not included; use an agent or firewall exporter.'],
        ['Honeypot', 'Built-in HTTP decoy with configurable business scenarios. The public path requires one active tenant. Accepted visits enter detection. Shared servers can use scoped canary links. All decoy values are fake.'],
        ['DLP host policies', 'Per-host file-type policies flag names and extensions reported by agents (for example .pdf, .xlsx, .sql). Contents are not read by the agent in this build.'],
        ['Threat-intel providers', 'API feeds (URLhaus, OTX, AbuseIPDB, MISP, custom CSV) are disabled by default in air-gap mode. Turn air-gap off, set an https feed URL and key, then Sync.'],
        ['Take Action', 'On any alert drawer: Isolate host (marks asset isolated), Block IP (adds a block indicator), Open case, or Assign to me. Each action is audit-logged.'],
        ['Local AI runtime', 'Optional and free. Point NYXARA at Ollama (default 127.0.0.1:11434), set a model such as qwen2.5:3b-instruct, and use Explain with AI or Ask NYXARA. Without a model, deterministic summaries still work. AI output is a suggestion and cannot run actions.'],
        ['Detection coverage', 'Compare technique mappings with published rules. Use Detection studio to test with sample events.'],
      ]],
      ['Administer', [
        ['Users & roles', 'Super admin, security admin, SOC manager, threat hunter, IR lead, compliance officer, endpoint admin, network analyst, responder, analyst, auditor, read-only, coverage reviewer.'],
        ['Audit', 'Append-only hash chain; verify at any time. Any tampering breaks the chain and is shown as BROKEN.'],
        ['Backup', 'Settings → Create backup writes a hot backup zip with a consistent SQLite copy, the secret, reports, and a SHA-256 manifest. Use a separate encrypted backup job for off-server copies. the telemetry strip shows hot and cold status. Download and encrypt archives before moving them off the host. See docs/runbooks/backup-restore.md.'],
        ['Network settings', 'Settings → Network & LAN sets LAN reachability, IP allowlist with CIDRs, and the server URL that agents use. The server still needs NYX4R4_HOST=0.0.0.0 and NYX4R4_ALLOW_PUBLIC_BIND=1 to listen beyond loopback.'],
        ['Maintenance', 'The scheduler applies retention, and clears expired sessions. Run it manually in Settings. Sessions can be revoked there too.'],
        ['Updates', 'Manual from a verified bundle in this build. Signed automatic rollout is on the roadmap.'],
      ]],
    ];
    root.innerHTML = N.pageHead('Manual', 'Common tasks and controls. The full manual ships in docs/user-manual.md.') + `
      <div class="grid cols-2">${sections.map(([title, items]) => `<div class="card"><h3>${esc(title)}</h3>${items.map(([h, b]) => `<div style="margin-top:10px"><strong class="small">${esc(h)}</strong><p class="small muted" style="margin:2px 0 0">${esc(b)}</p></div>`).join('')}</div>`).join('')}</div>
      <div class="card" style="margin-top:14px"><h3>Keyboard</h3><div class="row small"><span><kbd>/</kbd> focus search</span><span><kbd>Esc</kbd> close panel</span><span><kbd>Enter</kbd> run search, hunt, or login</span></div></div>
      <details class="card"><summary>Optional feedback · local preview only</summary>
      <p>This session counts view openings and failed page loads in memory. Enable to start. Nothing is uploaded. Review the totals before manually sharing them in an issue.</p>
      <label><input id="usage" type="checkbox" ${N.feedback?'checked':''}> Count from now until reload or sign-out</label>
      <pre id="usage-values"></pre></details>
      <div class="callout">Use only authorized data and synthetic validation events. See the user manual for setup and troubleshooting.</div>`;
    const opt=root.querySelector('#usage');
    const preview=()=>{root.querySelector('#usage-values').textContent=JSON.stringify(N.feedback||{},null,2);};
    opt.onchange=()=>{N.feedback=opt.checked?{opens:0,failures:0}:null;preview();};
    preview();
  } };
})();

(function (N) {
  'use strict';
  const {api, esc} = N;
  N.views.fusion = {title:'Fusion Center', async render(root) {
    const [d,s] = await Promise.all([api('/fusion'),api('/signals')]);
    const members = (d.members || []).map(u=>`<option value="${esc(u.id)}">${esc(u.team || 'Unassigned')} · ${esc(u.email)} · ${esc(u.role)}</option>`).join('');
    const media = v => esc(v.media)+' · '+(v.free===null?'capacity unavailable':(v.free/1e9).toFixed(1)+' GB free');
    root.innerHTML = N.pageHead('Fusion Center','Review response times, route overdue work and check incoming log formats.', '<a class="btn" href="#/alerts">Alert queue</a>')+`
      <div class="card" id="signal-desk">
        <div class="spread"><h3>Threat signals</h3><span class="chip">Tenant · local sources</span></div>
        <div class="grid cols-3">
          <div><span class="small muted">Published CVEs · 7 days</span><h2>${s.velocity[0]}</h2><small>Prior week · ${s.velocity[1]}</small></div>
          <div><span class="small muted">Known exploited · imported</span><h2>${s.kev}</h2><small>${s.advisories.length ? 'Top EPSS · '+esc(s.advisories[0].epss ?? 'unknown'):'No feed imported'}</small></div>
          <div><span class="small muted">Baseline review</span><h2>${s.drift.reviewed}</h2><small>${s.drift.warning?'Review drift now':s.drift.current===undefined?'Need 10 reviewed alerts':'Recent false-positive share · '+Math.round(100*s.drift.current)+'%'}</small></div>
        </div>
        <p class="small">Active indicators · ${s.intel.map(i=>esc(i.ioc_type)+' '+i.n).join(' · ')||'None yet'}</p>
        <div class="table-wrap"><table><caption>Passive TLS history · select a fingerprint for host observations</caption>
        <thead><tr><th>Client fingerprint</th><th>First seen</th><th>Hosts</th><th>IPs</th><th>Hits</th></tr></thead>
        <tbody>${s.fingerprints.map(f=>`<tr><td><button class="link" data-fp="${esc(f.value)}">${esc(f.kind)} · ${esc(f.value)}</button></td><td>${esc(f.first_seen.slice(0,10))}</td><td>${f.hosts}</td><td>${f.ips}</td><td>${f.hits}</td></tr>`).join('')||'<tr><td colspan="5">Waiting for decoded ClientHello or sensor hashes.</td></tr>'}</tbody></table></div>
        <p class="small muted">Shared TLS clients can be benign. Compare device roles and observed IPs before escalating.</p>
        <details><summary>Correlation and score evidence · ${s.signals.length} recent alerts</summary>
        ${s.signals.map(a=>`<p><strong>${esc(a.title)} · ${esc(a.case_no || 'No linked case')} · risk ${esc(a.risk_score)}</strong></p><p class="small">${esc(a.entity_json)}<br>${esc(a.explanation)}</p>`).join('')||'No matching alerts.'}</details>
        <details><summary>Top imported advisories by EPSS</summary>${N.pre(s.advisories)}</details>
        <details><summary>Baseline training and software inventory</summary>
        <p class="small">Training replaces the model for this site and device type using 32–512 recent events without linked alerts. Check for unusual activity first. No training starts automatically.</p>
        <label>Group / site<input id="fu-site" placeholder="Unassigned"></label>
        <label>Device type<input id="fu-device" placeholder="workstation"></label>
        <button class="btn" id="fu-train">Review training</button> <button class="btn" id="fu-export">Export model JSON</button>
        <label>Host inventory · leave blank for the project lock file<input id="fu-host"></label>
        <button id="fu-spdx" class="btn">Export SPDX</button> <button id="fu-cyclonedx" class="btn">Export CycloneDX</button>
        <p role="status" id="fu-saved"></p></details>
      </div>
      <div class="card"><div class="spread"><h3>Response window</h3><a href="#/users">Users &amp; roles</a></div>
      <label>Severity<select id="fu-sev"><option value="">All</option><option>critical</option><option>high</option><option>medium</option><option>low</option></select></label>
      <label><input type="checkbox" style="width:auto" id="fu-free"> Only unassigned</label>
      <div id="fu-kpi" aria-live="polite"></div>
      <h3>Escalation queue</h3><p class="small muted">Open for 15 minutes at critical, 60 at high or 240 otherwise. Highest risk first, up to 25.</p>
      ${members?`<label>Investigator<select id="fu-person">${members}</select></label><label>Team name<input id="fu-team" maxlength="48"></label><button class="btn" id="fu-save">Set team</button>`:''}
      <div id="fu-queue"></div></div>
      <div class="card"><h3>Log coverage · latest 1,000 events</h3>
      ${d.profiles.map(r=>`<p class="spread"><span>${esc(r.family)} · ${esc(r.format)}</span><strong>${r.total}</strong></p>`).join('')||'Waiting for events.'}
      <p id="fu-guide" class="callout small" hidden></p>
      ${d.advice?'<label>Tenant intelligence · exact indicator<input id="fu-ioc" maxlength="512"></label><button class="btn" id="fu-search">Check indicator</button><p id="fu-result" role="status"></p>':''}</div>
      <div class="card"><h3>Detection evaluation</h3><p>Enter counts from a labeled replay. Unlabeled alerts cannot establish error rates.</p>
      ${['True positives','False positives','True negatives','False negatives'].map((t,i)=>`<label>${t}<input id="fu-n${i}" type="number" min="0" max="1000000000"></label>`).join('')}
      <p id="fu-rates" aria-live="polite"></p></div>
      ${d.storage?`<div class="card"><h3>Storage policy</h3><p>Hot · ${media(d.storage.hot)} · <a href="#/settings">Edit event retention</a></p>
      <p>Cold · ${d.storage.policy?esc(d.storage.policy.volume)+' · '+d.storage.policy.days+' days':'Disabled'}</p>
      ${Object.keys(d.storage.volumes).length?`<label>Approved archive mount<select id="fu-volume">${Object.entries(d.storage.volumes).map(([k,v])=>`<option value="${esc(k)}" ${k===d.storage.policy?.volume?'selected':''}>${esc(k)} · ${media(v)}</option>`).join('')}</select></label>
      <label>Days after archival<input id="fu-days" type="number" min="1" max="3650" value="${d.storage.policy?.days||365}"></label><button class="btn" id="fu-store">Review retention</button>`:'No approved archive mount. Ask the host operator to provision an encrypted volume.'}</div>`:''}`;
    const el = id => root.querySelector('#fu-'+id);
    root.querySelectorAll('[data-fp]').forEach(b=>b.onclick=async()=>{
      try {
        const r=await api('/signals/history',{method:'POST',body:{value:b.dataset.fp}});
        N.modal('Observed TLS clients',N.pre(r),[{label:'Close'}]);
      } catch(e){N.toast(e.message,'bad');}
    });
    ['export','train','spdx','cyclonedx'].forEach(id=>el(id).onclick=async()=>{
      const site=el('site').value.trim()||'Unassigned',device=el('device').value.trim()||'workstation';
      if(id==='train'&&!window.confirm('Replace baseline for '+site+' / '+device+'?'))return;
      try{
        const inventory=id==='spdx'||id==='cyclonedx';
        const r=await api('/signals/'+(inventory?'inventory':id),{method:'POST',body:inventory?{host:el('host').value.trim()}:{site,device}});
        el('saved').textContent=inventory?r.findings.length+' packages to review':r.samples+' samples · '+r.trained;
        if(id==='train')return;
        const a=document.createElement('a');
        a.href=URL.createObjectURL(new Blob([JSON.stringify(inventory?r[id]:r,null,2)],{type:'application/json'}));
        a.download='nyxara-'+id+'.json';a.click();setTimeout(()=>URL.revokeObjectURL(a.href),2000);
      }catch(e){el('saved').textContent=e.message;}
    });
    const bind = (id,fn,ev='click') => el(id)?.addEventListener(ev,async()=>{try{await fn()}catch(e){N.toast(e.message,'error')}});
    let seq=0;
    function show(a) {
      const m=a.metrics;
      el('kpi').innerHTML = `<p>Latest ${m.sample} matching alerts · ${m.dismissed} labeled false positive</p>`+
        [['MTTD','mttd'],['MTTA','mtta'],['Time to assignment','assign_seconds'],['MTTR','mttr']].map(([label,k])=>`<p class="spread"><span>${label}</span><b class="mono">${m[k]===null?'No sample':m[k]+' s'}</b></p>`).join('');
      const panel=el('kpi');
      function details(title,rows){
        const group=document.createElement('details');
        const caption=document.createElement('summary');
        caption.textContent=title;
        group.append(caption);
        for(const text of rows){
          const row=document.createElement('p');
          row.textContent=text;
          group.append(row);
        }
        panel.append(group);
        return group;
      }
      details('Daily trend · detection / resolution',a.trend.map(t=>
        `${t.day} · ${t.mttd??'—'} s / ${t.mttr??'—'} s · ${t.sample} alerts`));
      if(a.advice) api('/handover').then(h=>{
        if(!panel.isConnected||panel.querySelector('details.shift'))return;
        const shift=details('Shift handover',h.notes.map(n=>`${n.ts} · ${n.author} · ${n.note}`));
        shift.className='shift';
        const form=document.createElement('div');
        form.innerHTML='<label>Next shift<textarea maxlength="1000"></textarea></label><button class="btn">Post note</button>';
        shift.querySelector('summary').after(form);
        panel.querySelector('.shift button').onclick=async()=>{
          try{await api('/handover',{method:'POST',body:{note:panel.querySelector('.shift textarea').value}});await refresh();}
          catch(e){N.toast(e.message,'bad');}
        };
      }).catch(e=>N.toast(e.message,'bad'));
      el('queue').innerHTML=a.queue.map((r,i)=>`<p>${esc(r.severity)} · ${esc(r.title)} · ${esc(r.assignee||'Unassigned')} ${members?`<button class="btn tiny" id="fu-assign${i}">Escalate</button>`:''}</p>`).join('')||'<p>No overdue alerts for these filters.</p>';
      a.queue.forEach((r,i)=>bind('assign'+i,async()=>{
        const u=d.members.find(x=>x.id===el('person').value);
        if(!confirm('Assign '+r.title+' to '+u.email+'?'))return;
        await api('/alerts/'+encodeURIComponent(r.id),{method:'PATCH',body:{expected_owner:r.assignee,assignee:u.email,note:'Fusion escalation · '+(u.team||'direct')}});
        await refresh();
      }));
    }
    async function refresh(){
      const n=++seq, a=await api('/fusion?severity='+encodeURIComponent(el('sev').value)+'&unassigned='+el('free').checked);
      if(n===seq&&el('kpi'))show(a);
    }
    show(d);
    for(const id of ['sev','free'])bind(id,refresh,'change');
    bind('save',async()=>{await api('/fusion/team',{method:'POST',body:{team:el('team').value,member:el('person').value}});await N.reload()});
    bind('store',async()=>{
      const days=Number(el('days').value),volume=el('volume').value;
      if(confirm('Archive expired hot events on '+volume+' and automatically delete archives older than '+days+' days there? Prior volumes require separate management.')){
        await api('/fusion/storage',{method:'POST',body:{volume,days,confirm:true}});await N.reload();
      }
    });
    bind('search',async()=>{
      const r=await api('/fusion/intel',{method:'POST',body:{value:el('ioc').value}});
      el('result').textContent=r.matches.map(i=>i.ioc_type+' · '+i.source+' · '+i.confidence).join(' / ')||'No active match in this tenant.';
    });
    for(let i=0;i<4;i++)bind('n'+i,()=>{
      const a=[0,1,2,3].map(j=>el('n'+j).valueAsNumber);
      const [tp,fp,tn,fn]=a, pct=(n,b)=>b?(100*n/b).toFixed(2)+'%':'undefined';
      el('rates').textContent=a.every(n=>Number.isInteger(n)&&n>=0&&n<=1e9)?
        'Detection '+pct(tp,tp+fn)+' · FPR '+pct(fp,fp+tn)+' · FNR '+pct(fn,fn+tp):'Enter four non-negative counts.';
    },'input');
    if(d.advice && d.profiles.some(p=>p.format==='text')){
      const guide=el('guide');
      try{
        const r=await api('/fusion/advice',{method:'POST',body:{}});
        guide.hidden=false;guide.textContent=(r.model?'Local model · verify before use. ':'Parser checklist · ')+r.advice;
      }catch{guide.hidden=false;guide.textContent='Advice unavailable. Check sender framing and time.'}
    }
  }};
})(window.N);
