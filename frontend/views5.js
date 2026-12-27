/* RAVXOR NYXARA console views — zero trust, layered defense, assets, OSINT, integrations */
(function () {
  'use strict';
  const $ = (selector) => document.querySelector(selector);
  const N = window.N; const V = N.views;
  const esc = N.esc, api = N.api, empty = N.empty, fmtAgo = N.fmtAgo, on = N.on;

  function jsonBox(id, label, placeholder) {
    return `<label class="small muted">${esc(label)}<textarea id="${id}" class="input" rows="4" placeholder="${esc(placeholder || '')}" style="margin-top:4px;font-family:monospace"></textarea></label>`;
  }

  N.views.defense = { title: 'Defense & zero trust', async render(root) {
    root.innerHTML = N.pageHead('Defense & zero trust',
      'Zero-trust checks, OSI coverage, IDS/IPS, email checks, asset inventory, honeypot, CA trust, and updates.') +
      '<div class="card"><span class="muted">Loading defense data…</span></div>';
    let data;
    try { data = await api('/defense/overview'); }
    catch (e) { root.innerHTML = empty('Defense data failed', e.message); return; }
    const cfg = data.config || {};
    const zt = cfg.zero_trust || {}, ids = cfg.ids_ips || {}, email = cfg.email || {}, hp = cfg.honeypot || {};
    let assets = { assets: [], counts: {}, unmonitored: [], types: {} };
    try { assets = await api('/defense/assets'); } catch (e) { /* keep empty */ }
    let ca = { available: false, guides: {} };
    try { ca = await api('/defense/ca'); } catch (e) { /* ignore */ }
    let update = { instructions: {} };
    try { update = await api('/defense/update/status'); } catch (e) { /* ignore */ }
    let hpData = { scenarios: [], decoys: [] };
    try { hpData = await api('/defense/honeypot'); } catch (e) { /* ignore */ }
    const typeOptions = Object.entries(assets.types || {}).map(([k, v]) => `<option value="${esc(k)}">${esc(v.label)}</option>`).join('');
    const scenarioOptions = (hpData.scenarios || []).map((s) => `<option value="${esc(s.id)}" ${String(hpData.config && hpData.config.scenario) === s.id ? 'selected' : ''}>${esc(s.label)}</option>`).join('');
    const layerRows = ((data.osi && data.osi.layers) || []).map((l) =>
      `<tr><td class="mono small">L${l.layer}</td><td>${esc(l.name)}</td><td class="small muted">${esc((l.controls || []).join(', '))}</td><td class="small">${esc(String(l.event_count))}</td></tr>`).join('');
    const assetRows = (assets.assets || []).map((a) =>
      `<tr><td class="small">${esc(a.hostname || '—')}</td><td class="mono small">${esc(a.ip || '—')}</td>
       <td class="small">${esc(a.asset_type_label || a.asset_type)}</td><td class="small">${esc(a.criticality)}</td>
       <td class="small">${a.monitored ? 'monitored' : 'not monitored'}</td>
       <td class="small">${a.isolated ? 'isolated' : ''} ${esc((a.tags || []).join(', '))}</td></tr>`).join('');
    const actionRows = (data.actions || []).map((a) =>
      `<tr><td class="small muted">${fmtAgo(a.ts)}</td><td class="small">${esc(a.kind)}</td><td class="small">${esc(a.action)}</td>
       <td class="mono small">${esc(a.target || '—')}</td><td class="small">${a.auto ? 'auto' : 'manual'}</td></tr>`).join('');
    const guideRows = Object.entries(assets.types || {}).map(([k, v]) =>
      `<tr><td class="mono small">${esc(k)}</td><td class="small"><strong>${esc(v.label)}</strong><br><span class="muted">${esc(v.guide)}</span></td></tr>`).join('');
    const caGuides = Object.entries(ca.guides || {}).map(([k, v]) => `<div class="small" style="margin-top:6px"><strong>${esc(k)}</strong><br><span class="muted">${esc(v)}</span></div>`).join('');

    root.innerHTML = N.pageHead('Defense & zero trust',
      'Zero-trust checks, OSI coverage, IDS/IPS, email checks, asset inventory, honeypot, CA trust, and updates.') + `
      <div class="grid cols-3">
        <div class="card kpi"><div class="label">Defense actions</div><div class="value">${data.action_count}</div><div class="sub">automatic and manual</div></div>
        <div class="card kpi"><div class="label">Blocked indicators</div><div class="value">${data.blocked_indicators}</div><div class="sub">IP, sender, domain</div></div>
        <div class="card kpi"><div class="label">Assets monitored</div><div class="value">${data.asset_summary}</div><div class="sub">${assets.unmonitored.length} need attention</div></div>
      </div>
      <div class="card" style="margin-top:14px"><div class="spread"><h3>Control settings</h3><span class="hint-inline">Changes apply at once and go to the audit log</span></div>
        <div class="row" style="margin-top:10px;gap:10px;flex-wrap:wrap">
          <label class="small">Zero trust <select id="df-zt" class="input"><option value="true" ${zt.enabled ? 'selected' : ''}>on</option><option value="false" ${!zt.enabled ? 'selected' : ''}>off</option></select></label>
          <label class="small">IDS/IPS mode <select id="df-ids" class="input"><option value="detect" ${ids.mode === 'detect' ? 'selected' : ''}>detect</option><option value="block" ${ids.mode === 'block' ? 'selected' : ''}>block</option></select></label>
          <label class="small">Email mode <select id="df-email" class="input"><option value="detect" ${email.mode === 'detect' ? 'selected' : ''}>detect</option><option value="block" ${email.mode === 'block' ? 'selected' : ''}>block</option></select></label>
          <label class="small">Honeypot auto action <select id="df-hp" class="input"><option value="true" ${hp.enabled ? 'selected' : ''}>on</option><option value="false" ${!hp.enabled ? 'selected' : ''}>off</option></select></label>
          <button class="btn primary" id="df-save">Save controls</button>
        </div>
        <div class="callout small" style="margin-top:8px">Honeypot auto action permits local blocks and cases when the scenario and safety controls allow them. Training skips this response.</div>
      </div>
      <div class="grid cols-2" style="margin-top:14px">
        <div class="card"><h3>Zero-trust check</h3>
          <div class="row" style="flex-wrap:wrap;gap:8px;margin-top:8px">
            <input id="zt-host" class="input" placeholder="hostname" style="max-width:180px">
            <input id="zt-ip" class="input" placeholder="ip" style="max-width:150px">
            <input id="zt-user" class="input" placeholder="user (optional)" style="max-width:160px">
            <select id="zt-posture" class="input" style="max-width:170px"><option value="healthy">posture: healthy</option><option value="unpatched">unpatched</option><option value="compromised">compromised</option></select>
            <select id="zt-mfa" class="input" style="max-width:150px"><option value="true">MFA yes</option><option value="false">MFA no</option></select>
            <button class="btn primary" id="zt-run">Evaluate</button>
          </div>
          <pre id="zt-out" class="pre small" style="margin-top:8px;display:none"></pre>
        </div>
        <div class="card"><h3>IDS / IPS check</h3>
          <p class="small muted">Paste one security event or a JSON list. Checks SQL injection, XSS, traversal, scanners, scan ports, and DNS tunneling.</p>
          ${jsonBox('ids-body', 'Event JSON', '{"src_ip":"203.0.113.9","url":"/login?q=union select 1","user_agent":"sqlmap"}')}
          <button class="btn primary" id="ids-run" style="margin-top:8px">Inspect</button>
          <pre id="ids-out" class="pre small" style="margin-top:8px;display:none"></pre>
        </div>
      </div>
      <div class="card" style="margin-top:14px"><h3>Email monitoring</h3>
        <p class="small muted">Check a message for SPF/DKIM/DMARC failure, reply-to mismatch, phishing words, bad links, and risky attachments. Block mode adds the sender and domain to the block list.</p>
        <div class="row" style="flex-wrap:wrap;gap:8px;margin-top:8px">
          <input id="em-sender" class="input" placeholder="sender@example.com" style="max-width:220px">
          <input id="em-subject" class="input" placeholder="subject" style="max-width:220px">
          <input id="em-reply" class="input" placeholder="reply-to (optional)" style="max-width:200px">
          <select id="em-spf" class="input" style="max-width:170px"><option value="">SPF unknown</option><option value="pass">SPF pass</option><option value="fail">SPF fail</option></select>
          <select id="em-dmarc" class="input" style="max-width:180px"><option value="">DMARC unknown</option><option value="pass">DMARC pass</option><option value="fail">DMARC fail</option></select>
        </div>
        <textarea id="em-body" class="input" rows="3" placeholder="message body or links" style="margin-top:8px"></textarea>
        <button class="btn primary" id="em-run" style="margin-top:8px">Analyze email</button>
        <pre id="em-out" class="pre small" style="margin-top:8px;display:none"></pre>
      </div>
      <div class="card" style="margin-top:14px"><div class="spread"><h3>Assets, network devices, IoT, and mobile (${assets.total || 0})</h3><span class="hint-inline">${assets.unmonitored.length} unmonitored</span></div>
        <div class="row" style="flex-wrap:wrap;gap:8px;margin-top:8px">
          <input id="as-host" class="input" placeholder="hostname" style="max-width:170px">
          <input id="as-ip" class="input" placeholder="ip (optional)" style="max-width:150px">
          <select id="as-type" class="input" style="max-width:230px">${typeOptions}</select>
          <select id="as-crit" class="input" style="max-width:130px"><option value="medium">medium</option><option value="high">high</option><option value="critical">critical</option><option value="low">low</option></select>
          <input id="as-site" class="input" placeholder="site (optional)" style="max-width:140px">
          <input id="as-tags" class="input" placeholder="tags: lan, dmz, iot" style="max-width:190px">
          <button class="btn primary" id="as-add">Add asset</button>
        </div>
        <div style="overflow:auto;margin-top:10px">${assetRows ? `<table><thead><tr><th>Host</th><th>IP</th><th>Type</th><th>Criticality</th><th>Monitoring</th><th>Tags</th></tr></thead><tbody>${assetRows}</tbody></table>` : empty('No assets yet', 'Add a workstation, server, network device, IoT device, or mobile device.')}</div>
        <details style="margin-top:10px"><summary class="small">Asset type guide (network devices, IoT, mobile, OT, payment, ERP)</summary><div style="overflow:auto;margin-top:8px"><table><tbody>${guideRows}</tbody></table></div></details>
      </div>
      <div class="grid cols-2" style="margin-top:14px">
        <div class="card"><h3>Honeypot scenario</h3>
          <div class="row" style="flex-wrap:wrap;gap:8px;margin-top:8px">
            <label class="small"><input type="checkbox" id="hp-enabled" ${hpData.config?.enabled ? 'checked' : ''} ${hpData.can_configure ? '' : 'disabled'}> Enable public decoy</label>
            <label class="small"><input type="checkbox" id="hp-respond" ${hpData.config?.auto_respond ? 'checked' : ''} ${hpData.can_configure ? '' : 'disabled'}> Allow automatic response for this scenario</label>
            <select aria-label="Decoy scenario" id="hp-scenario" class="input" style="max-width:240px">${scenarioOptions}</select>
            <input id="hp-org" aria-label="Organization" class="input" placeholder="organization name" value="${esc((hpData.config && hpData.config.organization) || '')}" style="max-width:200px">
            <input id="hp-city" aria-label="City" class="input" placeholder="city" value="${esc((hpData.config && hpData.config.city) || '')}" style="max-width:140px">
            <input id="hp-country" aria-label="Country" class="input" placeholder="country" value="${esc((hpData.config && hpData.config.country) || '')}" style="max-width:160px">
            <button class="btn primary" id="hp-save" ${hpData.can_configure ? '' : 'disabled'}>Apply scenario</button>
          </div>
          <p class="small muted" style="margin-top:8px">${esc(hpData.note || 'Cannot read the server configuration. Reload to try again.')} Use synthetic details only.</p>
          <div class="small muted">Decoy paths: ${esc((hpData.decoys || []).map((d) => d.path).slice(0, 8).join(', '))}</div>
        </div>
        <div class="card"><h3>CA certificate for browsers</h3>
          ${ca.available ? `<p class="small muted">Fingerprint: <span class="mono">${esc(ca.fingerprint)}</span></p><a class="btn primary" href="/nyx4r4-ca.crt" download>Download nyx4r4-ca.crt</a>${caGuides}` : `<p class="small muted">${esc(ca.note || 'No certificate found.')}</p>`}
        </div>
      </div>
      <div class="card" style="margin-top:14px"><div class="spread"><h3>Updates (optional)</h3><button class="btn ghost tiny" id="up-check">Check GitHub now</button></div>
        <p class="small muted">Current version: ${esc(update.current_version || '')} · Last check: ${esc(update.checked_at || 'never')} · Latest: ${esc(update.latest_version || 'unknown')}</p>
        <pre class="pre small" style="max-height:180px;overflow:auto">${esc(JSON.stringify(update.instructions || {}, null, 2))}</pre>
        <p class="small muted">The release check runs at most once a week from the scheduler. To update: run <span class="mono">python3 tools/update.py</span>, paste the SHA256 from the GitHub release, and the tool applies the update only if the hash matches.</p>
      </div>
      <div class="grid cols-2" style="margin-top:14px">
        <div class="card"><h3>OSI layer coverage</h3>
          <div style="overflow:auto"><table><thead><tr><th>Layer</th><th>Name</th><th>Controls</th><th>Events</th></tr></thead><tbody>${layerRows}</tbody></table></div>
        </div>
        <div class="card"><h3>Recent defense actions</h3>
          ${actionRows ? `<div style="overflow:auto"><table><thead><tr><th>When</th><th>Kind</th><th>Action</th><th>Target</th><th>Mode</th></tr></thead><tbody>${actionRows}</tbody></table></div>` : empty('No defense actions yet', 'Automatic blocks and checks appear here.')}
        </div>
      </div>`;

    $('#df-save').addEventListener('click', async () => {
      try {
        await api('/defense/config', { method: 'PATCH', body: {
          zero_trust: { enabled: $('#df-zt').value === 'true' },
          ids_ips: { mode: $('#df-ids').value },
          email: { mode: $('#df-email').value },
          honeypot: { enabled: $('#df-hp').value === 'true' },
        } });
        N.toast('Defense controls saved', 'ok'); N.reload();
      } catch (e) { N.toast(e.message, 'bad'); }
    });
    $('#zt-run').addEventListener('click', async () => {
      const out = $('#zt-out'); out.style.display = '';
      try {
        const r = await api('/defense/zero-trust/evaluate', { method: 'POST', body: {
          hostname: $('#zt-host').value.trim(), ip: $('#zt-ip').value.trim(), user: $('#zt-user').value.trim(),
          posture: $('#zt-posture').value, mfa: $('#zt-mfa').value === 'true',
        } });
        out.textContent = JSON.stringify(r, null, 2);
        N.toast('Decision: ' + r.decision, r.decision === 'allow' ? 'ok' : 'warn');
      } catch (e) { out.textContent = e.message; N.toast(e.message, 'bad'); }
    });
    $('#ids-run').addEventListener('click', async () => {
      const out = $('#ids-out'); out.style.display = '';
      try {
        let body; try { body = JSON.parse($('#ids-body').value || '{}'); } catch (e) { throw new Error('Event JSON is not valid'); }
        const r = await api('/defense/ids/inspect', { method: 'POST', body });
        out.textContent = JSON.stringify(r, null, 2);
        N.toast(r.findings ? r.findings + ' IDS finding(s)' : 'No IDS signature matched', r.findings ? 'warn' : 'ok');
      } catch (e) { out.textContent = e.message; N.toast(e.message, 'bad'); }
    });
    $('#em-run').addEventListener('click', async () => {
      const out = $('#em-out'); out.style.display = '';
      try {
        const r = await api('/defense/email/analyze', { method: 'POST', body: {
          sender: $('#em-sender').value.trim(), subject: $('#em-subject').value.trim(),
          reply_to: $('#em-reply').value.trim(), body: $('#em-body').value,
          headers: { spf: $('#em-spf').value, dmarc: $('#em-dmarc').value },
        } });
        out.textContent = JSON.stringify(r, null, 2);
        N.toast('Email severity: ' + r.severity, r.findings.length ? 'warn' : 'ok');
      } catch (e) { out.textContent = e.message; N.toast(e.message, 'bad'); }
    });
    $('#as-add').addEventListener('click', async () => {
      try {
        const r = await api('/defense/assets', { method: 'POST', body: {
          hostname: $('#as-host').value.trim(), ip: $('#as-ip').value.trim(), asset_type: $('#as-type').value,
          criticality: $('#as-crit').value, site: $('#as-site').value.trim(),
          tags: $('#as-tags').value.split(',').map((s) => s.trim()).filter(Boolean),
        } });
        N.toast(r.created ? 'Asset added: ' + r.hostname : 'Asset updated: ' + r.hostname, 'ok'); N.reload();
      } catch (e) { N.toast(e.message, 'bad'); }
    });
    $('#hp-save').addEventListener('click', async () => {
      try {
        await api('/defense/honeypot/config', { method: 'PATCH', body: {
          enabled: $('#hp-enabled').checked, auto_respond: $('#hp-respond').checked,
          scenario: $('#hp-scenario').value, organization: $('#hp-org').value.trim(),
          city: $('#hp-city').value.trim(), country: $('#hp-country').value.trim(),
        } });
        N.toast('Honeypot scenario applied', 'ok'); N.reload();
      } catch (e) { N.toast(e.message, 'bad'); }
    });
    $('#up-check').addEventListener('click', async () => {
      try {
        const r = await api('/defense/update/check', { method: 'POST', body: {} });
        N.toast(r.error ? 'Update check: ' + r.error : (r.update_available ? 'New version ' + r.latest_version : 'Up to date'), r.error ? 'warn' : 'ok');
        N.reload();
      } catch (e) { N.toast(e.message, 'bad'); }
    });
  } };

  N.views.osint = { title: 'OSINT & exposure', async render(root) {
    root.innerHTML = N.pageHead('OSINT & exposure',
      'Social account visibility, employee exposure checks, dark web and breach matches, and integration API keys.') +
      '<div class="card"><span class="muted">Loading…</span></div>';
    let social, integ, reports;
    try { social = await api('/defense/osint/social'); } catch (e) { social = { accounts: [], stats: {}, platforms: {} }; }
    try { integ = await api('/defense/integrations'); } catch (e) { integ = { integrations: [] }; }
    try { reports = await api('/defense/osint/reports'); } catch (e) { reports = { reports: [] }; }
    const platformOptions = Object.entries(social.platforms || {}).map(([k, v]) => `<option value="${esc(k)}">${esc(v)}</option>`).join('');
    const accountRows = (social.accounts || []).map((a) =>
      `<tr><td class="small">${esc(a.employee)}</td><td class="small">${esc(a.platform_label || a.platform)}</td>
       <td class="mono small">${esc(a.handle)}</td><td class="small">${esc(a.visibility)}</td>
       <td class="small">${(a.exposure || []).map((x) => esc(x.type)).join(', ') || '—'}</td>
       <td class="small muted">${fmtAgo(a.last_checked)}</td></tr>`).join('');
    const reportRows = (reports.reports || []).map((r) =>
      `<tr><td class="small muted">${fmtAgo(r.created_at)}</td><td class="small">${esc(r.subject)}</td>
       <td class="small">${esc(r.kind)}</td><td class="small">${esc(String(r.risk_score))}</td>
       <td class="small">${(r.findings || []).map((f) => esc(f.type)).slice(0, 4).join(', ') || '—'}</td></tr>`).join('');
    const integRows = (integ.integrations || []).map((i) =>
      `<tr><td class="small">${esc(i.name)}</td><td class="small">${esc(i.category)}</td>
       <td class="small">${i.enabled ? 'enabled' : 'off'}</td><td class="small">${i.api_key_set ? 'key set' : (i.requires_key ? 'API key needed' : 'no key')}</td>
       <td class="mono small">${esc(i.webhook)}</td>
       <td><button class="btn tiny ghost" data-integ="${esc(i.id)}">Configure</button></td></tr>`).join('');

    root.innerHTML = N.pageHead('OSINT & exposure',
      'Social account visibility, employee exposure checks, dark web and breach matches, and integration API keys.') + `
      <div class="grid cols-4">
        <div class="card kpi"><div class="label">Social accounts</div><div class="value">${social.stats.total || 0}</div><div class="sub">${social.stats.public || 0} public, ${social.stats.private || 0} private</div></div>
        <div class="card kpi"><div class="label">With findings</div><div class="value">${social.stats.with_findings || 0}</div><div class="sub">accounts to review</div></div>
        <div class="card kpi"><div class="label">Exposure reports</div><div class="value">${(reports.reports || []).length}</div><div class="sub">employee OSINT checks</div></div>
        <div class="card kpi"><div class="label">Integrations on</div><div class="value">${(integ.integrations || []).filter((i) => i.enabled).length}</div><div class="sub">payment, ERP, OSINT, social</div></div>
      </div>
      <div class="grid cols-2" style="margin-top:14px">
        <div class="card"><h3>Employee exposure check</h3>
          <p class="small muted">Enter the details you have. The check looks at local breach records, dark web matches, and monitored social accounts.</p>
          <div class="row" style="flex-wrap:wrap;gap:8px;margin-top:8px">
            <input id="os-name" class="input" placeholder="Full name" style="max-width:200px">
            <input id="os-email" class="input" placeholder="Email" style="max-width:210px">
            <input id="os-phone" class="input" placeholder="Phone" style="max-width:150px">
            <input id="os-user" class="input" placeholder="Username" style="max-width:160px">
            <input id="os-dept" class="input" placeholder="Department (optional)" style="max-width:180px">
            <button class="btn primary" id="os-run">Check exposure</button>
          </div>
          <pre id="os-out" class="pre small" style="margin-top:8px;display:none;max-height:260px;overflow:auto"></pre>
        </div>
        <div class="card"><h3>Dark web / breach check</h3>
          <p class="small muted">Enter identifiers separated by commas. Local records only by default. External checks require operator-approved domains and a written authorization reference.</p>
          <label>Authorization reference for online checks<input id="os-ref" maxlength="80" placeholder="Approval ticket ID"></label>
          <label><input type="checkbox" id="dw-online"> Send authorized email addresses to configured HIBP</label>
          <input id="dw-ids" class="input" placeholder="email, phone, username" style="margin-top:8px">
          <div class="row" style="margin-top:8px;gap:8px"><button class="btn primary" id="dw-run">Check identifiers</button></div>
          <pre id="dw-out" class="pre small" style="margin-top:8px;display:none;max-height:220px;overflow:auto"></pre>
          <details style="margin-top:10px"><summary class="small">Import breach records (CSV or JSON list)</summary>
            <textarea id="br-body" class="input" rows="4" placeholder='[{"type":"email","value":"a@example.com","source":"breach-2026"}]' style="margin-top:6px;font-family:monospace"></textarea>
            <button class="btn ghost tiny" id="br-import" style="margin-top:6px">Import records</button>
          </details>
        </div>
      </div>
      <div class="card" style="margin-top:14px"><div class="spread"><h3>Social media monitoring (${(social.accounts || []).length})</h3>
        <label class="small"><input type="checkbox" id="sc-online"> allow public page read</label></div>
        <div class="row" style="flex-wrap:wrap;gap:8px;margin-top:8px">
          <input id="sc-emp" class="input" placeholder="Employee name" style="max-width:170px">
          <select id="sc-platform" class="input" style="max-width:140px">${platformOptions}</select>
          <input id="sc-handle" class="input" placeholder="handle or username" style="max-width:170px">
          <input id="sc-email" class="input" placeholder="employee email (optional)" style="max-width:210px">
          <input id="sc-url" class="input" placeholder="profile URL (optional)" style="max-width:230px">
          <select id="sc-vis" class="input" style="max-width:130px"><option value="unknown">visibility unknown</option><option value="public">public</option><option value="private">private</option></select>
          <button class="btn primary" id="sc-add">Add account</button>
          <button class="btn ghost" id="sc-check">Check all accounts</button>
        </div>
        <div style="overflow:auto;margin-top:10px">${accountRows ? `<table><thead><tr><th>Employee</th><th>Platform</th><th>Handle</th><th>Visibility</th><th>Findings</th><th>Checked</th></tr></thead><tbody>${accountRows}</tbody></table>` : empty('No social accounts monitored', 'Add an employee account to check if it is public or private.')}</div>
        <p class="small muted" style="margin-top:8px">Public page reads are read-only and use a safe URL check. Social networks that require login or API access stay "unknown" unless you add an API key in Integrations.</p>
      </div>
      <div class="card" style="margin-top:14px"><h3>API integrations (payment gateways, ERP, dark web, social APIs)</h3>
        <p class="small muted">Keys are write-only. Enable an integration after you add the key. Webhook events use an ingest API key in the X-API-Key header.</p>
        <div style="overflow:auto;margin-top:8px"><table><thead><tr><th>Provider</th><th>Category</th><th>Status</th><th>Key</th><th>Event endpoint</th><th></th></tr></thead><tbody>${integRows}</tbody></table></div>
      </div>
      <div class="card" style="margin-top:14px"><h3>Exposure reports</h3>
        ${reportRows ? `<div style="overflow:auto"><table><thead><tr><th>When</th><th>Subject</th><th>Kind</th><th>Risk</th><th>Findings</th></tr></thead><tbody>${reportRows}</tbody></table></div>` : empty('No exposure reports yet', 'Run an employee exposure check or social account check.')}
      </div>`;

    $('#os-run').addEventListener('click', async () => {
      const out = $('#os-out'); out.style.display = '';
      try {
        const r = await api('/defense/osint/employee-check', { method: 'POST', body: {
          name: $('#os-name').value.trim(), email: $('#os-email').value.trim(), phone: $('#os-phone').value.trim(),
          username: $('#os-user').value.trim(), department: $('#os-dept').value.trim(),
        } });
        out.textContent = JSON.stringify(r, null, 2);
        N.toast('Risk score: ' + r.risk_score + ' (' + r.severity + ')', r.findings.length ? 'warn' : 'ok');
        N.reload();
      } catch (e) { out.textContent = e.message; N.toast(e.message, 'bad'); }
    });
    $('#dw-run').addEventListener('click', async () => {
      const out = $('#dw-out'); out.style.display = '';
      try {
        const r = await api('/defense/osint/darkweb/check', { method: 'POST', body: {
          authorization: $('#os-ref').value.trim(), online: $('#dw-online').checked,
          identifiers: $('#dw-ids').value.split(',').map((s) => s.trim()).filter(Boolean),
        } });
        out.textContent = JSON.stringify(r, null, 2);
        N.toast(r.matches.length ? r.matches.length + ' match(es) found' : 'No local match found', r.matches.length ? 'warn' : 'ok');
      } catch (e) { out.textContent = e.message; N.toast(e.message, 'bad'); }
    });
    $('#br-import').addEventListener('click', async () => {
      try {
        let records; try { records = JSON.parse($('#br-body').value || '[]'); } catch (e) { throw new Error('Breach list is not valid JSON'); }
        const r = await api('/defense/osint/breach/import', { method: 'POST', body: { records } });
        N.toast('Imported ' + r.imported + ' record(s), skipped ' + r.skipped, 'ok');
      } catch (e) { N.toast(e.message, 'bad'); }
    });
    $('#sc-add').addEventListener('click', async () => {
      try {
        await api('/defense/osint/social', { method: 'POST', body: {
          employee: $('#sc-emp').value.trim(), platform: $('#sc-platform').value, handle: $('#sc-handle').value.trim(),
          email: $('#sc-email').value.trim(), profile_url: $('#sc-url').value.trim(), visibility: $('#sc-vis').value,
        } });
        N.toast('Social account saved', 'ok'); N.reload();
      } catch (e) { N.toast(e.message, 'bad'); }
    });
    $('#sc-check').addEventListener('click', async () => {
      try {
        const r = await api('/defense/osint/social/check', { method: 'POST', body: { online: $('#sc-online').checked, authorization: $('#os-ref').value.trim() } });
        N.toast('Checked ' + r.checked.length + ' account(s)', 'ok'); N.reload();
      } catch (e) { N.toast(e.message, 'bad'); }
    });
    on(root, '[data-integ]', async (ev) => {
      const id = ev.currentTarget.dataset.integ;
      const item = (integ.integrations || []).find((i) => i.id === id);
      if (!item) return;
      N.modal('Configure ' + item.name, `
        <p class="small muted">${esc(item.setup)}</p>
        <label class="small">Enabled <select id="ig-en" class="input"><option value="true" ${item.enabled ? 'selected' : ''}>yes</option><option value="false" ${!item.enabled ? 'selected' : ''}>no</option></select></label>
        <label class="small" style="display:block;margin-top:6px">Mode <select id="ig-mode" class="input"><option value="monitor" ${item.mode === 'monitor' ? 'selected' : ''}>monitor</option><option value="block" ${item.mode === 'block' ? 'selected' : ''}>block</option></select></label>
        <label class="small" style="display:block;margin-top:6px">Endpoint <input id="ig-endpoint" class="input" value="${esc(item.endpoint || '')}" placeholder="https://..."></label>
        <label class="small" style="display:block;margin-top:6px">API key ${item.api_key_set ? '(saved; leave empty to keep)' : '(required if marked)'} <input id="ig-key" class="input" type="password" autocomplete="new-password"></label>
        <label class="small" style="display:block;margin-top:6px">Amount threshold (optional) <input id="ig-thresh" class="input" type="number" min="0" value="${esc(String(item.threshold || 0))}"></label>`,
        [
          { label: 'Cancel', kind: 'ghost' },
          { label: 'Save', kind: 'primary', onClick: async () => {
            try {
              await api('/defense/integrations/' + encodeURIComponent(id), { method: 'PUT', body: {
                enabled: $('#ig-en').value === 'true', mode: $('#ig-mode').value,
                endpoint: $('#ig-endpoint').value.trim(), api_key: $('#ig-key').value,
                threshold: Number($('#ig-thresh').value || 0),
              } });
              N.toast('Integration saved', 'ok'); N.reload();
            } catch (e) { N.toast(e.message, 'bad'); return true; }
          } },
        ]);
    });
  } };

  N.views.aia = { title: 'AI automation', async render(root) {
    root.innerHTML = N.pageHead('AI automation',
      'Review proposed responses to alerts and open cases for investigation. Connected deployments require at least 80% rule confidence for automatic cases. Containment proposals require review.') +
      '<div class="card"><span class="muted">Loading AI automation…</span></div>';
    let data;
    try { data = await api('/ai/automation'); }
    catch (e) { root.innerHTML = empty('AI automation failed', e.message); return; }
    const cfg = data.config || {};
    const rules = (await api('/rules')).rules;
    const exceptions = new Set(cfg.suggest_only_rules || []);
    const st = data.stats || {};
    const sel = (id, val, options) => `<select id="${id}" class="input" style="max-width:150px">${options.map(([v, l]) => `<option value="${esc(v)}" ${String(val) === String(v) ? 'selected' : ''}>${esc(l)}</option>`).join('')}</select>`;
    const check = (id, label, val) => `<label class="row small" style="gap:6px;margin:4px 0"><input type="checkbox" id="${id}" ${val ? 'checked' : ''} style="width:auto"> ${esc(label)}</label>`;
    const decisionRows = (data.decisions || []).map((d) => {
      const acts = (d.actions || []).map((a) => `${a.action}${a.target ? ' ' + a.target : ''}`).join('; ') || '—';
      return `<tr data-outcome="${d.status === 'skipped' ? 'declined' : (d.actions || []).some(a => a.action === 'open_case') ? 'opened' : 'review'}">
        <td class="small mono">${esc(d.ts)}</td><td class="small">${N.badge(d.decision)}</td></td>
        <td class="small">${esc(d.mode)}</td><td class="small">${esc(String(Math.round(d.risk_score || 0)))}</td>
        <td class="small">${esc(d.summary || '')}</td><td class="small muted">${esc(acts)}</td></tr>`;
    }).join('');
    const endpointOk = data.local_endpoint ? 'local loopback' : 'remote endpoint';
    root.innerHTML = N.pageHead('AI automation',
      'Review proposed responses to alerts and open cases for investigation. Connected deployments require at least 80% rule confidence for automatic cases. Containment proposals require review.') + `
      <div class="grid cols-4">
        <div class="card kpi"><div class="label">Decisions</div><div class="value">${st.total || 0}</div><div class="sub">all time</div></div>
        <div class="card kpi"><div class="label">Review required</div><div class="value">${st.review_required || 0}</div><div class="sub">proposed actions</div></div>
        <div class="card kpi"><div class="label">Detected</div><div class="value">${st.detected || 0}</div><div class="sub">detect mode</div></div>
        <div class="card kpi"><div class="label">Skipped</div><div class="value">${st.skipped || 0}</div><div class="sub">local-only guard</div></div>
      </div>
      <div class="card" style="margin-top:14px"><div class="spread"><h3>Automation policy</h3><span class="chip ${cfg.mode === 'protect' ? 'bad' : ''}">${esc(cfg.mode || 'detect')}</span></div>
        <p class="small muted" style="margin-top:6px">Endpoint: <span class="mono">${esc(data.endpoint || '')}</span> (${esc(endpointOk)}) · Model: ${esc(data.model || 'none')}. ${esc(data.mode_note || '')}</p>
        <div class="row" style="gap:10px;flex-wrap:wrap;margin-top:8px">
          ${check('aia-enabled', 'Enabled', cfg.enabled)}
          <label class="small">Mode ${sel('aia-mode', cfg.mode, [['detect', 'Suggest only'], ['protect', 'Open cases for review']])}</label>
          <label class="small">Min severity ${sel('aia-sev', cfg.min_severity, [['informational', 'informational'], ['low', 'low'], ['medium', 'medium'], ['high', 'high'], ['critical', 'critical']])}</label>
          <label class="small">Min risk <input id="aia-risk" class="input" type="number" min="1" max="100" style="max-width:90px" value="${esc(String(cfg.min_risk || 70))}"></label>
          <label class="small">Max per run <input id="aia-max" class="input" type="number" min="1" max="100" style="max-width:90px" value="${esc(String(cfg.max_per_run || 20))}"></label>
        </div>
        <div class="grid cols-2" style="margin-top:8px">
          <div>
            <div class="small muted"><strong>Proposed actions only</strong></div>
            ${check('aia-ips', 'Block source IPs', cfg.block_ips)}
            ${check('aia-domains', 'Block domains', cfg.block_domains)}
            ${check('aia-emails', 'Block email senders', cfg.block_emails)}
            ${check('aia-hashes', 'Block file hashes', cfg.block_hashes)}
          </div>
          <div>
            <div class="small muted"><strong>Containment and safety</strong></div>
            ${check('aia-hosts', 'Propose isolation tags', cfg.isolate_hosts)}
            ${check('aia-users', 'Propose identity restrictions', cfg.disable_users)}
            ${check('aia-case', 'Open case', cfg.open_case)}
            ${check('aia-local', 'Require local AI endpoint (loopback)', cfg.local_only)}
            ${check('aia-model', 'Ask the configured model for a short review', cfg.use_model)}
            ${check('aia-private', 'Allow blocking private IPs', cfg.allow_private_ips)}
          </div>
        </div>
        <div class="row" style="gap:8px;margin-top:10px">
          <details><summary>Suggest only for selected rules</summary>
            <p class="hint">Checked rules never open a case through this policy. Independent sensor policies are managed in Defense.</p>
            ${rules.map(r=>`<label class="row small"><input type="checkbox" data-suggest="${esc(r.key)}" ${exceptions.has(r.key)?'checked':''}> ${esc(r.key)} · ${esc(r.name)}</label>`).join('')}
          </details>
          <button class="btn primary" id="aia-save">Save policy</button>
          <button class="btn ghost" id="aia-run">Run on open alerts now</button>
        </div>
        <div class="callout small" style="margin-top:10px">Protect mode proposes containment and can open cases. Review evidence before requesting independent approval in SOAR.</div>
      </div>
      <div class="card" style="margin-top:14px"><div class="spread"><h3>AI Actions</h3>
          <select id="ai-outcome" class="input" aria-label="Filter AI actions">
            <option value="">Recent decisions</option><option value="opened">Case opened</option>
            <option value="declined">Declined</option><option value="review">Review or observation</option>
          </select></div>
          <p class="small muted">Times in UTC. Proposed actions await human review. Look for AI misbehavior in Alerts to investigate unusual activity.</p>
          <p id="ai-count" role="status" class="small"></p>
        ${decisionRows ? `<div style="overflow:auto"><table><thead><tr><th>When</th><th>Decision</th><th>Mode</th><th>Risk</th><th>Summary</th><th>Actions</th></tr></thead><tbody>${decisionRows}</tbody></table></div>` : empty('No decisions yet', 'Ingest an alert or run the automation on open alerts.')}
      </div>`;

    $('#ai-outcome').onchange = e => {
      let shown = 0;
      root.querySelectorAll('tr[data-outcome]').forEach(row => {
        row.hidden = Boolean(e.target.value && row.dataset.outcome !== e.target.value);
        if (!row.hidden) shown++;
      });
      $('#ai-count').textContent = shown ? shown + ' matching decisions' : 'No matching recent decisions';
    };
    $('#aia-save').addEventListener('click', async () => {
      try {
        await api('/ai/automation', { method: 'PATCH', body: {
          suggest_only_rules: [...exceptions].filter(k=>!rules.some(r=>r.key===k)).concat(
            Array.from(root.querySelectorAll('[data-suggest]:checked'), el=>el.dataset.suggest)),
          enabled: $('#aia-enabled').checked, mode: $('#aia-mode').value, min_severity: $('#aia-sev').value,
          min_risk: Number($('#aia-risk').value || 70), max_per_run: Number($('#aia-max').value || 20),
          block_ips: $('#aia-ips').checked, block_domains: $('#aia-domains').checked,
          block_emails: $('#aia-emails').checked, block_hashes: $('#aia-hashes').checked,
          isolate_hosts: $('#aia-hosts').checked, disable_users: $('#aia-users').checked,
          open_case: $('#aia-case').checked, local_only: $('#aia-local').checked,
          use_model: $('#aia-model').checked, allow_private_ips: $('#aia-private').checked,
        } });
        N.toast('AI automation policy saved', 'ok'); N.reload();
      } catch (e) { N.toast(e.message, 'bad'); }
    });
    $('#aia-run').addEventListener('click', async () => {
      try {
        const r = await api('/ai/automation/run', { method: 'POST', body: {} });
        N.toast(r.enabled === false ? (r.reason || 'Disabled') : `Evaluated ${r.evaluated}, detected ${r.detected}`, r.enabled === false ? 'warn' : 'ok');
        N.reload();
      } catch (e) { N.toast(e.message, 'bad'); }
    });
  } };
})();
