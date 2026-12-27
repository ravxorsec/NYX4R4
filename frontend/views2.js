/* NYXARA console views — assets, identities, intel, hunting, detections, SOAR, AI, DLP */
(function () {
  'use strict';
  const N = window.N; const V = N.views;
  const esc = N.esc, api = N.api, badge = N.badge, empty = N.empty, pre = N.pre, fmtTime = N.fmtTime, fmtAgo = N.fmtAgo, on = N.on;

  // ---------------- assets ----------------
  V.assets = { title: 'Assets', async render(root) {
    const data = await api('/assets');
    root.innerHTML = N.pageHead('Assets', 'Inventory of hosts, their criticality, exposure tags, and agent health. Criticality feeds risk scoring.') + `
      <div class="card"><div class="table-wrap"><table><thead><tr><th>Host</th><th>IP</th><th>OS</th><th>Site</th><th>Criticality</th><th>Tags</th><th>Agent</th><th>Open alerts</th></tr></thead><tbody>
        ${data.assets.length ? data.assets.map((a) => `<tr>
          <td><span class="link" data-asset="${esc(a.id)}">${esc(a.hostname)}</span></td><td class="mono small">${esc(a.ip || '—')}</td>
          <td class="small">${esc(a.os || '—')}</td><td class="small">${esc(a.site || '—')}</td><td>${badge(a.criticality)}</td>
          <td>${a.tags.map((t) => `<span class="chip">${esc(t)}</span>`).join(' ')}</td>
          <td>${a.agent ? `<span class="chip ${a.agent.health === 'online' ? 'cyan' : ''}">${esc(a.agent.health)}</span>` : '<span class="faint">none</span>'}</td>
          <td class="mono">${a.open_alerts}</td></tr>`).join('') : `<tr><td colspan="8">${empty('No assets yet', 'Assets are created from agent enrolment and incoming event hostnames.')}</td></tr>`}
      </tbody></table></div></div>`;
    on(root, '[data-asset]', async (e) => {
      const id = e.currentTarget.dataset.asset; const a = data.assets.find((x) => x.id === id);
      const g = await api('/graph?entity=' + encodeURIComponent('host:' + a.hostname));
      N.drawer(a.hostname, `
        <div class="row">${badge(a.criticality)} ${a.tags.map((t) => `<span class="chip">${esc(t)}</span>`).join(' ')}</div>
        <p class="small muted" style="margin-top:8px">IP ${esc(a.ip || '—')} · ${esc(a.os || 'unknown OS')} · site ${esc(a.site || '—')}</p>
        <h3>Criticality and tags</h3>
        <label>Criticality</label><select id="as-crit">${['informational', 'low', 'medium', 'high', 'critical', 'unknown'].map((c) => `<option ${c === a.criticality ? 'selected' : ''}>${c}</option>`).join('')}</select>
        <label>Tags (comma separated — use "internet", "dmz", "protected" to shape risk and blast-radius checks)</label>
        <input id="as-tags" value="${esc(a.tags.join(', '))}">
        <button class="btn tiny primary" id="as-save" style="margin-top:10px">Save</button>
        <h3 style="margin-top:16px">Relationships</h3>
        <div class="breakdown">${g.nodes.filter((n) => n.id !== 'host:' + a.hostname).map((n) => `<div class="item"><span class="chip">${esc(n.kind)}</span><span class="mono small">${esc(n.label)}</span></div>`).join('') || '<span class="muted small">No linked users, tags, or alerts found.</span>'}</div>
        ${a.agent ? `<h3 style="margin-top:14px">Agent</h3><p class="small muted">Version ${esc(a.agent.version)} · status ${esc(a.agent.health)} · last seen ${fmtAgo(a.agent.last_seen)}</p>` : ''}`);
      document.getElementById('as-save').addEventListener('click', async () => {
        try { await api('/assets/' + a.id, { method: 'PATCH', body: { criticality: document.getElementById('as-crit').value, tags: document.getElementById('as-tags').value.split(',').map((s) => s.trim()).filter(Boolean) } });
          N.toast('Asset updated', 'ok'); N.closeDrawer(); N.reload(); } catch (err) { N.toast(err.message, 'bad'); }
      });
    });
  } };

  // ---------------- identities ----------------
  V.identities = { title: 'Identities', async render(root) {
    const data = await api('/identities');
    root.innerHTML = N.pageHead('Identities', 'Users and service accounts seen in telemetry. Privilege level raises risk for that identity.') + `
      <div class="card"><div class="table-wrap"><table><thead><tr><th>Username</th><th>Display name</th><th>Department</th><th>Privilege</th><th>Status</th><th>Open alerts</th><th></th></tr></thead><tbody>
        ${data.identities.length ? data.identities.map((i) => `<tr><td class="mono">${esc(i.username)}</td><td>${esc(i.display_name || '—')}</td><td class="small">${esc(i.department || '—')}</td>
          <td>${badge(i.privilege)}</td><td><span class="chip">${esc(i.status)}</span></td><td class="mono">${i.open_alerts}</td>
          <td><button class="btn tiny" data-ident="${esc(i.id)}">Tune</button></td></tr>`).join('') : `<tr><td colspan="7">${empty('No identities yet', 'Identities are created from event user names.')}</td></tr>`}
      </tbody></table></div></div>`;
    on(root, '[data-ident]', (e) => {
      const i = data.identities.find((x) => x.id === e.currentTarget.dataset.ident);
      N.modal('Tune identity ' + i.username, `<label>Privilege</label><select id="id-priv">${['standard', 'service', 'privileged', 'admin', 'unknown'].map((p) => `<option ${p === i.privilege ? 'selected' : ''}>${p}</option>`).join('')}</select>
        <label>Status</label><select id="id-status">${['active', 'disabled', 'dormant'].map((p) => `<option ${p === i.status ? 'selected' : ''}>${p}</option>`).join('')}</select>`, [
        { label: 'Cancel', kind: 'ghost' },
        { label: 'Save', kind: 'primary', onClick: async () => {
          await api('/identities/' + i.id, { method: 'PATCH', body: { privilege: document.getElementById('id-priv').value, status: document.getElementById('id-status').value } });
          N.toast('Identity updated', 'ok'); N.reload();
        } },
      ]);
    });
  } };

  // ---------------- threat intel ----------------
  V.intel = { title: 'Threat intelligence', async render(root) {
    const data = await api('/indicators');
    const ti = await api('/threat-intel/providers');
    root.innerHTML = N.pageHead('Threat intelligence', 'Local indicators enrich events and raise risk. Expired indicators stop matching automatically.') + `
      <div class="card" style="margin-bottom:14px"><div class="spread"><h3>Threat-intel API providers</h3><span class="chip ${ti.airgap_mode ? 'cyan' : ''}">air-gap mode: ${ti.airgap_mode ? 'on' : 'off'}</span></div>
        <p class="small muted">External feeds are off by default for air-gapped sites. Enable a provider only after you turn air-gap mode off and confirm outbound access is allowed by policy.</p>
        <div class="table-wrap"><table><thead><tr><th>Provider</th><th>Feed URL</th><th>API key</th><th>Enabled</th><th>Last sync</th><th></th></tr></thead><tbody>
          ${ti.providers.map((p) => `<tr><td><strong>${esc(p.name)}</strong><div class="small muted">${esc(p.kind)}</div></td>
            <td style="min-width:210px"><input data-ti-url="${esc(p.id)}" value="${esc(p.feed_url || '')}" placeholder="https://…"></td>
            <td><input data-ti-key="${esc(p.id)}" type="password" placeholder="${p.api_key_set ? 'saved — enter new to replace' : p.requires_key ? 'required' : 'not needed'}" autocomplete="off"></td>
            <td><label class="row" style="gap:6px"><input type="checkbox" data-ti-en="${esc(p.id)}" ${p.enabled ? 'checked' : ''} style="width:auto"> ${p.enabled ? 'on' : 'off'}</label></td>
            <td class="small muted">${p.last_sync ? fmtAgo(p.last_sync) : 'never'}</td>
            <td><button class="btn tiny" data-ti-save="${esc(p.id)}">Save</button> <button class="btn tiny primary" data-ti-sync="${esc(p.id)}">Sync</button></td></tr>`).join('')}
        </tbody></table></div>
        <div class="row" style="margin-top:10px"><button class="btn tiny ${ti.airgap_mode ? 'primary' : ''}" id="ti-airgap">${ti.airgap_mode ? 'Turn air-gap mode off' : 'Turn air-gap mode on'}</button><span class="hint-inline">${esc(ti.note)}</span></div></div>` + `
      <div class="split"><div class="card"><h3>Indicators (${data.indicators.length})</h3>
        <div class="table-wrap"><table><thead><tr><th>Type</th><th>Value</th><th>Confidence</th><th>Source</th><th>Expires</th><th></th></tr></thead><tbody>
          ${data.indicators.length ? data.indicators.map((i) => `<tr><td class="mono small">${esc(i.ioc_type)}</td><td class="mono small">${esc(i.value)}</td>
            <td class="mono">${Number(i.confidence).toFixed(2)}</td><td class="small">${esc(i.source)}</td><td class="small muted">${i.expires_at ? fmtTime(i.expires_at) : 'never'}</td>
            <td><button class="btn tiny danger" data-ioc="${esc(i.id)}">Remove</button></td></tr>`).join('') : `<tr><td colspan="6">${empty('No indicators', 'Add an IP, domain, URL, or file hash to enrich matching events.')}</td></tr>`}
        </tbody></table></div></div>
        <div class="card"><h3>Add indicator</h3>
          <label>Type</label><select id="ioc-type"><option>ip</option><option>domain</option><option>url</option><option>sha256</option><option>md5</option><option>email</option><option>filename</option><option>ja3</option><option>ja4</option></select>
          <label>Value</label><input id="ioc-value" placeholder="198.51.100.77">
          <label>Confidence (0–1)</label><input id="ioc-conf" type="number" min="0" max="1" step="0.05" value="0.7">
          <label>Source</label><input id="ioc-source" value="analyst">
          <label>Expires (optional ISO time)</label><input id="ioc-exp" placeholder="2027-01-01T00:00:00Z">
          <button class="btn primary" id="ioc-add" style="margin-top:12px">Add indicator</button>
          <p class="hint-inline" style="margin-top:10px">STIX/TAXII and MISP feed sync is not included in this build; import through the API and document the source.</p>
        </div></div>
      <div class="card" style="margin-top:14px"><h3>Bulk import (JSON or CSV)</h3>
        <div class="grid cols-2">
          <div><label>Format</label><select id="imp-format"><option value="json">JSON array</option><option value="csv">CSV</option></select>
            <label>Source label</label><input id="imp-source" value="feed-import">
            <p class="hint-inline">JSON: <span class="mono">[{"ioc_type":"ip","value":"198.51.100.9","confidence":0.8}]</span><br>
            CSV header: <span class="mono">ioc_type,value,confidence,expires_at,tags</span>. Duplicates are skipped. Limit 5000 rows.</p></div>
          <div><label>Content</label><textarea id="imp-content" placeholder="Paste JSON or CSV here…" style="min-height:120px"></textarea></div>
        </div>
        <button class="btn primary" id="imp-go" style="margin-top:10px">Import indicators</button>
        <div id="imp-out" style="margin-top:10px"></div></div>`;
    on(root, '[data-ti-save]', async (e) => {
      const id = e.currentTarget.dataset.tiSave;
      const body = { providers: { [id]: { enabled: document.querySelector(`[data-ti-en="${id}"]`).checked,
        feed_url: document.querySelector(`[data-ti-url="${id}"]`).value.trim(),
        api_key: document.querySelector(`[data-ti-key="${id}"]`).value.trim() } } };
      try { await api('/threat-intel/providers', { method: 'PATCH', body }); N.toast('Provider saved', 'ok'); N.reload(); }
      catch (err) { N.toast(err.message, 'bad'); }
    });
    on(root, '[data-ti-sync]', async (e) => {
      try { const r = await api('/threat-intel/providers/' + e.currentTarget.dataset.tiSync + '/sync', { method: 'POST', body: {} }); N.toast(`Synced ${r.provider}: ${r.imported} new indicator(s)`, 'ok'); N.reload(); }
      catch (err) { N.toast(err.message, 'bad'); }
    });
    const tiAir = document.getElementById('ti-airgap'); if (tiAir) tiAir.addEventListener('click', async () => {
      try { await api('/threat-intel/providers', { method: 'PATCH', body: { airgap_mode: !ti.airgap_mode, providers: {} } }); N.toast('Air-gap mode updated', 'ok'); N.reload(); }
      catch (err) { N.toast(err.message, 'bad'); }
    });
    document.getElementById('ioc-add').addEventListener('click', async () => {
      try { await api('/indicators', { method: 'POST', body: { ioc_type: document.getElementById('ioc-type').value, value: document.getElementById('ioc-value').value.trim(), confidence: parseFloat(document.getElementById('ioc-conf').value), source: document.getElementById('ioc-source').value, expires_at: document.getElementById('ioc-exp').value || null } });
        N.toast('Indicator added', 'ok'); N.reload(); } catch (e) { N.toast(e.message, 'bad'); }
    });
    on(root, '[data-ioc]', async (e) => { await api('/indicators/' + e.currentTarget.dataset.ioc, { method: 'DELETE' }); N.toast('Removed', 'ok'); N.reload(); });
    document.getElementById('imp-go').addEventListener('click', async () => {
      const out = document.getElementById('imp-out');
      out.innerHTML = '<span class="muted small">Importing…</span>';
      try {
        const r = await api('/indicators/import', { method: 'POST', body: {
          format: document.getElementById('imp-format').value,
          source: document.getElementById('imp-source').value,
          content: document.getElementById('imp-content').value } });
        out.innerHTML = `<div class="callout ${r.imported ? '' : 'warn'}"><strong>${r.imported} imported</strong> · ${r.skipped} skipped
          ${r.errors.length ? '<br>' + r.errors.map(esc).join('<br>') : ''}</div>`;
        N.toast(r.imported + ' indicators imported', 'ok');
        if (r.imported) setTimeout(() => N.reload(), 900);
      } catch (e) { out.innerHTML = `<div class="callout bad">${esc(e.message)}</div>`; }
    });
  } };

  // ---------------- hunting ----------------
  V.hunt = { title: 'Hunting', async render(root) {
    const saved = await api('/hunts');
    root.innerHTML = N.pageHead('Hunting workbench', 'Query raw and normalized events. Pivot on assets, identities, processes, and network fields.') + `
      <div class="card"><label>Query</label>
        <input id="hq" placeholder='host.name=demo-ws-01 user.name=a.hasan   or   category:authentication   or   process~curl' class="mono">
        <div class="row" style="margin-top:10px"><button class="btn primary" id="hq-go">Run hunt</button>
          <span class="hint-inline">Syntax: field=value · field~substring · severity&gt;=5 · -field=value (negate) · free text</span></div>
      </div>
      <div class="card" style="margin-top:14px"><div class="spread"><h3>Results</h3><span class="hint-inline" id="hq-count"></span></div><div id="hq-out" style="margin-top:10px">${empty('No query yet', 'Run a query to search retained events.')}</div></div>
      <div class="card" style="margin-top:14px"><h3>Saved hunts</h3>
        ${saved.hunts.length ? saved.hunts.map((h) => `<div class="spread small" style="padding:5px 0"><span><span class="link" data-hunt="${esc(h.query)}">${esc(h.name)}</span> <span class="faint mono">${esc(h.query)}</span></span><button class="btn tiny danger" data-del-hunt="${esc(h.name)}">Delete</button></div>`).join('') : '<p class="small muted">No saved hunts.</p>'}
        <div class="row" style="margin-top:10px"><input id="hunt-name" placeholder="Save current query as…" style="flex:1"><button class="btn tiny" id="hunt-save">Save</button></div></div>
      <div class="card" style="margin-top:14px"><h3>Hypothesis library</h3>
        <div class="grid cols-2">${[
          ['T1110 — Credential access', 'user.name=X AND event.type=auth_failure', 'Is one account being guessed?'],
          ['T1059 — Execution', 'process~bash OR process~powershell', 'What launched scripting interpreters?'],
          ['T1071 — C2 beacons', 'category:dns OR category:network', 'Is a host contacting new destinations?'],
          ['T1567 — Exfiltration', 'event.type~upload OR destination.ip=*', 'Is data leaving the estate?'],
        ].map(([t, q, why]) => `<div class="card tech"><strong class="small">${esc(t)}</strong><p class="small muted" style="margin:4px 0">${esc(why)}</p><button class="btn tiny" data-hunt="${esc(q)}">Run</button></div>`).join('')}</div></div>`;
    async function run(q) {
      const out = document.getElementById('hq-out'); out.innerHTML = '<span class="muted small">Searching…</span>';
      try {
        const r = await api('/hunt', { method: 'POST', body: { query: q, limit: 200 } });
        document.getElementById('hq-count').textContent = r.count + ' result(s)';
        out.innerHTML = r.count ? `<div class="table-wrap"><table><thead><tr><th>Time</th><th>Category</th><th>Type</th><th>Host</th><th>User</th><th>Action</th></tr></thead><tbody>
          ${r.results.map((e) => `<tr><td class="mono small">${fmtTime(e.ts)}</td><td>${badge(e.category)}</td><td class="mono small">${esc(e.event_type)}</td>
            <td class="small">${esc((e.normalized.host || {}).name || '—')}</td><td class="small">${esc((e.normalized.user || {}).name || '—')}</td>
            <td class="small mono">${esc((e.normalized.event || {}).action || (e.normalized.process || {}).name || '—')}</td></tr>`).join('')}</tbody></table></div>`
          : empty('No matches', 'Try a wider query or check the field names.');
      } catch (e) { out.innerHTML = `<div class="callout bad">${esc(e.message)}</div>`; }
    }
    document.getElementById('hq-go').addEventListener('click', () => run(document.getElementById('hq').value));
    document.getElementById('hq').addEventListener('keydown', (e) => { if (e.key === 'Enter') run(e.target.value); });
    if (N.state.huntSeed) {
      const q = 'host.name=' + N.state.huntSeed;
      document.getElementById('hq').value = q; N.state.huntSeed = null; run(q);
    }
    on(root, '[data-hunt]', (e) => { document.getElementById('hq').value = e.currentTarget.dataset.hunt; run(e.currentTarget.dataset.hunt); });
    document.getElementById('hunt-save').addEventListener('click', async () => {
      try { await api('/hunts', { method: 'POST', body: { name: document.getElementById('hunt-name').value, query: document.getElementById('hq').value } }); N.toast('Hunt saved', 'ok'); N.reload(); }
      catch (e) { N.toast(e.message, 'bad'); }
    });
    on(root, '[data-del-hunt]', async (e) => { await api('/hunts/' + encodeURIComponent(e.currentTarget.dataset.delHunt), { method: 'DELETE' }); N.reload(); });
  } };

  // ---------------- detections ----------------
  async function author(kind) {
    const rule = kind === 'rule';
    const call = (op, body = {}) => api('/author/' + kind + '/' + op, {method:'POST', body});
    let queue;
    try { queue = await call('queue'); } catch (e) { N.toast(e.message, 'bad'); return; }
    const template = rule ? 'key: custom-process\nname: Review process\nlevel: medium\nlogsource:\n  category: process\n  product: any\ndetection:\n  selection:\n    event.type: process_start\n    process.name: sample-tool\n  condition: selection\n'
      : 'key: custom-case\nname: Open a case\nsteps:\n  - id: open\n    action: create_case\n    params:\n      title: "Review {{alert.title}}"\n      severity: medium\n';
    const samples = rule ? {positive:{event_type:'process_start',data:{process:'sample-tool'}}, negative:{event_type:'process_start',data:{process:'other'}}}
      : {positive:{title:'Sample alert',id:'sample',severity:'medium',entity:{host:'sample-host',user:'sample',ip:'192.0.2.5',file:'example.txt',domain:'example.org'}}};
    const terms = rule ? ['event.type','event.category','host.name','user.name','process.name','process.command_line','source.ip','destination.ip','file.path','raw.','raw.country','vary_by','logsource','category','product','authentication','process','network','cloud'] : Object.keys(queue.actions);
    N.modal('Create or review a ' + kind, `
      <label for="au-queue">Test queue · latest 100</label>
      <select id="au-queue"><option value="">Start a new draft</option>${queue.items.map(d=>`<option value="${esc(d.id)}">${esc(d.content_key)} · ${esc(d.source)} · ${esc(d.author)}</option>`).join('')}</select>
      <p class="small muted">Write YAML below or describe a draft. Use synthetic examples only. Generating or opening a draft replaces the editor.</p>
      <label for="au-prompt">Describe the ${kind} to local AI</label>
      <textarea id="au-prompt" maxlength="1200" placeholder="${rule?'Same user fails login more than 5 times in 2 minutes from different countries':'Isolate the alert host and notify the SOC channel'}"></textarea>
      <button class="btn accent" id="au-ai">Draft with local AI</button>
      <p id="au-status" role="status" class="small"></p>
      <label for="au-term">${rule?'Field or log source':'Typed action'}</label>
      <div class="row"><input id="au-term" list="au-terms" placeholder="Start typing…"><datalist id="au-terms">${terms.map(t=>'<option value="'+esc(t)+'"></option>').join('')}</datalist><button class="btn tiny" id="au-insert">Insert at cursor</button></div>
      ${rule?'':'<details><summary>Action inputs and impact</summary>'+pre(queue.actions)+'</details>'}
      <label for="au-yaml">Definition · YAML</label>
      <textarea spellcheck="false" id="au-yaml" style="min-height:220px" class="mono"></textarea>
      <p class="hint" id="au-valid" aria-live="polite"></p>
      <label for="au-samples">Test data · JSON</label>
      <p class="small muted">${rule?'Use an event or list for each outcome. Only the last positive event should fire.':'Preview on a sample alert. We also test rejection of an unknown action. No steps execute.'}</p>
      <textarea id="au-samples" class="mono" style="min-height:150px"></textarea>
      <button class="btn" id="au-test">Test and save revision</button>
      <pre id="au-result" class="pre" aria-live="polite"></pre>
      ${queue.admin?'<label><input type="checkbox" style="width:auto" id="au-review"> I reviewed this definition, its targets and test results.</label><button class="btn primary" disabled id="au-approve">Approve and '+(rule?'publish':'activate')+'</button>':'<p>Ask an administrator to review the saved revision in this queue.</p>'}`);
    const root = document.querySelector('#modal-body');
    const el = id => root.querySelector('#au-'+id);
    const yaml = el('yaml'), data = el('samples'), status = el('status'), output = el('result');
    const approve = el('approve'), review = el('review'), select = el('queue'), valid = el('valid');
    let current, timer, passed = false;
    const reset = () => {
      passed = false;
      if (approve) { approve.disabled = true; review.checked = false; review.disabled = true; }
      output.textContent = '';
    };
    function validate() {
      reset(); clearTimeout(timer);
      valid.textContent = 'Checking YAML…';
      const text = yaml.value;
      timer = setTimeout(async () => {
        if (!yaml.isConnected) return;
        try {
          const r = await call('validate', {yaml:text});
          if (yaml.value === text) valid.textContent = r.valid ? 'Valid structure · ' + r.key : r.error;
        } catch (e) { valid.textContent = e.message; }
      }, 400);
    }
    function show(r) {
      if (r && current && current.id !== r.id && select.value === current.id) {
        const old = Array.from(select.options).find(o => o.value === current.id);
        if (old && r.source === current.source && old.textContent.startsWith('Saved · ')) old.remove();
      }
      current = r;
      yaml.value = r?.yaml || template;
      data.value = JSON.stringify(r?.samples || samples, null, 2);
      validate();
      if (!r) { status.textContent = ''; return; }
      passed = r.result.passed;
      if (review) review.disabled = !passed;
      status.textContent = (r.source === 'ai' ? 'AI-assisted' : 'Manual') + ' · test only · ' + (passed?'passed':'needs correction');
      output.textContent = status.textContent + '\n' + JSON.stringify(r.result, null, 2);
      if (!Array.from(select.options).some(o => o.value === r.id)) select.add(new Option('Saved · '+r.id.slice(0,8), r.id));
      select.value = r.id;
    }
    async function run(op, body) {
      const controls = [yaml,data,select,el('ai'),el('test'),el('insert'),el('prompt')];
      controls.forEach(c=>c.disabled=true);
      reset();
      status.textContent = op === 'ai'?'Waiting for the local model…':'Checking revision…';
      try {
        const r = await call(op, body);
        if (!yaml.isConnected) return;
        if (r.fallback) { status.textContent = r.message; return; }
        if (op === 'approve') { N.closeModal(); N.toast(r.key+' · '+r.status,'ok'); N.reload(); return; }
        show(r);
      } catch (e) { status.textContent = output.textContent = e.message; }
      finally { controls.forEach(c=>c.disabled=false); }
    }
    select.onchange = () => select.value ? run('open',{id:select.value}) : show(null);
    yaml.oninput = data.oninput = () => { status.textContent = 'Edited · test again'; validate(); };
    el('insert').onclick = () => {
      yaml.setRangeText(el('term').value,yaml.selectionStart,yaml.selectionEnd,'end');
      yaml.focus(); yaml.oninput();
    };
    el('ai').onclick = () => run('ai',{prompt:el('prompt').value});
    el('test').onclick = () => {
      try { run('test',{parent:current?.id,yaml:yaml.value,samples:JSON.parse(data.value)}); }
      catch (e) { output.textContent = 'Check sample JSON · '+e.message; }
    };
    if (review) {
      review.onchange = () => { approve.disabled = !passed || !review.checked; };
      approve.onclick = () => run('approve',{id:current.id,sha256:current.sha256,reviewed:review.checked});
    }
    show(null);
  }

  V.detections = { title: 'Detection studio', async render(root) {
    const data = await api('/rules?' + N.filterParams());
    const sample = await api('/visibility').catch(() => null);
    const unseen = sample && [...new Set(data.rules.filter(r => r.status === 'published').map(r => r.logsource.category).filter(c => c && c !== 'any' && !sample.categories.includes(c)))];
    const replay = r => {
      if (!r) return '<span class="muted">No matching fixture</span>';
      const percent = x => x == null ? '—' : Math.round(x * 100) + '%';
      return '<strong>' + percent(r.precision) + ' / ' + percent(r.recall) + '</strong>' +
        '<div class="small muted">' + r.tp + ' TP · ' + r.fp + ' FP · ' + r.fn + ' FN · ' + r.tn + ' TN</div>';
    };
    const TEMPLATE = `key: nyx-custom-001
name: My new detection
level: medium
confidence: 0.6
status: draft
description: Describe what this rule finds and why it matters.
logsource:
  category: process
  product: any
detection:
  selection:
    event.type: process_start
    process.name: suspicious-tool
  condition: selection
attack:
  - T1059.004
falsepositives:
  - Legitimate administration
response: Check the parent process, then review what the process did.
`;
    root.innerHTML = N.pageHead('Detection studio', 'Write Sigma-style rules, test them against events, and publish only after a positive and a negative test pass.', `<button class="btn primary" id="new-rule">New rule</button>`) + `
      <details class="card"><summary>Source visibility · ${sample ? sample.sample + ' recent arrivals' : 'sample unavailable'}</summary>
      ${sample ? `<p>Up to 1,000 arrivals. Delayed delivery can look like clock skew. Sources outside the sample are invisible here.</p>
      <p>Published rule categories absent by exact label · ${unseen.map(esc).join(', ') || 'None'}</p>
      <div class="table-wrap"><table><thead><tr><th>Source</th><th>Events</th><th>Last arrival</th><th>Invalid time</th><th>Offset over 5 min</th></tr></thead><tbody>
      ${sample.sources.map(s => `<tr><td>${esc(s.source)}</td><td>${s.count}</td><td>${esc(s.last)} ${s.stale ? '· silent over 1 h' : ''}</td><td>${s.invalid}</td><td>${s.skew}</td></tr>`).join('')}</tbody></table></div>` : 'Retry after checking service health.'}</details>
      <div class="callout small">${data.rules.length} rules in this view · Synthetic replay · Precision / recall on one expected match, near misses and a benign stream per bundled rule. Thresholds and sequences run with isolated state. Modified rules need new fixtures. These are regression checks, not field accuracy.</div>
      <div class="card"><div class="table-wrap"><table><thead><tr><th>Key</th><th>Name</th><th>Severity</th><th>Status / quality</th><th>ATT&amp;CK</th><th>Precision / recall</th><th>Updated</th><th></th></tr></thead><tbody>
        ${data.rules.map((r) => `<tr><td class="mono small">${esc(r.key)}</td><td>${esc(r.name)}</td><td>${badge(r.level)}</td>
          <td><span class="chip ${r.status === 'published' ? 'cyan' : ''}">${esc(r.status)}</span><div class="small muted">${esc(r.quality)}</div></td>
          <td>${r.attack.map((a) => `<span class="chip">${esc(a)}</span>`).join(' ') || '—'}</td>
          <td>${replay(r.replay)}</td><td class="small muted">${fmtAgo(r.updated_at)}</td>
          <td><button class="btn tiny" data-rule="${esc(r.key)}">Open</button>
          ${r.status !== 'published' ? `<button class="btn tiny primary" data-pub="${esc(r.key)}">Publish…</button>` : ''}</td></tr>`).join('')}
      </tbody></table></div></div>
      <div class="callout" style="margin-top:12px">Rule lifecycle: draft → test → review → published → deprecated. Published rules are loaded by the detection engine immediately.</div>`;

    function openEditor(rule) {
      N.modal((rule ? 'Edit ' : 'New ') + 'detection', `
        <p class="small muted">Supported matchers: equality, lists, <span class="mono">contains</span>, <span class="mono">contains|all</span>, <span class="mono">startswith</span>, <span class="mono">endswith</span>, <span class="mono">re</span>, <span class="mono">gt/gte/lt/lte</span>. Conditions support <span class="mono">and / or / not</span>, parentheses, and <span class="mono">1 of sel*</span>. Threshold and sequence blocks are supported.</p>
        <textarea id="rule-yaml" style="min-height:280px">${esc(rule ? rule.yaml : TEMPLATE)}</textarea>
        <h4 style="margin-top:12px">Test against an event (JSON)</h4>
        <textarea id="rule-event" style="min-height:100px">${esc(JSON.stringify({ event_type: 'process_start', data: { hostname: 'test-host', username: 'tester', process: 'suspicious-tool', command: 'suspicious-tool --flag' } }, null, 2))}</textarea>
        <p class="hint" id="rule-test-out">Tests run against the normalized event view, exactly as the pipeline builds it.</p>`, [
        { label: 'Close', kind: 'ghost' },
        { label: 'Test', onClick: async () => {
          try {
            let yamlText = document.getElementById('rule-yaml').value;
            const ev = JSON.parse(document.getElementById('rule-event').value);
            if (rule) {
              const r = await api('/rules/' + encodeURIComponent(rule.key) + '/test', { method: 'POST', body: { yaml: yamlText, event: ev } });
              document.getElementById('rule-test-out').textContent = 'Matched: ' + r.matched + ' · selections: ' + JSON.stringify(r.selections);
            } else {
              document.getElementById('rule-test-out').textContent = 'Save the rule as a draft first, then test it.';
            }
          } catch (e) { document.getElementById('rule-test-out').textContent = 'Test error: ' + e.message; }
          return true;
        } },
        { label: 'Save draft', kind: 'primary', onClick: async () => {
          try {
            const yamlText = document.getElementById('rule-yaml').value;
            if (rule) await api('/rules/' + encodeURIComponent(rule.key), { method: 'PUT', body: { yaml: yamlText } });
            else await api('/rules', { method: 'POST', body: { yaml: yamlText } });
            N.toast('Rule saved as draft', 'ok'); N.reload();
          } catch (e) { N.toast(e.message, 'bad'); return true; }
        } },
      ]);
    }
    document.getElementById('new-rule').addEventListener('click', () => author('rule'));
    on(root, '[data-rule]', (e) => openEditor(data.rules.find((r) => r.key === e.currentTarget.dataset.rule)));
    on(root, '[data-pub]', (e) => {
      const key = e.currentTarget.dataset.pub;
      N.modal('Publish ' + key, `<p class="small muted">Publishing needs one positive and one negative test event. Both run against the rule before it goes live.</p>
        <label>Positive event (must match)</label><textarea id="pub-pos" style="min-height:90px">${esc(JSON.stringify({ event_type: 'process_start', data: { hostname: 'test-host', username: 'tester', process: 'suspicious-tool' } }, null, 2))}</textarea>
        <label>Negative event (must not match)</label><textarea id="pub-neg" style="min-height:90px">${esc(JSON.stringify({ event_type: 'process_start', data: { hostname: 'test-host', username: 'tester', process: 'ls' } }, null, 2))}</textarea>`, [
        { label: 'Cancel', kind: 'ghost' },
        { label: 'Run tests and publish', kind: 'primary', onClick: async () => {
          try {
            const tests = { positive: JSON.parse(document.getElementById('pub-pos').value), negative: JSON.parse(document.getElementById('pub-neg').value) };
            await api('/rules/' + encodeURIComponent(key) + '/publish', { method: 'POST', body: { tests } });
            N.toast('Tests passed; rule published', 'ok'); N.reload();
          } catch (err) { N.toast(err.message, 'bad'); return true; }
        } },
      ]);
    });
  } };

  // ---------------- SOAR ----------------
  V.soar = { title: 'SOAR', async render(root) {
    const [pbs, runs, alerts] = await Promise.all([api('/playbooks'), api('/runs'), api('/alerts?limit=100')]);
    root.innerHTML = N.pageHead('SOAR playbooks', 'Typed actions, dry-run previews, and second-person approval for high-impact steps. No shell, ever.',
      '<button class="btn tiny accent" id="pb-ai">New playbook · manual or AI</button>') + `
      <div class="grid cols-2">
        <div class="card"><h3>Playbooks (<span id="pb-count" aria-live="polite">${pbs.playbooks.length}</span>)</h3>
          <label for="pb-search">Filter by name, key or action</label>
          <input id="pb-search" type="search" placeholder="e.g. identity or generate_report">
          ${pbs.playbooks.map((p) => `<div data-book class="tech" style="margin-top:8px"><div class="spread"><div><strong>${esc(p.name)}</strong> <span class="mono faint small">${esc(p.key)} v${p.version}</span></div>
            <button class="btn tiny" data-pb="${esc(p.key)}">Run</button></div>
            <p class="small muted">${esc(p.description || '')}</p>
            ${p.requires_entity?.length ? `<p class="small">Required alert fields · ${esc(p.requires_entity.join(', '))}</p>` : ''}
            <div class="row" style="margin-top:6px">${p.steps.map((s) => `<span class="chip">${esc(s.action)}</span>`).join('')}</div></div>`).join('')}
        </div>
        <div class="card"><h3>Run history</h3>
          ${runs.runs.length ? `<div class="table-wrap"><table><thead><tr><th>Playbook</th><th>Status</th><th>Dry run</th><th>By</th><th>When</th><th></th></tr></thead><tbody>
            ${runs.runs.map((r) => `<tr><td class="small">${esc(r.playbook_key)}</td><td>${badge(r.status.includes('approval') ? 'high' : r.status === 'completed' ? 'ok' : r.status)}<span class="small"> ${esc(r.status)}</span></td>
              <td class="small">${r.dry_run ? 'yes' : 'no'}</td><td class="small">${esc(r.requested_by || '')}</td><td class="small muted">${fmtAgo(r.started_at)}</td>
              <td><button class="btn tiny" data-run="${esc(r.id)}">View</button></td></tr>`).join('')}</tbody></table></div>`
            : '<p class="small muted">No runs yet.</p>'}</div>
      </div>`;
    root.querySelector('#pb-search').addEventListener('input', (event) => {
      const query = event.target.value.trim().toLowerCase();
      let count = 0;
      root.querySelectorAll('[data-book]').forEach(card => {
        card.hidden = !card.textContent.toLowerCase().includes(query);
        if (!card.hidden) count++;
      });
      root.querySelector('#pb-count').textContent = String(count);
    });
    if(N.suggestion){
      const box=root.querySelector('#pb-search');
      box.value=N.suggestion;
      N.suggestion='';
      box.dispatchEvent(new Event('input'));
      if(root.querySelector('#pb-count').textContent==='0'){box.value='';box.dispatchEvent(new Event('input'));}
    }
    on(root, '[data-pb]', (e) => {
      const key = e.currentTarget.dataset.pb;
      const fields = pbs.playbooks.find(p => p.key === key).requires_entity || [];
      N.modal('Run ' + key, `<label>Mode</label><select id="run-dry"><option value="1" selected>Dry run — preview only, no changes</option><option value="0">Execute — high-impact steps wait for approval</option></select>
        <label for="run-alert">Alert · ${fields.length ? 'Required for execution (' + esc(fields.join(', ')) + ')' : 'Supplies entity values'}</label><select id="run-alert"><option value="">None</option>${alerts.alerts.map((a) => `<option value="${esc(a.id)}">${esc(a.title)} — ${esc(Object.values(a.entity || {}).join(' · ') || 'no entity')}</option>`).join('')}</select>
        ${key === 'pb-vuln-prioritization' ? '<label for="run-host">Host for the remediation case</label><input id="run-host">' : ''}
        <p class="hint">Dry runs record a preview without applying response actions.</p>`, [
        { label: 'Cancel', kind: 'ghost' },
        { label: 'Run playbook', kind: 'primary', onClick: async () => {
          try {
            const r = await api('/playbooks/' + encodeURIComponent(key) + '/run', { method: 'POST', body: { dry_run: document.getElementById('run-dry').value === '1', alert_id: document.getElementById('run-alert').value || null, params: key === 'pb-vuln-prioritization' ? {host: document.getElementById('run-host').value.trim()} : {} } });
            showRun(r); N.reload();
          } catch (err) { N.toast(err.message, 'bad'); }
        } },
      ]);
    });
    function showRun(r) {
      N.modal('Run ' + r.run_id.slice(0, 8) + ' · ' + r.status, `
        <div class="row">${badge(r.dry_run ? 'ok' : 'high')}<span class="small">${r.dry_run ? 'dry run' : 'execution'}</span><span class="chip">${esc(r.status)}</span></div>
        <div class="stack" style="margin-top:10px">${(r.steps || []).map((s) => `<div class="card" style="padding:10px">
          <div class="spread"><strong class="small">${esc(s.id)} · ${esc(s.action)}</strong><span class="chip">${esc(s.status || '')}${s.requires_approval ? ' · approval needed' : ''}</span></div>
          ${s.preview && (s.preview.warnings || []).length ? `<div class="callout warn" style="margin-top:6px">${s.preview.warnings.map(esc).join('<br>')}</div>` : ''}
          ${s.preview && s.preview.targets && s.preview.targets.length ? `<div class="small muted" style="margin-top:6px">Targets: ${s.preview.targets.map((t) => esc(JSON.stringify(t))).join(', ')}</div>` : ''}
          ${s.output ? pre(s.output) : ''}${s.error ? `<div class="callout bad">${esc(s.error)}</div>` : ''}
        </div>`).join('')}</div>`, [
        { label: 'Close', kind: 'ghost' },
        ...(r.status === 'awaiting_approval' ? [
          { label: 'Reject', kind: 'danger', onClick: async () => { try { const x = await api('/runs/' + r.run_id + '/approve', { method: 'POST', body: { approved: false } }); N.toast('Run rejected', 'ok'); showRun(x); } catch (e) { N.toast(e.message, 'bad'); return true; } return true; } },
          { label: 'Approve step', kind: 'primary', onClick: async () => { try { const x = await api('/runs/' + r.run_id + '/approve', { method: 'POST', body: { approved: true } }); N.toast('Step approved', 'ok'); showRun(x); } catch (e) { N.toast(e.message, 'bad'); return true; } return true; } },
        ] : []),
      ]);
    }
    on(root, '[data-run]', async (e) => { try { showRun(await api('/runs/' + e.currentTarget.dataset.run)); } catch (err) { N.toast(err.message, 'bad'); } });
    document.getElementById('pb-ai').addEventListener('click', () => author('playbook'));
  } };

  // ---------------- AI & MCP ----------------
  V.ai = { title: 'AI & MCP', async render(root) {
    const [ov, guard] = await Promise.all([api('/ai/overview'), Promise.resolve(null)]);
    const c = ov.counts;
    root.innerHTML = N.pageHead('AI & MCP security', 'Inventory of AI assets and MCP servers, a guardrail for prompts and outputs, and a recorded trail of agent decisions and tool calls.',
      '<button class="btn tiny accent" id="ai-hunt">✧ AI proactive hunt</button>') + `
      <div class="grid cols-4">
        <div class="card kpi"><div class="label">Recorded calls</div><div class="value">${c.calls}</div><div class="sub">agent and tool activity</div></div>
        <div class="card kpi amber"><div class="label">Flagged calls</div><div class="value">${c.flagged}</div><div class="sub">injection, secrets, or policy</div></div>
        <div class="card kpi violet"><div class="label">Shadow AI assets</div><div class="value">${c.shadow}</div><div class="sub">unapproved tools found</div></div>
        <div class="card kpi"><div class="label">MCP servers</div><div class="value">${c.mcp}</div><div class="sub">allowlisted registry</div></div>
      </div>
      <div class="split" style="margin-top:14px">
        <div class="stack">
          <div class="card"><div class="spread"><h3>AI-BOM (${ov.assets.length})</h3><button class="btn tiny" id="ai-asset-add">Add asset</button></div>
            <div class="table-wrap"><table><thead><tr><th>Kind</th><th>Name</th><th>Provider / model</th><th>Owner</th><th>Data class</th><th>Status</th><th></th></tr></thead><tbody>
              ${ov.assets.length ? ov.assets.map((a) => `<tr><td class="mono small">${esc(a.kind)}</td><td>${esc(a.name)}</td><td class="small">${esc(a.provider || '—')} ${esc(a.model || '')}</td>
                <td class="small">${esc(a.owner || '—')}</td><td>${badge(a.data_class === 'restricted' ? 'high' : a.data_class === 'confidential' ? 'medium' : 'low')}<span class="small"> ${esc(a.data_class)}</span></td>
                <td><span class="chip ${a.status === 'shadow' ? '' : 'cyan'}">${esc(a.status)}</span></td>
                <td>${a.status === 'pending' || a.status === 'shadow' ? `<button class="btn tiny" data-approve-ai="${esc(a.id)}">Approve</button>` : ''}</td></tr>`).join('') : `<tr><td colspan="7">${empty('No AI assets', 'Add models, agents, copilots, and plugins to build the AI-BOM.')}</td></tr>`}
            </tbody></table></div></div>
          <div class="card"><div class="spread"><h3>MCP gateway registry</h3><button class="btn tiny" id="mcp-add">Register server</button></div>
            <div class="table-wrap"><table><thead><tr><th>Server</th><th>Endpoint</th><th>Tools</th><th>Allowlisted</th><th></th></tr></thead><tbody>
              ${ov.mcp_servers.length ? ov.mcp_servers.map((m) => `<tr><td>${esc(m.name)}</td><td class="mono small">${esc(m.endpoint || '—')}</td>
                <td class="small">${Object.entries(m.tool_perms).map(([k, v]) => `<span class="chip">${esc(k)}: ${v === false ? 'deny' : 'allow'}</span>`).join(' ') || '—'}</td>
                <td>${m.allowed ? badge('ok') : badge('bad')}</td>
                <td><button class="btn tiny" data-mcp-toggle="${esc(m.id)}" data-allow="${m.allowed ? '0' : '1'}">${m.allowed ? 'Disable' : 'Enable'}</button></td></tr>`).join('') : `<tr><td colspan="5">${empty('No MCP servers', 'Register servers and set per-tool permissions.')}</td></tr>`}
            </tbody></table></div></div>
          <div class="card"><h3>Agent calls</h3>
            ${ov.calls.length ? `<div class="table-wrap"><table><thead><tr><th>Agent</th><th>Model</th><th>Tool / MCP</th><th>Verdict</th><th>Risk</th><th>When</th></tr></thead><tbody>
              ${ov.calls.map((x) => `<tr><td class="small">${esc(x.agent_name)}</td><td class="small">${esc(x.model || '—')}</td>
                <td class="small mono">${esc(x.tool || '—')} ${x.mcp_server ? '@' + esc(x.mcp_server) : ''}</td>
                <td>${badge(x.verdict === 'allow' ? 'ok' : x.verdict === 'block' ? 'bad' : 'high')}<span class="small"> ${esc(x.verdict)}</span></td>
                <td class="mono">${Number(x.risk).toFixed(2)}</td><td class="small muted">${fmtAgo(x.created_at)}</td></tr>`).join('')}
            </tbody></table></div>` : '<p class="small muted">No agent calls recorded. Send them to /api/ai/calls with an API key.</p>'}</div>
        </div>
        <div class="stack">
          <div class="card"><div class="spread"><h3>Local AI runtime</h3><span class="chip" id="ai-rt-chip">checking…</span></div>
            <div id="ai-rt-body"><p class="small muted">Checking the model endpoint…</p></div>
            <label style="margin-top:10px">Model name</label><input id="ai-model" placeholder="qwen2.5:3b-instruct">
            <div class="row" style="margin-top:8px"><button class="btn tiny primary" id="ai-save">Save model</button>
              <button class="btn tiny" id="ai-test">Test connection</button><button class="btn tiny ghost" id="ai-pull">Pull model</button></div>
            <p class="hint-inline" style="margin-top:8px">Optional and free. The default endpoint is local (127.0.0.1:11434). No prompt leaves the host unless an administrator changes it. AI output is a suggestion and cannot run actions.</p></div>
          <div class="card"><div class="spread"><h3>AI agent access (MCP)</h3><span class="chip cyan mono">POST /mcp</span></div>
            <p class="small muted">AI agents that speak MCP can call NYXARA tools with a scoped key. Read-only by default. Every call is audited.</p>
            <div id="mcp-info"><p class="small muted">Loading MCP surface…</p></div>
            <div class="row" style="margin-top:8px"><button class="btn tiny primary" id="mcp-token-read">New read-only token</button>
              <button class="btn tiny" id="mcp-token-write">New read+write token</button></div>
            <div id="mcp-token-out" style="margin-top:8px"></div>
            <div id="mcp-calls" style="margin-top:10px"></div></div>
          <div class="card"><h3>Ask NYXARA</h3>
            <p class="small muted">Ask about the current posture or a specific alert. Check each claim against the linked evidence. Requests are audited.</p>
            <textarea id="ask-q" placeholder="Which hosts have the highest risk right now?"></textarea>
            <button class="btn primary" id="ask-go" style="margin-top:8px">Ask</button>
            <div id="ask-out" style="margin-top:10px"></div></div>
          <div class="card"><h3>Guardrail lab</h3>
            <p class="small muted">Test a prompt, output, or tool description. The guardrail is deterministic: it lists the exact patterns that fired.</p>
            <textarea id="g-text" placeholder="Paste text to analyse…"></textarea>
            <button class="btn primary" id="g-go" style="margin-top:8px">Analyse</button>
            <div id="g-out" style="margin-top:10px"></div></div>
          <div class="card"><h3>How calls are gated</h3>
            <ul class="small muted" style="padding-left:18px;margin:0">
              <li>Every call is checked against the MCP allowlist and per-tool permissions.</li>
              <li>Prompts and outputs run through injection and secret patterns.</li>
              <li>Verdicts: allow, review, block. Blocked calls raise an audit event.</li>
              <li>The local model runtime is optional; no model can block core security functions.</li>
            </ul></div>
        </div>
      </div>`;
    async function loadRuntime() {
      const chip = document.getElementById('ai-rt-chip'); const body = document.getElementById('ai-rt-body');
      try {
        const rt = await api('/ai/runtime');
        chip.textContent = rt.disabled ? 'disabled' : rt.reachable ? 'reachable' : 'offline';
        chip.className = 'chip ' + (rt.reachable ? 'cyan' : '');
        document.getElementById('ai-model').value = rt.configured_model || '';
        body.innerHTML = `<div class="spread small"><span class="muted">Endpoint</span><span class="mono">${esc(rt.endpoint)}</span></div>
          <div class="spread small"><span class="muted">Configured model</span><span class="mono">${esc(rt.configured_model || 'none')}</span></div>
          <p class="small">Last assistant request · ${esc(rt.assistant.last_call || 'None recorded')} · ${esc(rt.assistant.withheld)} withheld by policy or guardrail</p>
          <details><summary>AI Threat Intelligence · synthetic evaluation</summary><p>Review decisions on inert sensor summaries. No AI authorship inference or live malware testing.</p>
          <p>Precision ${(100*rt.synthetic.precision).toFixed(1)}% · Recall ${(100*rt.synthetic.recall).toFixed(1)}%</p>
          <p>${rt.synthetic.tp} TP · ${rt.synthetic.tn} TN · ${rt.synthetic.fp} FP · ${rt.synthetic.fn} FN</p></details>
          <div class="spread small"><span class="muted">Installed models</span><span class="small">${rt.models.length ? rt.models.map((m) => esc(m.name)).join(', ') : 'none detected'}</span></div>
          ${rt.error ? `<div class="callout warn" style="margin-top:8px">${esc(rt.error)}</div>` : ''}
          ${rt.warning ? `<div class="callout warn" style="margin-top:8px">${esc(rt.warning)}</div>` : ''}
          <p class="hint-inline" style="margin-top:8px">${esc(rt.note || '')}</p>`;
      } catch (e) { chip.textContent = 'error'; body.innerHTML = `<div class="callout bad">${esc(e.message)}</div>`; }
    }
    document.getElementById('ai-save').addEventListener('click', async () => {
      try { await api('/ai/runtime/model', { method: 'POST', body: { model: document.getElementById('ai-model').value.trim() } }); N.toast('Model saved', 'ok'); loadRuntime(); }
      catch (e) { N.toast(e.message, 'bad'); }
    });
    document.getElementById('ai-test').addEventListener('click', async () => {
      try { const r = await api('/ai/assist', { method: 'POST', body: { task: 'report_summary' } });
        N.toast(r.ok ? 'Model answered in ' + r.latency_ms + ' ms' : 'No model — deterministic fallback works', r.ok ? 'ok' : 'warn'); loadRuntime(); }
      catch (e) { N.toast(e.message, 'bad'); }
    });
    document.getElementById('ai-pull').addEventListener('click', async () => {
      const model = document.getElementById('ai-model').value.trim();
      if (!model) { N.toast('Enter a model name first', 'bad'); return; }
      N.toast('Pulling ' + model + ' — this can take several minutes', 'warn');
      try { const r = await api('/ai/runtime/pull', { method: 'POST', body: { model } }); N.toast('Model ready: ' + r.model, 'ok'); loadRuntime(); }
      catch (e) { N.toast(e.message, 'bad'); }
    });
    document.getElementById('ask-go').addEventListener('click', async () => {
      const q = document.getElementById('ask-q').value.trim(); if (!q) return;
      const out = document.getElementById('ask-out'); out.innerHTML = '<span class="muted small">Thinking…</span>';
      try {
        const stats = await api('/overview');
        const r = await api('/ai/assist', { method: 'POST', body: { task: 'ask', question: q, context: JSON.stringify(stats.stats) } });
        out.innerHTML = `<div class="pre" style="white-space:pre-wrap">${esc(r.content)}</div><p class="hint-inline">${esc(r.fallback ? 'Deterministic fallback (no model). ' : 'Model: ' + (r.model || '') + '. ')}${esc(r.disclaimer || '')}</p>`;
      } catch (e) { out.innerHTML = `<div class="callout bad">${esc(e.message)}</div>`; }
    });
    loadRuntime();
    async function loadMcp() {
      const infoEl = document.getElementById('mcp-info'); const callsEl = document.getElementById('mcp-calls');
      try {
        const info = await api('/mcp/info');
        infoEl.innerHTML = `<div class="spread small"><span class="muted">Transport</span><span class="mono">${esc(info.transport)} · ${esc(info.protocols[0])}</span></div>
          <div class="spread small"><span class="muted">Auth</span><span class="small">${esc(info.auth)}</span></div>
          <div class="small" style="margin-top:4px"><span class="muted">Tools:</span> ${info.tools.map((t) => `<span class="chip">${esc(t.name)}</span>`).join(' ')}</div>
          <p class="hint-inline" style="margin-top:6px">NYXARA never runs security tools for an agent. Desktop clients use the stdio bridge <span class="mono">agent/nyx4r4_mcp_stdio.py</span>.</p>`;
        const calls = await api('/mcp/calls');
        callsEl.innerHTML = calls.calls.length ? `<p class="small muted">Recent MCP calls</p><div class="table-wrap"><table><thead><tr><th>Agent</th><th>Tool</th><th>Verdict</th><th>When</th></tr></thead><tbody>
          ${calls.calls.slice(0, 8).map((c) => `<tr><td class="small">${esc(c.agent_name)}</td><td class="small mono">${esc(c.tool || '—')}</td>
            <td>${badge(c.verdict === 'allow' ? 'ok' : 'high')}</td><td class="small muted">${fmtAgo(c.created_at)}</td></tr>`).join('')}</tbody></table></div>` : '<p class="hint-inline">No MCP calls yet.</p>';
      } catch (e) { infoEl.innerHTML = `<div class="callout bad">${esc(e.message)}</div>`; }
    }
    function mcpTokenModal(write) {
      N.modal(write ? 'New read+write agent token' : 'New read-only agent token', `<label>Token name</label><input id="mt-name" placeholder="${write ? 'agent-writer' : 'agent-reader'}">`,
        [{ label: 'Cancel', kind: 'ghost' },
         { label: 'Create', kind: 'primary', onClick: async () => {
           const name = document.getElementById('mt-name').value.trim() || (write ? 'agent-writer' : 'agent-reader');
           try {
             const r = await api('/mcp/token', { method: 'POST', body: { name, write } });
             document.getElementById('mcp-token-out').innerHTML = `<div class="callout"><strong>Token shown once — copy it now</strong>
               <div class="pre" style="margin-top:6px;white-space:pre-wrap">${esc(r.key)}</div>
               <p class="small muted" style="margin-top:6px">Scopes: ${esc((r.scopes || []).join(', '))}</p>
               <details><summary class="small">Client config (stdio bridge)</summary><div class="pre" style="white-space:pre-wrap">${esc(JSON.stringify(r.client_config, null, 2))}</div></details></div>`;
             N.toast('Agent token created', 'ok'); loadMcp();
           } catch (e) { N.toast(e.message, 'bad'); return true; }
         } }]);
    }
    document.getElementById('mcp-token-read').addEventListener('click', () => mcpTokenModal(false));
    document.getElementById('mcp-token-write').addEventListener('click', () => mcpTokenModal(true));
    loadMcp();
    document.getElementById('g-go').addEventListener('click', async () => {
      try {
        const r = await api('/ai/guardrail/analyze', { method: 'POST', body: { text: document.getElementById('g-text').value } });
        document.getElementById('g-out').innerHTML = `<div class="callout ${r.verdict === 'block' ? 'bad' : r.verdict === 'review' ? 'warn' : ''}">
          <strong>Verdict: ${esc(r.verdict)}</strong> · risk ${r.risk} · data class ${esc(r.data_class)}<br>${esc(r.explanation)}
          ${r.mcp && !r.mcp.allowed ? `<br>MCP: ${esc(r.mcp.reason)}` : ''}</div>
          ${r.redacted !== document.getElementById('g-text').value ? `<p class="small muted" style="margin-top:8px">Redacted preview:</p>${pre(r.redacted)}` : ''}`;
      } catch (e) { N.toast(e.message, 'bad'); }
    });
    document.getElementById('ai-hunt').addEventListener('click', async () => {
      try {
        N.toast('Running AI hunt over open alerts…', 'ok');
        const r = await api('/ai/hunt', { method: 'POST', body: {} });
        N.modal('AI hunt result', `<div class="row">${badge(r.fallback ? 'high' : 'ok')}<span class="chip">${r.fallback ? 'deterministic fallback' : esc(r.model || 'model')}</span><span class="hint-inline">${esc(r.alerts_considered)} alerts considered</span></div>
          ${r.guardrail && r.guardrail.verdict === 'block' ? `<div class="callout bad" style="margin-top:8px">Guardrail blocked the output: ${esc((r.guardrail.reasons || []).join(', '))}</div>` : ''}
          <pre class="pre" style="max-height:300px;overflow:auto;margin-top:10px">${esc(r.content || '')}</pre>
          <p class="hint-inline">${esc(r.disclaimer || '')}</p>`, [{ label: 'Close', kind: 'primary' }]);
        N.reload();
      } catch (e) { N.toast(e.message, 'bad'); }
    });
    document.getElementById('ai-asset-add').addEventListener('click', () => {
      N.modal('Add AI asset', `<label>Kind</label><select id="aa-kind"><option>agent</option><option>model</option><option>copilot</option><option>plugin</option><option>api</option><option>vector_db</option></select>
        <label>Name</label><input id="aa-name" placeholder="sales-copilot">
        <label>Provider</label><input id="aa-provider" placeholder="local or vendor">
        <label>Model</label><input id="aa-model" placeholder="qwen2.5:7b-instruct">
        <label>Owner</label><input id="aa-owner" placeholder="team or person">
        <label>Data class</label><select id="aa-class"><option>internal</option><option>confidential</option><option>restricted</option><option>public</option></select>
        <label>Status</label><select id="aa-status"><option>approved</option><option>pending</option><option>shadow</option></select>`, [
        { label: 'Cancel', kind: 'ghost' },
        { label: 'Add', kind: 'primary', onClick: async () => {
          try { await api('/ai/assets', { method: 'POST', body: { kind: document.getElementById('aa-kind').value, name: document.getElementById('aa-name').value, provider: document.getElementById('aa-provider').value, model: document.getElementById('aa-model').value, owner: document.getElementById('aa-owner').value, data_class: document.getElementById('aa-class').value, status: document.getElementById('aa-status').value } });
            N.toast('AI asset added', 'ok'); N.reload(); } catch (e) { N.toast(e.message, 'bad'); return true; }
        } },
      ]);
    });
    on(root, '[data-approve-ai]', async (e) => { await api('/ai/assets/' + e.currentTarget.dataset.approveAi, { method: 'PATCH', body: { status: 'approved' } }); N.toast('Approved', 'ok'); N.reload(); });
    document.getElementById('mcp-add').addEventListener('click', () => {
      N.modal('Register MCP server', `<label>Name</label><input id="mc-name" placeholder="ticketing-mcp">
        <label>Endpoint</label><input id="mc-ep" placeholder="stdio://mcp-ticketing">
        <label>Tool permissions (JSON object: tool name → true/false, "*" for default)</label>
        <textarea id="mc-perms" placeholder='{"create_ticket": true, "export_all": false}'></textarea>
        <label>Allowlisted</label><select id="mc-allow"><option value="1">Yes</option><option value="0">No</option></select>`, [
        { label: 'Cancel', kind: 'ghost' },
        { label: 'Register', kind: 'primary', onClick: async () => {
          try { await api('/ai/mcp', { method: 'POST', body: { name: document.getElementById('mc-name').value, endpoint: document.getElementById('mc-ep').value, tool_perms: JSON.parse(document.getElementById('mc-perms').value || '{}'), allowed: document.getElementById('mc-allow').value === '1' } });
            N.toast('MCP server registered', 'ok'); N.reload(); } catch (e) { N.toast(e.message, 'bad'); return true; }
        } },
      ]);
    });
    on(root, '[data-mcp-toggle]', async (e) => { await api('/ai/mcp/' + e.currentTarget.dataset.mcpToggle, { method: 'PATCH', body: { allowed: e.currentTarget.dataset.allow === '1' } }); N.reload(); });
  } };

  // ---------------- DLP ----------------
  V.dlp = { title: 'DLP', async render(root) {
    const d = await api('/dlp/summary');
    root.innerHTML = N.pageHead('Data-loss prevention', 'Classify text, find sensitive-data patterns, and review guardrail findings from AI calls.') + `
      <div class="split"><div class="stack">
        <div class="card"><h3>Classify text</h3>
          <textarea id="dlp-text" placeholder="Paste text or a prompt to classify…"></textarea>
          <details><summary>Optional offline breach range</summary><label>SHA-1 suffix and count lines<textarea id="dlp-range" maxlength="100000"></textarea></label></details><button class="btn primary" id="dlp-go" style="margin-top:8px">Scan</button>
          <div id="dlp-out" style="margin-top:10px"></div></div>
        <div class="card"><h3>Findings from AI calls (${d.findings.length})</h3>
          ${d.findings.length ? `<div class="table-wrap"><table><thead><tr><th>Agent</th><th>Verdict</th><th>Risk</th><th>Reasons</th><th>When</th></tr></thead><tbody>
            ${d.findings.map((f) => `<tr><td class="small">${esc(f.agent_name)}</td><td>${badge(f.verdict === 'block' ? 'bad' : 'high')}<span class="small"> ${esc(f.verdict)}</span></td>
              <td class="mono">${Number(f.risk).toFixed(2)}</td><td class="small">${f.reasons.map((r) => `<span class="chip">${esc(typeof r === 'string' ? r : r.label || JSON.stringify(r))}</span>`).join(' ')}</td>
              <td class="small muted">${fmtAgo(f.created_at)}</td></tr>`).join('')}</tbody></table></div>` : '<p class="small muted">No findings yet.</p>'}
          <div class="callout warn" style="margin-top:10px">Endpoint and browser DLP enforcement is not enabled in this build. This view classifies data and shows guardrail findings only.</div></div>
      </div>
      <div class="card"><h3>Policies</h3>
        ${d.policies.map((p) => `<div class="spread small" style="padding:5px 0"><span>${esc(p.name)}</span><span class="chip">${esc(p.pattern)} · ${esc(p.action)}</span></div>`).join('')}
        <p class="hint-inline" style="margin-top:8px">${esc(d.note)}</p></div>
      <div class="card" style="margin-top:14px"><div class="spread"><h3>Per-host file-type policies</h3><button class="btn tiny primary" id="dlp-policy-add">Set policy</button></div>
        <p class="small muted">Choose which file types each host reports to DLP. File names come from the agent's file events (<span class="mono">file_create</span>, <span class="mono">file_download</span>, USB copy). Agents do not read file contents; policies flag names and types and create findings on scan.</p>
        ${(d.host_policies || []).length ? `<div class="table-wrap"><table><thead><tr><th>Host</th><th>Name</th><th>File types</th><th>Action</th><th>Enabled</th><th></th></tr></thead><tbody>
          ${d.host_policies.map((p) => `<tr><td class="mono small">${esc(p.host)}</td><td class="small">${esc(p.name)}</td><td>${p.file_types.map((x) => `<span class="chip">${esc(x)}</span>`).join(' ')}</td>
            <td class="small">${esc(p.action)}</td><td class="small">${p.enabled ? 'yes' : 'no'}</td>
            <td><button class="btn tiny danger" data-dlp-del="${esc(p.host)}">Remove</button></td></tr>`).join('')}</tbody></table></div>` : '<p class="small muted">No host policies yet. The default policy applies to all hosts when you add one with host *.</p>'}</div></div>`;
    document.getElementById('dlp-policy-add').addEventListener('click', () => {
      N.modal('Set host DLP policy', `<label>Host (use * for the default policy)</label><input id="dp-host" placeholder="ws-01 or *">
        <label>Name</label><input id="dp-name" placeholder="Confidential documents">
        <label>File types (comma separated, e.g. .pdf,.xlsx,.docx,.sql)</label><input id="dp-types" placeholder=".pdf,.xlsx,.docx,.sql">
        <label>Action</label><select id="dp-action"><option value="alert">alert — raise a finding</option><option value="block">block — mark as blocked in reporting</option><option value="log">log — record only</option></select>
        <label class="row" style="gap:8px"><input type="checkbox" id="dp-en" checked style="width:auto"> Enabled</label>`, [
        { label: 'Cancel', kind: 'ghost' },
        { label: 'Save policy', kind: 'primary', onClick: async () => {
          try {
            await api('/dlp/policies', { method: 'PUT', body: { host: document.getElementById('dp-host').value.trim() || '*', name: document.getElementById('dp-name').value.trim(),
              file_types: document.getElementById('dp-types').value.split(',').map((s) => s.trim()).filter(Boolean), action: document.getElementById('dp-action').value, enabled: document.getElementById('dp-en').checked } });
            N.toast('DLP policy saved', 'ok'); N.reload();
          } catch (e) { N.toast(e.message, 'bad'); return true; }
        } },
      ]);
    });
    on(root, '[data-dlp-del]', async (e) => {
      try { await api('/dlp/policies/' + encodeURIComponent(e.currentTarget.dataset.dlpDel), { method: 'DELETE' }); N.toast('DLP policy removed', 'ok'); N.reload(); }
      catch (err) { N.toast(err.message, 'bad'); }
    });
    document.getElementById('dlp-go').addEventListener('click', async () => {
      try {
        const r = await api('/dlp/scan', { method: 'POST', body: { text: document.getElementById('dlp-text').value, offline_range:document.getElementById('dlp-range').value } });
        document.getElementById('dlp-out').innerHTML = `<div class="callout ${r.data_class === 'restricted' ? 'bad' : r.data_class === 'confidential' ? 'warn' : ''}"><strong>Class: ${esc(r.data_class)}</strong> · verdict ${esc(r.verdict)}<br>${r.findings.map((f) => esc(typeof f === 'string' ? f : f.label || '')).join(', ') || 'No sensitive pattern found.'}</div>${pre(r.redacted_preview)}<button class="btn" id="save-sarif">Export SARIF</button>`;
        document.getElementById('save-sarif').onclick=()=>{
          const a=document.createElement('a');
          a.href=URL.createObjectURL(new Blob([JSON.stringify(r.sarif)],{type:'application/json'}));
          a.download='nyxara.sarif';a.click();setTimeout(()=>URL.revokeObjectURL(a.href),2000);
        };
      } catch (e) { N.toast(e.message, 'bad'); }
    });
  } };

  // ---------------- behavior analytics ----------------
  V.behavior = { title: 'Behavior analytics', async render(root) {
    const [ueba, anomaly, st] = await Promise.all([
      api('/alerts?rule_prefix=ueba-&limit=200'), api('/alerts?rule_prefix=anomaly-&limit=200'), api('/settings')]);
    const alerts = [...ueba.alerts, ...anomaly.alerts].sort((a, b) => b.risk_score - a.risk_score);
    const enabled = st.settings.ueba_enabled !== false;
    const byRule = {};
    alerts.forEach((a) => { byRule[a.rule_key] = (byRule[a.rule_key] || 0) + 1; });
    const rules = [
      ['ueba-new-source-ip', 'Login from a new source address'],
      ['ueba-off-hours-login', 'Off-hours login'],
      ['ueba-dormant-account', 'Dormant account sign-in'],
      ['ueba-multi-host-activity', 'One user, many hosts'],
      ['ueba-rare-process', 'First-seen process on a host'],
      ['anomaly-event-spike', 'Event-rate spike on a host'],
    ];
    root.innerHTML = N.pageHead('Behavior analytics', 'Interpretable checks over stored events. Each finding explains itself and uses the same risk, dedup, and suppression path as a rule.',
      `<button class="btn ${enabled ? 'ghost' : 'primary'}" id="be-toggle">${enabled ? 'Disable behavior checks' : 'Enable behavior checks'}</button>`) + `
      <div class="grid cols-3">
        ${rules.slice(0, 3).map(([k, label]) => `<div class="card kpi"><div class="label">${esc(label)}</div><div class="value">${byRule[k] || 0}</div><div class="sub mono">${esc(k)}</div></div>`).join('')}
      </div>
      <div class="grid cols-3" style="margin-top:12px">
        ${rules.slice(3).map(([k, label]) => `<div class="card kpi"><div class="label">${esc(label)}</div><div class="value">${byRule[k] || 0}</div><div class="sub mono">${esc(k)}</div></div>`).join('')}
      </div>
      <div class="card" style="margin-top:14px"><div class="spread"><h3>Behavioral findings (${alerts.length})</h3><span class="hint-inline">${enabled ? 'checks enabled' : 'checks disabled'}</span></div>
        ${alerts.length ? `<div class="table-wrap"><table><thead><tr><th>Risk</th><th>Finding</th><th>Entity</th><th>Severity</th><th>Status</th><th>Last seen</th></tr></thead><tbody>
          ${alerts.map((a) => `<tr><td class="mono">${a.risk_score.toFixed(1)}</td>
            <td><span class="link" data-be-alert="${esc(a.id)}">${esc(a.title)}</span><div class="hint-inline">${esc(a.rule_key)}</div></td>
            <td class="small">${esc(Object.entries(a.entity || {}).map(([k, v]) => k + '=' + v).join(' · ') || '—')}</td>
            <td>${badge(a.severity)}</td><td><span class="chip">${esc(a.status.replace('_', ' '))}</span></td><td class="small muted">${fmtAgo(a.last_seen)}</td></tr>`).join('')}
        </tbody></table></div>` : empty('No behavioral findings', 'These checks need history: a few logins per user, or 30+ events per host for rare-process checks.')}</div>
      <div class="card" style="margin-top:14px"><h3>How these checks work</h3>
        <ul class="small muted" style="padding-left:18px;margin:0">
          <li>Deterministic and explainable: no opaque model, no hidden score.</li>
          <li>New-source and fan-out checks need prior successful logins; a first login never alerts.</li>
          <li>Rare-process needs 30+ events of host history; a first-seen process is weak evidence on its own.</li>
          <li>Event-rate spike fires at 200+ events from one host in 5 minutes.</li>
          <li>Disable per tenant here or with PATCH /api/settings {"ueba_enabled": false}.</li>
        </ul></div>`;
    on(root, '[data-be-alert]', (e) => N.openAlert(e.currentTarget.dataset.beAlert));
    document.getElementById('be-toggle').addEventListener('click', async () => {
      try { await api('/settings', { method: 'PATCH', body: { ueba_enabled: !enabled } }); N.toast('Behavior checks ' + (!enabled ? 'enabled' : 'disabled'), 'ok'); N.reload(); }
      catch (e) { N.toast(e.message, 'bad'); }
    });
  } };

  // ---------------- artifact import ----------------
  V.artifacts = { title: 'Artifact import', async render(root) {
    const data = await api('/artifacts/tools');
    const detector = data.tools.find(t => t.tool === 'auto');
    const limit = detector.max_bytes || 2000000;
    root.innerHTML = N.pageHead('Artifact import', 'Import saved evidence with 31 parsers. Select Auto or choose the report format. Keep the original file in a protected location.') + `
      <div class="split"><div class="card"><h3>Import output</h3>
        <div class="grid cols-2">
          <div><label for="art-tool">Tool / format</label><select id="art-tool">${data.tools.map((t) => `<option value="${esc(t.tool)}"${t.tool === 'auto' ? ' selected' : ''}>${esc(t.tool)} — ${esc(t.description)}</option>`).join('')}</select>
            <label for="art-target">Target label (optional)</label><input id="art-target" placeholder="host or file name for attribution">
            <label for="art-file">Load a file</label><input id="art-file" type="file">
            <p class="hint-inline">Use UTF-8 text up to 2 MB and 500 events. Each parsed event uses your tenant’s API budget. Only import reports you are authorised to review.</p></div>
          <div><label for="art-content">Captured output</label><textarea id="art-content" spellcheck="false" placeholder="Paste tool output here…" style="min-height:180px" class="mono"></textarea></div>
        </div>
        <button class="btn primary" id="art-go" style="margin-top:10px">Parse and ingest</button>
        <div id="art-out" role="status" aria-live="polite" style="margin-top:10px"></div></div>
        <div class="card"><h3>Supported formats</h3>
          <div class="table-wrap"><table><thead><tr><th>Tool</th><th>Input</th><th>Runs tool?</th></tr></thead><tbody>
            ${data.tools.map((t) => `<tr><td class="mono small">${esc(t.tool)}</td><td class="small">${esc(t.description)}</td><td><span class="chip">no</span></td></tr>`).join('')}
          </tbody></table></div>
          <div class="callout warn" style="margin-top:10px">${esc(data.note)}</div>
          <p class="hint-inline" style="margin-top:8px">Try a saved scanner JSON report, XML export or connection log. Check the format and review any parser notes before relying on the result.</p>
          ${detector.drop_folder ? `<p class="hint-inline" style="margin-top:6px">Single-tenant drop folder <span class="mono">${esc(detector.drop_folder)}</span>. Check <span class="mono">done/</span> for receipts and <span class="mono">failed/</span> for errors.</p>` : ''}</div>
      </div>`;
    const file = root.querySelector('#art-file');
    const content = root.querySelector('#art-content');
    const submit = root.querySelector('#art-go');
    const out = root.querySelector('#art-out');
    const encoder = new TextEncoder();
    const exceedsLimit = text => text.length > limit || encoder.encode(text).length > limit;
    content.addEventListener('paste', event => {
      if (!event.clipboardData) return;
      const paste = event.clipboardData.getData('text/plain');
      const value = content.value;
      if (paste.length > limit || exceedsLimit(value.slice(0, content.selectionStart) + paste + value.slice(content.selectionEnd))) {
        event.preventDefault();
        out.textContent = 'Paste exceeds 2 MB. Existing text is unchanged.';
      }
    });
    function validate() {
      const tooLarge = exceedsLimit(content.value);
      submit.disabled = file.disabled || content.readOnly || tooLarge || !content.value.trim();
      if (tooLarge) out.textContent = 'Report exceeds 2 MB. Split it into smaller reports.';
    }
    content.addEventListener('input', () => {
      file.value = '';
      out.textContent = '';
      validate();
    });
    validate();
    file.addEventListener('change', async () => {
      const report = file.files[0];
      if (!report) return;
      content.value = '';
      out.textContent = '';
      file.disabled = content.readOnly = submit.disabled = true;
      try {
        if (report.size > limit) {
          out.textContent = 'File exceeds 2 MB. Split it into smaller reports.';
          file.value = '';
          return;
        }
        const bytes = await report.arrayBuffer();
        content.value = new TextDecoder('utf-8', { fatal: true }).decode(bytes);
        if (!content.value.trim()) out.textContent = 'This file contains no text to import.';
      } catch {
        file.value = '';
        out.textContent = 'Cannot read this file. Export the report as UTF-8 text and try again.';
      } finally {
        file.disabled = content.readOnly = false;
        validate();
      }
    });
    submit.addEventListener('click', async () => {
      if (submit.disabled) return;
      const tool = root.querySelector('#art-tool');
      const target = root.querySelector('#art-target');
      file.disabled = content.readOnly = submit.disabled = tool.disabled = target.disabled = true;
      out.textContent = 'Parsing…';
      try {
        const r = await api('/artifacts/import', { method: 'POST', body: {
          tool: tool.value, target: target.value || null, content: content.value } });
        out.innerHTML = `<div class="callout ${r.alert_ids.length ? 'warn' : ''}"><strong>${tool.value === 'auto' ? 'Detected' : 'Selected'} ${esc(r.detected_tool)}${tool.value === 'auto' ? ' (' + Number(r.confidence).toFixed(2) + ')' : ''} · ${r.parsed} events parsed · ${r.ingested} ingested · ${r.alert_ids.length} alert(s)</strong>
          ${r.notes.length ? '<br>' + r.notes.map(esc).join('<br>') : ''}</div>
          ${r.alert_ids.length ? `<p class="small" style="margin-top:8px">Open the new alerts in the <a href="#/alerts">alert queue</a>.</p>` : ''}`;
        N.toast(r.ingested + ' events ingested', 'ok'); N.refreshCounts();
      } catch (e) {
        out.textContent = e.status === 429
          ? e.message + '. Wait one minute before retrying. Split reports that exceed the tenant limit.'
          : e.message;
      } finally {
        file.disabled = content.readOnly = tool.disabled = target.disabled = false;
        validate();
      }
    });
  } };
})();
