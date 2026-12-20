/* RAVXOR NYXARA console views — active network monitor and built-in honeypot */
(function () {
  'use strict';
  const N = window.N; const V = N.views;
  const esc = N.esc, api = N.api, badge = N.badge, empty = N.empty, pre = N.pre, fmtTime = N.fmtTime, fmtAgo = N.fmtAgo, on = N.on;

  const SAMPLE_FLOWS = [
    { hostname: 'demo-ws-01', src_ip: '10.20.0.11', dst_ip: '203.0.113.50', dst_port: 443, protocol: 'tcp', bytes_out: 2200, bytes_in: 3400, ts: '2026-12-18T02:00:00Z' },
    { hostname: 'demo-ws-01', src_ip: '10.20.0.11', dst_ip: '203.0.113.50', dst_port: 443, protocol: 'tcp', bytes_out: 2200, bytes_in: 3400, ts: '2026-12-18T02:01:00Z' },
    { hostname: 'demo-ws-01', src_ip: '10.20.0.11', dst_ip: '203.0.113.50', dst_port: 443, protocol: 'tcp', bytes_out: 2200, bytes_in: 3400, ts: '2026-12-18T02:02:00Z' },
    { hostname: 'demo-ws-01', src_ip: '10.20.0.11', dst_ip: '203.0.113.50', dst_port: 443, protocol: 'tcp', bytes_out: 2200, bytes_in: 3400, ts: '2026-12-18T02:03:00Z' },
    { hostname: 'demo-ws-01', src_ip: '10.20.0.11', dst_ip: '203.0.113.50', dst_port: 443, protocol: 'tcp', bytes_out: 2200, bytes_in: 3400, ts: '2026-12-18T02:04:00Z' },
    { hostname: 'demo-web-01', src_ip: '10.20.0.30', dst_ip: '198.51.100.77', dst_port: 22, protocol: 'tcp', bytes_out: 4000, bytes_in: 500, ts: '2026-12-18T02:05:00Z' },
    { hostname: 'demo-web-01', src_ip: '10.20.0.30', dst_ip: '198.51.100.77', dst_port: 23, protocol: 'tcp', bytes_out: 4000, bytes_in: 500, ts: '2026-12-18T02:05:02Z' },
    { hostname: 'demo-web-01', src_ip: '10.20.0.30', dst_ip: '198.51.100.77', dst_port: 25, protocol: 'tcp', bytes_out: 4000, bytes_in: 500, ts: '2026-12-18T02:05:04Z' },
    { hostname: 'demo-web-01', src_ip: '10.20.0.30', dst_ip: '198.51.100.77', dst_port: 53, protocol: 'tcp', bytes_out: 4000, bytes_in: 500, ts: '2026-12-18T02:05:06Z' },
    { hostname: 'demo-web-01', src_ip: '10.20.0.30', dst_ip: '198.51.100.77', dst_port: 80, protocol: 'tcp', bytes_out: 4000, bytes_in: 500, ts: '2026-12-18T02:05:08Z' },
    { hostname: 'demo-web-01', src_ip: '10.20.0.30', dst_ip: '198.51.100.77', dst_port: 110, protocol: 'tcp', bytes_out: 4000, bytes_in: 500, ts: '2026-12-18T02:05:10Z' },
    { hostname: 'demo-web-01', src_ip: '10.20.0.30', dst_ip: '198.51.100.77', dst_port: 143, protocol: 'tcp', bytes_out: 4000, bytes_in: 500, ts: '2026-12-18T02:05:12Z' },
    { hostname: 'demo-web-01', src_ip: '10.20.0.30', dst_ip: '198.51.100.77', dst_port: 389, protocol: 'tcp', bytes_out: 4000, bytes_in: 500, ts: '2026-12-18T02:05:14Z' },
    { hostname: 'demo-web-01', src_ip: '10.20.0.30', dst_ip: '198.51.100.77', dst_port: 445, protocol: 'tcp', bytes_out: 4000, bytes_in: 500, ts: '2026-12-18T02:05:16Z' },
    { hostname: 'demo-web-01', src_ip: '10.20.0.30', dst_ip: '198.51.100.77', dst_port: 3389, protocol: 'tcp', bytes_out: 4000, bytes_in: 500, ts: '2026-12-18T02:05:18Z' },
    { hostname: 'demo-db-01', src_ip: '10.20.0.40', dst_ip: '203.0.113.88', dst_port: 53, protocol: 'udp', domain: 'a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6q7r8s9t0u1v2.tunnel.example' },
    { hostname: 'demo-db-01', src_ip: '10.20.0.40', dst_ip: '203.0.113.88', dst_port: 8443, protocol: 'tcp', bytes_out: 73400320, bytes_in: 2000 }
  ];

  V.network = { title: 'Network monitor', async render(root) {
    let recent = { events: [] };
    try { recent = await api('/events?category=network&limit=30'); } catch (e) { /* ok */ }
    root.innerHTML = N.pageHead('Active network monitoring', 'Analyze flow records from agents or network sensors. Deterministic checks find C2 beaconing, port scans, DNS tunneling, and large outbound transfers. Findings follow the normal alert pipeline.',
      (N.state.setup?.training ? '<button class="btn tiny" id="net-sample">Load sample flows</button>' : '') + '<button class="btn primary" id="net-run">Analyze flows</button>') + `
      <div class="grid cols-2">
        <div class="card"><h3>Flow records (JSON array)</h3>
          <p class="small muted">Each flow: hostname, src_ip, dst_ip, dst_port, protocol, bytes_out, bytes_in, ts, optional domain. Max 500 flows.</p>
          <textarea id="net-flows" style="min-height:230px" placeholder='[{"hostname":"ws-01","src_ip":"10.0.0.5","dst_ip":"203.0.113.9","dst_port":443,"bytes_out":2200,"ts":"2026-12-18T02:00:00Z"}]'></textarea>
          <div id="net-out" style="margin-top:10px"></div></div>
        <div class="stack">
          <div class="card"><h3>What is detected</h3>
            <ul class="small muted" style="padding-left:18px;margin:0">
              <li><strong>C2 beaconing</strong> — repeated flows to one external destination with a regular interval (low jitter).</li>
              <li><strong>Port scan</strong> — one source contacts 15+ destination ports on a host within 2 minutes.</li>
              <li><strong>DNS tunneling / DGA</strong> — very long or high-entropy DNS labels.</li>
              <li><strong>Data exfiltration</strong> — 50 MB or more sent outbound to a non-private IP.</li>
            </ul>
            <p class="hint-inline" style="margin-top:8px">Limits: this build analyzes submitted flow records. It does not capture raw packets or block traffic by itself; a sensor or firewall exporter must send the flows. Alerts can trigger Take Action on the alert.</p></div>
          <div class="card"><h3>Recent network events (${recent.events ? recent.events.length : 0})</h3>
            ${(recent.events || []).length ? `<div class="table-wrap"><table><thead><tr><th>Type</th><th>Source</th><th>When</th></tr></thead><tbody>
              ${recent.events.slice(0, 12).map((e) => `<tr><td class="mono small">${esc(e.event_type)}</td><td class="small">${esc(e.source || '')}</td><td class="small muted">${fmtAgo(e.ts)}</td></tr>`).join('')}</tbody></table></div>`
              : empty('No network events yet', 'Submit flows to populate network telemetry.')}</div>
        </div>
      </div>`;
    document.getElementById('net-sample')?.addEventListener('click', () => { document.getElementById('net-flows').value = JSON.stringify(SAMPLE_FLOWS, null, 2); });
    document.getElementById('net-run').addEventListener('click', async () => {
      const out = document.getElementById('net-out');
      let flows;
      try { flows = JSON.parse(document.getElementById('net-flows').value || '[]'); } catch (e) { out.innerHTML = `<div class="callout bad">Invalid JSON: ${esc(e.message)}</div>`; return; }
      out.innerHTML = '<span class="muted small">Analyzing…</span>';
      try {
        const r = await api('/network/flows', { method: 'POST', body: { flows } });
        out.innerHTML = `<div class="callout">${esc(r.flows_analyzed)} flows analyzed · ${esc(r.findings.length)} findings · ${esc(r.alerts.length)} alert(s)</div>
          ${r.findings.length ? r.findings.map((f) => `<div class="card" style="margin-top:8px;padding:10px"><div class="spread"><strong class="small">${esc(f.type)}</strong>${badge('high')}</div>
            <div class="small muted" style="margin-top:4px">${esc(f.detail)}</div></div>`).join('') : '<p class="small muted" style="margin-top:8px">No anomalies found in these flows.</p>'}
          <p class="hint-inline">${esc(r.note)}</p>`;
        N.toast('Flow analysis complete', 'ok'); N.refreshCounts();
      } catch (e) { out.innerHTML = `<div class="callout bad">${esc(e.message)}</div>`; }
    });
  } };

  V.honeypot = { title: 'Honeypot', async render(root) {
    const data = await api('/honeypot');
    root.innerHTML = N.pageHead('Built-in honeypot', 'HTTP decoy with configurable business scenarios. Any access is logged and raises a high-confidence alert through the normal detection pipeline.',
      data.simulate ? '<button class="btn primary" id="hp-sim">Simulate a hit</button>' : '') + `
      <div class="grid cols-3">
        <div class="card kpi"><div class="label">Decoy files</div><div class="value">${data.decoys.length}</div><div class="sub">seeded automatically</div></div>
        <div class="card kpi"><div class="label">Recorded hits</div><div class="value">${data.hits.length}</div><div class="sub">from events store</div></div>
        <div class="card kpi"><div class="label">Public base path</div><div class="value" style="font-size:18px">/honeypot</div><div class="sub">interaction logged</div></div>
      </div>
      <div class="card" style="margin-top:14px"><div class="spread"><h3>Interactions (${data.hits.length})</h3><span class="hint-inline">source is shown on the event</span></div>
        ${data.hits.length ? `<div class="table-wrap"><table><thead><tr><th>When</th><th>Path</th><th>Decoy</th><th>Method</th><th>Source IP</th><th>Simulated</th></tr></thead><tbody>
          ${data.hits.map((h) => `<tr><td class="small muted">${fmtAgo(h.ts)}</td><td class="mono small">/${esc(h.path)}</td><td class="small">${esc(h.decoy || '—')}</td>
            <td class="small">${esc(h.method || '')}</td><td class="mono small">${esc(h.src_ip || '—')}</td><td class="small">${h.simulated ? 'yes' : 'no'}</td></tr>`).join('')}</tbody></table></div>`
          : empty('No hits yet', 'Waiting for a request to a configured decoy.')}</div>
      <div class="card" style="margin-top:14px"><h3>Decoy records</h3>
        <p class="small muted">All values below are fake. They are served only on the honeypot paths. Links open a page that looks like a leaked internal file and log the visit.</p>
        <div class="grid cols-2" style="margin-top:10px">${data.decoys.map((d) => `<div class="card" style="padding:12px"><div class="spread"><strong class="small">${esc(d.title)}</strong><span class="chip">decoy</span></div>
          <div class="small muted" style="margin-top:4px">${esc(d.description)}</div>
          <div class="mono small" style="margin-top:6px">/${esc(d.path)}</div>
          <pre class="pre" style="max-height:130px;overflow:auto;margin-top:6px">${esc(JSON.stringify(d.fake_data, null, 2))}</pre></div>`).join('')}</div>
        <p class="hint-inline" style="margin-top:8px">Public entry: <span class="mono">/honeypot/&lt;path&gt;</span>. Every GET or POST feeds <span class="mono">honeypot_hit</span> events to rule nyx-1027 and raises an alert.</p></div>`;
    document.getElementById('hp-sim')?.addEventListener('click', async () => {
      try { const r = await api('/honeypot/simulate', { method: 'POST', body: { path: data.decoys[0] ? data.decoys[0].path : 'hr/payroll-2026.xlsx' } });
        N.toast(r.alert_id ? 'Honeypot hit recorded and alert raised' : 'Honeypot hit recorded', 'ok'); N.reload(); N.refreshCounts();
      } catch (e) { N.toast(e.message, 'bad'); }
    });
  } };
})();
