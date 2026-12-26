/* RAVXOR NYXARA console — core, auth, router, shell, command/alert/case views */
(function () {
  'use strict';
  const N = window.N = { views: {} };
  const $ = (sel, root) => (root || document).querySelector(sel);
  const state = N.state = { user: null, csrf: null, view: 'overview', params: {}, timer: null, setup: null };

  const esc = N.esc = (v) => String(v === undefined || v === null ? '' : v)
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;');
  const fmtTime = N.fmtTime = (iso) => {
    if (!iso) return '—';
    const d = new Date(iso); if (isNaN(d)) return esc(iso);
    return d.toLocaleString(undefined, { month: 'short', day: '2-digit', hour: '2-digit', minute: '2-digit', second: '2-digit' });
  };
  const fmtAgo = N.fmtAgo = (iso) => {
    if (!iso) return '—';
    const s = Math.max(0, (Date.now() - new Date(iso).getTime()) / 1000);
    if (s < 60) return Math.round(s) + 's ago';
    if (s < 3600) return Math.round(s / 60) + 'm ago';
    if (s < 86400) return Math.round(s / 3600) + 'h ago';
    return Math.round(s / 86400) + 'd ago';
  };

  // ---------------- API ----------------
  N.api = async function (path, opts = {}) {
    const init = { method: opts.method || 'GET', headers: {}, credentials: 'same-origin' };
    if (opts.tenant && path === '/monitoring') init.headers['X-Tenant-Id'] = opts.tenant;
    if (state.csrf && init.method !== 'GET') init.headers['X-CSRF-Token'] = state.csrf;
    if (opts.body !== undefined) { init.headers['Content-Type'] = 'application/json'; init.body = JSON.stringify(opts.body); }
    const res = await fetch('/api' + path, init);
    let data = null;
    const text = await res.text();
    try { data = text ? JSON.parse(text) : null; } catch (e) { data = { raw: text }; }
    if (!res.ok) {
      const err = new Error((data && (data.detail || data.message)) || ('Request failed (' + res.status + ')'));
      err.status = res.status; err.data = data; throw err;
    }
    return data;
  };

  // ---------------- UI helpers ----------------
  N.toast = function (msg, kind = '') {
    const box = $('#toasts');
    const el = document.createElement('div');
    el.className = 'toast ' + kind; el.textContent = msg;
    box.appendChild(el);
    setTimeout(() => el.remove(), 4200);
  };
  N.badge = (text) => `<span class="badge ${esc(String(text).toLowerCase())}">${esc(text)}</span>`;
  N.empty = (title, sub) => `<div class="empty"><strong>${esc(title)}</strong>${esc(sub || '')}</div>`;
  N.pre = (obj) => `<pre class="pre">${esc(typeof obj === 'string' ? obj : JSON.stringify(obj, null, 2))}</pre>`;
  N.pageHead = (title, purpose, actions = '') =>
    `<div class="page-head"><div><h1>${N.icon ? N.icon(state.view) : ""}${esc(title)}</h1><p>${esc(purpose)}</p></div>${actions ? `<div class="actions">${actions}</div>` : ''}</div>`;

  N.drawer = function (title, html) {
    $('#drawer-title').textContent = title;
    $('#drawer-body').innerHTML = html;
    $('#drawer').hidden = false;
  };
  N.closeDrawer = () => { $('#drawer').hidden = true; $('#drawer-body').replaceChildren(); };

  let modalGeneration = 0;
  let modalRequired = false;
  let modalBusy = false;
  N.modal = function (title, bodyHtml, actions = [], required = false) {
    const generation = ++modalGeneration;
    modalRequired = required;
    modalBusy = false;
    $('#modal-close').hidden = required;
    $('#modal-title').textContent = title;
    $('#modal-body').innerHTML = bodyHtml;
    const box = $('#modal-actions'); box.innerHTML = '';
    actions.forEach((a) => {
      const b = document.createElement('button');
      b.className = 'btn ' + (a.kind || ''); b.textContent = a.label;
      b.addEventListener('click', async () => {
        if (modalBusy || generation !== modalGeneration) return;
        modalBusy = true;
        b.disabled = true;
        let keep = false;
        try {
          if (a.onClick) keep = await a.onClick() === true;
        } catch (err) {
          N.toast(err.message, 'bad');
          keep = true;
        } finally {
          // A confirmation can open a new dialog containing a one-time credential.
          if (generation === modalGeneration) {
            modalBusy = false;
            b.disabled = false;
            if (!keep) { modalRequired = false; N.closeModal(); }
          }
        }
      });
      box.appendChild(b);
    });
    $('#modal').hidden = false;
  };
  N.closeModal = () => {
    if (modalRequired || modalBusy) return;
    modalGeneration++;
    $('#modal').hidden = true;
    $('#modal-body').replaceChildren();
    $('#modal-actions').replaceChildren();
  };

  N.confirm = function (title, bodyHtml, label, onConfirm, kind = 'danger') {
    N.modal(title, bodyHtml, [
      { label: 'Cancel', kind: 'ghost' },
      { label, kind, onClick: async () => { await onConfirm(); } },
    ]);
  };

  N.on = function (root, selector, handler) {
    root.querySelectorAll(selector).forEach((el) => el.addEventListener('click', handler));
  };

  N.copy = async function (text) {
    try { await navigator.clipboard.writeText(text); N.toast('Copied to clipboard', 'ok'); }
    catch (e) { N.toast('Copy failed — select the text manually', 'bad'); }
  };

  N.download = async function (path, fallbackName) {
    try {
      const res = await fetch('/api' + path, { credentials: 'same-origin' });
      if (!res.ok) throw new Error('Download failed (' + res.status + ')');
      const blob = await res.blob(); const url = URL.createObjectURL(blob);
      const a = document.createElement('a'); a.href = url; a.download = fallbackName || 'download';
      document.body.appendChild(a); a.click(); a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 5000);
      N.toast('Download started', 'ok');
    } catch (e) { N.toast(e.message, 'bad'); }
  };

  // ---------------- live stream (server-sent events) ----------------
  function paintStreamBadge() {
    const badge = $('#stream-status');
    if (!badge) return;
    badge.className = state.live ? 'chip cyan live-chip' : 'chip amber';
    badge.textContent = state.live ? '● Live' : '○ Disconnected';
  }
  function setLive(on, text) {
    state.live = on;
    paintStreamBadge();
    const rs = $('#rail-status');
    if (!rs) return;
    rs.innerHTML = on
      ? `<span class="dot live"></span> ${esc(text || 'Live stream connected')}`
      : `<span class="dot warn"></span> ${esc(text || 'Live stream offline — reconnecting')}`;
  }
  N.connectStream = function () {
    if (!window.EventSource) return setLive(false, 'Live updates unavailable');
    setLive(false, 'Connecting to live stream');
    if (state.stream) { try { state.stream.close(); } catch (e) { /* ignore */ } }
    try {
      const es = new EventSource('/api/stream'); state.stream = es;
      es.addEventListener('open', () => { if (state.stream === es) setLive(true, 'Live · waiting for events'); });
      es.addEventListener('error', () => {
        if (state.stream !== es) return;
        setLive(false);
        N.api('/auth/me').catch(err => {
          if (err.status === 401 && state.stream === es) endSession();
        });
      });
      es.addEventListener('session-ended', () => { if (state.stream === es) endSession(); });
      es.addEventListener('alert', (ev) => {
        if (state.stream !== es) return;
        let a = {}; try { a = JSON.parse(ev.data); } catch (e) { return; }
        N.toast('New alert: ' + (a.title || 'detection') + ' [' + (a.severity || '') + ']', 'warn');
        const critical = ['critical', 'high'].includes(String(a.severity || '').toLowerCase());
        if (critical) {
          N.alertSound(a.severity);
          document.body.classList.remove('alarm-flash');
          void document.body.offsetWidth; document.body.classList.add('alarm-flash');
        }
        refreshCounts();
        if (state.view === 'alerts') {
          const refresh = $('#al-refresh');
          if (refresh) refresh.textContent = 'New alerts · Refresh';
        }
        if (['overview', 'behavior', 'network', 'honeypot', 'defense', 'osint'].includes(state.view)) N.reload();
      });
      es.addEventListener('stats', (ev) => {
        if (state.stream !== es) return;
        let d = {}; try { d = JSON.parse(ev.data); } catch (e) { return; }
        setLive(true, `Live · ${d.open_alerts} open alerts · ${d.events} events`);
      });
    } catch (e) { setLive(false); }
  };
  N.disconnectStream = function () { setLive(false, 'Disconnected'); if (state.stream) { try { state.stream.close(); } catch (e) { /* ignore */ } state.stream = null; } };

  // sparkline / donut on canvas
  N.spark = function (canvas, values) {
    if (!canvas) return; const dpr = window.devicePixelRatio || 1;
    const w = canvas.clientWidth || 400, h = canvas.clientHeight || 80;
    canvas.width = w * dpr; canvas.height = h * dpr; const ctx = canvas.getContext('2d'); ctx.scale(dpr, dpr);
    ctx.clearRect(0, 0, w, h);
    const max = Math.max(1, ...values); const n = values.length;
    if (!n) return;
    ctx.strokeStyle = 'rgba(76,215,240,0.9)'; ctx.lineWidth = 1.6; ctx.beginPath();
    values.forEach((v, i) => { const x = (i / Math.max(1, n - 1)) * w; const y = h - 6 - (v / max) * (h - 14); i ? ctx.lineTo(x, y) : ctx.moveTo(x, y); });
    ctx.stroke();
    ctx.lineTo(w, h); ctx.lineTo(0, h); ctx.closePath();
    const g = ctx.createLinearGradient(0, 0, 0, h); g.addColorStop(0, 'rgba(76,215,240,0.28)'); g.addColorStop(1, 'rgba(76,215,240,0)');
    ctx.fillStyle = g; ctx.fill();
  };
  N.donut = function (canvas, parts) {
    if (!canvas) return; const dpr = window.devicePixelRatio || 1;
    const size = canvas.clientWidth || 160; canvas.width = size * dpr; canvas.height = size * dpr;
    const ctx = canvas.getContext('2d'); ctx.scale(dpr, dpr);
    const colors = { critical: '#ff5d6c', high: '#f2b24c', medium: '#58a6ff', low: '#47d7a0', informational: '#7f93a8' };
    const total = parts.reduce((a, p) => a + p.value, 0); const cx = size / 2, cy = size / 2, r = size * 0.36;
    ctx.clearRect(0, 0, size, size); let start = -Math.PI / 2;
    if (!total) { ctx.strokeStyle = '#1b2a3a'; ctx.lineWidth = 10; ctx.beginPath(); ctx.arc(cx, cy, r, 0, Math.PI * 2); ctx.stroke(); return; }
    parts.forEach((p) => {
      const angle = (p.value / total) * Math.PI * 2;
      ctx.beginPath(); ctx.arc(cx, cy, r, start, start + angle); ctx.strokeStyle = colors[p.name] || '#7f93a8';
      ctx.lineWidth = 10; ctx.lineCap = 'butt'; ctx.stroke(); start += angle;
    });
    ctx.fillStyle = '#dbe7f2'; ctx.font = '600 22px ui-sans-serif, system-ui'; ctx.textAlign = 'center'; ctx.textBaseline = 'middle';
    ctx.fillText(String(total), cx, cy - 4);
    ctx.fillStyle = '#7f93a8'; ctx.font = '10px ui-monospace, monospace'; ctx.fillText('OPEN', cx, cy + 16);
  };

  // ---------------- navigation ----------------
  const NAV = [
    { group: 'Command', items: [
      ['overview', '◈', 'Command center'], ['fusion', '◎', 'Fusion Center'], ['events', '≡', 'Events'], ['alerts', '◬', 'Alerts'], ['cases', '▣', 'Cases']] },
    { group: 'Understand', items: [
      ['assets', '⌂', 'Assets'], ['identities', '◎', 'Identities'], ['behavior', '◔', 'Behavior'],
      ['intel', '◇', 'Threat intel'], ['osint', '◍', 'OSINT & exposure'], ['hunt', '⌕', 'Hunting']] },
    { group: 'Detect & respond', items: [
      ['detections', '⚙', 'Detections'], ['artifacts', '⇪', 'Artifact import'], ['network', '⌁', 'Network monitor'],
      ['honeypot', '✕', 'Honeypot'], ['defense', '⛨', 'Defense & zero trust'], ['soar', '⟳', 'SOAR'],
      ['aia', '✦', 'AI automation'], ['ai', '✧', 'AI & MCP'], ['dlp', '▤', 'DLP'], ['agents', '⬡', 'Agents']] },
    { group: 'Posture', items: [
      ['coverage', '◉', 'Detection coverage'], ['deception', '◈', 'Deception canaries'], ['compliance', '▦', 'Compliance'], ['reports', '▧', 'Reports']] },
    { group: 'Administer', items: [
      ['users', '☺', 'Users & roles'], ['audit', '⛓', 'Audit log'], ['settings', '⚡', 'Settings'], ['help', '?', 'Manual']] },
  ];

  const visible = id => state.tier !== 'basic' || ['overview','alerts','cases','help','onboarding'].includes(id);
  const control = body => N.api('/response-safety', {method:'POST',body});
  const admin = () => state.user?.role === 'super_admin';
  const safetyLink = () => admin()? '<button class="btn tiny" data-safety>Review or undo recent automatic blocks</button>':'';
  function renderTier(s) {
    state.tier=s.tier;
    $('#tier').textContent=s.tier==='basic'?'Basic':'Advanced';
    $('#monitor-btn').hidden=s.tier==='basic';
    for(const id of ['pause-auto','auto-review']) $('#'+id).hidden=!admin();
    $('#pause-auto').textContent=s.paused?'Automation paused':'Pause automation';
  }
  async function reviewSafety(){
    const s=await N.api('/response-safety');
    renderTier(s);
    N.modal('Automatic response',`
      <p>Global automation is ${s.paused?'paused':'enabled subject to policy'}. Clearing resets the selected 60-second window. Existing blocks stay in place.</p>
      <button class="btn" data-clear="">Clear global pause</button>
      <label>All tenants per minute<input id="global-rate" type="number" min="1" value="${s.global_limit}"></label>
      <label>Default per rule<input id="rule-rate" type="number" min="1" value="${s.rule_limit}"></label>
      <button class="btn" id="rates">Save limits</button>
      ${s.rules.map(r=>`<p>${esc(r.rule)} · ${r.paused?'paused':'active'} · ${r.limit||s.rule_limit}/min <button class="btn tiny" data-clear="${esc(r.rule)}">Clear</button></p>`).join('')}
      <h3>Recent automatic blocks · current tenant</h3>
      ${s.blocks.map(b=>`<p>${esc(b.ts)} · ${esc(b.rule_key)} · ${esc(b.target)} <button class="btn tiny" data-undo="${b.seq}">Undo</button></p>`).join('')||'No blocks to reverse.'}`);
    const apply=async body=>{try{await control(body);await reviewSafety();}catch(e){N.toast(e.message,'bad');}};
    $('#rates').onclick=()=>apply({operation:'configure',global_limit:$('#global-rate').valueAsNumber,rule_limit:$('#rule-rate').valueAsNumber});
    document.querySelectorAll('[data-clear]').forEach(b=>b.onclick=()=>confirm('Reset this window and allow policy-based automation again?')&&apply({operation:'clear',rule:b.dataset.clear}));
    document.querySelectorAll('[data-undo]').forEach(b=>b.onclick=()=>confirm('Restore the local policy before this block?')&&apply({operation:'undo',seq:Number(b.dataset.undo)}));
  }
  document.addEventListener('click',async e=>{
    try{
      if(e.target.closest('[data-safety],#auto-review')) await reviewSafety();
      if(e.target.closest('#pause-auto')){
        await control({operation:'pause'});
        $('#pause-auto').textContent='Automation paused';
        N.toast('Automatic response paused across tenants. Review existing blocks in Safety.');
      }
      if(e.target.closest('#tier')){
        await control({operation:'tier',tier:state.tier==='basic'?'advanced':'basic'});
        renderTier(await N.api('/response-safety'));
        N.reload();
      }
    }catch(err){N.toast(err.message,'bad');}
  });

  function renderNav() {
    const counts = state.counts || {};
    $('#nav').innerHTML = NAV.map(g=>({...g,items:g.items.filter(([id])=>visible(id))})).filter(g=>g.items.length).map((g) =>
      `<div class="nav-group">${esc(g.group)}</div>` + g.items.map(([id, ico, label]) => {
        const c = id === 'alerts' && counts.open_alerts ? `<span class="count">${counts.open_alerts}</span>` : '';
        return `<a href="#/${id}" class="${state.view === id ? 'active' : ''}" data-nav="${id}" ${state.view === id ? 'aria-current="page"' : ''}><span class="ico">${N.icon(id)}</span>${esc(label)}${c}</a>`;
      }).join('')).join('');
  }

  function setView(view, params) {
    if (!visible(view) || !N.views[view]) view = 'overview';
    if (N.feedback) N.feedback.opens++;
    state.view = view; state.params = params || {};
    renderNav();
    const meta = N.views[view];
    $('#crumb-section').textContent = meta.title || view;
    // Late responses must write only to the view that started the request.
    const previous = $('#main');
    const main = previous.cloneNode(false);
    previous.replaceWith(main);
    main.innerHTML = `<div class="card"><span class="muted">Loading…</span></div>`;
    if (state.timer) { clearInterval(state.timer); state.timer = null; }
    Promise.resolve().then(() => meta.render(main, state.params)).then(() => {
      if (main.isConnected) N.enhance(view, main);
      if (main.isConnected && $('#modal').hidden) main.focus({ preventScroll: true });
    }).catch((err) => {
      if (!main.isConnected) return;
      main.innerHTML = `<div class="card"><h2>Could not load this view</h2><p class="muted">${esc(err.message)}</p>
        <button class="btn" data-retry>Retry</button></div>`;
      if(N.feedback) N.feedback.failures++;
      const b = main.querySelector('[data-retry]'); if (b) b.addEventListener('click', () => setView(view, params));
    });
  }
  N.reload = () => setView(state.view, state.params);

  async function refreshCounts() {
    try { const ov = await N.api('/overview'); state.counts = ov.stats;
      renderNav();  const rs = $('#rail-status');
      if (rs && ov.stats.metrics && ov.stats.metrics.dropped > 0) {
        rs.innerHTML = `<span class="dot warn"></span> ${ov.stats.metrics.dropped} events dropped`;
      }
    } catch (e) { /* non-fatal */ }
  }
  N.refreshCounts = refreshCounts;

  // ---------------- alert sound (WebAudio, no external file) ----------------
  let audioCtx = null;
  N.soundEnabled = () => { try { return localStorage.getItem('nyx4r4.sound') !== 'off'; } catch (e) { return true; } };
  N.alertSound = function (severity) {
    if (!N.soundEnabled()) return;
    try {
      const AC = window.AudioContext || window.webkitAudioContext; if (!AC) return;
      audioCtx = audioCtx || new AC();
      if (audioCtx.state === 'suspended') { try { audioCtx.resume(); } catch (e) { /* ignore */ } }
      const now = audioCtx.currentTime;
      const beeps = String(severity).toLowerCase() === 'critical' ? [0, 0.22, 0.44, 0.66] : [0, 0.25];
      beeps.forEach((offset) => {
        const osc = audioCtx.createOscillator(); const gain = audioCtx.createGain();
        osc.type = 'square'; osc.frequency.value = String(severity).toLowerCase() === 'critical' ? 880 : 660;
        gain.gain.setValueAtTime(0.0001, now + offset);
        gain.gain.exponentialRampToValueAtTime(0.12, now + offset + 0.02);
        gain.gain.exponentialRampToValueAtTime(0.0001, now + offset + 0.16);
        osc.connect(gain); gain.connect(audioCtx.destination);
        osc.start(now + offset); osc.stop(now + offset + 0.18);
      });
    } catch (e) { /* audio may be blocked until a user gesture */ }
  };
  N.toggleSound = function () {
    const next = !N.soundEnabled();
    try { localStorage.setItem('nyx4r4.sound', next ? 'on' : 'off'); } catch (e) { /* ignore */ }
    const b = document.getElementById('sound-btn'); if (b) b.textContent = next ? '🔔' : '🔕';
    N.toast('Alert sound ' + (next ? 'on' : 'off'), 'ok');
    if (next) N.alertSound('high');
  };

  // ---------------- live telemetry strip ----------------
  function fmtBytes(n) {
    let v = Number(n || 0); if (!Number.isFinite(v) || v <= 0) return '0 B';
    const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB'];
    let i = 0;
    while (v >= 1024 && i < units.length - 1) { v /= 1024; i++; }
    return v.toFixed(i === 0 ? 0 : 1) + ' ' + units[i];
  }
  N.loadTelemetry = async function () {
    const el = document.getElementById('telemetry-strip'); if (!el || !state.user) return;
    const user = state.user;
    try {
      const t = await N.api('/telemetry'); const r = t.resources; const b = t.backups;
      const diskCls = r.disk_percent > 85 ? 'bad' : r.disk_percent > 70 ? 'warn' : 'ok';
      if (user !== state.user) return;
      const hot = b.hot; const cold = b.cold;
      const model = !t.ai.reachable ? 'offline' : !t.ai.model ? 'unconfigured'
        : t.ai.model_installed ? t.ai.model : 'model missing';
      el.innerHTML = [
        `<span class="t-item ${diskCls}"><span class="dot"></span>Disk <b>${esc(r.disk_percent)}%</b> · ${fmtBytes(r.disk_free)} free</span>`,
        `<span class="t-item">MEM <b>${r.memory_percent != null ? esc(r.memory_percent) + '%' : '—'}</b> · CPU <b>${esc(r.cpu_count || '—')}</b>${r.load_average ? ' · load ' + esc(Number(r.load_average[0]).toFixed(2)) : ''}</span>`,
        `<span class="t-item">Data <b>${fmtBytes(r.data_dir_bytes)}</b> · DB <b>${fmtBytes(r.database_bytes)}</b></span>`,
        `<span class="t-item ${hot.count ? 'ok' : 'warn'}">Local backups <b>${esc(hot.count)}</b></span>`,
        `<span class="t-item ${cold.count ? 'ok' : 'warn'}">Cold backups <b>${cold.exists ? esc(cold.count) : esc(cold.status.replaceAll('_', ' '))}</b></span>`,
        `<span class="t-item ${t.ai.reachable && t.ai.model_installed ? 'ok' : 'warn'}">AI <b>${esc(model)}</b></span>`,
        `<span class="t-item ${t.honeypot_hits ? 'bad' : ''}">Honeypot hits <b>${esc(t.honeypot_hits)}</b></span>`,
        `<a class="t-item" href="#/settings" title="Storage, backups and network settings">⚙ Storage &amp; backups</a>`,
      ].join('');
    } catch (e) { if (user === state.user) el.innerHTML = '<span class="t-item warn">Telemetry unavailable</span>'; }
  };
  setInterval(() => { if (state.user && !document.hidden) N.loadTelemetry(); }, 30000);

  // ---------------- multi-monitor manager ----------------
  N.openMonitors = function () {
    const views = Object.entries(N.views).filter(([id]) => !['onboarding', 'help'].includes(id)).map(([id, v]) => [id, v.title || id]);
    const presets = [
      ['SOC wall — Command + Alerts', ['overview', 'alerts']],
      ['Network wall — Network + Honeypot', ['network', 'honeypot']],
      ['Detect wall — Events + Detections', ['events', 'detections']],
      ['Triage wall — Alerts + Cases + AI', ['alerts', 'cases', 'ai']],
    ];
    N.modal('Monitor & Command Center', `
      <p class="small muted">Open a view in its own window, then drag that window to any monitor. The layout scales for wall screens. Use presentation mode to hide the sidebar on a dedicated display.</p>
      <div class="row" style="margin:8px 0 12px"><button class="btn tiny ${document.body.classList.contains('presentation') ? 'primary' : ''}" id="mon-present">Presentation mode</button><button class="btn tiny ghost" id="mon-refresh">Refresh telemetry</button></div>
      <h3>One view on another monitor</h3><div class="monitor-grid" style="margin-top:8px">${views.map(([id, title]) => `<button class="monitor-preset" data-mon-view="${esc(id)}"><strong>${esc(title)}</strong><span class="hint-inline">Open on a separate screen</span></button>`).join('')}</div>
      <h3 style="margin-top:14px">Preset walls</h3><div class="monitor-grid" style="margin-top:8px">${presets.map(([label, ids], i) => `<button class="monitor-preset" data-mon-preset="${i}"><strong>${esc(label)}</strong><span class="hint-inline">Open ${ids.length} windows</span></button>`).join('')}</div>`,
      [{ label: 'Close', kind: 'primary' }]);
    const openView = (id, present) => {
      const url = location.origin + (present ? '/?present=1' : '/') + '#/' + id;
      const w = window.open(url, 'nyx4r4-' + id + '-' + Date.now(), 'width=1280,height=900');
      if (!w) N.toast('Allow pop-ups to open a separate monitor window', 'bad');
    };
    document.querySelectorAll('[data-mon-view]').forEach((b) => b.addEventListener('click', () => openView(b.dataset.monView, true)));
    document.querySelectorAll('[data-mon-preset]').forEach((b) => b.addEventListener('click', () => {
      const p = presets[Number(b.dataset.monPreset)]; if (p) p[1].forEach((id) => openView(id, true));
    }));
    const mp = document.getElementById('mon-present'); if (mp) mp.addEventListener('click', () => {
      document.body.classList.toggle('presentation'); mp.classList.toggle('primary');
    });
    const mr = document.getElementById('mon-refresh'); if (mr) mr.addEventListener('click', () => N.loadTelemetry());
  };

  // ---------------- agent management requires sign-in ----------------
  N.openAgentInstall = function () {

    N.modal('Install RAVXOR NYXARA Agent', `
      <p class="small muted">Choose the endpoint operating system. The installer downloads the agent from this server, enrols this host with a single-use token, and starts the agent service. The token cannot be used on a second device.</p>
      <label>Operating system</label><select id="ai-os"><option value="linux">Linux</option><option value="windows">Windows</option><option value="macos">macOS</option></select>
      <details><summary>Custom settings</summary><label>Server URL (leave blank for configured server)</label><input id="ai-url" placeholder="https://soc.example:9999">
      <label>Collection</label><select id="ai-collection"><option value="standard">Standard sensors</option><option value="inventory">Inventory and heartbeat only</option><option value="minimal">Heartbeat only</option></select><label>Tags (comma separated)</label><input id="ai-tags" placeholder="branch, laptops">
      <label>Hostname (optional — auto-detected by the agent)</label><input id="ai-host" placeholder="leave empty to use the endpoint hostname">
      <label>Client mode</label><select id="ai-mode"><option value="dynamic">Dynamic — keep sending logs if the IP changes</option><option value="static">Static — bind this host to its current IP</option></select>
      </details><p class="hint">Keep the generated file private. It contains a single-use credential. Verify the signature before running it.</p>
      <div id="ai-script-out"></div>`, [
      { label: 'Close', kind: 'ghost' },
      { label: 'Build installer', kind: 'primary', onClick: async () => {
        try {
          const r = await N.api('/agents/install', { method: 'POST', body: {
            platform: document.getElementById('ai-os').value, collection: document.getElementById('ai-collection').value, tags: document.getElementById('ai-tags').value.split(',').map(x=>x.trim()).filter(Boolean),
            server_url: document.getElementById('ai-url').value.trim(), hostname: document.getElementById('ai-host').value.trim(),
            mode: document.getElementById('ai-mode').value } });
          const out = document.getElementById('ai-script-out');
          if (out) {
            out.innerHTML = `<div class="callout"><strong>${esc(r.filename)}</strong><br>Target: ${esc(r.server_url)} · Expires: ${esc(r.expires_at)}<br>Run after verification: ${esc(r.command)}<br>Signing key SHA-256: ${esc(r.signing_key_sha256)}</div>`;
            const row = document.createElement('div'); row.className = 'row'; row.style.marginTop = '8px';
            const dl = document.createElement('button'); dl.className = 'btn tiny primary'; dl.textContent = 'Download ' + r.filename;
            for (const [suffix,content] of [['.sig.b64',r.signature],['.pub.pem',r.public_key]]) { const btn=document.createElement('button'); btn.className='btn tiny'; btn.textContent='Download '+suffix; btn.onclick=()=>{const a=document.createElement('a'); a.href=URL.createObjectURL(new Blob([content])); a.download=r.filename+suffix;a.click();setTimeout(()=>URL.revokeObjectURL(a.href),3000);};row.appendChild(btn); }
            row.prepend(dl); out.appendChild(row);
            dl.onclick=()=>{const a=document.createElement("a"); a.href=URL.createObjectURL(new Blob([r.script]));a.download=r.filename;a.click();setTimeout(()=>URL.revokeObjectURL(a.href),3000);};
          }
          N.toast('Installer ready — download and run it on the host', 'ok'); return true;
        } catch (e) { N.toast(e.message, 'bad'); return true; }
      } },
    ]);
  };


  // ---------------- auth ----------------
  function showAuth(mode) {
    $('#auth-hint').classList.add('hidden');
    $('#app').classList.add('hidden'); $('#auth-screen').classList.remove('hidden');
    $('#login-form').classList.toggle('hidden', mode === 'mfa');
    $('#mfa-form').classList.toggle('hidden', mode !== 'mfa');
    $('#auth-title').textContent = mode === 'mfa' ? 'Two-factor verification' : 'Sign in';
    $('#auth-sub').textContent = mode === 'mfa'
      ? 'Enter the 6-digit code from your authenticator, or a recovery code.'
      : 'Use the account and one-time password from your installer summary.';
  }

  async function afterLogin(data) {
    state.csrf = data.csrf; state.user = data.user;
    if (data.must_change_password || data.user.must_change_password) {
      showAuth('login'); $('#auth-screen').classList.add('hidden');
      passwordModal(true);
      return;
    }
    await enterApp();
  }

  function passwordModal(forced) {
    N.modal(forced ? 'Set a new password' : 'Change password', `
      <p class="muted">${forced ? 'Replace your temporary password before continuing.' : 'Use at least 12 characters with upper case, lower case, and a digit.'}</p>
      <label>Current password</label><input id="pw-cur" type="password" autocomplete="current-password">
      <label>New password</label><input id="pw-new" type="password" autocomplete="new-password">
      <div class="strength" aria-hidden="true"><span id="pw-bar"></span></div>
      <p class="hint" id="pw-strength">Use 12+ characters with upper case, lower case, a digit, and a symbol.</p>
      <label>Confirm new password</label><input id="pw-new2" type="password" autocomplete="new-password">
      <p class="hint" id="pw-msg"></p>`, [
      { label: 'Save password', kind: 'primary', onClick: async () => {
        const cur = $('#pw-cur').value, nw = $('#pw-new').value, nw2 = $('#pw-new2').value;
        if (nw !== nw2) { $('#pw-msg').textContent = 'The two new passwords do not match.'; return true; }
        try {
          await N.api('/auth/password', { method: 'POST', body: { current_password: cur, new_password: nw } });
          N.toast('Password changed', 'ok');
          if (state.user) state.user.must_change_password = false;
          await enterApp();
        } catch (e) { $('#pw-msg').textContent = e.message; return true; }
      } },
      ...(forced ? [{ label: 'Sign out', kind: 'ghost', onClick: signOut }] : []),
    ], forced);
    $('#pw-cur').focus();
    const pw = $('#pw-new');
    if (pw) pw.addEventListener('input', () => {
      const v = pw.value; let score = 0;
      if (v.length >= 12) score++; if (v.length >= 16) score++;
      if (/[a-z]/.test(v) && /[A-Z]/.test(v)) score++;
      if (/\d/.test(v)) score++; if (/[^A-Za-z0-9]/.test(v)) score++;
      const pct = Math.min(100, score * 20);
      const bar = $('#pw-bar'); if (bar) { bar.style.width = pct + '%'; bar.dataset.score = String(score); }
      const msg = $('#pw-strength');
      if (msg) msg.textContent = ['Very weak', 'Weak', 'Fair', 'Good', 'Strong', 'Very strong'][score] +
        ' — 12+ characters with mixed case, a digit, and a symbol is the minimum.';
    });
  }

  function mfaSetupModal(force) {
    force = Boolean(force && state.user.require_mfa);
    return N.api('/auth/mfa/enroll', { method: 'POST', body: {} }).then((d) => {
      N.modal('Set up a rotating login code (TOTP)', `
        <p class="muted">Add this secret to your authenticator app (Google Authenticator, Aegis, 1Password, or any TOTP app). Then enter the current 6-digit code.</p>
        <div class="callout"><strong>Secret:</strong> <span class="mono" id="mfa-secret">${esc(d.secret)}</span>
          <button class="btn tiny" id="mfa-copy">Copy</button></div>
        <p class="small muted" style="margin-top:10px">Provisioning URI (for QR generation on a trusted device):</p>
        <pre class="pre">${esc(d.otpauth)}</pre>
        <label>Code from authenticator</label><input id="mfa-confirm-code" inputmode="numeric" placeholder="123456">
        <div id="mfa-recovery"></div>`, [
        force ? { label: 'Sign out', onClick: signOut } : { label: 'Cancel', kind: 'ghost' },
        { label: 'Confirm enrolment', kind: 'primary', onClick: async () => {
          try {
            const r = await N.api('/auth/mfa/confirm', { method: 'POST', body: { code: $('#mfa-confirm-code').value } });
            N.modal('Save your recovery codes', `<div class="callout warn"><strong>Recovery codes (shown once):</strong><br><span class="mono">${r.recovery_codes.map(esc).join('<br>')}</span></div>`, [{ label: 'Done', kind: 'primary', onClick: () => force ? enterApp() : N.reload() }], true);
            N.toast('MFA enabled. Store the recovery codes now.', 'ok');
            state.user.mfa_enabled = true;
            return true;
          } catch (e) { N.toast(e.message, 'bad'); return true; }
        } },
      ], force);
      const c = $('#mfa-copy'); if (c) c.addEventListener('click', () => N.copy(d.secret));
    }).catch((e) => {
      if (!force) return N.toast(e.message, 'bad');
      N.modal('MFA setup unavailable', '<p>' + esc(e.message) + '</p>', [
        { label: 'Sign out', onClick: signOut },
        { label: 'Retry', onClick: () => mfaSetupModal(true) },
      ], true);
    });
  }

  async function enterApp() {
    $('#auth-screen').classList.add('hidden'); $('#app').classList.remove('hidden');
    try {
      const me = await N.api('/auth/me'); state.user = me.user; state.csrf = me.csrf;
    } catch (e) { showAuth('login'); return; }
    const u = state.user;
    if (u.require_mfa && !u.mfa_enabled) {
      $('#app').classList.add('hidden');
      return mfaSetupModal(true);
    }
    const pref = await N.api('/display').catch(() => ({}));
    if (u !== state.user) return;
    const safety=await N.api('/response-safety').catch(()=>({tier:'advanced'}));
    if(u!==state.user)return;
    renderTier(safety);
    display(pref);
    $('#user-label').textContent = u.email.split('@')[0];
    $('#avatar').textContent = (u.email[0] || 'A').toUpperCase();
    const set = await N.api('/setup/state').catch(() => null); state.setup = set;
    if (set) $('#org-name').textContent = set.organization || 'Ravxor';
    const hash = (location.hash || '#/overview').replace(/^#\/?/, '').split('?')[0] || 'overview';
    state.view = N.views[hash] ? hash : 'overview';
    await refreshCounts();  N.connectStream(); N.loadTelemetry();
    const sb = document.getElementById('sound-btn'); if (sb) sb.textContent = N.soundEnabled() ? '🔔' : '🔕';
    if (!set || !set.setup_complete) { setView('onboarding'); return; }
    if (state.view === 'onboarding') {
      state.view = 'overview';
      history.replaceState(null, '', '#/overview');
    }
    if (!u.mfa_enabled && sessionStorage.getItem('nyx4r4.mfa.later.' + u.id) !== '1') {
      N.modal('Protect your account', `<p class="muted">MFA is not enabled on your account. Enrol an authenticator now to protect the console.</p>`, [
        { label: 'Later', kind: 'ghost', onClick: () => { try { sessionStorage.setItem('nyx4r4.mfa.later.' + u.id, '1'); } catch (e) { /* private mode */ } } },
        { label: 'Enrol MFA', kind: 'primary', onClick: () => mfaSetupModal() },
      ]);
    }
    setView(state.view);
  }

  // ---------------- onboarding view ----------------
  N.views.onboarding = { title: 'First-run setup', async render(root) {
    const s = await N.api('/onboarding/status'); const st = await N.api('/setup/state');
    const steps = [
      ['Change the one-time password', s.password_changed, 'btn-pw', 'Change password'],
      ['Set up a rotating login code (TOTP)', s.mfa_enrolled, 'btn-mfa', 'Enrol MFA'],
      ['Confirm organization and site', s.setup_complete, 'btn-org', 'Confirm organization'],
      ['Enrol the first agent', s.agent_enrolled, 'btn-agent', 'Build installer'],
      ['Review the baseline detections', s.detections_published, 'btn-rules', 'Open detections'],
      ['Review retention and notifications', false, 'btn-settings', 'Open settings'],
    ];
    root.innerHTML = N.pageHead('Welcome to RAVXOR NYXARA', 'Six short steps take you from a fresh install to a monitored environment.') + `
      <div class="split"><div class="card hero">
        <div class="eyebrow">Onboarding checklist</div>
        <div class="step-list" style="margin-top:14px">
          ${steps.map(([label, done, act, btn], i) => `<div class="step-item ${done ? 'done' : ''}">
            <span class="n">${done ? '✓' : i + 1}</span>
            <div style="flex:1"><div>${esc(label)}</div>
              ${done ? '' : `<button class="btn tiny" data-onboard="${act}" style="margin-top:6px">${esc(btn)}</button>`}</div>
          </div>`).join('')}
        </div>
      </div>
      <div class="stack">
        <div class="card"><h3>Installer one-time password</h3>
          <p class="small muted">The password is in a 0600 file on the server. It is deleted after the first password change.</p>
          <pre class="pre">${esc(st.initial_password_file)}</pre></div>
        <div class="card"><h3>Setup guide</h3><p id="intent-hint">${intentText()}</p><button class="btn" data-onboard="guide">Choose deployment</button></div>
        <div class="card"><h3>Safe defaults</h3>
          <ul class="small muted" style="padding-left:18px;margin:0">
            <li>Console binds to 127.0.0.1 until you configure a proxy or TLS.</li>
            <li>Open Detection coverage to compare rule mappings with synthetic replay.</li>
            <li>Playbooks run in dry-run mode until you approve execution.</li>
            <li>No telemetry leaves this server by default.</li>
          </ul></div>
      </div></div>`;
    root.querySelectorAll('[data-onboard]').forEach((b) => b.addEventListener('click', async () => {
      const a = b.dataset.onboard;
      if (a === 'guide') preferences();
      if (a === 'btn-pw') passwordModal(true);
      if (a === 'btn-mfa') mfaSetupModal(true);
      if (a === 'btn-rules') { location.hash = '#/detections'; }
      if (a === 'btn-settings') { location.hash = '#/settings'; }
      if (a === 'btn-org') {
        N.modal('Confirm organization', `<label>Organization name</label><input id="org-input" value="${esc(st.organization || '')}">
          <p class="hint">This name appears in reports, cases, and notifications.</p>`, [
          { label: 'Cancel', kind: 'ghost' },
          { label: 'Save', kind: 'primary', onClick: async () => {
            try {
              await N.api('/setup/complete', { method: 'POST', body: { organization: $('#org-input').value || 'Ravxor', admin_email: state.user.email, admin_name: state.user.username, password: '' } });
              N.toast('Organization saved', 'ok'); state.setup.setup_complete = true; enterApp();
            } catch (e) { N.toast(e.message, 'bad'); return true; }
          } },
        ]);
      }
      if (a === 'btn-agent') N.openAgentInstall();
    }));
  } };

  // ---------------- overview ----------------
  N.views.overview = { title: 'Command center', async render(root) {
    const [ov, alerts, allAlerts] = await Promise.all([N.api('/overview'), N.api('/alerts?limit=8'), N.api('/alerts?limit=200')]);
    state.counts = ov.stats;
    const ruleCounts = {};
    (allAlerts.alerts || []).forEach((a) => { ruleCounts[a.rule_key] = (ruleCounts[a.rule_key] || 0) + 1; });
    const topRules = Object.entries(ruleCounts).sort((a, b) => b[1] - a[1]).slice(0, 5);
    const topMax = Math.max(1, ...topRules.map((r) => r[1]));
    const s = ov.stats; const sevParts = ['critical', 'high', 'medium', 'low', 'informational'].map((k) => ({ name: k, value: s.by_severity[k] || 0 }));
    const series = ov.event_series.map((r) => r.c);
    const maxSeries = Math.max(24, series.length);
    const cov = ov.coverage;
    root.innerHTML = N.pageHead('Command center', 'The live security picture: intake, risk, coverage, and what needs a human now.',
      `<span id="stream-status" role="status"></span><button class="btn ghost" id="ov-export">Export alerts CSV</button>`) + `
      <div class="grid cols-4">
        ${kpi('Open alerts', s.open_alerts, `${s.alerts} total`, 'amber')}
        ${kpi('Events retained', s.events, `${s.assets} assets · ${s.identities} identities`, '')}
        ${kpi('Detection coverage', cov.coverage_percent + '%', `${cov.covered}/${cov.total} mapped techniques`, 'violet')}
        ${kpi('Agents online', s.agents_online, `${s.agents} total registrations`, '')}
      </div>
      <div class="split" style="margin-top:14px">
        <div class="stack">
          <div class="card"><div class="spread"><h3>Event volume (hourly)</h3><span class="hint-inline">${series.length} active hour${series.length === 1 ? '' : 's'}</span></div>
            <canvas id="spark" style="width:100%;height:90px;display:block;margin-top:8px"></canvas>
            ${series.length === 0 ? '<p class="small muted">No events yet. Enrol an agent or send a test event through the API.</p>' : ''}</div>
          <div class="card"><div class="spread"><h3>Highest-risk alerts</h3><a href="#/alerts" class="small">Open alert queue →</a></div>
            ${alerts.alerts.length ? `<div class="table-wrap"><table><thead><tr><th>Risk</th><th>Alert</th><th>Severity</th><th>Status</th><th>Last seen</th></tr></thead><tbody>
              ${alerts.alerts.map((a) => `<tr><td class="mono">${a.risk_score.toFixed(1)}</td>
                <td><span class="link" data-open-alert="${esc(a.id)}">${esc(a.title)}</span></td>
                <td>${N.badge(a.severity)}</td><td>${esc(a.status.replace('_', ' '))}</td><td class="small muted">${fmtAgo(a.last_seen)}</td></tr>`).join('')}
            </tbody></table></div>` : N.empty('No alerts yet', 'Alerts appear after matching events reach the detection engine.')}</div>
        </div>
        <div class="stack">
          <div class="card"><h3>Open alerts by severity</h3>
            <div class="row" style="gap:16px;margin-top:10px"><canvas id="donut" style="width:150px;height:150px"></canvas>
              <div class="stack" style="gap:6px;flex:1">${sevParts.map((p) => `<div class="spread small"><span>${N.badge(p.name)}</span><span class="mono">${p.value}</span></div>`).join('')}</div></div></div>
          <div class="card"><h3>Detection coverage</h3><p class="small muted">Check mapped techniques and gaps. Use Detection studio to replay local examples.</p><a href="#/coverage">Review coverage →</a></div>
          <div class="card"><h3>Top detection rules</h3>
            ${topRules.length ? topRules.map(([k, c]) => `<div class="bar-row"><span class="mono small">${esc(k)}</span><span class="bar"><i style="width:${Math.round((c / topMax) * 100)}%"></i></span><span class="mono small">${c}</span></div>`).join('') : '<p class="small muted">No alerts yet.</p>'}</div>
          <div class="card"><h3>Recent activity</h3>
            ${ov.activity.length ? `<div class="timeline">${ov.activity.slice(0, 8).map((a) => `<div class="item"><span class="t">${fmtAgo(a.ts)}</span><span><span class="mono">${esc(a.action)}</span><br><span class="faint">${esc(a.actor || 'system')}</span></span></div>`).join('')}</div>` : '<p class="small muted">No activity yet.</p>'}</div>
        </div>
      </div>`;
    N.spark($('#spark'), series.length ? series : [0, 0]);
    N.donut($('#donut'), sevParts);
    paintStreamBadge();
    const ovExport = $('#ov-export');
    if (ovExport) ovExport.addEventListener('click', () => N.download('/export/alerts.csv', 'nyx4r4-alerts.csv'));
    root.querySelectorAll('[data-open-alert]').forEach((el) => el.addEventListener('click', () => openAlert(el.dataset.openAlert)));
  } };
  function kpi(label, value, sub, cls) {
    return `<div class="card kpi ${cls || ''}"><div class="label">${esc(label)}</div><div class="value">${esc(value)}</div><div class="sub">${esc(sub)}</div></div>`;
  }

  // ---------------- alert detail ----------------
  async function openAlert(id) {
    try {
      const a = await N.api('/alerts/' + encodeURIComponent(id));
      const breakdown = a.risk_breakdown || {};
      const factors = (breakdown.factors || []).map((f) => `<div class="item"><span class="muted">${esc(f)}</span></div>`).join('');
      const html = `
        <div class="row">${N.badge(a.severity)} <span class="chip">${esc(a.status.replace('_', ' '))}</span>
          <span class="chip cyan">risk ${a.risk_score.toFixed(1)}</span><span class="hint-inline">count ${a.count} · first ${fmtTime(a.first_seen)}</span></div>
        <p style="margin-top:12px">${esc(a.explanation)}</p>
        <div class="grid cols-2" style="margin:12px 0">
          <div class="card"><div class="eyebrow">Entity</div>${Object.entries(a.entity || {}).map(([k, v]) => `<div class="spread small"><span class="muted">${esc(k)}</span><span class="mono">${esc(v)}</span></div>`).join('') || '<span class="muted small">none</span>'}</div>
          <div class="card"><div class="eyebrow">ATT&amp;CK</div><div class="row" style="margin-top:6px">${(a.attack || []).map((t) => `<span class="chip">${esc(t)}</span>`).join('') || '<span class="muted small">unmapped</span>'}</div>
          <div class="eyebrow" style="margin-top:10px">Rule</div><span class="mono small">${esc(a.rule_key)}</span></div>
        </div>
        <h3>Risk breakdown</h3><div class="breakdown">${factors}</div>
        <div class="take-action-bar"><strong>Owner</strong> ${esc(a.assignee || 'Unassigned')}
          ${a.can_investigate && ['new','triaged','investigating'].includes(a.status) && (!a.assignee || a.assignee === state.user.email)
            ? `<button class="btn tiny" id="alert-owner">${a.assignee ? 'Release to queue' : 'Claim alert'}</button>` : ''}
        </div>
        ${a.can_respond ? '<p class="hint">Use Run a playbook to preview containment and request independent approval.</p>' : ''}
        ${a.can_investigate ? `<div class="row" style="margin:14px 0">
          <button class="btn tiny" data-a="triaged">Triage</button>
          <button class="btn tiny" data-a="investigating">Investigating</button>
          <button class="btn tiny" data-a="resolved">Resolve</button>
          <button class="btn tiny" data-a="false_positive">False positive</button>
          <button class="btn tiny primary" data-a="case">Open case</button>
          <button class="btn tiny accent" data-a="ai">✧ Explain with AI</button>
        </div>` : ''}
        <div class="row" style="margin:-4px 0 12px">
          <button class="btn tiny ghost" data-pivot="hunt">Hunt this entity</button>
          <button class="btn tiny ghost" data-pivot="assets">Open asset</button>
          <button class="btn tiny ghost" data-pivot="soar">Run a playbook</button>
        </div>
        <div class="card"><div class="eyebrow">Linked events (${a.events.length})</div>
          ${a.events.slice(0, 6).map((e) => `<details style="margin-top:8px"><summary class="small mono">#${e.id} ${esc(e.event_type)} · ${fmtTime(e.ts)}</summary>${N.pre(e.raw)}</details>`).join('') || '<p class="small muted">No linked events retained.</p>'}</div>
        ${a.rule ? `<h3 style="margin-top:16px">Rule definition</h3>${N.pre(a.rule.yaml)}` : ''}`;
      N.drawer(a.title, html + '<p>Detection · '+(a.clock?.detect_seconds??'—')+' s / Resolution · '+(a.clock?.resolve_seconds??'—')+' s</p>'+safetyLink());
      const body = $('#drawer-body');
      const refreshQueue = () => { if (state.view === 'alerts') $('#al-refresh')?.click(); };
      $('#alert-owner')?.addEventListener('click', async () => {
        const path = '/alerts/' + encodeURIComponent(a.id);
        try {
          if (a.assignee) {
            const note = prompt('Handoff note for the audit log');
            if (!note?.trim()) return;
            await N.api(path, {method:'PATCH', body:{assignee:'', note, expected_owner:a.assignee}});
          } else await N.api(path + '/claim', {method:'POST'});
          N.closeDrawer(); refreshQueue();
          N.toast(a.assignee ? 'Released to queue' : 'Assigned to you', 'ok');
        } catch (e) { N.toast(e.message, 'bad'); }
      });
      body.querySelectorAll('[data-pivot]').forEach((b) => b.addEventListener('click', () => {
        const host = (a.entity || {}).host || (a.entity || {}).ip || '';
        if (b.dataset.pivot === 'hunt') { N.state.huntSeed = host; location.hash = '#/hunt'; }
        if (b.dataset.pivot === 'assets') { N.state.assetSeed = host; location.hash = '#/assets'; }
        if (b.dataset.pivot === 'soar') {
          const match=[[/phish/i,'pb-phishing-triage'],[/ransom/i,'pb-ransomware'],[/malware/i,'pb-malware-containment'],[/auth|brute|password/i,'pb-bruteforce-response'],[/exfil/i,'pb-exfiltration'],[/lateral/i,'pb-lateral'],[/dns/i,'pb-dns'],[/cloud/i,'pb-cloud'],[/insider/i,'pb-insider']];
          const library=['vault-integrity','snapshot-boundary','workload-access','build-integrity','object-exposure'];
          const offset=Number(/^nyx-(\d+)$/.exec(a.rule_key)?.[1])-1236;
          const family=library[Math.floor(offset/2)];
          N.suggestion=family?'pb-'+family:(match.find(([re])=>re.test(a.title))?.[1]||'');
          location.hash = '#/soar';
        }
      }));
      body.querySelectorAll('[data-a]').forEach((b) => b.addEventListener('click', async () => {
        const act = b.dataset.a;
        if (act === 'ai') {
          N.modal('AI explanation', '<p class="muted small">Asking the configured local model. A CPU-only model can take 30–120 seconds. If no model is available, a deterministic summary is shown.</p><div id="ai-out" class="pre" style="white-space:pre-wrap">Working…</div>', [
            { label: 'Close', kind: 'ghost' },
            { label: 'Copy', onClick: () => { const t = $('#ai-out'); if (t) N.copy(t.textContent); return true; } },
          ]);
          try {
            const r = await N.api('/ai/assist', { method: 'POST', body: { task: 'explain_alert', alert_id: a.id } });
            const out = $('#ai-out'); if (!out) return;
            out.textContent = r.content;
            const meta = document.createElement('p');
            meta.className = 'hint-inline';
            meta.textContent = (r.fallback ? 'Deterministic fallback (no model). ' : 'Model: ' + (r.model || 'unknown') + '. ') + (r.disclaimer || '');
            out.after(meta);
          } catch (e) { const out = $('#ai-out'); if (out) out.textContent = e.message; }
          return;
        }
        if (act === 'case') {
          N.modal('Open case from alert', `<label>Case title</label><input id="case-title" value="${esc(a.title)}">
            <label>Severity</label><select id="case-sev"><option>medium</option><option>high</option><option>critical</option><option>low</option></select>
            <p class="hint">The alert is linked and marked investigating.</p>`, [
            { label: 'Cancel', kind: 'ghost' },
            { label: 'Create case', kind: 'primary', onClick: async () => {
              try { const r = await N.api('/incidents', { method: 'POST', body: { title: $('#case-title').value, severity: $('#case-sev').value, alert_ids: [a.id] } });
                N.toast('Case ' + r.case_no + ' created', 'ok'); N.closeDrawer(); refreshCounts(); N.reload();
              } catch (e) { N.toast(e.message, 'bad'); return true; }
            } },
          ]);
          return;
        }
        let note = null;
        if (['resolved', 'false_positive'].includes(act)) note = prompt('Add a short closure note:');
        if (['resolved', 'false_positive'].includes(act) && !note) return;
        try { await N.api('/alerts/' + a.id, { method: 'PATCH', body: { status: act, note } }); N.toast('Alert updated', 'ok'); openAlert(a.id); refreshCounts(); refreshQueue(); }
        catch (e) { N.toast(e.message, 'bad'); }
      }));
    } catch (e) { N.toast(e.message, 'bad'); }
  }
  N.openAlert = openAlert;

  // ---------------- events ----------------
  N.views.events = { title: 'Live event stream', async render(root) {
    async function load(q = '', cat = '') {
      const data = await N.api('/events?limit=100' + (q ? '&q=' + encodeURIComponent(q) : '') + (cat ? '&category=' + encodeURIComponent(cat) : ''));
      const body = $('#ev-body');
      body.innerHTML = data.events.length ? data.events.map((e) => `<tr>
        <td class="mono small">${fmtTime(e.ts)}</td><td>${N.badge(e.category)}</td><td class="mono small">${esc(e.event_type)}</td>
        <td class="small">${esc((e.normalized.host || {}).name || '—')}</td><td class="small">${esc((e.normalized.user || {}).name || '—')}</td>
        <td class="small mono">${esc(e.source)}</td><td><button class="btn tiny" data-ev="${e.id}">Inspect</button></td></tr>`).join('')
        : `<tr><td colspan="7">${N.empty('No events match', 'Adjust the filter, enrol an agent, or send events to /api/ingest with an API key.')}</td></tr>`;
      body.querySelectorAll('[data-ev]').forEach((b) => b.addEventListener('click', async () => {
        const ev = await N.api('/events/' + b.dataset.ev);
        N.drawer('Event #' + ev.id, `<div class="row">${N.badge(ev.category)}<span class="mono small">${esc(ev.event_type)}</span><span class="hint-inline">${fmtTime(ev.ts)}</span></div>
          <h3 style="margin-top:14px">Normalized (ECS-style)</h3>${N.pre(ev.normalized)}<h3>Raw event (preserved)</h3>${N.pre(ev.raw)}
          ${ev.alerts.length ? `<h3>Alerts</h3>${ev.alerts.map((a) => `<div class="small"><span class="link" data-a="${a.id}">${esc(a.title)}</span> ${N.badge(a.severity)}</div>`).join('')}` : ''}`);
        const body = $('#drawer-body'); body.querySelectorAll('[data-a]').forEach((el) => el.addEventListener('click', () => openAlert(el.dataset.a)));
      }));
    }
    root.innerHTML = N.pageHead('Events', 'Every event is stored raw and normalized. Search here for a quick look; use Hunting for precise queries.') + `
      <div class="card"><div class="toolbar">
        <input id="ev-q" placeholder="Filter events (substring)…" aria-label="Filter events">
        <select id="ev-cat"><option value="">All categories</option><option>process</option><option>authentication</option><option>file</option><option>network</option><option>ai</option><option>deception</option><option>registry</option><option>unknown</option></select>
        <button class="btn" id="ev-go">Apply</button><button class="btn ghost" id="ev-refresh">Refresh</button>
        <button class="btn ghost" id="ev-export">Export CSV</button></div>
        <div class="table-wrap"><table><thead><tr><th>Time</th><th>Category</th><th>Type</th><th>Host</th><th>User</th><th>Source</th><th></th></tr></thead>
        <tbody id="ev-body"><tr><td colspan="7" class="muted">Loading…</td></tr></tbody></table></div></div>`;
    const apply = () => load($('#ev-q').value, $('#ev-cat').value);
    $('#ev-go').addEventListener('click', apply); $('#ev-refresh').addEventListener('click', apply);
    $('#ev-export').addEventListener('click', () => N.download('/export/events.csv', 'nyx4r4-events.csv'));
    $('#ev-q').addEventListener('keydown', (e) => { if (e.key === 'Enter') apply(); });
    await load();
  } };

  // ---------------- alerts ----------------
  N.views.alerts = { title: 'Alert queue', async render(root) {
    let requestId = 0, offset = 0;
    const size = 50;
    async function load(start = 0) {
      const id = ++requestId;
      const body = $('#al-body');
      const query = new URLSearchParams({limit: size, offset: start, owner: $('#al-owner').value,
        status: $('#al-status').value, severity: $('#al-sev').value});
      for (const [key,value] of N.filterParams()) if (!query.has(key)) query.set(key,value);
      N.shareFilters('alerts', query);
      let data;
      try { data = await N.api('/alerts?' + query); }
      catch (err) {
        if (id === requestId && body.isConnected) {
          body.innerHTML = '<tr><td colspan="7" role="alert">Queue unavailable. Select Refresh to retry.</td></tr>';
          $('#al-prev').disabled = $('#al-next').disabled = true;
          $('#al-range').textContent = '';
          N.toast(err.message, 'bad');
        }
        return;
      }
      if (id !== requestId || !body.isConnected) return;
      if (!data.alerts.length && start) return load(0);
      offset = start;
      $('#al-prev').disabled = !start;
      $('#al-next').disabled = !data.has_more;
      $('#al-range').textContent = data.alerts.length ? (start + 1) + '–' + (start + data.alerts.length) : '0 alerts';
      $('#al-refresh').textContent = 'Refresh';
      body.innerHTML = data.alerts.length ? data.alerts.map((a) => `<tr>
        <td class="mono">${a.risk_score.toFixed(1)}</td>
        <td><button type="button" class="link" data-open="${esc(a.id)}">${esc(a.title)}</button><div class="hint-inline">${esc(a.rule_key)} · ${esc(Object.values(a.entity || {}).join(' · ') || 'no entity')}</div></td>
        <td>${N.badge(a.severity)}</td><td><span class="chip">${esc(a.status.replace('_', ' '))}</span></td>
        <td>${a.assignee ? esc(a.assignee) : data.can_claim && ['new','triaged','investigating'].includes(a.status)
          ? `<button class="btn tiny" data-claim="${esc(a.id)}">Claim</button>` : 'Unassigned'}</td>
        <td class="mono small">${a.count}</td><td class="small muted">${fmtAgo(a.last_seen)}</td></tr>`).join('')
        : `<tr><td colspan="7">${N.empty('No alerts in this view', 'Change the filters or wait for detection matches.')}</td></tr>`;
      body.querySelectorAll('[data-claim]').forEach(btn => btn.addEventListener('click', async () => {
        btn.disabled = true;
        try { await N.api('/alerts/' + encodeURIComponent(btn.dataset.claim) + '/claim', {method:'POST'}); }
        catch (err) { N.toast(err.message, 'bad'); }
        if (body.isConnected && id === requestId) await load(offset);
      }));
      body.querySelectorAll('[data-open]').forEach((el) => el.addEventListener('click', () => openAlert(el.dataset.open)));
    }
    root.innerHTML = N.pageHead('Alert queue', 'Claim an open alert to take ownership. Select its title to review evidence and risk.',
      `<button class="btn ghost" id="al-export">Export CSV</button><a class="btn ghost" href="#/behavior">Behavior view</a>`) + `
      <div class="card"><div class="toolbar">
        <select id="al-status" aria-label="Status"><option value="">All statuses</option><option value="new">New</option><option value="triaged">Triaged</option><option value="investigating">Investigating</option><option value="resolved">Resolved</option><option value="false_positive">False positive</option><option value="closed">Closed</option></select>
        <select id="al-sev" aria-label="Severity"><option value="">All severities</option><option>critical</option><option>high</option><option>medium</option><option>low</option><option>informational</option></select>
        <select id="al-owner" aria-label="Owner"><option value="all">All owners</option><option value="unassigned">Unassigned</option><option value="mine">Assigned to me</option></select>
        <button class="btn ghost" id="al-refresh">Refresh</button></div>
        <div class="table-wrap"><table><thead><tr><th>Risk</th><th>Alert</th><th>Severity</th><th>Status</th><th>Owner</th><th>Count</th><th>Last seen</th></tr></thead>
        <tbody id="al-body"><tr><td colspan="7" class="muted">Loading…</td></tr></tbody></table></div>
        <div class="toolbar"><button class="btn" id="al-prev" disabled>Previous</button><span role="status" id="al-range"></span><button class="btn" id="al-next" disabled>Next</button></div></div>`;
    for(const [key,id] of [['status','status'],['severity','sev'],['owner','owner']]) {
      const value=N.filterParams().get(key); if(value) $('#al-'+id).value=value;
    }
    $('#al-prev').onclick = () => load(Math.max(0, offset - size));
    $('#al-next').onclick = () => load(offset + size);
    $('#al-refresh').onclick = () => load();
    for (const name of ['status', 'sev', 'owner']) $('#al-' + name).onchange = () => load();
    $('#al-export').addEventListener('click', () => N.download('/export/alerts.csv', 'nyx4r4-alerts.csv'));
    await load();
  } };

  // ---------------- cases ----------------
  N.views.cases = { title: 'Cases', async render(root) {
    const data = await N.api('/incidents');
    root.innerHTML = N.pageHead('Cases', 'Every investigation is a case: tasks, evidence with chain of custody, a shared timeline, and a signed audit trail.', `<button class="btn ghost" id="case-export">Export CSV</button><button class="btn primary" id="new-case">New case</button>`) + `
      <div class="card"><div class="table-wrap"><table><thead><tr><th>Case</th><th>Title</th><th>Severity</th><th>Status</th><th>Alerts</th><th>Open tasks</th><th>Created</th></tr></thead><tbody>
        ${data.incidents.length ? data.incidents.map((i) => `<tr>
          <td class="mono small">${esc(i.case_no)}</td><td><span class="link" data-case="${esc(i.id)}">${esc(i.title)}</span></td>
          <td>${N.badge(i.severity)}</td><td><span class="chip">${esc(i.status)}</span></td>
          <td class="mono">${i.alerts.length}</td><td class="mono">${i.tasks.filter((t) => t.status !== 'done').length}</td>
          <td class="small muted">${fmtTime(i.created_at)}</td></tr>`).join('')
        : `<tr><td colspan="7">${N.empty('No cases yet', 'Open a case from an alert, or create one directly.')}</td></tr>`}
      </tbody></table></div></div>`;
    root.querySelectorAll('[data-case]').forEach((el) => el.addEventListener('click', () => openCase(el.dataset.case)));
    $('#case-export').addEventListener('click', () => N.download('/export/cases.csv', 'nyx4r4-cases.csv'));
    $('#new-case').addEventListener('click', () => {
      N.modal('New case', `<label>Title</label><input id="nc-title" placeholder="Short description of the investigation">
        <label>Severity</label><select id="nc-sev"><option>medium</option><option>high</option><option>critical</option><option>low</option></select>`, [
        { label: 'Cancel', kind: 'ghost' },
        { label: 'Create case', kind: 'primary', onClick: async () => {
          try { const r = await N.api('/incidents', { method: 'POST', body: { title: $('#nc-title').value, severity: $('#nc-sev').value } });
            N.toast('Case ' + r.case_no + ' created', 'ok'); N.reload(); } catch (e) { N.toast(e.message, 'bad'); return true; }
        } },
      ]);
    });
  } };

  async function openCase(id) {
    const c = await N.api('/incidents/' + encodeURIComponent(id));
    N.drawer(c.case_no + ' · ' + c.title, `
      ${safetyLink()}
      ${c.closure_report?'<details><summary>Closure report</summary>'+N.pre(c.closure_report)+'</details>':''}
      <div class="row">${N.badge(c.severity)}<span class="chip">${esc(c.status)}</span>
        <span class="hint-inline">SLA ${fmtTime(c.sla_due)}</span><span class="chip">${esc(c.assignee || 'unassigned')}</span></div>
      <p class="small muted" style="margin-top:8px">${esc(c.summary || '')}</p>
      ${c.observations?.length ? `<details><summary>Recent evidence · ${c.observations.length} arrivals</summary>
      <p class="small muted">Most recent 50 arrivals. Review the linked alerts for source records. An observed network address may belong to a proxy.</p>
      ${c.observations.map(o=>`<p class="small">#${esc(o.id)} · ${esc(o.ingest_at)} · ${esc(o.source)} · ${esc(o.event_type)}</p>`).join('')}</details>` : ''}
      ${c.alerts.length ? `<h3>Linked alerts</h3>${c.alerts.map((a) => `<div class="small spread"><span class="link" data-a="${esc(a.id)}">${esc(a.title)}</span>${N.badge(a.severity)}</div>`).join('')}` : ''}
      <h3 style="margin-top:14px">Tasks</h3>
      ${c.tasks.map((t) => `<div class="spread small" style="padding:4px 0"><span>${t.status === 'done' ? '✓' : '○'} ${esc(t.title)}</span>
        ${t.status !== 'done' ? `<button class="btn tiny" data-task="${esc(t.id)}">Mark done</button>` : ''}</div>`).join('') || '<p class="small muted">No tasks.</p>'}
      <div class="row" style="margin-top:8px"><input id="task-title" placeholder="New task…" style="flex:1"><button class="btn tiny" id="task-add">Add</button></div>
      <h3 style="margin-top:14px">Evidence (${c.evidence.length})</h3>
      ${c.evidence.map((e) => `<div class="small" style="padding:4px 0"><span class="mono">${esc(e.name)}</span><br><span class="faint mono">sha256 ${esc(e.sha256.slice(0, 24))}…</span></div>`).join('') || '<p class="small muted">No evidence yet.</p>'}
      <div class="row" style="margin-top:8px"><input id="ev-name" placeholder="Evidence name / artifact" style="flex:1"><button class="btn tiny" id="ev-add">Register hash</button></div>
      <p class="hint-inline">Record name and SHA-256. Store the artifact itself on encrypted media.</p>
      <h3 style="margin-top:14px">Timeline</h3>
      <div class="timeline">${c.timeline.map((t) => `<div class="item"><span class="t">${fmtTime(t.created_at)}</span><span><span class="mono small">${esc(t.kind)}</span> ${esc(t.message)} <span class="faint">· ${esc(t.actor || '')}</span></span></div>`).join('')}</div>
      <h3 style="margin-top:14px">Comments</h3>
      ${c.comments.map((x) => `<div class="card" style="padding:8px;margin-bottom:6px"><span class="small">${esc(x.body)}</span><div class="hint-inline">${esc(x.author)} · ${fmtTime(x.created_at)}</div></div>`).join('') || '<p class="small muted">No comments.</p>'}
      <div class="row" style="margin-top:8px"><textarea id="case-comment" placeholder="Add a comment…" style="min-height:60px;flex:1"></textarea><button class="btn tiny" id="comment-add">Post</button></div>
      <div class="row" style="margin-top:16px">
        ${c.status !== 'closed' ? `<button class="btn tiny primary" id="case-close">Close case</button>` : ''}
        ${c.status === 'open' ? `<button class="btn tiny" id="case-progress">Mark investigating</button>` : ''}
      </div>`);
    const body = $('#drawer-body');
    body.querySelectorAll('[data-a]').forEach((el) => el.addEventListener('click', () => openAlert(el.dataset.a)));
    body.querySelectorAll('[data-task]').forEach((t) => t.addEventListener('click', async () => {
      await N.api('/tasks/' + t.dataset.task, { method: 'PATCH', body: { status: 'done' } }); openCase(id);
    }));
    $('#task-add').addEventListener('click', async () => {
      const title = $('#task-title').value.trim(); if (!title) return;
      await N.api('/incidents/' + id + '/tasks', { method: 'POST', body: { title } }); openCase(id);
    });
    $('#ev-add').addEventListener('click', async () => {
      const name = $('#ev-name').value.trim(); if (!name) return;
      const sha = prompt('SHA-256 of the artifact (leave empty if unknown):') || '0'.repeat(64);
      await N.api('/incidents/' + id + '/evidence', { method: 'POST', body: { name, sha256: sha } }); openCase(id);
    });
    $('#comment-add').addEventListener('click', async () => {
      const b = $('#case-comment').value.trim(); if (!b) return;
      await N.api('/incidents/' + id + '/comments', { method: 'POST', body: { body: b } }); openCase(id);
    });
    const cbtn = $('#case-close');
    if (cbtn) cbtn.addEventListener('click', () => {
      N.modal('Close case', `<label>Closure reason</label><select id="cc-reason"><option>Resolved — threat contained</option><option>Resolved — false positive</option><option>Resolved — no further action</option><option>Handed off</option></select>
        <label>Lessons learned</label><textarea id="cc-lessons" placeholder="What helped, what was missing, what to change"></textarea>`, [
        { label: 'Cancel', kind: 'ghost' },
        { label: 'Close case', kind: 'primary', onClick: async () => {
          try { await N.api('/incidents/' + id, { method: 'PATCH', body: { status: 'closed', close_reason: $('#cc-reason').value, lessons: $('#cc-lessons').value } });
            N.toast('Case closed', 'ok'); openCase(id); } catch (e) { N.toast(e.message, 'bad'); }
        } },
      ]);
    });
    const pbtn = $('#case-progress');
    if (pbtn) pbtn.addEventListener('click', async () => {
      await N.api('/incidents/' + id, { method: 'PATCH', body: { status: 'investigating' } }); openCase(id);
    });
  }
  N.openCase = openCase;

  // ---------------- auth event wiring ----------------
  function endSession() {
    N.disconnectStream();
    display({}); N.feedback=null; state.user = null; state.csrf = null; state.setup = null;
    state.counts = {}; state.huntSeed = null; state.assetSeed = null;
    modalBusy = modalRequired = false;
    N.closeModal(); N.closeDrawer();
    $('#main').replaceWith($('#main').cloneNode(false));
    $('#telemetry-strip').replaceChildren();
    $('#toasts').replaceChildren();
    $('#mfa-code').value = $('#password').value = '';
    showAuth('login');
  }

  async function signOut() {
    try { await N.api('/auth/logout', { method: 'POST', body: {} }); }
    catch (err) {
      if (err.status !== 401) {
        N.toast('Sign out failed. Check the connection and retry.', 'bad');
        return true;
      }
    }
    endSession();
  }

  function accountSettings() {
    const user = state.user;
    if (!user) return;
    const actions = [
      { label: 'Change password', onClick: () => passwordModal(false) },
      user.mfa_enabled ? { label: 'Disable MFA', onClick: () => {
        N.modal('Disable MFA', '<label for="disable-code">Current authenticator code</label><input id="disable-code" inputmode="numeric" autocomplete="one-time-code">', [
          { label: 'Cancel', kind: 'ghost' },
          { label: 'Disable MFA', kind: 'danger', onClick: async () => {
            await N.api('/auth/mfa/disable', {method: 'POST', body: {code: $('#disable-code').value}});
            user.mfa_enabled = false;
            N.toast('MFA disabled', 'warn');
            N.reload();
          } },
        ]);
      } } : { label: 'Enrol MFA', kind: 'primary', onClick: () => mfaSetupModal() },
    ];
    if (user.require_mfa) actions.pop();
    N.modal('Account security', '<p>' + esc(user.email) + '</p><p>MFA is ' + (user.mfa_enabled ? 'enabled' : 'disabled') + '.</p>', actions);
  }

  function wireAuth() {
    let challenge = null;
    $('#login-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      const btn = $('#login-btn'); btn.disabled = true;
      try {
        const d = await N.api('/auth/login', { method: 'POST', body: { email: $('#email').value, password: $('#password').value } });
        $('#password').value = '';
        if (d.mfa_required) { challenge = d.challenge; showAuth('mfa'); $('#mfa-code').focus(); return; }
        await afterLogin(d);
      } catch (err) { $('#auth-hint').textContent = err.message; $('#auth-hint').classList.remove('hidden'); }
      finally { btn.disabled = false; }
    });
    $('#mfa-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      try {
        const code = $('#mfa-code').value.trim();
        const d = await N.api('/auth/mfa', { method: 'POST', body: { challenge, code } });
        challenge = null;
        $('#mfa-code').value = '';
        await afterLogin(d);
      } catch (err) { $('#auth-hint').textContent = err.message; $('#auth-hint').classList.remove('hidden'); }
    });
    $('#mfa-cancel').addEventListener('click', () => { challenge = null; $('#mfa-code').value = ''; showAuth('login'); });
    $('#logout-btn').addEventListener('click', signOut);
    $('#user-chip').addEventListener('click', accountSettings);
  }

  const media = window.matchMedia('(prefers-color-scheme: light)');
  function display(pref) {
    state.display = pref;
    const el = document.documentElement;
    const light = pref.theme === 'light' || (pref.theme === 'system' && media.matches);
    el.dataset.theme = light ? 'light' : pref.theme || 'dark';
    const color = /^#[a-f0-9]{6}$/i.test(pref.accent) ? pref.accent : '#51e0ff';
    el.style.setProperty('--accent', color);
    el.style.setProperty('--cyan', pref.theme === 'contrast' ? '#9feaff' :
      'color-mix(in srgb, ' + color + ' 42%, ' + (light ? 'black' : 'white') + ')');
    const hint = $('#intent-hint');
    if (hint) hint.textContent = intentText();
  }
  media.addEventListener('change', () => { if (state.user && state.display) display(state.display); });
  function intentText(intent = state.display?.intent) {
    return intent === 'direct' ?
      'Direct implementation · Verify trusted TLS, MFA, tenant boundaries, retention and a restore drill before sending live logs.' :
      'Test / home lab · Use synthetic events and keep the listener on a private interface.';
  }
  function preferences() {
    const p = state.display || {};
    N.modal('Workspace preferences', '<label>Theme<select id="theme"><option value="dark">Dark</option><option value="light">Light</option><option value="contrast">High contrast</option><option value="system">Follow system</option></select></label>' +
      '<label>Accent<input type="color" id="accent"></label><div class="row">' +
      ['51e0ff','b8a5ff','3ddc97','ffb020','ff97b0','99bcff'].map(c => '<button class="btn" aria-label="Accent #' + c + '" data-color="#' + c + '" style="background:#' + c + '"></button>').join('') +
      '</div><label>Setup guide<select id="intent"><option value="lab">Test / home lab</option><option value="direct">Direct implementation</option></select></label><p id="guide"></p><p>Changing the guide leaves security controls unchanged.</p>', [
      {label:'Cancel'}, {label:'Save',kind:'primary',onClick:async () => {
        display(await N.api('/display',{method:'PUT',body:{theme:$('#theme').value,accent:$('#accent').value,intent:$('#intent').value}}));
      }}]);
    $('#theme').value = p.theme || 'dark';
    $('#accent').value = p.accent || '#51e0ff';
    $('#intent').value = p.intent || 'lab';
    $('#intent').onchange = () => { $('#guide').textContent = intentText($('#intent').value); };
    $('#intent').onchange();
    document.querySelectorAll('[data-color]').forEach(b => { b.onclick = () => { $('#accent').value = b.dataset.color; }; });
  }
  function palette() {
    N.modal('Go to workspace','<input id="jump" aria-label="Filter workspaces" placeholder="Search views"><div id="choices" class="stack"></div>');
    const input = $('#jump');
    input.oninput = () => {
      const list = $('#choices');
      list.replaceChildren();
      for (const [id,,label] of NAV.flatMap(group => group.items)) {
        if (!label.toLowerCase().includes(input.value.trim().toLowerCase())) continue;
        const b = document.createElement('button');
        b.className = 'btn'; b.textContent = label;
        b.onclick = () => { N.closeModal(); location.hash = '#/' + id; };
        list.append(b);
      }
      if (!list.childElementCount) list.textContent = 'No matching views';
    };
    input.onkeydown = e => { if (e.key === 'Enter') $('#choices button')?.click(); };
    input.oninput(); input.focus();
  }
  function wireShell() {
    $('#preferences').onclick = preferences;
    $('#palette').onclick = palette;

    const monBtn = $('#monitor-btn'); if (monBtn) monBtn.addEventListener('click', () => N.openMonitors());
    const sndBtn = $('#sound-btn'); if (sndBtn) sndBtn.addEventListener('click', () => N.toggleSound());
    const menu = $('#menu-btn'), rail = $('#navigation');
    function navigation(open, restoreFocus = false) {
      rail.classList.toggle('open', open);
      menu.setAttribute('aria-expanded', String(open));
      if (open) $('#nav-close').focus();
      else if (restoreFocus) menu.focus();
    }
    menu.addEventListener('click', () => navigation(!rail.classList.contains('open')));
    $('#nav-close').addEventListener('click', () => navigation(false, true));
    rail.addEventListener('click', e => {
      if (e.target.closest('#nav, #help-btn')) navigation(false);
    });
    document.addEventListener('pointerdown', e => {
      if (rail.classList.contains('open') && !rail.contains(e.target) && !menu.contains(e.target)) navigation(false);
    });
    window.matchMedia('(max-width: 860px)').addEventListener('change', () => navigation(false));
    $('#drawer-close').addEventListener('click', N.closeDrawer);
    $('#modal-close').addEventListener('click', N.closeModal);
    $('#modal').addEventListener('click', (e) => { if (e.target.id === 'modal') N.closeModal(); });
    $('#help-btn').addEventListener('click', () => { location.hash = '#/help'; });
    $('#global-search').addEventListener('keydown', (e) => {
      if (e.key !== 'Enter') return;
      const q = e.target.value.trim().toLowerCase(); if (!q) return;
      for (const g of NAV) for (const [id, , label] of g.items) if (label.toLowerCase().includes(q)) { location.hash = '#/' + id; e.target.value = ''; return; }
      location.hash = '#/hunt'; N.toast('No page matched; opening Hunting for "' + q + '"');
    });
    document.addEventListener('keydown', (e) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k' && $('#modal').hidden && !$('#app').classList.contains('hidden') && state.user && !state.user.must_change_password) { e.preventDefault(); palette(); return; }
      if (e.key === '/' && !/input|textarea|select/i.test(document.activeElement.tagName)) { e.preventDefault(); $('#global-search').focus(); }
      if (e.key === 'Escape') { if (rail.classList.contains('open')) navigation(false, true); N.closeModal(); N.closeDrawer(); }
    });
    window.addEventListener('hashchange', () => {
      if (!state.user || state.user.must_change_password) return;
      const parts = (location.hash || '#/overview').replace(/^#\/?/, '').split('/');
      const view = parts[0].split('?')[0] || 'overview';
      if (view === 'onboarding' && state.setup && state.setup.setup_complete) { location.hash = '#/overview'; return; }
      if (N.views[view]) setView(view, { id: parts[1] });
    });
  }

  // ---------------- boot ----------------
  document.addEventListener('DOMContentLoaded', async () => {
    wireAuth(); wireShell(); renderNav();
    if (location.search.includes('present=1')) document.body.classList.add('presentation');
    fetch('/api/health').then((r) => r.json()).then((h) => {
      const el = document.getElementById('auth-build'); if (el && h.version) el.textContent = 'v' + h.version;
      const tag = document.querySelector('.brand-line .tag'); if (tag && h.version) tag.textContent = 'v' + h.version.split('.')[0] + '.' + h.version.split('.')[1];
    }).catch(() => {});
    try {
      if (!(await N.api('/setup/state')).authenticated) { showAuth('login'); return; }
      const me = await N.api('/auth/me');
      await afterLogin(me);
    } catch (e) { showAuth('login'); }
  });
})();
