/* Tenant monitoring and investigation controls. No external resources. */
(() => {
  'use strict';
  const N=window.N, esc=N.esc;
  const icons={
    overview:'M3 3h7v7H3z M14 3h7v5h-7z M3 14h7v7H3z M14 12h7v9h-7z',
    fusion:'M12 2v20 M2 12h20 M12 5a7 7 0 1 0 .01 0 M12 9a3 3 0 1 0 .01 0',
    events:'M2 12h5l3-8 4 16 3-8h5', alerts:'M12 3L2 21h20z M12 9v5m0 3v.2',
    cases:'M3 6h18v14H3z M8 6V3h8v3 M3 11h18m-10 0v2h2v-2',
    assets:'M3 4h18v13H3z M12 17v3m-5 0h10',identities:'M12 3a4 4 0 1 0 .01 0 M5 21a7 7 0 0 1 14 0',
    behavior:'M3 20V5m5 15V9m5 11v-6m5 6V3',intel:'M12 3a9 9 0 1 0 .01 0 M3 12h18 M12 3q-8 9 0 18q8-9 0-18',
    osint:'M2 12q10-15 20 0q-10 15-20 0 M12 9a3 3 0 1 0 .01 0',
    hunt:'M10 3a7 7 0 1 0 .01 0 M15 15l6 6',detections:'M3 3h18v18H3z M7 12l4 4 6-8',
    artifacts:'M3 7h7l2-3h9v16H3z M12 17V9m-3 3 3-3 3 3',
    network:'M9 3h6v5H9z M3 16h6v5H3z M15 16h6v5h-6z M12 8v4m-6 4v-4h12v4',
    honeypot:'M12 2l9 5v10l-9 5-9-5V7z M3 7l9 5 9-5m-9 5v10',
    defense:'M12 2l9 4v6q0 6-9 10-9-4-9-10V6z M8 12l3 3 5-6',
    soar:'M3 7h16l-4-4m4 4-4 4 M21 17H5l4 4m-4-4 4-4',
    aia:'M13 2L4 14h7l-1 8 10-13h-8z',ai:'M5 5h14v14H5z M9 9h6v6H9z M9 2v3m6-3v3M9 19v3m6-3v3M2 9h3m-3 6h3m14-6h3m-3 6h3',
    dlp:'M5 10h14v11H5z M8 10V7a4 4 0 0 1 8 0v3 M12 14v3',
    agents:'M3 3h18v8H3z M3 14h18v7H3z M7 7h1m-1 10h1',
    coverage:'M3 3h18v18H3z M3 9h18M3 15h18M9 3v18m6-18v18',
    deception:'M12 2l10 10-10 10L2 12z M12 8v5m0 3v.1',
    compliance:'M5 5h14v16H5z M9 3h6v4H9z M8 14l3 3 5-6',
    reports:'M5 3h10l4 4v14H5z M9 11h6m-6 4h6',users:'M9 4a3 3 0 1 0 .01 0 M3 20a6 6 0 0 1 12 0 M16 5q6 3 0 6m1 3q4 1 4 6',
    audit:'M12 3a9 9 0 1 0 .01 0 M12 7v6l4 2',settings:'M3 7h5m4 0h9M3 17h10m4 0h4 M8 5h4v4H8z M13 15h4v4h-4z',
    help:'M12 3a9 9 0 1 0 .01 0 M9 9q0-5 5-3 4 3-2 6v2m0 3v.1'
  };
  N.icon=id=>'<svg aria-hidden="true" width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linejoin="round" stroke-linecap="round"><path d="'+(icons[id]||icons.overview)+'"/></svg>';
  const fields={rule:'Rule key',src_ip:'Source IP',dst_ip:'Destination IP',event_type:'Event type',host:'Hostname',asset:'Asset ID',since:'From UTC',until:'Through UTC'};
  N.filterParams=()=>{
    const src=new URLSearchParams(location.hash.split('?')[1]), out=new URLSearchParams();
    for(const k of [...Object.keys(fields),'severity','status','owner']) if(src.get(k))out.set(k,src.get(k));
    return out;
  };
  N.shareFilters=(view,q)=>{
    if(N.state.view!==view)return;
    const next=new URLSearchParams(q);
    for(const [k,v] of q)if(!v||k==='limit'||k==='offset'||(k==='owner'&&v==='all'))next.delete(k);
    history.replaceState(null,'','#/'+view+(next.size?'?'+next:''));
  };
  function filters(view,node){
    const q=N.filterParams(),f=document.createElement('form');
    f.className='card filter-set';
    const entries={...fields};
    if(view==='detections')Object.assign(entries,{severity:'Rule severity',status:'Rule status'});
    f.innerHTML=Object.entries(entries).map(([k,l])=>'<label>'+l+'<input name="'+k+'" type="'+(['since','until'].includes(k)?'datetime-local':'text')+'" value="'+esc(q.get(k)||'')+'"></label>').join('')+
      '<button class="btn primary">Apply</button><button type="button" class="btn">Clear all</button><small>Event filters must match one linked event. UTC times. Copy the address to share.</small>';
    f.onsubmit=e=>{e.preventDefault();const next=N.filterParams();for(const [k,v] of new FormData(f))next.set(k,v.trim());N.shareFilters(view,next);N.reload();};
    f.querySelector('[type=button]').onclick=()=>{N.shareFilters(view,[]);N.reload();};
    node.firstElementChild.after(f);
  }
  const opts=(items,value)=>items.map(i=>'<option '+(i===value?'selected':'')+'>'+esc(i)+'</option>').join('');
  const key=()=> 'nyx.alarm.'+N.state.user?.id;
  function threshold(){try{return localStorage.getItem(key())||'critical';}catch{return 'critical';}}
  let polling=false;
  async function alarm(){
    const user=N.state.user, severity=threshold();
    if(!user||!N.state.setup?.setup_complete||severity==='off'||user.must_change_password){
      document.body.classList.remove('urgent-queue');return;
    }
    if(polling)return;
    polling=true;
    try{
      const levels=['critical','high','medium'];
      const data=await Promise.all(levels.slice(0,levels.indexOf(severity)+1).map(l=>N.api('/alerts?status=new&owner=unassigned&limit=1&severity='+l)));
      if(user!==N.state.user||severity!==threshold())return;
      const active=data.some(x=>x.alerts.some(a=>!a.assignee));
      document.body.classList.toggle('urgent-queue',active);
      if(active)N.alertSound(severity);
    }catch{document.body.classList.remove('urgent-queue');}finally{polling=false;}
  }
  setInterval(alarm,15000);
  function panel(node,title){
    const box=document.createElement('section');box.className='card monitor-panel';
    const h=document.createElement('h3');h.textContent=title;box.append(h);node.firstElementChild.after(box);return box;
  }
  function settings(box,c,admin){
    box.innerHTML+='<label>Repeat alarm for unassigned new alerts at or above<select id="alarm-level">'+opts(['off','critical','high','medium'],threshold())+'</select></label><p class="small muted">Every 15 seconds while signed in. Claim or triage to acknowledge. Audio also needs browser permission and the sound switch.</p>';
    box.querySelector('select').onchange=e=>{localStorage.setItem(key(),e.target.value);alarm();};
    if(!admin)return;
    box.innerHTML+='<div class="filter-set"><label>Critical agent hostnames<input id="watch-host" value="'+esc((c.critical_hosts||[]).join(', '))+'"></label><label>Service names<input id="watch-service" value="'+esc((c.services||[]).join(', '))+'"></label><label>Offline minutes<input type="number" min="2" max="1440" id="watch-time" value="'+(c.offline_minutes||15)+'"></label><button class="btn">Save monitoring</button></div><small>Comma-separated exact names. Service checks need forwarded start or stop events. Heartbeats are checked on maintenance ticks.</small>';
    box.querySelector('select').onchange=e=>{localStorage.setItem(key(),e.target.value);alarm();};
    const list=k=>box.querySelector(k).value.split(',').map(x=>x.trim()).filter(Boolean);
    box.querySelector('button').onclick=()=>save({critical_hosts:list('#watch-host'),services:list('#watch-service'),offline_minutes:Number(box.querySelector('#watch-time').value)});
  }
  async function save(body){
    try{await N.api('/monitoring',{method:'PATCH',body});N.toast('Monitoring preferences saved','ok');N.reload();}catch(e){N.toast(e.message,'bad');}
  }
  function dlp(box,data){
    const all=data.agents;
    if(!all.length){box.append('No manageable agents. An administrator can select paths offered by a standard agent.');return;}
    box.innerHTML+='<label>Endpoint<select>'+all.map((a,i)=>'<option value="'+i+'">'+esc(a.hostname)+' · '+esc(a.id.slice(0,8))+'</option>').join('')+'</select></label><div class="files"></div><button class="btn">Save watched files</button><p class="small muted">The endpoint owner advertises allowed files via NYX4R4_DLP_FILES. Standard agents check the first 64 KiB locally on change. Only metadata and pattern labels leave the host.</p>';
    const select=box.querySelector('select'),render=()=>{
      const a=all[select.value];
      box.querySelector('.files').innerHTML=a.paths.map(p=>'<label><input type="checkbox" value="'+esc(p)+'" '+(a.selected.includes(p)?'checked':'')+'>'+esc(p)+'</label>').join('')||'No paths offered on the latest heartbeat.';
    };
    select.onchange=render;render();
    box.querySelector('button').onclick=()=>save({agent:all[select.value].id,paths:[...box.querySelectorAll(':checked')].filter(x=>x.type==='checkbox').map(x=>x.value)});
  }
  function compliance(box,data,admin){
    const frameworks=Object.keys(data.controls),enabled=data.config.frameworks||frameworks;
    box.innerHTML+='<details><summary>Applicable frameworks</summary><div class="files">'+frameworks.map(f=>'<label><input type="checkbox" '+(admin?'':'disabled ')+(enabled.includes(f)?'checked':'')+' value="'+esc(f)+'">'+esc(f)+'</label>').join('')+'</div>'+(admin?'<button class="btn">Save frameworks</button>':'')+'</details><label>Host<select>'+data.assets.map((a,i)=>'<option value="'+i+'">'+esc(a.hostname||a.id)+'</option>').join('')+'</select></label><p class="small muted">Host evidence only. Inventory and recent ingestion are checks, not compliance decisions. Organisation-wide controls need separate review.</p><div class="host-results"></div>';
    const btn=box.querySelector('button');if(btn)btn.onclick=()=>save({frameworks:[...box.querySelectorAll('input:checked')].map(x=>x.value)});
    const pick=box.querySelector('select');
    pick.onchange=()=>{
      const a=data.assets[pick.value], recent=a?.seen&&Date.now()-Date.parse(a.seen)<86400000;
      box.querySelector('.host-results').innerHTML=!a?'No host evidence yet.':enabled.map(f=>'<details><summary>'+esc(f)+'</summary>'+data.controls[f].map(c=>{
        let result='Manual review';
        if(c.signal==='asset_inventory'&&/inventory/i.test(c.label))result=a.hostname?'Inventory present':'Gap · missing hostname';
        if(['ingest_events','ingest_and_detections'].includes(c.signal))result=recent?'Events in last 24 hours':'Gap · no recent event';
        return '<p>'+esc(c.code)+' · '+esc(c.label)+' — <b>'+result+'</b></p>';
      }).join('')+'</details>').join('')||'No frameworks selected.';
    };pick.onchange();
  }
  function hierarchy(box,data){
    const groups=new Map(),counts=new Map();
    for(const a of data.assets){
      const group=a.site||'Unassigned',type=a.asset_type||'Unknown';
      if(!groups.has(group))groups.set(group,new Map());
      const g=groups.get(group);if(!g.has(type))g.set(type,[]);
      g.get(type).push(a);
      const status=a.health||'No agent';counts.set(status,(counts.get(status)||0)+1);
    }
    box.innerHTML='<h3>'+esc(data.organization)+' · '+data.assets.length+' assets</h3><div class="filter-set">'+[...counts].map(([s,n])=>'<label>'+esc(s)+' · '+n+'<progress max="'+data.assets.length+'" value="'+n+'"></progress></label>').join('')+'</div>';
    for(const [site,types] of groups){
      const section=document.createElement('details');section.innerHTML='<summary>'+esc(site)+'</summary>';box.append(section);
      for(const [type,devices] of types){
        section.innerHTML+='<details><summary>'+esc(type)+' · '+devices.length+'</summary>'+devices.map(a=>'<p>'+esc(a.hostname||a.id)+' · '+esc(a.health||'No agent')+' · '+esc(a.last_seen||'No heartbeat')+(data.foreign?'':' · <a href="#/alerts?asset='+encodeURIComponent(a.id)+'">Linked alerts</a>')+'</p>').join('')+'</details>';
      }
    }
  }
  N.enhance=async(view,node)=>{
    if(['alerts','detections'].includes(view))return filters(view,node);
    if(!['settings','fusion','compliance','dlp'].includes(view))return;
    try{
      const data=await N.api('/monitoring');if(!node.isConnected)return;
      const admin=['super_admin','security_admin'].includes(N.state.user.role);
      if(view==='settings')return settings(panel(node,'Alarm and source monitoring'),data.config,admin);
      if(view==='dlp')return dlp(panel(node,'Watch endpoint files'),data);
      if(view==='compliance')return compliance(panel(node,'Host evidence'),data,admin);
      const box=panel(node,'Fleet by organization, site and device type');
      const tenants=(await N.api('/tenants')).tenants.filter(t=>t.status==='active');
      box.innerHTML+='<label>Fleet scope only<select>'+tenants.map(t=>'<option value="'+esc(t.id)+'" '+(t.id===data.tenant_id?'selected':'')+'>'+esc(t.name)+'</option>').join('')+'</select></label><div class="tree"></div>';
      const target=box.querySelector('.tree'), select=box.querySelector('select');
      hierarchy(target,data);
      select.onchange=async()=>{
        const tenant=select.value;target.textContent='Loading fleet…';
        try{const other=await N.api('/monitoring',{tenant});if(select.value===tenant)hierarchy(target,{...other,foreign:true});}
        catch(e){target.textContent=e.message;}
      };
    }catch(e){N.toast(e.message,'bad');}
  };
})();
