(()=>{
const jget=async p=>{const r=await fetch(p,{cache:'no-store'});const j=await r.json().catch(()=>({}));if(!r.ok||j.ok===false)throw new Error(j.error||`HTTP ${r.status}`);return j};
const jsend=async(p,method='POST',body)=>{const r=await fetch(p,{method,headers:{'Content-Type':'application/json'},body:body===undefined?undefined:JSON.stringify(body)});const j=await r.json().catch(()=>({}));if(!r.ok||j.ok===false)throw new Error(j.error||`HTTP ${r.status}`);return j};
const bytes=n=>{n=Number(n)||0;const u=['B','KB','MB','GB','TB'];let i=0;while(n>=1024&&i<u.length-1){n/=1024;i++}return n.toFixed(i?1:0)+' '+u[i]};
const bps=n=>{if(n==null)return '—';n=Number(n);const u=['bps','Kbps','Mbps','Gbps'];let i=0;while(n>=1000&&i<u.length-1){n/=1000;i++}return n.toFixed(i?1:0)+' '+u[i]};
const dur=s=>{if(s==null)return '—';const d=Math.floor(s/86400),h=Math.floor(s%86400/3600),m=Math.floor(s%3600/60);return (d?d+'d ':'')+(h?h+'h ':'')+m+'m'};
const st=(v,cls)=>`<span class="st ${esc(cls||v)}">${esc(String(v).toUpperCase())}</span>`;
const guard=fn=>async(...a)=>{try{return await fn(...a)}catch(e){toast(e.message,'error',6500)}};
const el=id=>document.getElementById(id);
const sparkline=a=>{const v=a.filter(x=>x!=null);if(!v.length)return '—';const max=Math.max(...v,1),g='▁▂▃▄▅▆▇█';return a.map(x=>x==null?'✕':g[Math.min(7,Math.floor(x/max*7))]).join('')};

const loadDiscovery=guard(async()=>{
 const j=await jget('/api/m/discovery');
 el('discRows').innerHTML=j.history.map(h=>`<tr><td>#${h.id}</td><td>${esc(when(h.created_at))}</td><td>${h.device_count}</td><td>${h.open_services}</td><td>${h.new_devices.length?h.new_devices.map(d=>esc(d.ip||d.mac)).join(', '):'—'}</td><td>${h.missing_devices.length?h.missing_devices.map(esc).join(', '):'—'}</td></tr>`).join('')||'<tr><td colspan="6" class="empty">No scans yet.</td></tr>';
 el('discStale').innerHTML=j.stale.map(d=>`<div class="event-row"><div class="event-copy"><b>${esc(d.hostname||d.vendor||'Unknown device')}</b><small>${esc(d.ip||'')} · ${esc(d.mac||'')} · last seen ${esc(when(d.last_seen))}</small></div></div>`).join('')||'<div class="empty">Every known device was seen recently.</div>';
});
el('discScan').onclick=()=>{const b=document.getElementById('scanBtn');if(b)b.click();toast('Network scan started. Progress appears in the Overview terminal.','info')};

function renderCapture(c){
 const s=c.summary||c;
 el('trMeta').textContent=`${c.iface||''} · ${c.seconds||''}s · ${c.engine||''}`.toUpperCase();
 const maxB=Math.max(1,...(s.protocols||[]).map(p=>p.bytes));
 el('trSummary').innerHTML=`<div class="kv"><div><small>PACKETS</small><b>${s.packets}</b></div><div><small>VOLUME</small><b>${bytes(s.bytes)}</b></div><div><small>PACKET RATE</small><b>${s.packets_per_sec}/s</b></div><div><small>BIT RATE</small><b>${bps(s.bits_per_sec)}</b></div></div>
 <h4>Protocols</h4><table class="slim"><tbody>${(s.protocols||[]).map(p=>`<tr><td>${esc(p.protocol)}</td><td>${p.packets} pkts</td><td><i class="bar-cell" style="width:${Math.max(4,p.bytes/maxB*120)}px"></i>${bytes(p.bytes)}</td></tr>`).join('')}</tbody></table>
 <h4>Communication pairs</h4><table class="slim"><tbody>${(s.pairs||[]).slice(0,12).map(p=>`<tr><td>${esc(p.src)} → ${esc(p.dst)}</td><td>${p.packets} pkts</td><td>${bytes(p.bytes)}</td></tr>`).join('')}</tbody></table>
 ${(s.observations||[]).map(o=>`<p style="color:#f0d17b">⚠ ${esc(o)}</p>`).join('')}`;
}
const loadTraffic=guard(async()=>{
 const j=await jget('/api/m/traffic');
 el('trIface').innerHTML=j.interfaces.map(i=>`<option>${esc(i)}</option>`).join('');
 const n=j.ntopng;el('ntopPill').textContent=n.reachable?(n.error?'REACHABLE · AUTH?':'CONNECTED'):(n.installed?'NOT RUNNING':'NOT INSTALLED');
 el('ntopBody').innerHTML=n.interface?`<div class="kv" style="grid-template-columns:repeat(2,1fr)">${Object.entries(n.interface).map(([k,v])=>`<div><small>${esc(k.toUpperCase())}</small><b>${esc(v)}</b></div>`).join('')}</div>`:esc(n.error||'ntopng is optional. Install it and set NTOPNG_URL / NTOPNG_USER / NTOPNG_PASSWORD (or NTOPNG_TOKEN) in .env for flow analytics.');
 el('trList').innerHTML=j.captures.map(c=>`<div class="event-row"><div class="event-copy"><b>#${c.id} · ${esc(c.iface)} · ${c.packets} packets</b><small>${esc(when(c.created_at))} · sha256 ${esc((c.sha256||'').slice(0,16))}…</small></div><button class="btn ghost" data-showcap="${c.id}">VIEW</button></div>`).join('')||'<div class="empty">None yet.</div>';
 window._caps=j.captures;
 document.querySelectorAll('[data-showcap]').forEach(b=>b.onclick=()=>{const c=window._caps.find(x=>x.id==b.dataset.showcap);el('trTitle').textContent='Capture #'+c.id;renderCapture(c)});
 if(j.captures[0]&&el('trTitle').textContent==='Latest capture'){renderCapture(j.captures[0]);el('trTitle').textContent='Capture #'+j.captures[0].id}
});
el('trRun').onclick=guard(async()=>{
 const b=el('trRun');b.disabled=true;b.textContent='CAPTURING…';el('trNote').textContent='Capturing — this takes about as long as the duration you chose.';
 try{const j=await jsend('/api/m/traffic/capture','POST',{iface:el('trIface').value,seconds:+el('trSecs').value,engine:el('trEngine').value,bpf:el('trBpf').value});
  toast(`Captured ${j.summary.packets} packets.`,'success');el('trTitle').textContent='Capture #'+j.capture_id;renderCapture({summary:j.summary,iface:el('trIface').value,seconds:el('trSecs').value,engine:el('trEngine').value});loadTraffic()}
 finally{b.disabled=false;b.textContent='● Capture';el('trNote').textContent='Capture needs privileges (dumpcap capability, wireshark group, or passwordless sudo for the capture tool). Operator machine only.'}
});

const loadThreats=guard(async()=>{
 const j=await jget('/api/m/threats'),s=j.status;
 el('thStatus').innerHTML=`<div class="tool-grid" style="grid-template-columns:1fr">
  <div><span>Suricata ${s.suricata.installed?'':'(not installed)'}</span><i class="${s.suricata.eve_readable?'yes':'no'}">${s.suricata.eve_readable?'eve.json readable':'no log access'} · service ${esc(s.suricata.service)}</i></div>
  <div><span>Zeek ${s.zeek.installed?'':'(not installed)'}</span><i class="${s.zeek.log_dir?'yes':'no'}">${s.zeek.log_dir?esc(s.zeek.log_dir):'no log directory'}</i></div></div>`;
 el('thRows').innerHTML=j.alerts.map(a=>`<tr><td>${esc(when(a.ts))}</td><td>${esc(a.source)}</td><td>${st(a.severity)}</td><td>${esc(a.signature||'—')}</td><td>${esc(a.src_ip||'?')} → ${esc(a.dst_ip||'?')}</td><td>${esc(a.device_key||'—')}</td></tr>`).join('')||'<tr><td colspan="6" class="empty">No alerts recorded.</td></tr>';
 const z=j.zeek;
 el('thZeek').innerHTML=z.available?[['Services',z.services],['DNS queries',z.dns_queries],['TLS server names',z.tls_server_names],['HTTP hosts',z.http_hosts]].map(([t,rows])=>`<h4>${t}</h4><p>${(rows||[]).map(([k,v])=>`${esc(k)} <b>×${v}</b>`).join(' · ')||'—'}</p>`).join(''):'Zeek logs not found. Set DANET_ZEEK_LOGS in .env if Zeek writes elsewhere.';
 el('thCap').innerHTML=j.captures.map(c=>`<option value="${c.id}">#${c.id} · ${esc(c.iface)} · ${c.packets} pkts</option>`).join('')||'<option value="">No captures yet</option>';
});
el('thIngest').onclick=guard(async()=>{const j=await jsend('/api/m/threats/ingest');const a=j.suricata,z=j.zeek;toast(`Suricata: ${a.ok?a.new_alerts+' new':a.error}. Zeek: ${z.ok?z.new_alerts+' new':z.error}`,a.ok||z.ok?'success':'error',7000);loadThreats()});
el('thRun').onclick=guard(async()=>{const id=el('thCap').value;if(!id)throw new Error('Capture some traffic first.');const out=el('thOut');out.textContent='Analysing offline… (can take a minute)';try{const j=await jsend('/api/m/threats/analyse-capture','POST',{capture_id:+id,tool:el('thTool').value});out.textContent=JSON.stringify(j,null,2);loadThreats()}catch(e){out.textContent=e.message;throw e}});

const loadPulse=guard(async()=>{
 const j=await jget('/api/m/pulse');
 const p=el('pulseState');p.textContent=j.running?'MONITORING':'STOPPED';p.className='pill '+(j.running?'monitor-on':'monitor-off');
 el('puRows').innerHTML=j.targets.map(t=>`<tr><td class="td-device">${esc(t.name)}<br><small style="color:#81919b;font:9px var(--mono)">${esc(t.host)}</small></td><td>${t.method.toUpperCase()}${t.port?':'+t.port:''} / ${t.interval_s}s${t.enabled?'':' (paused)'}</td><td>${st(t.status)}</td><td>${t.uptime_24h==null?'—':t.uptime_24h+'%'}</td><td>${t.last_latency_ms==null?'—':t.last_latency_ms+' ms'}${t.avg_latency_ms!=null?'<br><small style="color:#81919b">avg '+t.avg_latency_ms+' ms</small>':''}</td><td class="spark">${esc(sparkline(t.spark))}</td><td><button class="btn ghost" data-pt="${t.id}" data-en="${t.enabled?0:1}">${t.enabled?'PAUSE':'RESUME'}</button> <button class="btn ghost" data-pd="${t.id}">✕</button></td></tr>`).join('')||'<tr><td colspan="7" class="empty">No devices registered.</td></tr>';
 document.querySelectorAll('[data-pt]').forEach(b=>b.onclick=guard(async()=>{await jsend(`/api/m/pulse/targets/${b.dataset.pt}/toggle`,'POST',{enabled:b.dataset.en==='1'});loadPulse()}));
 document.querySelectorAll('[data-pd]').forEach(b=>b.onclick=guard(async()=>{await jsend(`/api/m/pulse/targets/${b.dataset.pd}`,'DELETE');loadPulse()}));
});
el('puAdd').onclick=guard(async()=>{await jsend('/api/m/pulse/targets','POST',{name:el('puName').value,host:el('puHost').value,method:el('puMethod').value,port:el('puPort').value,interval_s:+el('puInt').value});el('puName').value=el('puHost').value='';toast('Device registered.','success');loadPulse()});
el('pulseStart').onclick=guard(async()=>{await jsend('/api/m/pulse/start');loadPulse()});
el('pulseStop').onclick=guard(async()=>{await jsend('/api/m/pulse/stop');loadPulse()});

const loadInfra=guard(async()=>{
 const j=await jget('/api/m/infra');
 el('snList').innerHTML=j.targets.map(t=>{const lp=t.last_poll;return `<div class="card"><div class="card-head"><div><span class="eyebrow">SNMP v${esc(t.version)} · ${esc(t.host)}</span><h3>${esc(t.name)}</h3></div><div class="alert-controls"><button class="btn primary" data-sp="${t.id}">↻ Poll now</button><button class="btn ghost" data-sd="${t.id}">Remove</button></div></div>
  ${lp&&lp.ok?`<div class="kv"><div><small>SYSTEM</small><b>${esc(lp.system.name||'—')}</b></div><div><small>UPTIME</small><b>${dur(lp.system.uptime_s)}</b></div>${lp.host.cpu_load_pct!=null?`<div><small>CPU</small><b>${lp.host.cpu_load_pct}%</b></div>`:''}${lp.host.memory_used_pct!=null?`<div><small>MEMORY</small><b>${lp.host.memory_used_pct}%</b></div>`:''}</div><p style="color:#93a2aa;font-size:11px">${esc(lp.system.description)}</p>
  <div class="table-scroll"><table class="slim"><thead><tr><th>INTERFACE</th><th>STATE</th><th>SPEED</th><th>IN</th><th>OUT</th><th>UTIL</th></tr></thead><tbody>${lp.interfaces.map(i=>`<tr><td>${esc(i.name)}</td><td>${st(i.status,i.status==='up'?'up':'down')}</td><td>${bps(i.speed_bps)}</td><td>${bps(i.in_bps)}</td><td>${bps(i.out_bps)}</td><td>${i.utilisation_pct==null?'—':i.utilisation_pct+'%'}</td></tr>`).join('')}</tbody></table></div><small style="color:#6f7f89;font:9px var(--mono)">POLLED ${esc(when(lp.polled_at))}${lp.rates_ready?'':' · poll again to see bandwidth rates'}</small>`:'<div class="empty">Not polled yet.</div>'}</div>`}).join('')||'<div class="card empty">No SNMP devices added.</div>';
 document.querySelectorAll('[data-sp]').forEach(b=>b.onclick=guard(async()=>{b.disabled=true;b.textContent='POLLING…';try{await jsend(`/api/m/infra/targets/${b.dataset.sp}/poll`)}finally{loadInfra()}}));
 document.querySelectorAll('[data-sd]').forEach(b=>b.onclick=guard(async()=>{await jsend(`/api/m/infra/targets/${b.dataset.sd}`,'DELETE');loadInfra()}));
});
el('snVer').onchange=()=>{const v3=el('snVer').value==='3';el('snV3').classList.toggle('hidden',!v3);el('snCommWrap').classList.toggle('hidden',v3)};
el('snAdd').onclick=guard(async()=>{const v=el('snVer').value;const body={name:el('snName').value,host:el('snHost').value,version:v};
 if(v==='3')body.v3={user:el('snUser').value,level:el('snLevel').value,auth_proto:el('snAProto').value,auth_pass:el('snAPass').value,priv_proto:el('snPProto').value,priv_pass:el('snPPass').value};else body.community=el('snComm').value;
 const j=await jsend('/api/m/infra/targets','POST',body);['snComm','snAPass','snPPass'].forEach(i=>el(i).value='');toast('Device added. Polling…','success');await loadInfra();try{await jsend(`/api/m/infra/targets/${j.id}/poll`)}catch(e){toast(e.message,'error',7000)}loadInfra()});
setInterval(()=>{if(el('view-infra').classList.contains('active'))jget('/api/m/infra').then(j=>Promise.all(j.targets.map(t=>jsend(`/api/m/infra/targets/${t.id}/poll`).catch(()=>0)))).then(loadInfra).catch(()=>0)},30000);

function renderMtr(r){
 el('mtRows').innerHTML=r.hops.map(h=>`<tr><td>${h.hop}</td><td>${esc(h.host)}</td><td style="color:${h.loss_pct>=5?'#ff8290':'inherit'}">${h.loss_pct.toFixed(1)}%</td><td>${h.sent}</td><td>${h.last_ms.toFixed(1)}</td><td>${h.avg_ms.toFixed(1)}</td><td>${h.best_ms.toFixed(1)}</td><td>${h.worst_ms.toFixed(1)}</td><td>${h.stdev_ms.toFixed(1)}</td></tr>`).join('');
 el('mtFind').innerHTML=r.findings.map(f=>`<p style="margin:0 0 10px;line-height:1.6">• ${esc(f)}</p>`).join('');
}
const loadDiag=guard(async()=>{const j=await jget('/api/m/diagnostics');el('mtRuns').innerHTML=j.runs.map(r=>`<div class="event-row"><div class="event-copy"><b>${esc(r.target)}</b><small>${esc(when(r.created_at))}</small></div><button class="btn ghost" data-run="${r.id}">VIEW</button></div>`).join('')||'<div class="empty">None yet.</div>';window._runs=j.runs;document.querySelectorAll('[data-run]').forEach(b=>b.onclick=()=>renderMtr(window._runs.find(x=>x.id==b.dataset.run).result))});
el('mtRun').onclick=guard(async()=>{const b=el('mtRun');b.disabled=true;b.textContent='TRACING…';try{const r=await jsend('/api/m/diagnostics/mtr','POST',{target:el('mtTarget').value,cycles:+el('mtCycles').value});renderMtr(r);loadDiag()}finally{b.disabled=false;b.textContent='▶ Trace route'}});

const loadForensics=guard(async()=>{
 const inv=el('foCase').value,ip=el('foIp').value.trim();
 const d=await jget('/api/dashboard');const cur=el('foCase').value;
 el('foCase').innerHTML='<option value="">All cases</option>'+(d.investigations||[]).map(i=>`<option value="${i.id}">#${i.id} ${esc(i.title)}</option>`).join('');el('foCase').value=cur;
 const j=await jget('/api/m/forensics?'+new URLSearchParams({...(inv?{investigation_id:inv}:{}),...(ip?{ip}:{})}));
 el('foCap').innerHTML='<option value="">Note only</option>'+j.captures.map(c=>`<option value="${c.id}">Capture #${c.id} · ${esc(c.iface)} · ${c.packets} pkts</option>`).join('');
 el('foEvidence').innerHTML=j.evidence.map(e=>`<div class="event-row"><div class="event-copy"><b>${esc(e.title)}</b><small>${esc(e.kind)} · ${esc(when(e.created_at))}${e.sha256?' · sha256 '+esc(e.sha256.slice(0,16))+'…':''}${e.investigation_id?' · case #'+e.investigation_id:''}</small></div>${e.sha256?`<button class="btn ghost" data-ver="${e.id}">VERIFY</button>`:''}</div>`).join('')||'<div class="empty">No evidence recorded.</div>';
 document.querySelectorAll('[data-ver]').forEach(b=>b.onclick=guard(async()=>{const r=await jget(`/api/m/forensics/evidence/${b.dataset.ver}/verify`);toast(r.intact?'Evidence file matches its recorded SHA-256.':'Evidence file has CHANGED or is missing.',r.intact?'success':'error',6000)}));
 el('foCount').textContent=j.timeline.length;
 el('foTimeline').innerHTML=j.timeline.map(t=>`<div class="event-row"><i class="event-mark ${esc(t.severity)}"></i><div class="event-copy"><b>${esc(t.title)}</b><small>${esc(t.source)} · ${esc(t.detail||'')}</small></div><span class="event-time">${esc(when(t.ts))}</span></div>`).join('')||'<div class="empty">No activity.</div>';
});
el('foLoad').onclick=loadForensics;el('foCase').onchange=loadForensics;
el('foAdd').onclick=guard(async()=>{const cap=el('foCap').value,inv=el('foCase').value;await jsend('/api/m/forensics/evidence','POST',{title:el('foTitle').value,kind:cap?'pcap':'note',capture_id:cap?+cap:undefined,investigation_id:inv?+inv:undefined});el('foTitle').value='';toast('Evidence recorded.','success');loadForensics()});
el('foBundle').onclick=()=>{const inv=el('foCase').value;if(!inv)return toast('Select a case first.','error');window.location.href=`/api/m/forensics/bundle/${inv}.json`};
el('foSummary').onclick=guard(async()=>{const inv=el('foCase').value;if(!inv)throw new Error('Select a case first.');const o=el('foSumOut');o.classList.remove('hidden');o.textContent='Summarising from case evidence…';const j=await jsend(`/api/m/analyst/summary/${inv}`,'POST',{save:true});o.textContent=j.summary+`\n\n— ${j.provider} · saved to case log`;});

function addMsg(cls,text,meta){const d=document.createElement('div');d.className='msg '+cls;d.textContent=text;if(meta){const s=document.createElement('small');s.textContent=meta;d.appendChild(s)}const log=el('anLog');if(log.querySelector('.empty'))log.innerHTML='';log.appendChild(d);log.scrollTop=log.scrollHeight;return d}
const askAnalyst=guard(async()=>{const q=el('anQ').value.trim();if(!q)return;el('anQ').value='';addMsg('u',q);const wait=addMsg('a','Reading your collected data…');try{const j=await jsend('/api/m/analyst/ask','POST',{q});wait.remove();addMsg('a',j.answer,`${j.provider} · ${j.model}`)}catch(e){wait.remove();addMsg('a','⚠ '+e.message);}});
el('anAsk').onclick=askAnalyst;el('anQ').addEventListener('keydown',e=>{if(e.key==='Enter')askAnalyst()});

const loadSettings=guard(async()=>{
 const j=await jget('/api/ai/settings');el('aiFallback').checked=j.fallback;
 el('anProv').textContent='';
 el('aiCards').innerHTML=j.providers.map(p=>`<div class="card prov ${p.active?'active':''}" data-p="${p.id}"><h3>${esc(p.label)} ${p.active?'<span class="st ok">ACTIVE</span>':''} ${p.configured?'':'<span class="st unknown">NO KEY</span>'}</h3>
  <label>API KEY<input class="search" type="password" autocomplete="off" data-f="key" placeholder="${p.configured?esc(p.key_hint)+' (leave blank to keep)':'Paste API key'}"></label>
  <label>MODEL<input class="search" data-f="model" value="${esc(p.model)}" placeholder="${esc(p.default_model)}"></label>
  <div class="row"><button class="btn ghost" data-a="save">Save</button><button class="btn ghost" data-a="test">Test</button><button class="btn ${p.active?'ghost':'primary'}" data-a="use" ${p.active?'disabled':''}>${p.active?'In use':'Use this provider'}</button>${p.configured?'<button class="btn ghost" data-a="clear">Remove key</button>':''}</div><small data-f="msg">${esc(p.base_url)}</small></div>`).join('');
 document.querySelectorAll('#aiCards .prov').forEach(card=>{const id=card.dataset.p,msg=card.querySelector('[data-f=msg]');
  const body=()=>({provider:id,api_key:card.querySelector('[data-f=key]').value,model:card.querySelector('[data-f=model]').value});
  card.querySelectorAll('[data-a]').forEach(b=>b.onclick=guard(async()=>{const a=b.dataset.a;
   if(a==='save'){await jsend('/api/ai/settings','POST',body());toast('Saved.','success');loadSettings()}
   if(a==='use'){const bd=body();if(bd.api_key||bd.model)await jsend('/api/ai/settings','POST',bd);await jsend('/api/ai/settings','POST',{active:id});toast(`DANET will now use ${id}.`,'success');loadSettings()}
   if(a==='clear'){await jsend('/api/ai/settings','POST',{provider:id,clear_key:true});loadSettings()}
   if(a==='test'){const bd=body();if(bd.api_key||bd.model)await jsend('/api/ai/settings','POST',bd);msg.textContent='Testing…';try{const r=await jsend('/api/ai/test','POST',{provider:id});msg.textContent=`✓ ${r.model} replied: ${r.reply}`}catch(e){msg.textContent='✗ '+e.message}}
  }))});
 const t=await jget('/api/m/tools');
 el('toolList').innerHTML=Object.entries(t.tools).map(([n,v])=>`<div title="${esc(v.module)}"><span>${esc(n)}</span><i class="${v.installed?'yes':'no'}">${v.installed?'installed':'missing'}</i></div>`).join('');
});
el('aiFallback').onchange=guard(async()=>{await jsend('/api/ai/settings','POST',{fallback:el('aiFallback').checked});toast('Saved.','success')});

const _loadDevice=window.loadDevice;
window.loadDevice=async function(key){
 await _loadDevice(key);
 try{const j=await jget('/api/m/device/'+encodeURIComponent(key));const box=el('deviceDetail');
  const av=j.availability;
  box.insertAdjacentHTML('beforeend',`<h4>Identity history</h4>${j.identity_history.map(h=>`<div class="event-row"><div class="event-copy"><b>${esc(h.ip||'?')} · ${esc(h.mac||'?')}</b><small>first observed ${esc(when(h.first_observed))}</small></div></div>`).join('')}
  <h4>Availability</h4><p style="color:#9eacb4">${av.monitored?`${st(av.status)} · uptime 24h ${av.uptime_24h==null?'—':av.uptime_24h+'%'} · avg ${av.avg_latency_ms==null?'—':av.avg_latency_ms+' ms'}`:'Not monitored. Register it in Network pulse to track availability.'}</p>
  <h4>Services seen over time</h4><p style="color:#9eacb4">${j.services_seen.map(s=>`${esc(s.port)} ${esc(s.service||'')}`).join(' · ')||'None'}</p>
  <h4>Communication history</h4>${j.communication.map(c=>`<div class="event-row"><div class="event-copy"><b>${esc(c.peer)}</b><small>${bytes(c.bytes)} total · sent ${bytes(c.sent)} · received ${bytes(c.received)} · last ${esc(when(c.last_seen))}</small></div></div>`).join('')||'<div class="empty">No captured traffic involving this device yet.</div>'}
  ${j.threat_alerts.length?`<h4>Threat alerts</h4>${j.threat_alerts.map(a=>`<div class="event-row"><div class="event-copy"><b>${esc(a.signature||'alert')}</b><small>${esc(a.source)} · ${esc(a.severity)} · ${esc(when(a.ts))}</small></div></div>`).join('')}`:''}`)}catch(e){}
};

const loaders={discovery:loadDiscovery,traffic:loadTraffic,threats:loadThreats,pulse:loadPulse,infra:loadInfra,diagnostics:loadDiag,forensics:loadForensics,settings:loadSettings,analyst:()=>{}};
const _setView=window.setView;
window.setView=function(n){_setView(n);if(loaders[n])loaders[n]()};
const first=location.hash.replace('#','');if(loaders[first])loaders[first]();
setInterval(()=>{const a=document.querySelector('.view.active');if(!a)return;const n=a.id.replace('view-','');if(['pulse','threats'].includes(n))loaders[n]()},8000);
})();
