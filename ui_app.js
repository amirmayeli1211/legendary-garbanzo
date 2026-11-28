/* RIX MTProxy Manager — UI. No mocked data: every view calls /api/v1. */
(() => {
  'use strict';
  const $ = (s, r=document) => r.querySelector(s);
  const esc = v => String(v ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
  const fmt = n => { n=Number(n)||0; return n>=1e9?(n/1e9).toFixed(2)+'GB':n>=1e6?(n/1e6).toFixed(1)+'MB':n>=1e3?(n/1e3).toFixed(1)+'KB':n+'B'; };
  const date = s => s ? new Date(s).toLocaleString('fa-IR', {dateStyle:'short'}) : '—';
  const state = { page:'dashboard', token:'', csrf:'', data:{}, filter:'' };

  const pages = [
    ['dashboard','Dashboard','▦'], ['users','Users','👤'], ['create-user','Create User','+'],
    ['proxies','Proxies','⇄'], ['sponsored','Sponsored Proxies','★'], ['sponsors','Sponsors','◈'],
    ['servers','Servers','▤'], ['xray','Xray / WebSocket','⟐'], ['traffic','Traffic Statistics','▥'], ['logs','Activity Logs','≡'], ['settings','Settings','⚙']
  ];
  const fa = {'dashboard':'داشبورد','users':'کاربران','create-user':'ساخت کاربر','proxies':'پراکسیها','sponsored':'پروکسیهای اسپانسر','sponsors':'اسپانسرها','servers':'سرورها','xray':'ایکسری / وبسوکت','traffic':'آمار ترافیک','logs':'فعالیتها','settings':'تنظیمات'};
  const subs = {'dashboard':'نمای کلی سرویس و مصرف بودجه','users':'مدیریت اشتراکها، حجم و انقضاء','proxies':'پراکسیهای MTProto و سلامت آنها','sponsored':'فهرست عمومی پروکسیهای اسپانسر'};

  function nav() {
    $('#nav').innerHTML = pages.map(([id,,ic]) =>
      `<a href="#${id}" class="${state.page===id?'active':''}" data-p="${id}"><span class="ic">${ic}</span><span class="t">${fa[id]}</span></a>`).join('');
    $('#nav').querySelectorAll('a').forEach(a => a.onclick = e => { e.preventDefault(); go(a.dataset.p); });
  }
  async function api(path, opts={}) {
    const h = {'Content-Type':'application/json'};
    if (state.csrf) h['X-CSRF-Token'] = state.csrf;
    const r = await fetch('/api/v1'+path, {credentials:'same-origin', headers:h, ...opts});
    let d = {}; try { d = await r.json(); } catch(_) {}
    if (!r.ok) throw new Error(d?.error?.message || `HTTP ${r.status}`);
    return d;
  }
  const get = p => api(p);
  const post = (p,b={}) => api(p,{method:'POST',body:JSON.stringify(b)});
  const patch = (p,b={}) => api(p,{method:'PATCH',body:JSON.stringify(b)});
  const del = p => api(p,{method:'DELETE'});

  function notice(msg, ok=false) { const n=$('#notice'); n.textContent=msg; n.className='notice'+(ok?' ok':''); n.hidden=false; setTimeout(()=>n.hidden=true, 5000); }
  function modal(html) { $('#modal-body').innerHTML=html; $('#modal').hidden=false; $('.modal-box button[data-close]').onclick=()=>$('#modal').hidden=true; }
  const closeModal = () => $('#modal').hidden=true;
  function skeleton() { $('#view').innerHTML='<div class="grid cards">'+'<div class="card"><div class="skel"></div></div>'.repeat(4)+'</div>'; }
  function empty(msg) { return `<div class="empty">${esc(msg)}</div>`; }
  function table(cols, rows) {
    if (!rows.length) return empty('دادهای وجود ندارد');
    return '<table><thead><tr>'+cols.map(c=>`<th>${esc(c)}</th>`).join('')+'</tr></thead><tbody>'+rows.join('')+'</tbody></table>';
  }
  const badge = s => `<span class="badge ${esc(s||'')}">${esc(s||'—')}</span>`;
  const secretCell = s => s ? `<span class="secret">${esc(s)}</span>` : '<span class="muted">—</span>';

  async function go(page) {
    state.page=page; location.hash=page; nav();
    $('#page-title').textContent=fa[page]; $('#page-sub').textContent=subs[page]||'';
    skeleton();
    try { await render(page); } catch(e) { $('#view').innerHTML=`<div class="notice">${esc(e.message)}</div>`; }
  }

  async function render(page) {
    const V=$('#view');
    if (page==='dashboard') {
      const [o,b,p] = await Promise.all([get('/stats/overview'), get('/health/budget'), get('/proxies')]);
      const cards = [
        ['کل کاربران',o.users?.total??0],['فعال',o.users?.active??0],['منقضی',o.users?.expired??0],
        ['پراکسیهای سالم',o.proxies_up??0],['اتصال کنونی',o.connections_now??0],
        ['ترافیک امروز',fmt(o.traffic_today)],['ترافیک ماه',fmt(o.traffic_month)]
      ];
      V.innerHTML='<div class="grid cards">'+cards.map(([l,v],i)=>`<div class="card"><div class="label">${l}</div><div class="value ${i===6?'red':''}">${esc(v)}</div></div>`).join('')+'</div>'+
        `<div class="grid two"><div class="card"><h2>بودجه Railway</h2><p class="muted">از ۱ دلار اعتبار رایگان · egress ${Number(b.egress_gb||0).toFixed(2)}GB</p><div class="bar"><i style="width:${Math.min(100,(b.spent_usd||0)*100)}%"></i></div><p class="muted">باقیمانده: $${Number(b.remaining_usd||0).toFixed(3)} · heartbeat ${b.heartbeat_enabled?'فعال':'متوقف (صرفهجویی)'}</p></div>`+
        `<div class="card"><h2>پراکسیها</h2>${table(['نام','آدرس','وضعیت'],(p.items||[]).slice(0,7).map(x=>`<tr><td>${esc(x.name)}</td><td dir="ltr">${esc(x.host)}:${esc(x.port)}</td><td>${badge(x.enabled?'active':'غیرفعال')}</td></tr>`))}</div></div>`;
    }
    else if (page==='users') {
      const d = await get('/users?page=1&limit=100'+(state.filter?`&q=${encodeURIComponent(state.filter)}`:''));
      V.innerHTML='<div class="card"><div class="row"><input id="q" placeholder="جستجوی نام..." value="'+esc(state.filter)+'"><button id="do-filter" class="btn ghost sm">جستجو</button><button id="new-user" class="btn sm">کاربر جدید</button></div><br>'+
        table(['نام','مصرف / سقف','اتصال','انقضاء','وضعیت','عملیات'],(d.items||[]).map(u=>`<tr><td>${esc(u.name)}<br><span class="muted">#${u.id}</span></td><td>${fmt(u.traffic_used_bytes)} / ${fmt(u.traffic_limit_bytes)}</td><td>${u.active_connections}/${u.max_connections}</td><td>${date(u.expires_at)}</td><td>${badge(u.status)}</td><td class="row"><button class="btn ghost sm" data-act="renew" data-id="${u.id}">تمدید</button><button class="btn ghost sm" data-act="block" data-id="${u.id}">مسدود</button><button class="btn ghost sm" data-act="link" data-id="${u.id}">لینک</button><button class="btn danger sm" data-act="del" data-id="${u.id}">حذف</button></td></tr>`))+'</div>';
      $('#do-filter').onclick=()=>{state.filter=$('#q').value;go('users');};
      $('#new-user').onclick=()=>go('create-user');
      V.querySelectorAll('[data-act]').forEach(b=>b.onclick=async()=>{
        const id=b.dataset.id,a=b.dataset.act;
        try {
          if(a==='renew'){const days=prompt('تعداد روزها','30');if(!days)return;await post(`/users/${id}/renew`,{days:Number(days)});}
          if(a==='block') await post(`/users/${id}/block`);
          if(a==='del'){if(!confirm('حذف نرم کاربر؟'))return;await del(`/users/${id}`);}
          if(a==='link'){const l=await get(`/users/${id}/link`);modal(`<h2>لینک اتصال</h2><p class="secret">${esc(l.url)}</p><img src="${esc(l.qr_data)}" alt="QR" style="width:180px;height:180px"><button class="btn ghost" data-close>بستن</button>`);return;}
          notice('عملیات موفق',true);go('users');
        } catch(e){notice(e.message);}
      });
    }
    else if (page==='create-user') {
      const ps=await get('/proxies');
      V.innerHTML='<div class="card"><h2>کاربر جدید</h2><form id="uf">'+
        '<label>نام<input name="name" required></label><label>حجم (GB)<input name="traffic_limit_gb" type="number" value="10" min="1" required></label>'+
        '<label>مدت (روز)<input name="days" type="number" value="30" min="1" required></label><label>حداکثر کانکشن<input name="max_connections" type="number" value="1" min="1" required></label>'+
        '<label>پراکسی<select name="proxy_id">'+(ps.items||[]).map(p=>`<option value="${p.id}">${esc(p.name)}</option>`).join('')+'</select></label>'+
        '<label>Secret (اختیاری، خالی = تولید)<input name="secret" placeholder="32 hex"></label><button class="btn" type="submit">ساخت کاربر</button></form></div>';
      $('#uf').onsubmit=async e=>{e.preventDefault();const b=Object.fromEntries(new FormData(e.target));b.proxy_id=Number(b.proxy_id)||undefined;
        try{const d=await post('/users',b);modal(`<h2>کاربر ساخته شد</h2><p>Secret (فقط یکبار):</p><p class="secret">${esc(d.user.secret_once||'—')}</p><p class="muted">لینک: ${esc(d.user.links?.[0]?.url||'—')}</p><button class="btn ghost" data-close>بستن</button>`);notice('کاربر ساخته شد',true);}catch(err){notice(err.message);}};
    }
    else if (page==='proxies') {
      const d=await get('/proxies');
      V.innerHTML='<div class="card"><h2>پراکسیها</h2>'+table(['نام','آدرس','Secret','mode','وضعیت','عملیات'],(d.items||[]).map(p=>`<tr><td>${esc(p.name)}</td><td dir="ltr">${esc(p.host)}:${esc(p.port)}</td><td>${secretCell(p.secret_masked)}</td><td>${esc(p.mode)}</td><td>${badge(p.enabled?'active':'غیرفعال')}</td><td class="row"><button class="btn ghost sm" data-act="check" data-id="${p.id}">تست سلامت</button><button class="btn ghost sm" data-act="toggle" data-id="${p.id}">تغییر وضعیت</button></td></tr>`))+'</div>';
      V.querySelectorAll('[data-act]').forEach(b=>b.onclick=async()=>{try{
        if(b.dataset.act==='check'){const h=await post(`/proxies/${b.dataset.id}/health-check`);notice(`سلامت: ${h.reachable?'OK':'Hz'} · ${h.latency_ms}ms`,h.reachable);}
        else {const p=(await get('/proxies')).items.find(x=>x.id==b.dataset.id);await patch(`/proxies/${b.dataset.id}`,{enabled:!p.enabled});notice('وضعیت بهروز شد',true);go('proxies');}
      }catch(e){notice(e.message);}});
    }
    else if (page==='sponsored'||page==='sponsors') {
      const path=page==='sponsored'?'/sponsored-proxies':'/sponsors';
      const d=await get(path);
      const cols=page==='sponsored'?['نام','آدرس','اسپانسر','اولویت','وضعیت','عملیات']:['نام','کانال','شروع','پایان','وضعیت'];
      const rows=(d.items||[]).map(x=>page==='sponsored'
        ? `<tr><td>${esc(x.name)} <span class="badge sponsored">Sponsored</span></td><td dir="ltr">${esc(x.host)}:${esc(x.port)}</td><td>${esc(x.sponsor?.name||'—')}</td><td>${x.priority}</td><td>${badge(x.enabled?'active':'غیرفعال')}</td><td class="row"><button class="btn ghost sm" data-act="toggle" data-id="${x.id}">تغییر</button><button class="btn ghost sm" data-act="qr" data-id="${x.id}">QR</button></td></tr>`
        : `<tr><td>${esc(x.name)}</td><td>${esc(x.channel_username||x.channel_url||'—')}</td><td>${date(x.starts_at)}</td><td>${date(x.ends_at)}</td><td>${badge(x.enabled?'active':'غیرفعال')}</td></tr>`);
      V.innerHTML='<div class="card"><h2>'+fa[page]+'</h2>'+table(cols,rows)+'</div>';
      if(page==='sponsored') V.querySelectorAll('[data-act]').forEach(b=>b.onclick=async()=>{try{
        if(b.dataset.act==='toggle'){await post(`/sponsored-proxies/${b.dataset.id}/toggle`);go('sponsored');}
        else {const q=await get(`/sponsored-proxies/${b.dataset.id}/qr`);modal(`<h2>QR / لینک</h2><p class="secret">${esc(q.url)}</p><img src="${esc(q.qr_data)}" alt="QR" style="width:180px;height:180px"><button class="btn ghost" data-close>بستن</button>`);}
      }catch(e){notice(e.message);}});
    }
    else if (page==='servers') {
      const d=await get('/health/servers');
      V.innerHTML='<div class="card"><h2>سلامت سرورها</h2>'+table(['پراکسی','وضعیت','آخرین بررسی','خطا'],(d.items||[]).map(x=>`<tr><td>#${x.proxy_id}</td><td>${badge(x.reachable?'active':'غیرفعال')}</td><td>${date(x.last_check)}</td><td>${esc(x.error||'—')}</td></tr>`))+'</div>';
    }
    else if (page==='xray') {
      const [s,l]=await Promise.all([get('/xray/status'),get('/xray/link')]);
      const p=l.public||{};
      V.innerHTML='<div class="grid two"><div class="card"><h2>اتصال از دامنه اصلی</h2>'+
        '<p class="muted">VLESS + WebSocket روی دامنه Railway · مناسب شبکههایی که دامنه پروکسی را فیلتر میکنند</p>'+
        `<p>Xray: ${badge(s.xray)} · Caddy: ${badge(s.caddy)} · دامنه: ${esc(p.domain||'—')} · مسیر: ${esc(p.ws_path||'—')}</p>`+
        `<p class="secret" dir="ltr" style="word-break:break-all">${esc(l.url)}</p>`+
        `<img src="${esc(l.qr_data)}" alt="QR" style="width:180px;height:180px"></div>`+
        '<div class="card"><h2>راهنما</h2><p class="muted">لینک را در مشتری Xray مانند v2rayNG / NekoRay وارد کنید. TLS توسطRailway پایان مییابد؛ پورت 443 و مسیر وبسوکت همان است که بالا نمایش داده شده است.</p></div></div>';
    }
    else if (page==='traffic') {
      const to=new Date().toISOString(), from=new Date(Date.now()-7*864e5).toISOString();
      const d=await get(`/stats/traffic?from=${encodeURIComponent(from)}&to=${encodeURIComponent(to)}&group=day`);
      const s=d.series||[], mx=Math.max(1,...s.map(x=>x.bytes));
      V.innerHTML='<div class="card"><h2>ترافیک ۷ روز اخیر</h2>'+(s.length?`<div class="chart">${s.map(x=>`<i title="${fmt(x.bytes)}" style="height:${Math.max(2,x.bytes/mx*100)}%"></i>`).join('')}</div>`:empty('هنوز ترافیک ثبت نشده'))+'</div>';
    }
    else if (page==='logs') {
      const d=await get('/logs?page=1');
      V.innerHTML='<div class="card"><h2>فعالیتها</h2>'+table(['زمان','عمل','هدف','IP','سطح'],(d.items||[]).map(x=>`<tr><td>${date(x.ts)}</td><td>${esc(x.action)}</td><td>${esc(x.target_type||'')} #${esc(x.target_id||'')}</td><td dir="ltr">${esc(x.ip||'')}</td><td>${badge(x.level)}</td></tr>`))+'</div>';
    }
    else if (page==='settings') {
      const [s,b]=await Promise.all([get('/settings'),get('/health/budget')]);
      V.innerHTML='<div class="grid two"><div class="card"><h2>تنظیمات</h2><pre dir="ltr" style="white-space:pre-wrap">'+esc(JSON.stringify(s,null,2))+'</pre></div>'+
        '<div class="card"><h2>محدودیت Railway</h2><p class="muted">برآورد هزینه بر اساس ترافیک واقعی ثبتشده</p><pre dir="ltr">'+esc(JSON.stringify(b,null,2))+'</pre></div></div>';
    }
  }

  async function boot() {
    nav();
    let authenticated = false;
    try { const me = await get('/auth/me'); authenticated = !!me.authenticated; } catch(_) {}
    // Check the session before loading any page. Loading the dashboard first
    // produced a burst of 401s and a red error notice over the login form.
    if (authenticated) go(location.hash.slice(1)||'dashboard');
    else loginScreen();
    loadBudget();
  }
  function loginScreen() {
    $('#view').innerHTML='<div class="card"><h2>ورود مدیر</h2><form id="lf"><label>رمز عبور<input type="password" name="password" required autofocus></label><button class="btn" type="submit">ورود</button></form></div>';
    $('#lf').onsubmit=async e=>{e.preventDefault();try{
      const d=await post('/auth/login',{password:new FormData(e.target).get('password')});
      state.csrf=d.csrf_token; notice('ورود موفق',true); go('dashboard');
    }catch(err){notice(err.message);}};
  }
  async function loadBudget(){ try{const b=await get('/health/budget');const p=$('#budget-pill');p.textContent=`$${Number(b.remaining_usd||0).toFixed(2)} باقی`;p.className='pill'+(b.remaining_usd<0.2?' warn':'');}catch(_){} setTimeout(loadBudget,60000); }
  $('#refresh').onclick=()=>go(state.page);
  $('#logout').onclick=async()=>{try{await post('/auth/logout');state.csrf='';loginScreen();}catch(e){notice(e.message);}};
  $('#modal').onclick=e=>{if(e.target.id==='modal')closeModal();};
  boot();
})();
