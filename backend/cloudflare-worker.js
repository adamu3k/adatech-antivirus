/**
 * Adatech store / license server — Cloudflare Worker.
 *
 * Apps Script serves its HTML inside a sandboxed iframe that only renders under a
 * Google origin, so proxying that HTML through a custom domain shows a blank page.
 * Instead this Worker SERVES the storefront and admin pages itself (plain HTML)
 * and only PROXIES the JSON API (GET ?data=..., and all POSTs) to Apps Script,
 * which still does the RSA signing with the private key.
 *
 * If you redeploy the Apps Script to a NEW deployment id, update TARGET.
 */
const TARGET =
  "https://script.google.com/macros/s/AKfycbyIaVcEKc-iEt79pD8HYAcXwfd5B4We2ajwQObpdekpzoIlRI09NzBqq6LfvCJmVPIt-w/exec";

export default {
  async fetch(request) {
    const url = new URL(request.url);
    const method = request.method.toUpperCase();

    // Pages (plain GET, no ?data=) are rendered by the Worker.
    if (method === "GET" && !url.searchParams.has("data")) {
      if (url.searchParams.get("page") === "admin") return htmlResponse(ADMIN_HTML);
      return htmlResponse(STORE_HTML);
    }
    // Everything else is the API → Apps Script.
    return proxy(request, url);
  },
};

function htmlResponse(body) {
  return new Response(body, {
    headers: { "content-type": "text/html; charset=utf-8", "cache-control": "no-store" },
  });
}

async function proxy(request, inUrl) {
  const outUrl = new URL(TARGET);
  outUrl.search = inUrl.search; // preserve ?data=plans etc.

  const headers = new Headers(request.headers);
  headers.delete("host");
  headers.delete("content-length");

  const method = request.method.toUpperCase();
  if (method === "OPTIONS") {
    return new Response(null, { status: 204, headers: corsHeaders() });
  }
  const body =
    method === "GET" || method === "HEAD" ? undefined : await request.arrayBuffer();

  const resp = await fetch(outUrl.toString(), { method, headers, body, redirect: "follow" });
  const outHeaders = new Headers(resp.headers);
  for (const [k, v] of Object.entries(corsHeaders())) outHeaders.set(k, v);
  return new Response(resp.body, { status: resp.status, statusText: resp.statusText, headers: outHeaders });
}

function corsHeaders() {
  return {
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Methods": "GET,POST,OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type",
  };
}

/* ====================  STOREFRONT  ==================== */
const STORE_HTML = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Adatech Antivirus</title>
<style>
  :root { --bg:#0f172a; --card:#1e293b; --line:#334155; --txt:#e2e8f0; --muted:#94a3b8; --accent:#2563eb; --good:#16a34a; }
  * { box-sizing:border-box; }
  body { margin:0; font-family:'Segoe UI',system-ui,sans-serif; background:var(--bg); color:var(--txt); }
  header { text-align:center; padding:64px 20px 24px; }
  .shield { font-size:54px; }
  h1 { margin:8px 0 4px; font-size:34px; }
  .sub { color:var(--muted); font-size:17px; max-width:560px; margin:0 auto; }
  .plans { display:flex; flex-wrap:wrap; gap:20px; justify-content:center; padding:32px 20px 48px; }
  .plan { background:var(--card); border:1px solid var(--line); border-radius:16px; width:280px; padding:28px; display:flex; flex-direction:column; }
  .plan.featured { border-color:var(--accent); box-shadow:0 0 0 2px rgba(37,99,235,.35); }
  .plan h2 { margin:0 0 6px; font-size:20px; }
  .price { font-size:32px; font-weight:700; margin:10px 0; }
  ul { list-style:none; padding:0; margin:14px 0; flex:1; }
  li { padding:6px 0; color:var(--muted); font-size:14px; }
  li::before { content:"\\2713 "; color:var(--good); font-weight:700; }
  .btn { display:block; text-align:center; background:var(--accent); color:#fff; text-decoration:none; padding:12px; border-radius:10px; font-weight:600; border:none; cursor:pointer; font-size:15px; }
  .btn:hover { filter:brightness(1.1); }
  .redeem { max-width:520px; margin:0 auto 60px; background:var(--card); border:1px solid var(--line); border-radius:16px; padding:24px; text-align:center; }
  .redeem input { width:100%; padding:12px; border-radius:10px; border:1px solid var(--line); background:#0b1220; color:var(--txt); font-size:16px; text-align:center; letter-spacing:1px; margin:12px 0; }
  .result { margin-top:12px; font-size:14px; min-height:18px; }
  footer { text-align:center; color:var(--muted); font-size:13px; padding:24px; }
</style>
</head>
<body>
  <header>
    <div class="shield">&#128737;&#65039;</div>
    <h1>Adatech Antivirus</h1>
    <p class="sub">Fast, modern malware protection with real-time defense and a ransomware shield. Buy a key, activate, and you're protected.</p>
  </header>

  <div class="plans" id="plans">Loading plans&hellip;</div>

  <div class="redeem">
    <h2>Already have a key?</h2>
    <p class="sub">Open the Adatech app, go to <b>Activate</b> and paste your key. You can check a key's status here:</p>
    <input id="key" placeholder="ADA-XXXX-XXXX-XXXX-XXXX" maxlength="23" autocomplete="off">
    <button class="btn" onclick="checkKey()">Check status</button>
    <div class="result" id="result"></div>
  </div>

  <footer>&copy; Adatech &bull; Protected by signed, device-locked licenses</footer>

<script>
  function esc(s){return String(s==null?'':s).replace(/[&<>"]/g,function(c){return ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'})[c];});}
  function render(plans){
    var el=document.getElementById('plans');
    if(!plans||!plans.length){el.textContent='No plans available yet.';return;}
    el.innerHTML=plans.map(function(p,i){
      var feats=String(p.features||'').split(',').map(function(s){return s.trim();}).filter(Boolean);
      var dur=Number(p.duration_days)===0?'Lifetime':(p.duration_days+' days');
      var seats=(Number(p.max_devices)||1)+' device'+((Number(p.max_devices)||1)>1?'s':'');
      var buy=p.payment_link
        ? '<a class="btn" href="'+esc(p.payment_link)+'" target="_blank" rel="noopener">Buy now</a>'
        : '<button class="btn" onclick="alert(\\'Contact the seller to purchase this plan.\\')">Buy now</button>';
      var pr=p.price; var price=(pr===''||pr==null)?'':(isNaN(Number(pr))?String(pr):'$'+pr);
      return '<div class="plan '+(i===2?'featured':'')+'"><h2>'+esc(p.display_name)+'</h2>'+
        '<div class="price">'+esc(price)+'</div><ul><li>'+dur+' access</li><li>'+seats+'</li>'+
        feats.map(function(f){return '<li>'+esc(f)+'</li>';}).join('')+'</ul>'+buy+'</div>';
    }).join('');
  }
  fetch('?data=plans').then(function(r){return r.json();}).then(function(d){
    render(d&&d.ok?d.plans:(Array.isArray(d)?d:[]));
  }).catch(function(){document.getElementById('plans').textContent='Could not load plans.';});

  function checkKey(){
    var key=document.getElementById('key').value.trim().toUpperCase();
    var out=document.getElementById('result');
    if(!key){out.style.color='#f87171';out.textContent='Enter a key.';return;}
    out.style.color='';out.textContent='Checking\\u2026';
    fetch('/',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({action:'check',key:key})})
      .then(function(r){return r.json();}).then(function(d){
        if(d&&d.ok){out.style.color='#4ade80';out.textContent=d.message||'This key is valid.';}
        else{out.style.color='#f87171';out.textContent=(d&&d.error)||'This key is not valid.';}
      }).catch(function(){out.style.color='#f87171';out.textContent='Could not reach the server.';});
  }
</script>
</body>
</html>`;

/* ====================  ADMIN  ==================== */
const ADMIN_HTML = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Adatech - Admin</title>
<style>
  :root { --bg:#0f172a; --card:#1e293b; --line:#334155; --txt:#e2e8f0; --muted:#94a3b8; --accent:#2563eb; --good:#16a34a; --bad:#dc2626; }
  * { box-sizing:border-box; }
  body { margin:0; font-family:'Segoe UI',system-ui,sans-serif; background:var(--bg); color:var(--txt); }
  .wrap { max-width:1000px; margin:0 auto; padding:24px; }
  h1 { font-size:24px; } h2 { font-size:18px; margin-top:28px; }
  .card { background:var(--card); border:1px solid var(--line); border-radius:12px; padding:18px; margin:14px 0; }
  input, select { padding:9px; border-radius:8px; border:1px solid var(--line); background:#0b1220; color:var(--txt); font-size:14px; }
  .btn { background:var(--accent); color:#fff; border:none; border-radius:8px; padding:9px 14px; font-weight:600; cursor:pointer; font-size:14px; }
  .btn:hover { filter:brightness(1.1); }
  .ghost { background:transparent; border:1px solid var(--line); color:var(--txt); }
  .danger { background:var(--bad); }
  table { width:100%; border-collapse:collapse; font-size:13px; }
  th, td { text-align:left; padding:7px 6px; border-bottom:1px solid var(--line); vertical-align:middle; }
  th { color:var(--muted); font-weight:600; }
  code { background:#0b1220; padding:2px 6px; border-radius:6px; }
  .pill { padding:2px 8px; border-radius:999px; font-size:11px; }
  .pill.active,.pill.unused { background:#064e3b; color:#4ade80; }
  .pill.revoked { background:#450a0a; color:#fca5a5; }
  .muted { color:var(--muted); font-size:13px; }
  .row { display:flex; gap:8px; flex-wrap:wrap; align-items:center; }
  #genOut { white-space:pre-wrap; margin-top:10px; }
</style>
</head>
<body>
<div class="wrap">
  <h1>&#128737;&#65039; Adatech Admin</h1>

  <div class="card" id="login">
    <div class="row">
      <input id="tok" type="password" placeholder="Admin token" style="flex:1;min-width:240px">
      <button class="btn" onclick="login()">Open admin</button>
    </div>
    <p class="muted" id="loginMsg"></p>
  </div>

  <div id="app" style="display:none">
    <p class="muted" id="stat"></p>

    <h2>Plans</h2>
    <div class="card"><div id="plans"></div>
      <button class="btn ghost" onclick="addPlan()" style="margin-top:10px">+ Add plan</button>
    </div>

    <h2>Generate keys</h2>
    <div class="card">
      <div class="row">
        <select id="genPlan"></select>
        <input id="genCount" type="number" min="1" max="200" value="1" style="width:80px">
        <input id="genNote" placeholder="note (optional)" style="flex:1;min-width:160px">
        <button class="btn" onclick="generate()">Generate</button>
      </div>
      <div id="genOut"></div>
    </div>

    <h2>Keys</h2>
    <div class="card" style="overflow:auto"><table>
      <thead><tr><th>Key</th><th>Plan</th><th>Status</th><th>Expires</th><th>Buyer</th><th>Note</th><th></th></tr></thead>
      <tbody id="keys"></tbody>
    </table></div>
  </div>
</div>

<script>
  var TOKEN='', STATE={plans:[],keys:[]};
  function call(op,extra){
    var b=Object.assign({action:'admin',token:TOKEN,op:op},extra||{});
    return fetch('/',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(b)}).then(function(r){return r.json();});
  }
  function esc(s){return String(s==null?'':s).replace(/[&<>"]/g,function(c){return ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'})[c];});}

  function login(){
    TOKEN=document.getElementById('tok').value.trim();
    document.getElementById('loginMsg').textContent='Opening\\u2026';
    refresh(true);
  }
  function refresh(first){
    call('overview').then(function(d){
      if(!d.ok){document.getElementById('loginMsg').textContent=d.error||'Login failed';return;}
      document.getElementById('login').style.display='none';
      document.getElementById('app').style.display='block';
      STATE=d;
      document.getElementById('stat').textContent=d.keys.length+' keys \\u00b7 '+d.devices+' device activation(s)';
      renderPlans(d.plans); renderKeys(d.keys); fillPlanSelect(d.plans);
    }).catch(function(){document.getElementById('loginMsg').textContent='Could not reach the server.';});
  }

  function renderPlans(plans){
    document.getElementById('plans').innerHTML=plans.map(function(p,i){
      function f(k,v,w){return '<input data-i="'+i+'" data-k="'+k+'" value="'+esc(v==null?'':v)+'" style="width:'+(w||110)+'px" title="'+k+'">';}
      return '<div class="row" style="margin-bottom:8px" data-plan="'+i+'">'+
        f('plan_id',p.plan_id,110)+f('display_name',p.display_name,150)+
        f('price',p.price,80)+f('duration_days',p.duration_days,70)+
        f('max_devices',p.max_devices,60)+f('payment_link',p.payment_link,180)+
        f('features',p.features,160)+
        '<button class="btn" onclick="savePlan('+i+')">Save</button></div>';
    }).join('');
  }
  function savePlan(i){
    var box=document.querySelector('[data-plan="'+i+'"]'); var plan={};
    box.querySelectorAll('input').forEach(function(el){ plan[el.getAttribute('data-k')]=el.value; });
    call('save_plan',{plan:plan}).then(function(d){ if(d.ok){refresh();} else alert(d.error||'Save failed'); });
  }
  function addPlan(){ STATE.plans.push({plan_id:'',display_name:'',price:'',duration_days:30,max_devices:1,payment_link:'',features:''}); renderPlans(STATE.plans); }

  function fillPlanSelect(plans){
    document.getElementById('genPlan').innerHTML=plans.map(function(p){return '<option value="'+esc(p.plan_id)+'">'+esc(p.display_name||p.plan_id)+'</option>';}).join('');
  }
  function generate(){
    call('generate',{plan:document.getElementById('genPlan').value,count:document.getElementById('genCount').value,note:document.getElementById('genNote').value})
      .then(function(d){ if(!d.ok){alert(d.error||'Failed');return;} document.getElementById('genOut').textContent=d.keys.join('\\n'); refresh(); });
  }

  function renderKeys(keys){
    document.getElementById('keys').innerHTML=keys.map(function(k){
      var st=String(k.status||'unused').toLowerCase();
      var exp=Number(k.expires)?new Date(Number(k.expires)*1000).toISOString().slice(0,10):(st==='unused'?'-':'lifetime');
      var act=st==='revoked'
        ? '<button class="btn ghost" onclick="act(\\'unrevoke\\',\\''+k.key+'\\')">Un-revoke</button>'
        : '<button class="btn danger" onclick="act(\\'revoke\\',\\''+k.key+'\\')">Revoke</button>';
      return '<tr><td><code>'+esc(k.key)+'</code></td><td>'+esc(k.plan_id)+'</td>'+
        '<td><span class="pill '+st+'">'+st+'</span></td><td>'+exp+'</td>'+
        '<td>'+esc(k.buyer_email||'')+'</td><td>'+esc(k.note||'')+'</td>'+
        '<td class="row">'+act+
        '<button class="btn ghost" onclick="act(\\'reset_devices\\',\\''+k.key+'\\')">Reset devices</button>'+
        '<button class="btn ghost" onclick="extend(\\''+k.key+'\\')">+30d</button></td></tr>';
    }).join('');
  }
  function act(op,key){ call(op,{key:key}).then(function(d){ if(d.ok)refresh(); else alert(d.error||'Failed'); }); }
  function extend(key){ call('extend',{key:key,days:30}).then(function(d){ if(d.ok)refresh(); else alert(d.error||'Failed'); }); }
</script>
</body>
</html>`;
