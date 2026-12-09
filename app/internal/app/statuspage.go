package app

// statusHTML: the local status page. Language follows the app (status "lang"); ?lang=en|ru overrides.
// Variant ids and labels are inserted with textContent only (no HTML from data).
const statusHTML = `<!doctype html><html><head><meta charset="utf-8"><title>VD-TUN</title>
<meta name="viewport" content="width=device-width,initial-scale=1">
<style>
body{font:14px -apple-system,Segoe UI,sans-serif;margin:20px;color:#222;background:#fafafa}
h1{font-size:18px;margin:0 0 4px}.sub{color:#666;margin-bottom:14px}
.cards{display:flex;gap:10px;flex-wrap:wrap;margin-bottom:14px}
.card{background:#fff;border:1px solid #e3e3e3;border-radius:8px;padding:8px 12px;min-width:110px}
.card b{display:block;font-size:20px}.card span{color:#666;font-size:12px}
table{border-collapse:collapse;background:#fff;width:100%}td,th{padding:4px 8px;border-bottom:1px solid #eee;text-align:left;font-size:13px}
th{color:#666;font-weight:500}.t0{color:#137333}.t1{color:#b06000}.t2{color:#a50e0e}.off{color:#aaa}
.warn{background:#fff4e5;border:1px solid #f0c36d;border-radius:8px;padding:8px 12px;margin-bottom:14px;display:none}
code{font-size:12px}
</style></head><body>
<h1>VD-TUN</h1><div class="sub" id="sub">…</div>
<div class="warn" id="warn"></div>
<div class="cards" id="cards"></div>
<table><thead><tr id="hdr"></tr></thead><tbody id="rows"></tbody></table>
<script>
const L={
 en:{net:"Network",set:"paths v",proxy:"proxy",direct:"direct paths allowed",viaru:"everything via Russia",
  warn:"Direct paths freeze in this network — they are demoted.",active:"connections now",total:"total",
  failed:"failed to open",freezes:"freezes caught",cols:["Path","Core","Tier","p(ok)","Latency","Wins / failures"],
  tier:["main","demoted","paused"],off:"off",ms:" ms",lost:"no connection to the app",
  mode:{off:"apps only",proxy:"system proxy",tun:"whole computer"}},
 ru:{net:"Сеть",set:"набор v",proxy:"прокси",direct:"прямые пути разрешены",viaru:"всё через РФ",
  warn:"В этой сети ловятся заморозки прямых путей — прямые пути понижены.",active:"соединений сейчас",total:"всего",
  failed:"не открылись",freezes:"заморозок поймано",cols:["Путь","Ядро","Уровень","p(ok)","Задержка","Победы / сбои"],
  tier:["основной","понижен","пауза"],off:"выключен",ms:" мс",lost:"нет связи с приложением",
  mode:{off:"только программы",proxy:"системный прокси",tun:"весь компьютер"}}};
const q=new URLSearchParams(location.search).get('lang');
function el(t,txt,cls){const e=document.createElement(t);if(txt!==undefined)e.textContent=txt;if(cls)e.className=cls;return e}
async function tick(){
 let s;
 try{s=await (await fetch('/status')).json()}catch(e){document.getElementById('sub').textContent=L[q||'en'].lost;return}
 const t=L[q||s.lang]||L.en;
 document.documentElement.lang=q||s.lang;
 document.getElementById('sub').textContent=t.net+': '+(s.label||'?')+' · '+t.set+s.bundle+' · '+(t.mode[s.mode]||s.mode)+
  ' · '+t.proxy+' '+s.listen+' · '+(s.allow_direct?t.direct:t.viaru);
 const w=document.getElementById('warn');w.textContent=t.warn;w.style.display=s.threshold_network?'block':'none';
 const cards=document.getElementById('cards');cards.replaceChildren();
 [[s.front.active,t.active],[s.front.total,t.total],[s.front.failed,t.failed],[s.front.freezes_closed,t.freezes]].forEach(([v,l])=>{
  const c=el('div',undefined,'card');c.append(el('b',String(v)),el('span',l));cards.append(c)});
 const h=document.getElementById('hdr');h.replaceChildren(...t.cols.map(c=>el('th',c)));
 const rows=document.getElementById('rows');rows.replaceChildren();
 for(const v of s.variants){
  const tr=el('tr',undefined,v.allowed?'':'off');
  const id=el('td');id.append(el('code',v.id));
  const tier=v.allowed?(v.cooling?t.tier[2]:(t.tier[v.tier]||'—')):t.off;
  tr.append(id,el('td',v.core),el('td',tier,'t'+(v.cooling?2:v.tier)),el('td',v.p_ok.toFixed(2)),
   el('td',v.lat_ms?v.lat_ms+t.ms:'—'),el('td',v.wins+' / '+v.losses));
  rows.append(tr)}
}
tick();setInterval(tick,2000);
</script></body></html>`
