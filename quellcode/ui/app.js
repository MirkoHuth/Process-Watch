'use strict';
const $=(s,r=document)=>r.querySelector(s),$$=(s,r=document)=>[...r.querySelectorAll(s)];
// Alles, was von außen kommt (Dateinamen, Programmnamen), läuft durch esc().
const esc=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));

/* ---------- Verbindung zum Kern ---------- */
const pend={};let seq=0;
window.__reply=(id,r)=>{const p=pend[id];delete pend[id];if(p)r.e?p[1](new Error(r.e)):p[0](r.v)};
const native=()=>typeof window.pwCall==='function';
function api(m,p={}){
  if(native())return new Promise((a,b)=>{const id=++seq;pend[id]=[a,b];window.pwCall(id,m,JSON.stringify(p))});
  return fetch('/call?m='+m,{method:'POST',body:JSON.stringify(p)}).then(r=>r.json()).then(r=>{if(r.e)throw new Error(r.e);return r.v});
}
async function run(m,p,ok){try{const v=await api(m,p);if(ok)toast(ok);return v===undefined||v===null?true:v}catch(e){toast(e.message,'err');return null}}

/* ---------- Formate ---------- */
const nf=(n,d=0)=>n.toLocaleString('en-GB',{maximumFractionDigits:d,minimumFractionDigits:d});
function bytes(n){if(!n)return '0 B';const u=['B','KB','MB','GB','TB'];let i=0;while(n>=999.5&&i<4){n/=1000;i++}return nf(n,i&&n<100?1:0)+' '+u[i]}
const axis=n=>bytes(n).replace('.0 ',' ');
const rate=n=>bytes(n)+'/s';
const pct=n=>(n&&n<9.95?nf(n,1):nf(Math.round(n||0)))+' %';
function dur(s){s=Math.max(0,Math.round(s));if(s<60)return s+' s';if(s<3600)return Math.floor(s/60)+' min';if(s<86400)return Math.floor(s/3600)+' h '+Math.floor(s%3600/60)+' min';return Math.floor(s/86400)+' d '+Math.floor(s%86400/3600)+' h'}
function ago(t){const s=Math.max(0,S.t-t);if(s<60)return s+' s';if(s<3600)return Math.floor(s/60)+' min';if(s<86400)return Math.floor(s/3600)+' h';return Math.floor(s/86400)+' days'}
const clock=t=>new Date(t*1000).toLocaleString('en-GB',{day:'2-digit',month:'2-digit',hour:'2-digit',minute:'2-digit'});
const clockS=t=>new Date(t*1000).toLocaleString('en-GB',{day:'2-digit',month:'2-digit',hour:'2-digit',minute:'2-digit',second:'2-digit'});
const plural=(n,a,b)=>nf(n)+' '+(n===1?a:b);
const base=p=>p.split(/[\\/]/).pop()||p,dir=p=>{const i=p.lastIndexOf('\\');return i<0?'':p.slice(0,i)};
const ZONES=[['unver','Unverified programs','net'],['apps','Programs with a window','lan'],['bg','Background programs','ext'],['win','Windows','sys']];
const ZN=Object.fromEntries(ZONES.map(z=>[z[0],z[1]]));

/* ---------- Zustand ---------- */
const S={t:0,view:'live',links:[],apps:{},tick:{},info:{},set:{},series:[],alerts:[],icons:{},rules:[],guard:null,boot:null,paused:false,
  procs:{text:'',scope:'',group:'',sort:'cpu',by:'',app:''},pdata:null,app:{q:'',sort:'cpu'},ptab:'new',usage:24,utab:'vol',log:{q:'',op:''},sev:-1,size:'mem',drawer:null,rule:null};
const appOf=k=>S.apps[k]||{key:k,name:k==='?'?'Starter has ended':k.startsWith('#')?k.slice(1):base(k)||'Unknown',exe:base(k),path:k.startsWith('#')||k==='?'?'':k,spark:[],n:0,signed:0,gone:true};
const appName=a=>a.name;
function icon(a){const i=S.icons[a.key];return i?`<img class="ic" src="${esc(i)}" alt="">`:`<span class="ic x" aria-hidden="true">${esc((a.name||'?')[0].toUpperCase())}</span>`}
const asked={};
async function loadIcons(){const k=Object.values(S.apps).filter(a=>a.icon&&!asked[a.key]).map(a=>a.key);if(!k.length)return;k.forEach(x=>asked[x]=1);const r=await run('icons',{keys:k});if(r)Object.assign(S.icons,r)}

/* Zeilen nur dort austauschen, wo sich etwas geändert hat: Klicks und Fokus bleiben erhalten */
function sync(box,items,tag='div'){
  const old=new Map([...box.children].map(e=>[e.dataset.k,e]));let at=box.firstElementChild;
  for(const it of items){let e=old.get(it.k);
    if(!e){e=document.createElement(tag);e.dataset.k=it.k}else old.delete(it.k);
    if(e._h!==it.h){e.innerHTML=it.h;e._h=it.h}
    if(e.className!==(it.c||''))e.className=it.c||'';
    if(it.a&&e._a!==JSON.stringify(it.a)){e._a=JSON.stringify(it.a);for(const k in it.a)e.setAttribute(k,it.a[k])}
    if(e!==at)box.insertBefore(e,at);else at=at.nextElementSibling}
  old.forEach(e=>e.remove());
}
const put=(e,h)=>{if(e&&e._h!==h){e.innerHTML=h;e._h=h}};

/* Solange die Maus über der Liste steht, bleibt die Reihenfolge: So trifft jeder Klick */
function steady(box,rows,key){if(!box||!box.matches(':hover')||!box._o)return box&&(box._o=rows.map(key)),rows;
  const m=new Map(rows.map(r=>[key(r),r])),keep=box._o.map(k=>m.get(k)).filter(Boolean),ks=new Set(keep);return keep.concat(rows.filter(r=>!ks.has(r)))}

/* ---------- Navigation ---------- */
const NAV=[['live','Live'],['procs','Processes'],['apps','Programs'],['map','Resource map'],['protect','Protection'],['alerts','Alerts'],['usage','History'],['settings','Settings']];
function nav(){
  const t=S.tick,g=t.guard;
  put($('#navlist'),NAV.map(([k,n],i)=>`<button class="nav" data-go="${k}" data-tip="Key ${i+1}" ${S.view===k?'aria-current="page"':''}>${n}${k==='alerts'&&t.unread?`<b class="w${t.worst}">${t.unread}</b>`:k==='protect'&&t.held&&t.held.length?`<b class="w3">${t.held.length}</b>`:''}</button>`).join(''));
  put($('#fwstate'),`<i class="dot ${g?'':'na'}"></i>${g===undefined?'Reading status':g?'Launch guard is on':'Launch guard is off'}`);
  const l=$('#lock');l.classList.toggle('on',!!g);put(l,g?'Turn guard off':'Guard new programs');
}
function go(v){if(!NAV.some(n=>n[0]===v))return;S.view=v;$$('.view').forEach(e=>e.hidden=e.id!=='v-'+v);nav();$('#main').scrollTop=0;open[v]&&open[v]();draw()}
window.__goto=go;

/* ---------- Banner ---------- */
function banner(){
  const b=[],i=S.info,held=S.tick.held||[],hk=new Set(held.map(h=>h.key)),st=Object.values(S.apps).filter(a=>a.paused&&!hk.has(a.key)),seen=new Set();
  for(const h of held){if(seen.has(h.key))continue;seen.add(h.key);b.push(`<div class="crit"><span>${esc(appOf(h.key).gone?h.name:appOf(h.key).name)} is new and unsigned. The launch guard paused it.</span><span class="two" style="margin-left:auto"><button class="btn" data-allow="${esc(h.key)}">Allow…</button><button class="btn red" data-endapp="${esc(h.key)}">End</button></span></div>`)}
  for(const a of st)b.push(`<div class="crit"><span>${esc(a.name)} is paused. It does nothing until you resume or end it.</span><button class="btn" data-pause="${esc(a.key)}" data-on="">Resume</button></div>`);
  if(i.demo)b.push('<div class="info"><span>Demo mode: all data is made up, and nothing on your PC is changed.</span></div>');
  if(!S.hideWarn)(i.warnings||[]).forEach(w=>b.push(`<div><span>${esc(w)}</span><button class="btn sm" data-do="hidewarn">Dismiss</button></div>`));
  if(S.lostAt&&S.t-S.lostAt<30)b.push('<div><span>Too much is happening at once. Windows had to skip some events, so the start log has gaps.</span></div>');
  if(S.paused)b.push('<div class="info"><span>Display paused. Recording continues in the background.</span><button class="btn sm" data-do="pause">Resume</button></div>');
  put($('#banner'),b.join(''));
}

/* ---------- Live ---------- */
const open={},views={};
open.live=()=>{
  if($('#flow'))return;
  $('#v-live').innerHTML=`<div class="livehead"><div><h1 id="say"></h1><p class="soft" id="say2"></p></div>
  <div class="rate"><div class="big num" id="rdn"></div><span class="key"><i></i>Processor</span></div><div class="rate"><div class="big num" id="rup"></div><span class="key"><i class="u"></i>Memory</span></div></div>
  <div id="flow"><div class="zone pc"><span>Started by</span></div>${ZONES.map(z=>`<div class="zone ${z[2]}" id="z-${z[0]}" hidden><span>${z[1]}</span></div>`).join('')}<canvas></canvas><button id="wall" data-go="protect"><span></span></button><div id="nl"></div><div id="nr"></div><div class="empty" id="flowempty" hidden><h2>One moment</h2>Process Watch is reading the running programs.</div></div>
  <div class="livefoot"><div><h2>Last ten minutes</h2><canvas id="chart"></canvas></div><div><h2>Latest alerts</h2><div id="lastalerts"></div></div></div>`;
  F.init();chartInit();
};
function sentence(){
  let top=null,big=null;const t=S.tick,l=Object.values(S.apps).filter(a=>a.n);
  for(const a of l){if(a.cpu>=3&&(!top||a.cpu>top.cpu))top=a;if(!big||a.mem>big.mem)big=a}
  let h;const hung=l.find(a=>a.hung);
  if(!l.length)h='Reading the running programs.';
  else if(t.held&&t.held.length)h='A new program is waiting for your decision.';
  else if(t.unread&&t.worst>=2)h=t.unread===1?'One alert is waiting for you.':'You have unread alerts.';
  else if(hung)h=`${hung.name} is not responding.`;
  else if(top)h=`${top.name} is using the most processor time.`;
  else h='Your PC is mostly idle.';
  let p=`${plural(t.running||0,'program','programs')} with ${plural(t.procs||0,'process','processes')} are running, ${nf(t.unver||0)} of them unverified. ${plural(t.started||0,'process','processes')} started in the last ten minutes.`;
  if(big&&t.sys&&t.sys.memTotal)p+=` ${big.name} needs the most memory: ${bytes(big.mem)}.`;
  if(S.set.quiet)p+=' Quiet Windows programs are hidden.';
  if(t.learn>0)p+=` Process Watch is still learning which programs are normal for you: ${Math.ceil(t.learn/60)} min left.`;
  return[h,p];
}
views.live=()=>{
  const[a,b]=sentence();put($('#say'),esc(a));put($('#say2'),esc(b));
  const m=S.series.length;put($('#rdn'),m?pct(S.tick.cpu):'–');put($('#rup'),m?pct(S.tick.mem):'–');
  F.data();chart();
  put($('#lastalerts'),S.alerts.slice(0,4).map(x=>`<button class="mini" data-go="alerts"><span class="tag ${SEV[x.sev][1]}">${SEV[x.sev][0]}</span><span class="el">${esc(x.title)}</span><time>${ago(x.last)}</time></button>`).join('')||'<p class="soft">Nothing unusual so far.</p>');
};

/* Adernpaare: links der Starter, rechts das Programm. Blau ist Rechenzeit, Orange ist Speicher */
const vol=n=>n.new?'just started':n.stop?'paused':[n.cpu>=.1?pct(n.cpu):'',n.mem>=1e6?bytes(n.mem):''].filter(Boolean).join(', ')||plural(n.n,'process','processes');
const F={colAt:null,nodes:{l:[],r:[]},links:[],sm:{},ph:0,hover:null,
  init(){this.box=$('#flow');this.cv=$('canvas',this.box);this.cx=this.cv.getContext('2d');new ResizeObserver(()=>this.size()).observe(this.box);this.size();
    this.box.addEventListener('mouseover',e=>{const n=e.target.closest('.node');this.hover=n?n.dataset.k:null;this.dim()});
    this.box.addEventListener('mouseleave',()=>{this.hover=null;this.dim()});
    this.calm=matchMedia('(prefers-reduced-motion:reduce)').matches;let last=0;
    const loop=t=>{requestAnimationFrame(loop);if(S.view!=='live'||document.hidden||t-last<30)return;const dt=Math.min(100,t-last);last=t;this.frame(dt)};requestAnimationFrame(loop)},
  size(){const r=this.box.getBoundingClientRect(),d=devicePixelRatio||1;this.w=r.width;this.h=r.height;this.cv.width=r.width*d;this.cv.height=r.height*d;this.cx.setTransform(d,0,0,d,0,0);this.pick=0;this.data()},
  data(){
    if(!this.h)return;
    const ls={},A={},T={};
    for(const c of S.links){const k=c.a+'\n'+c.p,p=appOf(c.p),w=c.cpu*4+c.mem/4e8+(c.new?60:0)+(c.z==='unver'?20:0)+(p.paused?1e6:0)+(p.hung?80:0);ls[k]={k,a:c.a,t:c.p,cpu:c.cpu,mem:c.mem,n:c.n,bad:p.paused||p.hung,new:c.new};
      const t=T[c.p]||(T[c.p]={k:c.p,name:p.name,z:c.z,v:0,n:0,cpu:0,mem:0,stop:p.paused,hung:p.hung});t.v+=w;t.n+=c.n;t.cpu+=c.cpu;t.mem+=c.mem;t.new=t.new||c.new;
      const a=A[c.a]||(A[c.a]={k:c.a,v:0,n:0,m:new Set()});a.v+=w;a.n+=c.n;a.m.add(c.p)}
    for(const k in A)A[k].s=this.sm['a'+k]=(this.sm['a'+k]||0)*.85+A[k].v*.15;
    for(const k in T)T[k].s=this.sm['t'+k]=(this.sm['t'+k]||0)*.85+T[k].v*.15;
    for(const k in this.sm)if(!(k[0]==='a'?A:T)[k.slice(1)])delete this.sm[k];
    const re=!this.pick||S.t-this.pick>=6,choose=(all,cur,n)=>{all=all.sort((a,b)=>b.s-a.s);
      // Reihenfolge nur alle paar Sekunden neu bestimmen, sonst springt das Bild
      if(re)return all.slice(0,n);const h=new Map(all.map(x=>[x.k,x])),keep=cur.map(x=>h.get(x.k)).filter(Boolean),ks=new Set(keep);return keep.concat(all.filter(x=>!ks.has(x))).slice(0,n)};
    const cap=Math.max(4,Math.min(11,Math.floor((this.h-26)/40)));
    const nl=Math.min(Math.floor((this.h-26)/42),9),allA=Object.values(A),l=choose(allA,this.nodes.l,nl);
    if(allA.length>nl){l.pop();const keep=new Set(l.map(a=>a.k)),m={k:'\nmore',more:true,n:0,v:0,m:new Set(),name:plural(allA.length-l.length,'more program','more programs')};
      for(const a of allA)if(!keep.has(a.k)){m.n+=a.n;a.m.forEach(x=>m.m.add(x))}l.push(m);
      for(const k in ls){const x=ls[k];if(keep.has(x.a))continue;delete ls[k];const nk=m.k+'\n'+x.t,o=ls[nk]||(ls[nk]={k:nk,a:m.k,t:x.t,cpu:0,mem:0,n:0});o.cpu+=x.cpu;o.mem+=x.mem;o.n+=x.n;o.bad=o.bad||x.bad;o.new=o.new||x.new}}
    // Jede Zone bekommt mindestens einen Platz, ungeprüfte Programme zuerst
    const zs=ZONES.map(z=>({z:z[0],all:Object.values(T).filter(t=>t.z===z[0])})).filter(z=>z.all.length);let left=cap-zs.length;zs.forEach(z=>z.n=1);
    for(let on=true;left>0&&on;){on=false;for(const z of zs)if(left>0&&z.n<z.all.length){z.n++;left--;on=true}}
    const r=[],H=this.h;
    for(const z of zs){z.pick=choose(z.all,this.nodes.r.filter(t=>t.z===z.z),z.n);
      if(z.all.length>z.n){z.pick.pop();const keep=new Set(z.pick.map(t=>t.k)),rest=z.all.filter(t=>!keep.has(t.k)),m={k:'\n'+z.z,more:true,name:plural(rest.length,'more program','more programs'),z:z.z,v:0,n:0,cpu:0,mem:0};
        const gone=new Set(rest.map(t=>t.k));rest.forEach(t=>{m.v+=t.v;m.n+=t.n;m.cpu+=t.cpu;m.mem+=t.mem});z.pick.push(m);
        for(const k in ls){const x=ls[k];if(!gone.has(x.t))continue;delete ls[k];const nk=x.a+'\n\n'+z.z,o=ls[nk]||(ls[nk]={k:nk,a:x.a,t:m.k,cpu:0,mem:0,n:0,bad:false});o.cpu+=x.cpu;o.mem+=x.mem;o.n+=x.n;o.new=o.new||x.new;o.bad=o.bad||x.bad}}
      r.push(...z.pick)}
    if(re)this.pick=S.t||1;
    const top=24,y=(arr,a,b)=>arr.forEach((n,i)=>n.y=a+(i+.5)*(b-a)/arr.length),slot=(H-top*zs.length)/Math.max(1,r.length);
    y(l,top,H);let at=0;ZONES.forEach(z=>$('#z-'+z[0]).hidden=true);
    zs.forEach((z,i)=>{const h=i===zs.length-1?H-at:Math.round(top+slot*z.pick.length),e=$('#z-'+z.z);y(z.pick,at+top-3,at+h);e.hidden=false;e.style.top=at+'px';e.style.height=h+'px';at+=h});
    this.nodes={l,r};const L=new Map(l.map(n=>[n.k,n])),R=new Map(r.map(n=>[n.k,n])),old=new Map(this.links.map(x=>[x.k,x]));
    this.links=Object.values(ls).filter(x=>L.has(x.a)&&R.has(x.t)).map(x=>{const o=old.get(x.k),y1=L.get(x.a).y,y2=R.get(x.t).y;return{...x,ty1:y1,ty2:y2,y1:o?o.y1:y1,y2:o?o.y2:y2,wd:o?o.wd:0,wu:o?o.wu:0,ph:o?o.ph:Math.random()*6,run:o?o.run:Math.random()}});
    sync($('#nl'),l.map(n=>{const a=appOf(n.k),c=n.m.size;return{k:n.k,c:'node l',a:{style:`top:${n.y-17}px`,'data-by':n.more?'':n.k},h:`${n.more||n.k==='?'?'<span class="ic x" aria-hidden="true">…</span>':icon(a)}<span class="t"><b>${esc(n.more?n.name:a.name)}</b><small class="num">started ${plural(c,'program','programs')}</small></span>`}}),'button');
    sync($('#nr'),r.map(n=>{const a=appOf(n.k);return{k:n.k,c:'node r',a:{style:`top:${n.y-17}px`,...(n.more?{'data-zone':n.z}:{'data-app':n.k})},h:`${n.more?'<span class="ic x" aria-hidden="true">…</span>':icon(a)}<span class="t"><b>${esc(n.name)}</b><small class="num">${n.stop?'<span class="tag crit">paused</span>':n.hung?'<span class="tag crit">not responding</span>':n.new?`<span class="tag good">new</span> ${vol({...n,new:false})}`:vol(n)}</small></span>`}}),'button');
    $('#flowempty').hidden=l.length>0;
    const w=$('#wall'),m=S.tick.guard;w.className=m?'':'off';put($('span',w),m?'Launch guard on':'Launch guard off');
    this.dim();if(this.calm)this.frame(16)},
  dim(){const h=this.hover,on=new Set([h]);if(h)for(const l of this.links)if(l.a===h||l.t===h){on.add(l.a);on.add(l.t)}$$('.node',this.box).forEach(n=>n.classList.toggle('dim',!!h&&!on.has(n.dataset.k)))},
  frame(dt){
    const x=this.cx,W=this.w,css=getComputedStyle(document.documentElement),col=n=>css.getPropertyValue(n).trim();
    if(this.colAt!==document.documentElement.dataset.dark){this.colAt=document.documentElement.dataset.dark;this.c={dn:col('--dn'),up:col('--up'),line:col('--idle'),crit:col('--crit')}}
    const C=this.c;x.clearRect(0,0,W,this.h);
    const nw=W<830?180:212,x1=nw+8,x2=W-nw-8,mid=W/2,ease=1-Math.pow(.002,dt/1000);
    const wc=v=>v<.2?0:Math.min(6,.9+Math.log2(1+v)*.85),wm=v=>v<4e7?0:Math.min(6,.8+Math.log10(v/4e7)*1.7);
    const curve=(l,u)=>{ // zwei Bögen, die sich in der Mitte treffen
      const ym=(l.y1+l.y2)/2;const left=u<.5,s=left?u*2:(u-.5)*2,e=s*s*(3-2*s);
      return left?[x1+(mid-x1)*s,l.y1+(ym-l.y1)*e]:[mid+(x2-mid)*s,ym+(l.y2-ym)*e]};
    const order=[...this.links].sort((a,b)=>a.cpu-b.cpu);
    for(const l of order){
      l.y1+=(l.ty1-l.y1)*ease;l.y2+=(l.ty2-l.y2)*ease;l.wd+=(wc(l.cpu)-l.wd)*ease;l.wu+=(wm(l.mem)-l.wu)*ease;
      const act=l.wd>.3||l.new;if(!this.calm)l.run=(l.run+dt/1000*(.12+.08*l.wd))%1;
      const dim=this.hover&&l.a!==this.hover&&l.t!==this.hover;x.globalAlpha=dim?.12:act?1:.8;
      const stop=appOf(l.t).paused,N=170,end=stop?.485:1,amp=act?2.6+Math.max(l.wd,l.wu)*.75:2.2,turns=(x2-x1)/46;
      const strand=(sg,width,color)=>{x.beginPath();for(let i=0;i<=N;i++){const u=i/N*end,[px,py]=curve(l,u),k=Math.min(1,u*12,(1-u)*12),o=Math.sin(u*turns*Math.PI*2+l.ph)*amp*sg*k;i?x.lineTo(px,py+o):x.moveTo(px,py+o)}x.lineWidth=width;x.strokeStyle=color;x.stroke()};
      x.lineCap='round';x.lineJoin='round';
      strand(-1,Math.max(1,l.wu),l.bad||stop?C.crit:l.wu>.3?C.up:C.line);strand(1,Math.max(1,l.wd),l.bad||stop?C.crit:l.wd>.3?C.dn:C.line);
      if(stop){const[px,py]=curve(l,end);x.strokeStyle=C.crit;x.lineWidth=5;x.beginPath();x.moveTo(px,py-9);x.lineTo(px,py+9);x.stroke()}
      if(act&&!stop&&!this.calm){ // Impulse zeigen die Richtung
        const pulse=(sg,wd,color,dir)=>{for(let q=0;q<3;q++){let u=(l.run+q/3)%1;if(dir<0)u=1-u;const[px,py]=curve(l,u),k=Math.min(1,u*12,(1-u)*12);x.beginPath();x.arc(px,py+Math.sin(u*turns*Math.PI*2+l.ph)*amp*sg*k,wd/2+1.6,0,7);x.fillStyle=color;x.fill()}};
        pulse(1,Math.max(1.4,l.wd),C.dn,1)}
      x.globalAlpha=1}
}};

/* Prozessor nach oben, Speicher nach unten, gleiche Skala */
function chartInit(){const c=$('#chart');c.addEventListener('mousemove',e=>{const r=c.getBoundingClientRect(),i=Math.round((e.clientX-r.left-CH.l)/(r.width-CH.l)*599)-(600-S.series.length),v=S.series[i];CH.x=e.clientX-r.left;chart();
  if(v)tip(`${ago(S.t-(S.series.length-1-i))} ago<br>Processor ${pct(v[0])}<br>Memory ${pct(v[1])}`,e.clientX,e.clientY);else tip()});c.addEventListener('mouseleave',()=>{CH.x=null;tip();chart()})}
const CH={l:48,x:null};
function fit(c){const r=c.getBoundingClientRect(),d=devicePixelRatio||1;if(c.width!==Math.round(r.width*d)||c.height!==Math.round(r.height*d)){c.width=Math.round(r.width*d);c.height=Math.round(r.height*d)}const x=c.getContext('2d');x.setTransform(d,0,0,d,0,0);x.clearRect(0,0,r.width,r.height);return[x,r.width,r.height]}
const css=n=>getComputedStyle(document.documentElement).getPropertyValue(n).trim();
function nice(m){const p=Math.pow(10,Math.floor(Math.log10(m)));return[1,2,5,10].map(k=>k*p).find(v=>v>=m)}
function chart(){
  const c=$('#chart');if(!c||!c.offsetWidth)return;const[x,W,H]=fit(c),s=S.series;
  const top=100,bot=100,base=8+(H-24)*top/(top+bot),k=(H-24)/(top+bot),L=CH.l,X=i=>L+(W-L)*(i+600-s.length)/599;
  x.font='12px "Segoe UI",sans-serif';x.textAlign='right';x.textBaseline='middle';x.lineWidth=1;
  for(const[v,y]of[[100,base-100*k],[0,base],[-100,base+100*k]]){x.strokeStyle=css(v?'--hair':'--line');x.beginPath();x.moveTo(L,Math.round(y)+.5);x.lineTo(W,Math.round(y)+.5);x.stroke();x.fillStyle=css('--soft');x.fillText(v?'100 %':'0',L-8,y)}
  for(const[j,sg,cl]of[[0,-1,css('--dn')],[1,1,css('--up')]]){if(s.length<2)continue;x.beginPath();s.forEach((v,i)=>{const y=base+sg*v[j]*k;i?x.lineTo(X(i),y):x.moveTo(X(i),y)});x.strokeStyle=cl;x.lineWidth=2;x.lineJoin='round';x.stroke();x.lineTo(X(s.length-1),base);x.lineTo(X(0),base);x.globalAlpha=.16;x.fillStyle=cl;x.fill();x.globalAlpha=1}
  x.fillStyle=css('--soft');x.textAlign='left';x.fillText('10 min ago',L,H-6);x.textAlign='right';x.fillText('now',W,H-6);
  if(CH.x>L){x.strokeStyle=css('--ink');x.lineWidth=1;x.beginPath();x.moveTo(CH.x,4);x.lineTo(CH.x,H-16);x.stroke()}
}

/* ---------- Prozesse ---------- */
open.procs=()=>{const f=S.procs;if(!$('#cq'))$('#v-procs').innerHTML=`<h1>Processes</h1><div class="bar">
  <input id="cq" class="field grow" type="search" placeholder="Search name, command or PID">
  <span class="seg" id="cscope"></span><select id="cgroup" class="field" aria-label="Group"><option value="">No grouping</option><option value="tree">As a tree</option><option value="app">By program</option><option value="by">By starter</option><option value="user">By user</option></select>
  <button class="btn" data-do="pause" id="cpause"></button><button class="btn" data-do="export-procs">Save as CSV</button></div>
  <div id="cfilter"></div><div class="grid" id="pgrid"><div class="ghead" id="chead"></div><div id="crows"></div></div>`;
  $('#cq').value=f.text;$('#cq').oninput=e=>{f.text=e.target.value;loadProcs()};$('#cgroup').value=f.group;$('#cgroup').onchange=e=>{f.group=e.target.value;$('#crows')._o=null;loadProcs()};S.pdata=null;loadProcs()};
let ldP=0;
async function loadProcs(){const n=++ldP,r=await run('procs',S.procs);if(n===ldP&&r&&r!==true){S.pdata=r;if(S.view==='procs')drawProcs()}}
views.procs=()=>{if(!S.paused)loadProcs();else drawProcs()};
const state=r=>r.crash?`<span class="tag crit" data-tip="${esc(r.crash)}">crashed</span>`:r.end?`<span class="tag">ended</span>`:r.paused?'<span class="tag crit">paused</span>':r.hung?'<span class="tag crit">not responding</span>':r.frozen?'<span class="tag" data-tip="Windows has put this program to sleep to save power">asleep</span>':S.t-r.t<45&&r.t?'<span class="tag good">new</span>':'';
const runs=r=>r.end?`<span data-tip="Ran for ${dur(r.end-r.t)}${r.exit?', exit code '+esc(r.exit):''}">${ago(r.end)} ago</span>`:r.t?dur(S.t-r.t):'';
function drawProcs(){
  const f=S.procs,d=S.pdata,G=S.tick.gpu;$('#pgrid').style.setProperty('--c',`minmax(230px,3fr) minmax(120px,1.4fr) 58px 58px ${G?'58px ':''}78px 78px 84px`);
  put($('#cscope'),[['','Running'],['apps','With window'],['bg','Background'],['unver','Unverified'],['new','New'],['ended','Ended'],['win','Windows']].map(([k,n])=>`<button data-scope="${k}" aria-pressed="${f.scope===k}" ${k==='new'?'data-tip="Started since Process Watch is running"':''}>${n}</button>`).join(''));
  put($('#cpause'),S.paused?'Resume':'Pause');
  put($('#cfilter'),f.by||f.app?`<p style="margin-bottom:10px">Only ${f.by?(f.by==='?'?'programs whose starter has already ended':'programs started by '+esc(appOf(f.by).name)):esc(appOf(f.app).name)} <button class="btn sm" data-do="nofilter">Show everything</button></p>`:'');
  put($('#chead'),[['app','Program'],['by','Started by'],['pid','PID','r'],['cpu','CPU','r'],...(G?[['gpu','GPU','r']]:[]),['mem','Memory','r'],['io','Disk','r'],['t',f.scope==='ended'?'Ended':'Running','r']].map(([k,n,c])=>k==='pid'?`<span class="r">${n}</span>`:`<button class="${c||''}" data-sort="${k}" ${f.sort===k?'aria-sort="descending"':''}>${n}</button>`).join(''));
  if(!d)return;
  const row=r=>{const a=appOf(r.app),by=r.by?appOf(r.by).name:'';return{k:r.uid,c:'row'+(r.crash||r.hung||r.paused?' bad':r.end&&f.scope!=='ended'?' x':''),a:{role:'button',tabindex:0,'data-proc':r.uid},h:`<div class="two" ${r.d?`style="padding-left:${Math.min(r.d,12)*20}px"`:''}>${icon(a)}<div><span class="el">${esc(a.gone?r.name:a.name)} ${state(r)}</span><span class="sub el">${esc(r.what||r.title||r.name)}</span></div></div><div><span class="el soft">${esc(by||(r.pid===4?'':'already ended'))}</span><span class="sub el">${esc(r.user||'')}${r.elev&&r.user!=='SYSTEM'?', administrator':''}</span></div><span class="r num soft">${r.pid}</span><span class="r num">${r.cpu?pct(r.cpu):''}</span>${G?`<span class="r num">${r.gpu?pct(r.gpu):''}</span>`:''}<span class="r num">${r.mem?bytes(r.mem):''}</span><span class="r num">${r.io>999?rate(r.io):''}</span><span class="r num soft">${runs(r)}</span>`}};
  let items;const rows=f.group==='tree'?d.rows:steady($('#crows'),d.rows,r=>r.uid);
  if(f.group&&f.group!=='tree'){const by=new Map(),key=r=>f.group==='app'?r.app:f.group==='by'?(r.by||'?'):r.user||'Unknown';for(const r of rows){const k=key(r);by.has(k)?by.get(k).push(r):by.set(k,[r])}
    const nm=k=>f.group==='user'?k:appOf(k).name;
    items=[...by].sort((a,b)=>nm(a[0]).localeCompare(nm(b[0]))||a[0].localeCompare(b[0])).flatMap(([k,l])=>[{k:'g'+k,c:'group',h:`${esc(nm(k))} <span class="soft">${plural(l.length,'process','processes')}, ${bytes(l.reduce((s,r)=>s+r.mem,0))}</span>`},...l.map(row)])}
  else items=rows.map(row);
  if(!d.total)items=[{k:'none',c:'empty',h:f.text||f.by||f.app?'<h2>No matches</h2>Change the search or the filter.':f.scope==='unver'?'<h2>Nothing unverified</h2>All running programs have a valid signature.':f.scope==='ended'||f.scope==='new'?'<h2>Nothing yet</h2>Processes that start or end from now on appear here. The start log in History goes back further.':'<h2>No processes</h2>'}];
  else if(d.total>d.rows.length)items.push({k:'more',c:'empty',h:`${nf(d.total-d.rows.length)} more. Narrow the list with the search.`});
  sync($('#crows'),items);
}
function showProcs(o){S.procs={text:'',scope:'',group:'',sort:'cpu',by:'',app:'',...o};closeDrawer();$('#v-procs').innerHTML='';go('procs')}

/* ---------- Programme ---------- */
const SIG=[['Signature unchecked',''],['Valid signature','good'],['Unsigned','warn'],['Invalid signature','crit']];
const sig=a=>`<span class="tag ${SIG[a.signed][1]}">${a.path?SIG[a.signed][0]:'Windows'}</span>`;
function spark(v,w=110,h=26){const m=Math.max(...v,5),n=v.length;if(n<2||!v.some(x=>x>.2))return`<svg width="${w}" height="${h}" aria-hidden="true"><path d="M0 ${h-1}H${w}" stroke="var(--hair)" stroke-width="2"/></svg>`;
  return`<svg width="${w}" height="${h}" aria-hidden="true"><polyline fill="none" stroke="var(--soft)" stroke-width="1.5" points="${v.map((y,i)=>((i+60-n)*w/59).toFixed(1)+','+(h-2-y/m*(h-4)).toFixed(1)).join(' ')}"/></svg>`}
open.apps=()=>{if(!$('#aq'))$('#v-apps').innerHTML=`<h1>Programs</h1><div class="bar"><input id="aq" class="field grow" type="search" placeholder="Search programs and publishers"><select id="asort" class="field" aria-label="Sort"><option value="cpu">Most processor first</option><option value="mem">Most memory first</option><option value="gpu">Most graphics first</option><option value="starts">Most starts first</option><option value="name">By name</option><option value="new">Newest first</option></select></div>
  <div class="grid" id="agrid"><div class="ghead" id="ahead"></div><div id="arows"></div></div>`;
  $('#aq').oninput=e=>{S.app.q=e.target.value;$('#arows')._o=null;views.apps()};$('#asort').value=S.app.sort;$('#asort').onchange=e=>{S.app.sort=e.target.value;$('#arows')._o=null;views.apps()}};
views.apps=()=>{
  const G=S.tick.gpu;$('#agrid').style.setProperty('--c',`minmax(180px,2fr) 114px minmax(120px,1fr) 78px 60px ${G?'60px ':''}80px 62px 92px`);
  put($('#ahead'),`<span>Program</span><span>Last minute</span><span>Origin</span><span class="r">Processes</span><span class="r">CPU</span>${G?'<span class="r">GPU</span>':''}<span class="r">Memory</span><span class="r" data-tip="Since Process Watch is running">Starts</span><span></span>`);
  const q=S.app.q.toLowerCase(),nm=(a,b)=>a.name.localeCompare(b.name)||a.key.localeCompare(b.key),av=a=>a.spark.slice(-10).reduce((x,y)=>x+y,0),so={cpu:(a,b)=>av(b)-av(a)||b.mem-a.mem||nm(a,b),mem:(a,b)=>b.mem-a.mem||nm(a,b),gpu:(a,b)=>(b.gpu||0)-(a.gpu||0)||(b.vram||0)-(a.vram||0)||nm(a,b),starts:(a,b)=>(b.starts||0)-(a.starts||0)||nm(a,b),name:nm,new:(a,b)=>b.first-a.first||nm(a,b)}[S.app.sort];
  const l=steady($('#arows'),Object.values(S.apps).filter(a=>!q||(a.name+a.exe+a.path+(a.company||'')+(a.svc||[])).toLowerCase().includes(q)).sort(so),a=>a.key);
  sync($('#arows'),l.length?l.map(a=>({k:a.key,c:'row'+(a.n?'':' x'),a:{role:'button',tabindex:0,'data-app':a.key},h:`<div class="two">${icon(a)}<div><span class="el">${esc(a.name)} ${a.paused?'<span class="tag crit">paused</span>':a.hung?'<span class="tag crit">not responding</span>':''}</span><span class="sub el">${esc(a.exe)}</span></div></div>${spark(a.spark)}
   <div>${sig(a)}<span class="sub el">${esc(a.company||'')}</span></div><span class="r num">${a.n?nf(a.n):'ended'}</span><span class="r num">${a.cpu?pct(a.cpu):''}</span>${G?`<span class="r num" ${a.vram?`data-tip="${bytes(a.vram)} graphics memory"`:''}>${a.gpu?pct(a.gpu):''}</span>`:''}<span class="r num">${a.mem?bytes(a.mem):''}</span><span class="r num">${a.starts?nf(a.starts):''}</span>
   <span class="r">${a.sys||mine(a)?'':a.paused?`<button class="btn sm" data-pause="${esc(a.key)}" data-on="">Resume</button>`:a.n?`<button class="btn sm red" data-pause="${esc(a.key)}" data-on="1">Pause</button>`:''}</span>`})):[{k:'none',c:'empty',h:'<h2>No matches</h2>Change the search.'}]);
};
const mine=a=>a.own&&/processwatch/i.test(a.exe);

/* ---------- Karte: Fläche nach Verbrauch, Farbe nach Herkunft ---------- */
open.map=()=>{if(!$('#tree')){$('#v-map').innerHTML=`<h1>What your PC is busy with</h1><p class="soft" id="mapsub"></p>
  <div class="bar"><span class="seg" id="msize"></span>${ZONES.map(z=>`<span class="key"><span class="sw ${z[0]}"></span>${z[1]}</span>`).join('')}</div>
  <div class="mapwrap"><div><div id="tree"></div><div class="drives" id="drives"></div></div><div><h2 id="mapt"></h2><div id="maplist"></div></div></div>`;new ResizeObserver(()=>drawMap()).observe($('#tree'))}drawMap()};
views.map=()=>drawMap();
function squarify(items,x,y,w,h){ // Kacheln mit möglichst quadratischen Seiten
  const out=[];let i=0,sum=items.reduce((s,t)=>s+t.v,0);
  while(i<items.length&&w>0&&h>0&&sum>0){const side=Math.min(w,h),k=w*h/sum;let row=[],rs=0,best=1/0;
    for(;i+row.length<items.length;){const v=items[i+row.length].v,ns=rs+v,len=ns*k/side,wr=Math.max(...[...row,items[i+row.length]].map(t=>{const b=t.v*k/len;return Math.max(len/b,b/len)}));if(row.length&&wr>best)break;best=wr;row.push(items[i+row.length]);rs=ns}
    const len=rs*k/side;let p=0;for(const t of row){const b=t.v*k/len;out.push(w<=h?{t,x:x+p,y,w:b,h:len}:{t,x,y:y+p,w:len,h:b});p+=b}
    if(w<=h){y+=len;h-=len}else{x+=len;w-=len}i+=row.length;sum-=rs}
  return out}
function drawMap(){
  const box=$('#tree');if(!box||!box.offsetWidth)return;
  const G=S.tick.gpu,sz=S.size,val=a=>sz==='mem'?a.mem:sz==='cpu'?a.spark.slice(-10).reduce((x,y)=>x+y,0)/Math.max(1,Math.min(10,a.spark.length)):a.vram||0,tx=a=>sz==='cpu'?pct(a.v):bytes(a.v);
  put($('#mapsub'),{mem:'The larger a tile, the more memory the program needs right now. The blue bar shows its processor load.',cpu:'The larger a tile, the more processor time the program used in the last ten seconds.',gpu:'The larger a tile, the more graphics memory the program needs right now.'}[sz]);
  put($('#msize'),[['mem','By memory'],['cpu','By processor'],...(G?[['gpu','By graphics memory']]:[])].map(([k,n])=>`<button data-size="${k}" aria-pressed="${sz===k}">${n}</button>`).join(''));
  const all=Object.values(S.apps).filter(a=>a.n).map(a=>({...a,v:val(a)})).filter(a=>a.v>(sz==='cpu'?.05:1e6)).sort((a,b)=>b.v-a.v||a.key.localeCompare(b.key)),tot=all.reduce((s,a)=>s+a.v,0);
  let big=all.filter((a,i)=>i<40&&a.v/tot>.005);const rest=all.slice(big.length);
  if(rest.length)big=[...big,{key:'\n',name:plural(rest.length,'smaller program','smaller programs'),z:'none',more:true,v:Math.max(tot*.012,rest.reduce((s,a)=>s+a.v,0)),cpu:rest.reduce((s,a)=>s+a.cpu,0),mem:rest.reduce((s,a)=>s+a.mem,0),n:rest.reduce((s,a)=>s+a.n,0)}].sort((a,b)=>b.v-a.v);
  sync(box,big.length?squarify(big,0,0,box.clientWidth,box.clientHeight).map(({t,x,y,w,h})=>({k:t.key,c:`tile ${t.z}`,a:{style:`left:${x.toFixed(1)}px;top:${y.toFixed(1)}px;width:${w.toFixed(1)}px;height:${h.toFixed(1)}px`,...(t.more?{}:{'data-app':t.key}),'data-tip':`${t.name}: ${bytes(t.mem)} memory, ${pct(t.cpu)} processor, ${plural(t.n,'process','processes')}`},h:w>54&&h>34?`<b style="font-size:${w>190&&h>90?18:14}px">${esc(t.name)}</b>${h>56?`<small class="num">${tx(t)}</small>`:''}${t.cpu>=.5?`<span class="meter"><i style="width:${Math.min(100,t.cpu).toFixed(0)}%"></i></span>`:''}`:''})):[{k:'none',c:'empty',h:'<h2>Nothing to show</h2>No program is using this right now.'}],'button');
  put($('#mapt'),plural(all.length,'program','programs'));
  const mx=Math.max(1e-9,...all.map(a=>a.v));sync($('#maplist'),all.slice(0,25).map(a=>({k:a.key,c:'row',a:{role:'button',tabindex:0,'data-app':a.key,style:'--c:1fr auto'},h:`<div><div class="two">${icon(a)}<span class="el">${esc(a.name)}</span></div><div class="meter"><i class="${sz==='mem'?'u':''}" style="width:${(a.v/mx*98).toFixed(1)}%"></i></div></div><span class="num soft">${tx(a)}</span>`})));
  const y=S.tick.sys;if(y)put($('#drives'),[['Memory',y.memUsed,y.memTotal],['Memory with page file',y.commitUsed,y.commitTotal]].filter(x=>x[2]).map(([n,u,t])=>`<div><b class="el">${n}</b><div class="meter"><i class="${u/t>.93?'full':''}" style="width:${(u/t*100).toFixed(0)}%"></i></div><span class="sub num">${bytes(u)} of ${bytes(t)}</span></div>`).join('')+`<div class="cores"><b class="el">Processor cores</b><div>${(y.cores||[]).map((c,i)=>`<i data-tip="Core ${i+1}: ${pct(c)}"><u style="height:${c.toFixed(0)}%"></u></i>`).join('')}</div><span class="sub num">${pct(S.tick.cpu)} in total</span></div>`);
}

/* ---------- Schutz ---------- */
async function loadRules(){const r=await run('rules');if(r&&r!==true){S.rules=r;if(S.view==='protect'&&S.ptab!=='new')views.protect()}}
async function loadGuard(){const r=await run('guard');if(r&&r!==true){S.guard=r;if(S.view==='protect'&&S.ptab!=='new')P[S.ptab].draw()}}
async function loadBoot(){const r=await run('boot');if(r&&r!==true){S.boot=r;if(S.view==='protect'&&S.ptab==='boot')P.boot.draw()}}
open.protect=()=>{if(!$('#pbody'))$('#v-protect').innerHTML='<h1>Protection</h1><div class="tabs" role="tablist" id="ptabs"></div><div id="pbody"></div>';S.pshown='';loadRules();loadGuard()};
views.protect=()=>{
  put($('#ptabs'),[['new','New rule'],['rules','Rules'],['guard','Launch guard'],['held','Held back'],['boot','Starts with Windows']].map(([k,n])=>`<button role="tab" data-tab="${k}" aria-selected="${S.ptab===k}">${n}</button>`).join(''));
  if(S.pshown!==S.ptab){S.pshown=S.ptab;$('#pbody').innerHTML='';$('#pbody')._h=null;P[S.ptab].open()}else if(S.ptab!=='new')P[S.ptab].draw();
};
const REACT={alert:['Alert',''],pause:['Pause and alert','warn'],end:['End and alert','crit']};
const P={
  new:{open(){ruleEditor()}},
  rules:{open(){$('#pbody').innerHTML='<div class="grid" style="--c:46px minmax(240px,3fr) 150px 70px 110px 90px;margin-top:12px"><div class="ghead"><span>On</span><span>Rule</span><span>Reaction</span><span class="r">Hits</span><span class="r">Last hit</span><span></span></div><div id="rrows"></div></div>';this.draw()},
    draw(){sync($('#rrows'),S.rules.length?S.rules.map(r=>({k:r.id,c:'row',h:`<input type="checkbox" class="switch" data-rule="${r.id}" ${r.on?'checked':''} aria-label="Rule ${esc(r.name)}"><div><span class="el">${esc(r.name)}</span><span class="sub el">${esc(r.app||r.path||'All programs')}${r.expires?`, expires ${clock(r.expires)}`:''}</span></div><span class="tag ${REACT[r.react][1]}" style="justify-self:start">${REACT[r.react][0]}</span><span class="r num">${nf(r.hits)}</span><span class="r num soft">${r.last?ago(r.last)+' ago':'never'}</span><span class="r"><button class="btn sm red" data-del="${r.id}">Delete</button></span>`})):[{k:'none',c:'empty',h:'<h2>No rules yet</h2>Create one under “New rule”, for example to end a program as soon as it starts.'}])}},
  guard:{open(){$('#pbody').innerHTML='<div id="gbody"></div>';this.draw()},
    draw(){const g=S.guard,b=$('#gbody');if(!g||!b||b.contains(document.activeElement)&&document.activeElement.type==='text')return;
      const list=(l,none)=>`<div class="plist">${l.length?l.map(x=>`<div class="row" style="--c:1fr auto"><div><span class="el">${esc(x[1])}</span>${x[2]?`<span class="sub el">${esc(x[2])}</span>`:''}</div><button class="btn sm" data-${x[3]}="${esc(x[0])}">Remove</button></div>`).join(''):`<p class="soft">${none}</p>`}</div>`;
      put(b,`<div class="steps"><div class="set"><b>Launch guard</b><input type="checkbox" class="switch" data-do="guard" ${g.on?'checked':''} aria-label="Launch guard"><span class="soft">Pauses every new program without a valid signature right after it starts, and asks you. Programs that Process Watch already knows keep running. It only works while Process Watch is running.</span></div>
      <h2>Trusted folders</h2><p class="soft">Programs in these folders always start. Useful for your own projects and compilers.</p>${list(g.folders.map(f=>[f,f,'','gfolder']),'No folders.')}<div class="adder"><input class="field" type="text" id="addfolder" placeholder="D:\\Projects" aria-label="Folder"><button class="btn" data-do="addfolder">Add folder</button></div>
      <h2>Allowed programs</h2><p class="soft">You let these through. After removing one, the guard asks again at its next start.</p>${list(g.apps.map(a=>[a.key,a.name||base(a.path),a.path,'forbid']),'None yet.')}</div>`)}},
  held:{open(){$('#pbody').innerHTML='<p class="soft" style="margin:16px 0 8px">New programs that the launch guard has paused.</p><div class="grid" style="--c:minmax(220px,3fr) minmax(110px,1fr) 110px 200px"><div class="ghead"><span>Program</span><span>Started by</span><span class="r">Time</span><span></span></div><div id="hrow"></div></div>';this.draw()},
    draw(){const g=S.guard;if(!g)return;const T={allowed:['Allowed','good'],ended:['Ended by you',''],gone:['Already ended',''],failed:['Could not be paused','warn']};
      sync($('#hrow'),g.held.length?g.held.map(h=>({k:h.uid,c:'row',h:`<div><span class="el">${esc(h.name)}</span><span class="sub el" data-tip="${esc(h.cmd||h.path)}">${esc(h.path)}</span></div><span class="el soft">${esc(h.parent||'already ended')}</span><span class="r num soft">${clock(h.time)}</span><span class="r">${h.state==='held'?`<button class="btn sm" data-allow="${esc(h.key)}">Allow…</button> <button class="btn sm red" data-endproc="${esc(h.uid)}">End</button>`:`<span class="tag ${T[h.state][1]}">${T[h.state][0]}</span>`}</span>`})):[{k:'none',c:'empty',h:g.on?'<h2>Nothing held back</h2>No new unsigned program has started yet.':'<h2>Launch guard is off</h2>While it is off, every program starts without a question.'}])}},
  boot:{open(){$('#pbody').innerHTML='<p class="soft" style="margin:16px 0 8px">Programs that start when you sign in. The switch is the same one that Task Manager uses. Services and scheduled tasks are not listed.</p><div class="grid" style="--c:46px minmax(200px,2fr) minmax(220px,3fr) 130px"><div class="ghead"><span>On</span><span>Program</span><span>Command</span><span>Signature</span></div><div id="bootrows"><p class="soft" style="padding:12px 8px">Reading the entries.</p></div></div>';loadBoot();this.draw()},
    draw(){const l=S.boot;if(!l)return;sync($('#bootrows'),l.length?l.map(x=>({k:x.id,c:'row'+(x.on?'':' x'),h:`<input type="checkbox" class="switch" data-boot="${esc(x.id)}" ${x.on?'checked':''} aria-label="${esc(x.name)}"><div><span class="el">${esc(x.name)}</span><span class="sub el">${esc(x.pub?x.pub+', '+x.where:x.where)}</span></div><span class="el soft" data-tip="${esc(x.cmd)}">${esc(x.cmd)}</span><span class="tag ${SIG[x.signed][1]}" style="justify-self:start">${SIG[x.signed][0]}</span>`})):[{k:'none',c:'empty',h:'<h2>No entries</h2>No program starts through the usual autostart places.'}])}}
};

/* Regel als Satz */
const RULE0=()=>({react:'alert',app:'',op:'start',where:'',path:'',limit:50,except:'windows',minutes:0});
S.rule=RULE0();
const OPN={start:'starts',child:'starts another program',stop:'ends',crash:'crashes',cpu:'keeps the processor above',mem:'uses more memory than'};
const folders=()=>{const h=S.info.home||'';return[['down','Downloads',h+'\\Downloads'],['temp','the folder for temporary files',h+'\\AppData\\Local\\Temp'],['desk','Desktop',h+'\\Desktop'],['home','my user folder',h]]};
function ruleEditor(){
  const r=S.rule,ap=Object.values(S.apps).filter(a=>a.path).sort((a,b)=>a.name.localeCompare(b.name)),known=ap.some(a=>a.path===r.app);
  const sel=(k,o,c='')=>`<select data-r="${k}" class="${c}" aria-label="${k}">${o.map(([v,n])=>`<option value="${esc(v)}" ${String(r[k])===String(v)?'selected':''}>${esc(n)}</option>`).join('')}</select>`;
  const custom=S.ruleCustom||r.app&&!known,past=r.op==='stop'||r.op==='crash';
  $('#pbody').innerHTML=`<div class="quick"><span class="soft">Templates:</span><button class="btn sm" data-tpl="block">Stop a program from running</button><button class="btn sm" data-tpl="down">Hold programs from Downloads</button><button class="btn sm" data-tpl="mem">Limit memory</button><button class="btn sm" data-tpl="crash">Tell me when something crashes</button></div>
  <div class="sentence">When ${custom?`<input data-r="app" value="${esc(r.app)}" placeholder="C:\\Path\\program.exe" size="30" aria-label="Program path"> <button class="btn sm" data-do="applist">List</button>`:`<select data-r="app" aria-label="Program"><option value="">any program</option>${ap.map(a=>`<option value="${esc(a.path)}" ${a.path===r.app?'selected':''}>${esc(a.name)}</option>`).join('')}<option value="?">Other program…</option></select>`}
  ${r.app?'':`<br>from ${sel('where',[['','any folder'],...folders(),['own','a specific folder']])} ${r.where==='own'?`<input data-r="path" value="${esc(r.path)}" placeholder="D:\\Tools" size="24" aria-label="Path">`:''}`}<br>
  ${sel('op',Object.entries(OPN))} ${r.op==='cpu'||r.op==='mem'?`<input data-r="limit" type="number" min="${r.op==='cpu'?1:.1}" max="${r.op==='cpu'?100:4096}" step="${r.op==='cpu'?1:.5}" value="${r.limit}" style="width:110px" aria-label="Limit"> ${r.op==='cpu'?'% for one minute':'GB'}`:''},<br>
  ${sel('react',[['alert','alert me'],...(past?[]:[['pause','pause it and alert me'],['end','end it and alert me']])],{pause:'v-block',end:'v-block'}[r.react])}
  ${r.app&&r.op!=='child'?'':sel('except',[['windows','except for Windows itself,'],['trusted','except for Windows and programs I trust,'],['none','without exception,']])} ${sel('minutes',[[0,'permanently'],[60,'for one hour'],[480,'for eight hours'],[1440,'for one day']])}.</div>
  <div id="rprev" class="preview"></div><div class="bar"><button class="btn pri" data-do="addrule" id="addrule">Create rule</button><button class="btn" data-do="resetrule">Reset</button></div>`;
  $$('[data-r]',$('#pbody')).forEach(e=>{const h=()=>{let v=e.value;const k=e.dataset.r;if(k==='app'&&v==='?'){S.ruleCustom=true;r.app='';return ruleEditor()}if(k==='minutes'||k==='limit')v=+v;r[k]=v;
    if(k==='op'){if(v==='stop'||v==='crash')r.react='alert';r.limit=v==='mem'?4:50}if(k==='app'&&v){r.where='';r.path=''}if(e.tagName==='SELECT')ruleEditor(),$(`[data-r=${k}]`)?.focus();else preview()};e.addEventListener(e.tagName==='SELECT'?'change':'input',h)});preview();
}
function ruleReq(){const r=S.rule,a=Object.values(S.apps).find(x=>x.path&&x.path===r.app),f=folders().find(x=>x[0]===r.where),path=r.app?'':r.where==='own'?r.path.trim():f?f[2]:'',wh=path?' from '+(f?f[1]:base(path.replace(/["\\]+$/,''))||path):'',who=a?a.name:r.app?base(r.app):'Any program'+wh;
  return{react:r.react,app:r.app,op:r.op,path,limit:+r.limit||0,except:r.except,minutes:r.minutes,name:`${who} ${OPN[r.op]}${r.op==='cpu'?` ${r.limit} %`:r.op==='mem'?` ${r.limit} GB`:''}`}}
let pvT;function preview(){clearTimeout(pvT);pvT=setTimeout(async()=>{const r=S.rule,v=await run('rule.preview',{rule:ruleReq()}),b=$('#rprev');if(!b||!v||v===true)return;
  const fresh=r.where==='own'&&!r.path||S.ruleCustom&&!r.app;b.classList.toggle('err',!!v.error&&!fresh);$('#addrule').disabled=!!v.error||fresh;if(fresh)return put(b,'Enter the full path. In Explorer, right-click the file or folder and choose “Copy as path”.');if(v.error)return put(b,esc(v.error)+'.');
  put(b,`<div>Process Watch reports each program at most every ten minutes and counts every hit. Rules only work while Process Watch is running.</div>${v.hints.map(h=>`<div class="hint">${esc(h)}</div>`).join('')}`)},150)}
function editRule(o){S.rule={...RULE0(),...o};S.ruleCustom=false;S.ptab='new';S.pshown='';closeDrawer();go('protect')}

/* ---------- Warnungen ---------- */
const SEV=[['Info',''],['Notice',''],['Warning','warn'],['Critical','crit']];
async function loadAlerts(){const r=await run('alerts');if(r&&r!==true){S.alerts=r;if(S.view==='alerts')views.alerts();if(S.view==='live')views.live()}}
open.alerts=()=>{if(!$('#alist'))$('#v-alerts').innerHTML='<h1>Alerts</h1><div class="bar"><span class="seg" id="asev"></span><span class="grow"></span><button class="btn" data-do="readall">Mark all as read</button><button class="btn" data-do="clearalerts">Clear list</button></div><div id="alist"></div>'};
views.alerts=()=>{
  put($('#asev'),[[-1,'All'],[1,'Notice and up'],[2,'Warning and up']].map(([k,n])=>`<button data-sev="${k}" aria-pressed="${S.sev===k}">${n}</button>`).join(''));
  const l=S.alerts.filter(a=>a.sev>=S.sev),held=new Set((S.tick.held||[]).map(h=>h.uid));
  sync($('#alist'),l.length?l.map(a=>{const p=a.path&&S.apps[a.path],w=held.has(a.uid);return{k:a.id,c:'alert s'+a.sev,h:`<header><span class="tag ${SEV[a.sev][1]}">${SEV[a.sev][0]}</span><h2 class="${a.read?'read':''}">${esc(a.title)}</h2><time>${clock(a.last)}${a.count>1?`, ${nf(a.count)} times`:''}</time></header><p>${esc(a.text)}</p><p class="soft">${esc(a.advice)}</p>${a.cmd&&['command','macro','boot','held'].includes(a.kind)?`<details><summary>Command line</summary><pre>${esc(a.cmd)}</pre></details>`:''}<div class="acts">
   ${w?`<button class="btn sm" data-allow="${esc(a.path)}">Allow program…</button><button class="btn sm red" data-endproc="${esc(a.uid)}">End</button>`:p&&!p.sys&&!mine(p)&&p.n?`${p.paused?`<button class="btn sm" data-pause="${esc(a.path)}" data-on="">Resume program</button>`:`<button class="btn sm ${a.sev>1?'red':''}" data-pause="${esc(a.path)}" data-on="1">Pause program</button>`}<button class="btn sm ${a.sev>1?'red':''}" data-endapp="${esc(a.path)}">End program…</button>`:''}${a.kind==='boot'?'<button class="btn sm" data-ptab="boot">Open list</button>':a.kind==='memory'?'<button class="btn sm" data-go="map">Open resource map</button>':''}
   ${p?`<button class="btn sm" data-app="${esc(a.path)}">View program</button>`:''}${a.file?`<button class="btn sm" data-open="${esc(a.file)}">Show file in Explorer</button>`:''}${p&&a.sev<3&&!p.trusted&&a.kind!=='rule'&&!w?`<button class="btn sm" data-trust="${esc(a.path)}">Trust this program</button>`:''}${a.read?'':`<button class="btn sm" data-read="${a.id}">Mark as read</button>`}</div>`}}):[{k:'none',c:'empty',h:'<h2>Nothing unusual</h2>Process Watch reports disguised programs, suspicious commands, crashes, endless load and new autostart entries here.'}]);
};

/* ---------- Verlauf ---------- */
open.usage=()=>{if(!$('#ubody'))$('#v-usage').innerHTML='<h1>History</h1><div class="tabs" role="tablist" id="utabs"></div><div id="ubody"></div>';
  put($('#utabs'),[['vol','Load'],['log','Start log']].map(([k,n])=>`<button role="tab" data-utab="${k}" aria-selected="${S.utab===k}">${n}</button>`).join(''));U[S.utab]()};
const LOGH='<div class="grid" style="--c:112px 84px minmax(170px,1.4fr) minmax(120px,1fr) minmax(180px,2.4fr) 90px;margin-top:6px"><div class="ghead"><span>Time</span><span>Event</span><span>Program</span><span>Started by</span><span>Arguments</span><span class="r">Ran for</span></div><div id="lrows"></div></div>';
const LK={s:['started','good'],e:['ended',''],x:['crashed','crit']};
const U={
  async log(){if(!$('#lq')){$('#ubody').innerHTML=`<div class="bar"><input id="lq" class="field grow" type="search" placeholder="Which program, command or starter are you looking for?"><span class="seg" id="lop"></span><button class="btn" data-do="searchlog">Search</button><button class="btn" data-do="export-log">Save as CSV</button></div><p class="soft" id="linfo"></p>${LOGH}`;
      $('#lq').value=S.log.q;$('#lq').oninput=e=>S.log.q=e.target.value;$('#lq').onkeydown=e=>{if(e.key==='Enter')U.log()}}
    put($('#lop'),[['','All'],['s','Started'],['n','First time'],['e','Ended'],['x','Crashed']].map(([k,n])=>`<button data-lop="${k}" aria-pressed="${S.log.op===k}">${n}</button>`).join(''));
    const d=await run('log',{q:S.log.q,op:S.log.op});if(!d||d===true||!$('#lrows'))return;
    put($('#linfo'),S.set.journal?`Every start and end, even of processes that only ran for a moment. Kept for ${plural(S.set.journalDays,'day','days')}, currently ${bytes(d.size)}.`:'The start log is off. Turn it on in Settings to look up later what was running.');
    sync($('#lrows'),d.rows.length?[...d.rows.map((r,i)=>({k:i+'|'+r.e+r.k+r.i,c:'row',a:{role:'button',tabindex:0,'data-app':r.a},h:`<span class="num soft">${clockS(r.e)}</span><span class="tag ${LK[r.k][1]}" style="justify-self:start">${r.w?'first time':LK[r.k][0]}</span><div class="two">${icon({...appOf(r.a),name:r.n})}<div><span class="el" data-tip="${esc(r.a)}">${esc(r.n)}</span><span class="sub el">PID ${r.i}${r.u?', '+esc(r.u):''}</span></div></div><span class="el soft">${esc(r.p||'')}</span><span class="el soft" data-tip="${esc((r.c||'').slice(0,400))}">${esc((r.c||'').replace(/^("[^"]*"|\S+)\s*/,''))}</span><span class="r num soft" ${r.x?`data-tip="Exit code ${esc(r.x)}"`:''}>${r.k==='s'?'':dur(r.e-r.t)}</span>`})),...(d.more?[{k:'more',c:'empty',h:'Only the newest 300 entries are shown. Narrow the search, or save as CSV for more.'}]:[])]:[{k:'none',c:'empty',h:S.log.q||S.log.op?'<h2>No matches</h2>Try part of the name.':'<h2>Still empty</h2>As soon as a program starts or ends, it appears here.'}])},
  async vol(){if(!$('#bars')){$('#ubody').innerHTML='<div class="bar"><span class="seg" id="urange"></span><span class="key"><i></i>Processor</span><span class="key"><i class="u"></i>Memory</span><span class="grow"></span><button class="btn" data-do="export-usage">Save as CSV</button></div><canvas id="bars"></canvas><div class="usage"><div><h2>Processor time</h2><div id="uapps"></div></div><div><h2>Memory on average</h2><div id="uhosts"></div></div></div>';
  const c=$('#bars');c.onmousemove=e=>{const u=S.udata;if(!u)return;const r=c.getBoundingClientRect(),i=Math.floor((e.clientX-r.left-48)/(r.width-48)*u.buckets.length),b=u.buckets[i];if(b&&i>=0)tip(`${bucket(b.t,u.daily,1)}<br>${b.cpu||b.mem?`Processor ${pct(b.cpu)} on average<br>Memory ${pct(b.mem)} on average`:'Not measured'}`,e.clientX,e.clientY);else tip()};c.onmouseleave=()=>tip()}
  put($('#urange'),[[24,'24 hours'],[168,'7 days'],[720,'30 days']].map(([k,n])=>`<button data-range="${k}" aria-pressed="${S.usage===k}">${n}</button>`).join(''));
  const u=await run('usage',{hours:S.usage});if(!u||u===true||!$('#bars'))return;S.udata=u;S.uat=S.t;
  const list=(l,k,f,c)=>{l=l.filter(x=>x[k]>0).sort((a,b)=>b[k]-a[k]);const m=Math.max(1,...l.map(x=>x[k]));return l.slice(0,20).map(x=>`<div class="urow"><span class="el">${esc(S.apps[x.key]?.name||x.name)} <span class="sub">ran for ${dur(x.run)}</span></span><span class="num soft">${f(x[k])}</span><div class="meter"><i class="${c}" style="width:${(x[k]/m*98).toFixed(1)}%"></i></div></div>`).join('')||'<p class="soft">No measurements for this period yet.</p>'};
  put($('#uapps'),list(u.apps,'cpu',v=>v<6e4?nf(v/1000,1)+' s':dur(v/1000),''));put($('#uhosts'),list(u.apps,'mem',bytes,'u'));bars()}};
const bucket=(t,d,l)=>{const x=new Date(t*1000);return d?x.toLocaleDateString('en-GB',l?{weekday:'long',day:'numeric',month:'long'}:{day:'numeric',month:'numeric'}):x.getHours()+':00'+(l?' to '+(x.getHours()+1)%24+':00':'')};
function bars(){const u=S.udata,c=$('#bars');if(!u||!c.offsetWidth)return;const[x,W,H]=fit(c),n=u.buckets.length,L=48,k=(H-36)/100,bw=(W-L)/n,base=H-24,w=Math.max(2,Math.min(16,bw/2-2));
  x.font='12px "Segoe UI",sans-serif';x.textBaseline='middle';for(const v of[0,50,100]){const y=Math.round(base-v*k)+.5;x.strokeStyle=css(v?'--hair':'--line');x.beginPath();x.moveTo(L,y);x.lineTo(W,y);x.stroke();x.fillStyle=css('--soft');x.textAlign='right';x.fillText(v?v+' %':'0',L-8,y)}
  u.buckets.forEach((b,i)=>{const X=L+i*bw+bw/2,d=b.cpu*k,p=b.mem*k;x.fillStyle=css('--dn');if(d>.3)x.fillRect(X-w-1,base-d,w,d);x.fillStyle=css('--up');if(p>.3)x.fillRect(X+1,base-p,w,p);
    const st=Math.ceil(52/bw);if((n-1-i)%st===0){x.fillStyle=css('--soft');x.textAlign='center';x.fillText(i===n-1?(u.daily?'today':'now'):bucket(b.t,u.daily),Math.min(W-16,X),H-8)}})}
views.usage=()=>{if(S.utab!=='vol')return;if(S.t-(S.uat||0)>=20)U.vol();else bars()};

/* ---------- Einstellungen ---------- */
open.settings=async()=>{
  const s=S.set,i=S.info,st=await run('status')||{};
  const sw=(k,t,d,on=s[k],dis)=>`<label class="set"><b>${t}</b><input type="checkbox" class="switch" data-set="${k}" ${on?'checked':''} ${dis?'disabled':''}><span class="soft">${d}</span></label>`;
  const se=(k,t,d,o)=>`<label class="set"><b>${t}</b><select class="field" data-set="${k}">${o.map(([v,n])=>`<option value="${esc(v)}" ${String(s[k])===String(v)?'selected':''}>${esc(n)}</option>`).join('')}</select><span class="soft">${d}</span></label>`;
  const nu=(k,t,d,min,max,unit)=>`<label class="set"><b>${t}</b><span><input class="field num" type="number" min="${min}" max="${max}" data-set="${k}" value="${s[k]}" style="width:92px"> ${unit}</span><span class="soft">${d}</span></label>`;
  $('#v-settings').innerHTML=`<h1>Settings</h1><h2>General</h2>
  ${se('theme','Appearance','Automatic follows the Windows setting.',[['auto','Automatic'],['hell','Light'],['dunkel','Dark']])}
  ${sw('autostart','Start with Windows','Starts in the notification area at sign-in, without a User Account Control prompt.',st.autostart,!i.admin)}
  ${sw('tray','Keep monitoring when closed','The window disappears, and Process Watch stays active next to the clock.')}
  ${sw('quiet','Hide quiet Windows programs in Live','Windows runs many programs of its own. They appear as soon as they need noticeable processor time or memory. Processes always shows everything.')}
  ${se('listMin','Keep ended processes for','How long an ended process stays in the list. The start log goes back further.',[[5,'5 minutes'],[10,'10 minutes'],[30,'30 minutes'],[60,'One hour']])}
  <h2>Alerts</h2>
  ${se('notify','Windows notifications','The list always shows every alert.',[['wichtig','Warnings and critical only'],['alles','Everything'],['aus','None']])}
  ${sw('commands','Report suspicious commands','For example hidden PowerShell commands, deleted restore points or a document that opens a command line.')}
  ${sw('alertNewApp','Report new programs','Reports every program that runs for the first time.')}
  ${sw('boot','Report new autostart entries','When a program adds itself to the programs that start with Windows.')}
  ${sw('crashes','Report crashes','Names the reason in plain words where Windows provides one.')}
  ${sw('leaks','Report growing memory use','When a program needs more and more memory for at least 20 minutes, without a break.')}
  ${nu('cpuPct','Report endless load from','All processor cores together count as 100 percent.',5,100,'%')}
  ${nu('cpuMin','Endless load means','How long a program has to stay above that limit.',1,240,'minutes')}
  ${nu('memPct','Report full memory from','Share of the installed memory that is in use for one minute.',50,100,'%')}
  <h2>Data</h2>
  ${sw('journal','Keep a start log','Lets you look up later what ran, when, and who started it. It stays on this PC.')}
  ${sw('journalCmd','Include command lines','They show what exactly a program did. Passwords and keys that are recognizable as such are blanked out.')}
  ${se('journalDays','Keep start log for',`Currently ${bytes(st.logSize||0)}.`,[[1,'One day'],[7,'7 days'],[30,'30 days'],[90,'90 days']])}
  ${se('keepDays','Keep load history for','Only sums per program. Process Watch sends no data anywhere.',[[7,'7 days'],[31,'31 days'],[90,'90 days'],[365,'One year']])}
  <div class="set"><b>Data folder</b><button class="btn" data-open="">Open</button><span class="soft sel">${esc(i.dataDir)}</span></div>
  <div class="set"><b>Delete history</b><button class="btn red" data-do="wipe">Delete</button><span class="soft">Removes the start log and the load history. Alerts and rules stay.</span></div>
  <p class="soft" style="margin-top:20px">Process Watch ${esc(i.version)}. Keys: 1 to 8 switch sections, Space pauses the display, Ctrl+F searches.</p>`;
};
function theme(){const t=S.set.theme,d=t==='dunkel'||t!=='hell'&&matchMedia('(prefers-color-scheme:dark)').matches;if(d)document.documentElement.dataset.dark='1';else delete document.documentElement.dataset.dark;if(native())window.pwCall(0,'ui.dark',String(d))}
matchMedia('(prefers-color-scheme:dark)').addEventListener('change',()=>{theme();draw()});

/* ---------- Einzelheiten ---------- */
function closeDrawer(){S.drawer=null;$('#drawer').hidden=true}
async function openDrawer(d){S.drawer=d;$('#drawer')._h=null;await feed();$('#drawer').scrollTop=0}
async function feed(){const d=S.drawer;if(!d)return;
  if(d.uid){const r=await run('proc',{uid:d.uid});if(S.drawer!==d)return;if(!r||r===true){if(!d.d){closeDrawer();toast('This process is no longer in the list. The start log in History may still have it.')}return}d.d=r}
  else{const r=await run('procs',{app:d.app,sort:'mem',limit:60});if(S.drawer!==d||!r||r===true)return;d.rows=r.rows;d.total=r.total}drawer()}
const prow=(r,extra='')=>{const a=appOf(r.app);return`<div class="row${r.end?' x':''}" role="button" tabindex="0" data-proc="${esc(r.uid)}" style="--c:1fr auto"><div class="two">${icon(a)}<div><span class="el">${esc(a.gone?r.name:a.name)} ${state(r)}</span><span class="sub el">${esc(r.what||r.title||'')}${r.what||r.title?', ':''}PID ${r.pid}${extra}</span></div></div><span class="num soft" style="text-align:right">${r.end?'':r.cpu>=.1?pct(r.cpu)+'<br>':''}${r.mem&&!r.end?bytes(r.mem):''}</span></div>`};
function drawer(){
  const d=S.drawer,b=$('#drawer');if(!d||!d.d&&!d.rows)return;b.hidden=false;let h='';
  if(d.uid){const x=d.d,r=x.p,a=appOf(r.app),no=r.sys||r.own;
    h=`<header>${icon(a)}<h2>${esc(a.gone?r.name:a.name)}</h2><button class="btn sm" data-do="close">Close</button></header>${sig(a)} ${state(r)} ${r.elev?'<span class="tag" data-tip="Runs with full rights on this PC">Administrator</span>':''}${r.crash?`<p style="margin-top:10px">${esc(r.crash)}.</p>`:''}
    <dl>${r.what?`<dt>Task</dt><dd>${esc(r.what)}</dd>`:''}${r.title?`<dt>Window</dt><dd>${esc(r.title)}</dd>`:''}<dt>PID</dt><dd class="num">${r.pid}</dd>${r.user?`<dt>User</dt><dd>${esc(r.user)}</dd>`:''}${r.t?`<dt>Started</dt><dd>${clockS(r.t)}</dd>`:''}${r.end?`<dt>Ended</dt><dd>${clockS(r.end)}, after ${dur(r.end-r.t)}</dd>${r.exit?`<dt>Exit code</dt><dd class="num">${esc(r.exit)}</dd>`:''}`:`<dt>Processor</dt><dd class="num">${pct(r.cpu)}, ${x.total<6e4?nf(x.total/1000,1)+' s':dur(x.total/1000)} in total</dd>${r.gpu||r.vram?`<dt>Graphics</dt><dd class="num">${pct(r.gpu||0)}${r.vram?', '+bytes(r.vram)+' memory':''}</dd>`:''}<dt>Memory</dt><dd class="num">${bytes(r.mem)}, ${bytes(x.commit)} reserved</dd><dt>Disk and more</dt><dd class="num">${bytes(x.rb)} read, ${bytes(x.wb)} written</dd><dt>Threads</dt><dd class="num">${nf(r.th)}, ${nf(x.handles)} open handles</dd>`}<dt>File</dt><dd>${esc(a.path||r.name)}</dd></dl>
    ${x.cmd?`<h3>Command line</h3><pre>${esc(x.cmd)}</pre>`:''}
    <div class="acts">${r.end||no?'':`${a.sys?'':`<button class="btn ${r.paused?'':'red'}" data-pproc="${esc(r.uid)}" data-on="${r.paused?'':1}">${r.paused?'Resume process':'Pause process'}</button>`}<button class="btn red" data-endproc="${esc(r.uid)}">End process…</button>${x.kids.some(k=>!k.end)?`<button class="btn red" data-endproc="${esc(r.uid)}" data-tree="1">End process and everything it started…</button>`:''}<label class="two">Priority <select class="field" data-prio="${esc(r.uid)}"><option value="">change to…</option><option value="low">Low</option><option value="below">Below normal</option><option value="normal">Normal</option><option value="above">Above normal</option><option value="high">High</option></select></label>`}
    ${r.end?'':`<button class="btn" data-mods="${esc(r.uid)}">Show loaded libraries</button>`}<button class="btn" data-app="${esc(r.app)}">View the whole program</button>${x.cmd?`<button class="btn" data-copy="${esc(x.cmd)}">Copy command line</button>`:''}${a.path?`<button class="btn" data-open="${esc(a.path)}">Show file in Explorer</button>`:''}</div>
    ${d.mods?`<h3>${plural(d.mods.own.length,'library','libraries')} from outside Windows</h3>${d.mods.own.map(m=>`<div class="sub sel" style="overflow-wrap:anywhere;padding:3px 0">${esc(m)}</div>`).join('')||'<p class="soft">None.</p>'}<p class="soft" style="margin-top:6px">Plus ${nf(d.mods.win)} from Windows.</p>`:''}
    <h3>Started by</h3>${x.chain.length?x.chain.map(p=>prow(p)).join(''):'<p class="soft">The starter has already ended.</p>'}
    ${x.nkids?`<h3>Started ${plural(x.nkids,'process','processes')}</h3>${x.kids.map(p=>prow(p)).join('')}`:''}`;
    if(b.contains(document.activeElement)&&document.activeElement.tagName==='SELECT')return;
  }else{const a=appOf(d.app);
    h=`<header>${icon(a)}<h2>${esc(a.name)}</h2><button class="btn sm" data-do="close">Close</button></header>${sig(a)} ${a.paused?'<span class="tag crit">Paused</span>':a.hung?'<span class="tag crit">Not responding</span>':''} ${a.trusted?'<span class="tag good">Trusted</span>':''}
    <dl><dt>Publisher</dt><dd>${esc(a.company||'not stated')}</dd><dt>File</dt><dd>${esc(a.path||a.exe)}</dd>${a.n?`<dt>Group</dt><dd>${esc(ZN[a.z]||'')}</dd>`:''}${a.svc?`<dt>Services</dt><dd>${esc(a.svc.join(', '))}</dd>`:''}${a.by?`<dt>Started by</dt><dd>${esc(a.by.map(k=>appOf(k).name).join(', '))}</dd>`:''}${a.first?`<dt>First seen</dt><dd>${clock(a.first)}</dd>`:''}<dt>Processor</dt><dd class="num">${pct(a.cpu||0)}</dd>${a.gpu||a.vram?`<dt>Graphics</dt><dd class="num">${pct(a.gpu||0)}${a.vram?', '+bytes(a.vram)+' memory':''}</dd>`:''}<dt>Memory</dt><dd class="num">${bytes(a.mem||0)}</dd><dt>Disk and more</dt><dd class="num">${rate((a.rd||0)+(a.ru||0))}</dd>${a.starts?`<dt>Starts</dt><dd class="num">${nf(a.starts)} since Process Watch is running${a.crashes?', '+plural(a.crashes,'crash','crashes'):''}</dd>`:''}</dl>${spark(a.spark||[],364,44)}
    <div class="acts">${a.sys||mine(a)||!a.n?'':`<button class="btn ${a.paused?'':'red'}" data-pause="${esc(a.key)}" data-on="${a.paused?'':1}">${a.paused?'Resume program':'Pause program'}</button><button class="btn red" data-endapp="${esc(a.key)}">End program…</button>`}${a.path?`<button class="btn" data-ruleapp="${esc(a.path)}">Create a rule for this program…</button><button class="btn" data-open="${esc(a.path)}">Show file in Explorer</button><button class="btn" data-logof="${esc(a.path)}">Search the start log</button>`:''}<button class="btn" data-trust="${esc(a.key)}" data-off="${a.trusted?1:''}">${a.trusted?'Stop trusting':'Trust and stop alerting'}</button></div>
    <h3>${d.total?plural(d.total,'process','processes'):'Not running'}</h3>${d.rows.map(r=>prow(r,r.t?', '+dur(S.t-r.t):'')).join('')}${d.total>60?`<p style="margin-top:10px"><button class="btn" data-more="${esc(d.app)}">Show all</button></p>`:''}`}
  if(b._h!==h){const y=b.scrollTop;b.innerHTML=h;b._h=h;b.scrollTop=y}
}

/* ---------- Hinweise ---------- */
function toast(t,c='',act){const e=document.createElement('div');e.className='toast '+c;e.innerHTML=`<span>${esc(t)}</span>${act?`<button>${esc(act[0])}</button>`:''}`;if(act)$('button',e).onclick=()=>{e.remove();act[1]()};$('#toasts').append(e);setTimeout(()=>e.remove(),c==='err'?9000:6500)}
function tip(h,x,y){const t=$('#tip');if(!h){t.hidden=true;return}t.innerHTML=h;t.hidden=false;const r=t.getBoundingClientRect();t.style.left=Math.min(innerWidth-r.width-8,x+14)+'px';t.style.top=Math.min(innerHeight-r.height-8,y+16)+'px'}
function ask(title,text,ok,cls='pri'){return new Promise(res=>{const d=$('#dialog');d.innerHTML=`<h2>${esc(title)}</h2><p>${esc(text)}</p><div class="acts"><button class="btn" value="">Cancel</button><button class="btn ${cls}" value="1">${esc(ok)}</button></div>`;d.onclose=()=>res(d.returnValue==='1');d.returnValue='';$$('button',d).forEach(b=>b.onclick=()=>d.close(b.value));d.showModal()})}

/* ---------- Aktionen ---------- */
async function pauseApp(k,on){const a=appOf(k);
  if(on&&!await ask(`Pause ${a.name}?`,'The program freezes immediately. Unsaved work is kept. It stays frozen until you resume or end it, even if you close Process Watch.','Pause program','red'))return;
  if(await run('app.pause',{key:k,on})!==null){a.paused=on;toast(on?`${a.name} is paused.`:`${a.name} is running again.`,'',on?['Resume',()=>pauseApp(k,false)]:null);banner();draw()}}
async function guard(on){
  if(on?!await ask('Turn on the launch guard?','From now on, Process Watch pauses every new program without a valid signature right after it starts, and asks you. If you compile programs yourself, add your project folder to the trusted folders first.','Turn on'):!await ask('Turn off the launch guard?','New programs will start without a question again.','Turn off'))return false;
  if(await run('guard.set',{on},on?'Launch guard is on.':'Launch guard is off.')===null)return false;S.tick.guard=on;nav();loadGuard();return true}
const saved=f=>f&&toast('Saved: '+f,'',['Show',()=>run('open',{path:f})]);
const DO={pause(){S.paused=!S.paused;banner();draw()},hidewarn(){S.hideWarn=true;banner()},close:closeDrawer,
  nofilter(){S.procs.by=S.procs.app='';loadProcs()},searchlog(){U.log()},
  async addfolder(){const i=$('#addfolder'),v=i.value.trim();if(!v)return i.focus();if(await run('guard.folder',{path:v,on:true},'Folder added.')!==null){i.value='';i.blur();loadGuard()}},
  async 'export-procs'(){saved(await run('export',{...S.procs,kind:'procs'}))},async 'export-usage'(){saved(await run('export',{kind:'usage',hours:S.usage}))},async 'export-log'(){saved(await run('export',{kind:'log',q:S.log.q,op:S.log.op}))},
  applist(){S.ruleCustom=false;S.rule.app='';ruleEditor()},resetrule(){S.rule=RULE0();S.ruleCustom=false;ruleEditor()},
  async addrule(){const id=await run('rule.add',{rule:ruleReq()});if(id!==null){toast('Rule created.','',['Undo',()=>run('rule.delete',{id},'Rule removed.')]);S.rule=RULE0();S.ptab='rules';views.protect();loadRules()}},
  readall(){run('alerts.read',{})},async clearalerts(){if(await ask('Clear the list?','All alerts will be deleted. Rules and history stay.','Clear','red'))run('alerts.clear')},
  async wipe(){if(await ask('Delete history?','The start log and the load history will be deleted. This cannot be undone.','Delete','red'))if(await run('wipe',{},'History deleted.')!==null)open.settings()}};
document.addEventListener('click',async e=>{
  const t=e.target.closest('button,[role=button],[data-do]');if(!t||t.closest('dialog')||t.closest('.toast')||e.target.closest('select,label'))return;const d=t.dataset;
  if(d.do==='guard')return;
  if(t.id==='lock')return guard(!S.tick.guard);
  if(d.do)return DO[d.do]&&DO[d.do]();
  if(d.go)return go(d.go);
  if('pause'in d)return pauseApp(d.pause,!!d.on);
  if(d.pproc){const on=!!d.on;if(on&&!await ask('Pause this process?','It freezes until you resume or end it. Other processes of the same program that wait for it can freeze too.','Pause process','red'))return;await run('proc.pause',{uid:d.pproc,on},on?'Process paused.':'Process is running again.');return feed()}
  if(d.endproc){if(await ask(d.tree?'End this process and everything it started?':'End process?','Unsaved work will be lost.','End','red')){await run('proc.kill',{uid:d.endproc,tree:!!d.tree},'Ended.');loadGuard();feed()}return}
  if(d.endapp){const a=appOf(d.endapp);if(await ask(`End ${a.name}?`,`${a.n>1?`All ${a.n} processes will be ended. `:''}Unsaved work will be lost.`,'End program','red')){await run('app.end',{key:d.endapp},`${a.name} was ended.`);loadGuard();feed()}return}
  if(d.allow){const a=appOf(d.allow);if(await ask(`Allow ${a.name}?`,`${a.path||d.allow} continues now and will start without a question in future. Only allow programs you know.`,'Allow')){await run('guard.allow',{key:d.allow},`${a.name} is allowed.`);loadGuard()}return}
  if(d.forbid){await run('guard.forbid',{key:d.forbid},'Removed. The guard asks at the next start.');return loadGuard()}
  if(d.gfolder){await run('guard.folder',{path:d.gfolder,on:false},'Folder removed.');return loadGuard()}
  if(d.mods){const x=S.drawer,m=await run('proc.modules',{uid:d.mods});if(m&&m!==true&&S.drawer===x){x.mods=m;drawer()}return}
  if(d.logof){S.log={q:d.logof,op:''};S.utab='log';closeDrawer();$('#v-usage').innerHTML='';return go('usage')}
  if(d.ruleapp)return editRule({app:d.ruleapp});
  if('trust'in d){await run('app.trust',{key:d.trust,on:!d.off},d.off?'Process Watch will alert you about this program again.':'Only critical alerts and your own rules will be shown for this program.');return}
  if(d.copy){navigator.clipboard?.writeText(d.copy).then(()=>toast('Copied.'),()=>copyOld(d.copy))||copyOld(d.copy);return}
  if('open'in d)return run('open',{path:d.open});
  if(d.del){const r=S.rules.find(x=>x.id===+d.del);if(await ask('Delete rule?',r?r.name:'','Delete','red')){await run('rule.delete',{id:+d.del},'Rule deleted.');loadRules()}return}
  if(d.tab){S.ptab=d.tab;views.protect();if(d.tab==='guard'||d.tab==='held')loadGuard();return}
  if(d.ptab){S.ptab=d.ptab;return go('protect')}
  if(d.utab){S.utab=d.utab;$('#ubody').innerHTML='';return open.usage()}
  if('lop'in d){S.log.op=d.lop;return U.log()}
  if(d.tpl){const some=Object.values(S.apps).filter(a=>a.path&&!a.sys&&!mine(a)&&a.n).sort((a,b)=>b.mem-a.mem)[0];S.rule={...RULE0(),...{block:{react:'end',app:S.rule.app||(some||{}).path||''},down:{react:'pause',where:'down'},mem:{op:'mem',limit:8},crash:{op:'crash',except:'none'}}[d.tpl]};S.ruleCustom=false;return ruleEditor()}
  if(d.read)return run('alerts.read',{id:+d.read});
  if(d.sev){S.sev=+d.sev;return views.alerts()}
  if(d.range){S.usage=+d.range;return U.vol()}
  if(d.size){S.size=d.size;return drawMap()}
  if('scope'in d){S.procs.scope=d.scope;S.procs.sort=d.scope==='ended'||d.scope==='new'?'t':S.procs.sort==='t'?'cpu':S.procs.sort;$('#crows')._o=null;return loadProcs()}
  if(d.sort){S.procs.sort=d.sort;$('#crows')._o=null;return loadProcs()}
  if(d.more)return showProcs({app:d.more});
  if(d.zone)return showProcs({scope:d.zone,group:'app'});
  if('by'in d)return d.by?showProcs({by:d.by,group:'app'}):showProcs({group:'by'});
  if(d.proc)return openDrawer({uid:d.proc});
  if(d.app)return openDrawer({app:d.app});
});
function copyOld(t){const a=document.createElement('textarea');a.value=t;document.body.append(a);a.select();const ok=document.execCommand('copy');a.remove();toast(ok?'Copied.':'Copying is not possible.',ok?'':'err')}
document.addEventListener('change',async e=>{const t=e.target,d=t.dataset;
  if(d.rule){const r=await run('rule.toggle',{id:+d.rule,on:t.checked},t.checked?'Rule turned on.':'Rule turned off.');if(r===null)t.checked=!t.checked;return loadRules()}
  if(d.do==='guard'){if(!await guard(t.checked))t.checked=!t.checked;return}
  if(d.boot){const v=t.checked;if(await run('boot.set',{key:d.boot,on:v},v?'It will start with Windows again.':'It will no longer start with Windows.')===null)t.checked=!v;return loadBoot()}
  if(d.prio){if(t.value)await run('proc.priority',{uid:d.prio,level:t.value},'Priority changed.');t.value='';t.blur();return}
  if(d.set){const k=d.set,v=t.type==='checkbox'?t.checked:['theme','notify'].includes(k)?t.value:+t.value;
    if(k==='autostart'){if(await run('autostart',{on:v},v?'Process Watch will start with Windows.':'Autostart removed.')===null)t.checked=!v;return}
    const r=await run('settings',{settings:{[k]:v}});if(r&&r!==true){S.set=r;theme();if(t.type==='number')t.value=r[k]}else if(t.type==='checkbox')t.checked=!v}});
document.addEventListener('keydown',e=>{const f=/INPUT|SELECT|TEXTAREA/.test(e.target.tagName);
  if(e.key==='Escape')return closeDrawer();
  if((e.ctrlKey||e.metaKey)&&e.key==='f'){e.preventDefault();const q=$('#v-'+S.view+' input[type=search]');if(q)q.focus();else{go('procs');$('#cq').focus()}return}
  if((e.key==='Enter'||e.key===' ')&&e.target.getAttribute('role')==='button'){e.preventDefault();return e.target.click()}
  if(f||e.ctrlKey||e.altKey||$('#dialog').open)return;
  if(e.key>='1'&&e.key<='8')return go(NAV[e.key-1][0]);
  if(e.key===' '&&e.target.tagName!=='BUTTON'){e.preventDefault();DO.pause()}});
document.addEventListener('mouseover',e=>{const t=e.target.closest('[data-tip]');if(t&&t.dataset.tip)tip(esc(t.dataset.tip),e.clientX,e.clientY);else if(!e.target.closest('canvas'))tip()});

/* ---------- Takt ---------- */
function draw(){if(views[S.view])views[S.view]();if(S.drawer)feed()}
let aRev=-1,rRev=-1,hRev=-1;
window.__tick=t=>{
  S.series.push([t.cpu,t.mem]);if(S.series.length>600)S.series.shift();
  const alCh=t.alertRev!==aRev,ruCh=t.ruleRev!==rRev,hCh=t.heldRev!==hRev;aRev=t.alertRev;rRev=t.ruleRev;hRev=t.heldRev;S.t=t.t;
  const l=t.links,a=t.apps;delete t.links;delete t.apps;S.tick=t;if(t.lost)S.lostAt=t.t;
  if(!S.paused||!Object.keys(S.apps).length){S.links=l;S.apps=Object.fromEntries(a.map(x=>[x.key,x]))}
  nav();banner();loadIcons();
  if(alCh)loadAlerts();if(ruCh)loadRules();if(hCh)loadGuard();
  if(S.view==='protect'&&S.ptab==='rules'&&t.t%5===0)loadRules();
  if(!S.paused&&!(S.view==='protect'&&S.ptab==='new'))draw();
};
window.addEventListener('resize',()=>{if(S.view==='live')chart();if(S.view==='usage'&&S.utab==='vol')bars()});
(async()=>{
  const i=await run('init')||{};S.info=i===true?{}:i;S.set=S.info.settings||{};S.series=S.info.series||[];theme();go('live');
  if(!native()){const p=async()=>{try{const r=await fetch('/tick');const t=await r.json();if(t.t!==S.t)window.__tick(t)}catch{}};setInterval(p,1000);p()}
})();
