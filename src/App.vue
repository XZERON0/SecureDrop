<script setup>
import {ref,reactive,computed,onMounted,onBeforeUnmount} from 'vue';
import * as C from './crypto.js';
const MAX=50*1024*1024,ID=/^t[0-9a-f]{32}$/;
const tab=ref('k'),busy=ref(false),drag=ref(false),prog=ref(0),progLabel=ref(''),now=ref(Date.now()),toastMsg=ref(''),fileInp=ref(null);
const kp=reactive({pub:'',prv:'',fp:''});
const snd=reactive({pub:'',fp:'',file:null,ttl:3600000,burn:true,link:'',hash:'',exp:0,err:''});
const rcv=reactive({id:'',prv:'',tamper:false,err:'',out:null});
const logs=reactive({k:[],s:[],r:[]});
const fmt=n=>n<1024?n+' Б':n<1048576?(n/1024).toFixed(1)+' КБ':(n/1048576).toFixed(1)+' МБ';
const log=(k,t,c='')=>logs[k].push({t,c,time:new Date().toLocaleTimeString('ru-RU')});
let tm;const toast=m=>{toastMsg.value=m;clearTimeout(tm);tm=setTimeout(()=>toastMsg.value='',2200)};
async function copy(text,what){if(!text)return;try{await navigator.clipboard.writeText(text)}catch{const t=document.createElement('textarea');t.value=text;document.body.appendChild(t);t.select();document.execCommand('copy');t.remove()}toast(what+' скопирован ✓')}
function saveBlob(blob,name){const u=URL.createObjectURL(blob),a=document.createElement('a');a.href=u;a.download=name;a.click();setTimeout(()=>URL.revokeObjectURL(u),1e4)}
const MSG={404:'Передача не найдена: удалена, истекла или ссылка неверна',410:'Срок действия истёк, данные удалены сервером',413:'Файл больше 50 МБ',429:'Слишком много запросов, подождите минуту'};
const xhr=(m,p,body,h={},type='json')=>new Promise((res,rej)=>{const x=new XMLHttpRequest();x.open(m,'/api/t/'+p);x.responseType=type;
 for(const k in h)x.setRequestHeader(k,h[k]);
 const on=e=>{if(e.lengthComputable)prog.value=Math.round(e.loaded/e.total*100)};x.upload.onprogress=on;x.onprogress=on;
 x.onload=()=>x.status<300?res(x.response):rej(new Error(MSG[x.status]||'Ошибка сервера ('+x.status+')'));
 x.onerror=()=>rej(new Error('Нет связи с сервером. Запущен ли npm start?'));x.send(body)});
const run=async(fn,k,o)=>{busy.value=true;logs[k]=[];prog.value=0;if(o)o.err='';
 try{await fn()}catch(e){log(k,e.message,'er');if(o)o.err=e.message}busy.value=false;prog.value=0;progLabel.value=''};
const gen=()=>run(async()=>{log('k','Генерация RSA-OAEP 3072…');await new Promise(r=>setTimeout(r,30));Object.assign(kp,await C.genKeys());log('k','Пара ключей создана. Закрытый ключ не покидал браузер.','ok')},'k');
const useMine=()=>{snd.pub=kp.pub;snd.fp=kp.fp};
async function onPub(){try{snd.fp=await C.fingerprint(snd.pub.trim())}catch{snd.fp=''}}
const mine=computed(()=>snd.fp&&kp.fp&&snd.fp===kp.fp);
function setFile(f){if(!f)return;if(f.size>MAX){snd.err='Файл '+fmt(f.size)+' больше лимита 50 МБ';snd.file=null;return}snd.err='';snd.file=f}
const onDrop=e=>{drag.value=false;setFile(e.dataTransfer.files[0])};
const send=()=>run(async()=>{
 const f=snd.file;if(!f)throw new Error('Выберите файл');if(!snd.pub.trim())throw new Error('Вставьте открытый ключ получателя');
 log('s','Шифрование AES-256-GCM: '+f.name+' ('+fmt(f.size)+')…');
 const e=await C.encryptFor(snd.pub,{name:f.name,type:f.type,buf:await f.arrayBuffer()},snd.ttl);
 log('s','SHA-256 исходного файла: '+e.hash);log('s','Ключ AES обёрнут RSA-OAEP, срок действия защищён в AAD','ok');
 const id=C.newId();progLabel.value='Загрузка шифртекста';log('s','Загрузка '+fmt(e.ct.length)+' шифртекста…');
 await xhr('PUT',id+'/blob',e.ct,{'Content-Type':'application/octet-stream'});
 await xhr('PUT',id,JSON.stringify({...e.head,burn:snd.burn}),{'Content-Type':'application/json'});
 log('s','Сервер получил только шифртекст, IV, обёрнутый ключ и срок. Ключа AES и имени файла у него нет.','ok');
 Object.assign(snd,{link:location.origin+location.pathname+'#'+id,hash:e.hash,exp:e.head.exp});rcv.id=id},'s',snd);
const get=()=>run(async()=>{
 const id=rcv.id.trim();if(!ID.test(id))throw new Error('Неверный ID передачи');if(!rcv.prv.trim())throw new Error('Вставьте закрытый ключ');rcv.out=null;
 const head=await xhr('GET',id);log('r','Метаданные получены, сервер подтвердил срок действия');
 progLabel.value='Скачивание';const ct=new Uint8Array(await xhr('GET',id+'/blob',null,{},'arraybuffer'));log('r','Скачано '+fmt(ct.length)+' шифртекста');
 if(rcv.tamper){ct[0]^=1;log('r','ТЕСТ: изменён 1 бит шифртекста','er')}
 progLabel.value='';const d=await C.decryptFrom(rcv.prv,head,ct);
 log('r','Ключ AES развёрнут закрытым ключом RSA');log('r','Тег GCM верен','ok');log('r','SHA-256 совпал: '+d.hash,'ok');
 rcv.out={name:d.meta.name,size:d.meta.size,hash:d.hash,blob:new Blob([d.plain],{type:d.meta.type||'application/octet-stream'})};
 if(head.burn){await xhr('DELETE',id);log('r','Передача удалена с сервера (одноразовая ссылка)','ok')}},'r',rcv);
function loadKey(e){const f=e.target.files[0];if(!f)return;const r=new FileReader();r.onload=()=>{rcv.prv=String(r.result).trim();toast('Ключ загружен ✓')};r.readAsText(f)}
const left=computed(()=>{const s=Math.max(0,Math.floor((snd.exp-now.value)/1000));return s?(s>=3600?Math.floor(s/3600)+' ч ':'')+Math.floor(s%3600/60)+' мин '+s%60+' с':'истекла'});
const route=()=>{const h=location.hash.slice(1);if(ID.test(h)){rcv.id=h;tab.value='r'}};
let iv;onMounted(()=>{route();addEventListener('hashchange',route);iv=setInterval(()=>now.value=Date.now(),1000)});
onBeforeUnmount(()=>{removeEventListener('hashchange',route);clearInterval(iv)});
const steps=computed(()=>[['k','Ключи','🔑',!!kp.pub],['s','Отправка','📤',!!snd.link],['r','Получение','📥',!!rcv.out],['i','Схема','🧩',false]]);
</script>

<template>
<div class="bg"></div>
<main>
 <header>
  <svg width="44" height="44" viewBox="0 0 48 48" aria-hidden="true"><defs><linearGradient id="g" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#22d3a0"/><stop offset="1" stop-color="#3b82f6"/></linearGradient></defs><rect width="48" height="48" rx="12" fill="url(#g)"/><path d="M16 22v-4a8 8 0 0116 0v4M14 22h20v14H14z" fill="none" stroke="#fff" stroke-width="3" stroke-linejoin="round" stroke-linecap="round"/><circle cx="24" cy="29" r="2.5" fill="#fff"/></svg>
  <div><h1>Secure<span>Drop</span></h1><p class="sub">Файлы шифруются в вашем браузере. Сервер видит только шифртекст.</p></div>
 </header>
 <div class="badges"><b>AES-256-GCM</b><b>RSA-OAEP 3072</b><b>SHA-256</b><b>Zero-Knowledge</b><b>до 50 МБ</b></div>
 <nav><button v-for="s in steps" :key="s[0]" :class="{on:tab===s[0]}" @click="tab=s[0]"><span>{{s[2]}}</span> {{s[1]}}<i v-if="s[3]" class="dn">✓</i></button></nav>

 <section v-show="tab==='k'">
  <h2>Шаг 1 · Получатель создаёт ключи</h2>
  <p class="h">Закрытый ключ остаётся у получателя. Отправителю передаётся только открытый.</p>
  <button class="btn" :disabled="busy" @click="gen">{{busy?'Генерация…':kp.pub?'Создать новую пару':'Сгенерировать RSA-OAEP 3072'}}</button>
  <template v-if="kp.pub">
   <div class="fld"><label>Открытый ключ <small>(отправьте отправителю)</small></label><textarea readonly :value="kp.pub"/><button class="cp" @click="copy(kp.pub,'Открытый ключ')">Копировать</button></div>
   <div class="fld"><label>Отпечаток SHA-256 <small>(сверьте по другому каналу связи)</small></label><div class="fp">{{kp.fp}}</div><button class="cp" @click="copy(kp.fp,'Отпечаток')">Копировать</button></div>
   <div class="fld priv"><label>Закрытый ключ <small>СЕКРЕТ, никому не показывайте</small></label><textarea readonly :value="kp.prv"/>
    <button class="cp" @click="copy(kp.prv,'Закрытый ключ')">Копировать</button>
    <button class="cp b2" @click="saveBlob(new Blob([kp.prv],{type:'text/plain'}),'securedrop-private.key')">Скачать .key</button></div>
   <div class="warn">Потеряете закрытый ключ — файл не расшифрует никто, включая сервер. Это и есть Zero-Knowledge.</div>
   <button class="btn s" @click="tab='s';useMine()">Дальше: отправка →</button>
  </template>
  <div class="log" v-if="logs.k.length"><div v-for="(l,i) in logs.k" :key="i" :class="l.c"><em>{{l.time}}</em> {{l.t}}</div></div>
 </section>

 <section v-show="tab==='s'">
  <h2>Шаг 2 · Отправитель шифрует и загружает</h2>
  <p class="h">Случайный ключ AES-256 шифрует файл, затем оборачивается открытым ключом получателя.</p>
  <div class="fld"><label>Открытый ключ получателя</label><textarea v-model="snd.pub" @input="onPub" placeholder="Вставьте открытый ключ"/>
   <button v-if="kp.pub" class="cp" @click="useMine">Мой ключ из шага 1</button></div>
  <div v-if="snd.fp" class="fpbox"><span>Отпечаток: <code>{{snd.fp}}</code></span><b v-if="mine" class="okb">совпадает с вашим ключом</b><b v-else class="nb">сверьте с получателем</b></div>
  <label>Файл</label>
  <div class="drop" :class="{on:drag,has:snd.file}" @click="fileInp.click()" @dragover.prevent="drag=true" @dragleave="drag=false" @drop.prevent="onDrop">
   <input ref="fileInp" type="file" hidden @change="setFile($event.target.files[0])">
   <template v-if="snd.file"><div class="ic">📄</div><div><b>{{snd.file.name}}</b><br><small>{{fmt(snd.file.size)}} из 50 МБ</small><div class="bar"><i :style="{width:Math.min(100,snd.file.size/MAX*100)+'%'}"></i></div></div></template>
   <template v-else><div class="ic">⬆</div><div><b>Перетащите файл сюда</b><br><small>или нажмите для выбора, максимум 50 МБ</small></div></template>
  </div>
  <div class="row"><div><label>Срок действия ссылки</label><select v-model.number="snd.ttl"><option :value="300000">5 минут</option><option :value="3600000">1 час</option><option :value="86400000">24 часа</option><option :value="604800000">7 дней</option></select></div>
   <div><label class="chk"><input type="checkbox" v-model="snd.burn"> Удалить после первого скачивания</label></div></div>
  <button class="btn" :disabled="busy" @click="send">{{busy?'Выполняется…':'🔒 Зашифровать и загрузить'}}</button>
  <div class="pg" v-if="busy&&progLabel"><span>{{progLabel}} {{prog}}%</span><div class="bar"><i :style="{width:prog+'%'}"></i></div></div>
  <div class="res bad" v-if="snd.err">{{snd.err}}</div>
  <div class="card" v-if="snd.link">
   <div class="ok2">✔ Файл зашифрован и загружен</div>
   <label>Ссылка для получателя</label>
   <div class="linkrow"><input readonly :value="snd.link" @focus="$event.target.select()"><button class="btn" @click="copy(snd.link,'Ссылка')">Копировать</button></div>
   <div class="meta"><span>⏱ Действует ещё: <b>{{left}}</b></span><span v-if="snd.burn">🔥 одноразовая</span></div>
   <label>SHA-256 файла <small>(для сверки по другому каналу)</small></label>
   <div class="linkrow"><div class="fp">{{snd.hash}}</div><button class="cp" @click="copy(snd.hash,'Хеш')">Копировать</button></div>
   <p class="note">Ссылка не содержит ключа. Без закрытого ключа получателя файл не открыть.</p>
  </div>
  <div class="log" v-if="logs.s.length"><div v-for="(l,i) in logs.s" :key="i" :class="l.c"><em>{{l.time}}</em> {{l.t}}</div></div>
 </section>

 <section v-show="tab==='r'">
  <h2>Шаг 3 · Получатель скачивает и проверяет</h2>
  <p class="h">Расшифровка и проверка SHA-256 выполняются локально в браузере.</p>
  <label>ID передачи <small>(подставляется из ссылки)</small></label><input v-model="rcv.id" placeholder="t…">
  <div class="fld"><label>Закрытый ключ</label><textarea v-model="rcv.prv" placeholder="Вставьте ключ или загрузите файл .key"/>
   <label class="cp up">Загрузить .key<input type="file" hidden @change="loadKey"></label>
   <button v-if="kp.prv" class="cp b2" @click="rcv.prv=kp.prv">Мой ключ из шага 1</button></div>
  <label class="chk"><input type="checkbox" v-model="rcv.tamper"> Тест: подменить 1 бит шифртекста (проверка защиты целостности)</label>
  <button class="btn" :disabled="busy" @click="get">{{busy?'Выполняется…':'🔓 Скачать, расшифровать, проверить'}}</button>
  <div class="pg" v-if="busy&&progLabel"><span>{{progLabel}} {{prog}}%</span><div class="bar"><i :style="{width:prog+'%'}"></i></div></div>
  <div class="res bad" v-if="rcv.err">⛔ {{rcv.err}}</div>
  <div class="card" v-if="rcv.out">
   <div class="ok2">✔ Файл подлинный и не изменён</div>
   <div class="file"><div class="ic">📄</div><div><b>{{rcv.out.name}}</b><br><small>{{fmt(rcv.out.size)}}</small></div></div>
   <ul class="chk2"><li>Тег аутентификации AES-GCM верен</li><li>SHA-256 совпал с хешем отправителя</li><li>Срок действия не подменён (AAD)</li></ul>
   <div class="linkrow"><div class="fp">{{rcv.out.hash}}</div><button class="cp" @click="copy(rcv.out.hash,'Хеш')">Копировать</button></div>
   <button class="btn" @click="saveBlob(rcv.out.blob,rcv.out.name.replace(/[\\/:*?&quot;<>|]/g,'_'))">💾 Сохранить файл</button>
  </div>
  <div class="log" v-if="logs.r.length"><div v-for="(l,i) in logs.r" :key="i" :class="l.c"><em>{{l.time}}</em> {{l.t}}</div></div>
 </section>

 <section v-show="tab==='i'">
  <h2>Криптографическая схема</h2>
  <div class="grid">
   <div class="tile"><h3>AES-256-GCM</h3><p>Шифрует файл и метаданные (имя, тип, хеш). Тег GCM обнаруживает любое изменение.</p></div>
   <div class="tile"><h3>RSA-OAEP 3072</h3><p>Передаёт ключ AES. Развернуть его может только владелец закрытого ключа.</p></div>
   <div class="tile"><h3>SHA-256</h3><p>Проверка подлинности файла и отпечаток открытого ключа.</p></div>
   <div class="tile"><h3>AAD</h3><p>Срок действия защищён тегом GCM: сервер не сможет его продлить.</p></div>
  </div>
  <p class="h"><b>Что видит сервер:</b> шифртекст, IV, обёрнутый ключ, срок, размер. <b>Чего не видит:</b> ключа, имени и содержимого файла.</p>
  <p class="h"><b>Ограничения:</b> подлинность открытого ключа держится на ручной сверке отпечатка (в реальных системах нужен PKI); отправитель не подписывает файл; файл обрабатывается в памяти, отсюда лимит 50 МБ; публично использовать только по HTTPS.</p>
 </section>
</main>
<transition name="t"><div class="toast" v-if="toastMsg">{{toastMsg}}</div></transition>
</template>

<style>
:root{--bg:#f3f6fb;--card:#fff;--tx:#111c2b;--mu:#617085;--bd:#dbe3ee;--ac:#0c8f68;--ac2:#2563eb;--acs:#e3f6ee;--er:#b3261e;--code:#eef2f8;--sh:0 8px 30px rgba(20,40,80,.08)}
@media(prefers-color-scheme:dark){:root{--bg:#090f16;--card:#121c27;--tx:#e8eef5;--mu:#93a4b6;--bd:#243445;--ac:#2fd9a0;--ac2:#6ea0ff;--acs:#0f2e28;--er:#ff8f85;--code:#0b141d;--sh:0 8px 30px rgba(0,0,0,.4);color-scheme:dark}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--tx);font:15px/1.55 system-ui,-apple-system,"Segoe UI",sans-serif}
.bg{position:fixed;inset:0;z-index:-1;background:radial-gradient(600px 300px at 10% -5%,rgba(34,211,160,.18),transparent),radial-gradient(600px 300px at 95% 0,rgba(59,130,246,.16),transparent)}
main{max-width:880px;margin:0 auto;padding:22px 16px 70px}
header{display:flex;gap:14px;align-items:center}h1{margin:0;font-size:30px;letter-spacing:-.5px}h1 span{background:linear-gradient(90deg,var(--ac),var(--ac2));-webkit-background-clip:text;background-clip:text;color:transparent}
.sub{margin:2px 0 0;color:var(--mu)}.badges{display:flex;gap:6px;flex-wrap:wrap;margin:14px 0}.badges b{font:600 12px ui-monospace,Menlo,monospace;background:var(--acs);color:var(--ac);padding:4px 10px;border-radius:99px}
nav{display:flex;gap:8px;flex-wrap:wrap;margin-bottom:14px}nav button{flex:1 1 130px;padding:11px;border:1px solid var(--bd);background:var(--card);color:var(--tx);border-radius:12px;font:600 14px inherit;cursor:pointer;position:relative;transition:.15s}
nav button:hover{transform:translateY(-1px)}nav button.on{background:linear-gradient(135deg,var(--ac),var(--ac2));color:#fff;border-color:transparent;box-shadow:var(--sh)}.dn{position:absolute;top:-6px;right:-6px;background:var(--ac);color:#fff;width:20px;height:20px;border-radius:50%;font:700 12px/20px sans-serif;font-style:normal}
section{background:var(--card);border:1px solid var(--bd);border-radius:18px;padding:22px;box-shadow:var(--sh)}h2{margin:0 0 4px;font-size:20px}.h{color:var(--mu);margin:0 0 14px}
label{display:block;font-weight:600;margin:14px 0 5px;font-size:13px}label small{font-weight:400;color:var(--mu)}
textarea,input:not([type=checkbox]),select{width:100%;padding:10px;border:1px solid var(--bd);border-radius:10px;background:var(--code);color:var(--tx);font:12.5px ui-monospace,Menlo,monospace}textarea{min-height:84px;word-break:break-all}
.fld{position:relative}.cp{margin:6px 6px 0 0;padding:6px 12px;border:1px solid var(--bd);background:var(--card);color:var(--tx);border-radius:8px;font:600 12px inherit;cursor:pointer}.cp:hover{border-color:var(--ac);color:var(--ac)}.up{display:inline-block}
.priv textarea{border-color:var(--er)}.fp{flex:1;font:12.5px ui-monospace,monospace;background:var(--code);padding:10px;border-radius:10px;word-break:break-all}
.btn{margin-top:14px;padding:11px 18px;border:0;border-radius:11px;background:linear-gradient(135deg,var(--ac),var(--ac2));color:#fff;font:700 14px inherit;cursor:pointer;transition:.15s}.btn:hover{filter:brightness(1.08)}.btn:disabled{opacity:.55;cursor:wait}.btn.s{background:var(--code);color:var(--tx);border:1px solid var(--bd)}
.row{display:flex;gap:12px;flex-wrap:wrap}.row>*{flex:1 1 220px}.chk{display:flex;gap:8px;font-weight:400;align-items:center}.chk input{width:auto}
.drop{display:flex;gap:14px;align-items:center;border:2px dashed var(--bd);border-radius:14px;padding:18px;cursor:pointer;transition:.15s}.drop:hover,.drop.on{border-color:var(--ac);background:var(--acs)}.drop.has{border-style:solid}.drop>div:last-child{flex:1}
.ic{font-size:30px}.bar{height:7px;background:var(--code);border-radius:9px;overflow:hidden;margin-top:6px}.bar i{display:block;height:100%;background:linear-gradient(90deg,var(--ac),var(--ac2));transition:width .2s}.pg{margin-top:12px;font-size:13px;color:var(--mu)}
.fpbox{margin:8px 0;font-size:13px;display:flex;gap:8px;flex-wrap:wrap;align-items:center}.fpbox code,.note code{background:var(--code);padding:2px 6px;border-radius:6px;word-break:break-all}.okb,.nb{padding:2px 8px;border-radius:99px;font-size:12px}.okb{background:var(--acs);color:var(--ac)}.nb{background:var(--code);color:var(--mu)}
.card{margin-top:16px;border:1px solid var(--ac);background:linear-gradient(180deg,var(--acs),transparent);border-radius:14px;padding:16px}.ok2{font-weight:700;color:var(--ac);font-size:16px}
.linkrow{display:flex;gap:8px;align-items:stretch}.linkrow input{flex:1}.linkrow .btn{margin:0}.linkrow .cp{margin:0}.meta{display:flex;gap:16px;flex-wrap:wrap;margin:10px 0;font-size:13px;color:var(--mu)}.meta b{color:var(--tx)}.note{font-size:13px;color:var(--mu);margin:10px 0 0}
.file{display:flex;gap:12px;align-items:center;margin:10px 0}.chk2{list-style:none;padding:0;margin:8px 0}.chk2 li{padding:2px 0}.chk2 li:before{content:"✔ ";color:var(--ac);font-weight:700}
.res.bad{margin-top:12px;padding:12px;border-radius:10px;background:var(--code);color:var(--er);border-left:4px solid var(--er);font-weight:600}
.warn{border-left:4px solid var(--er);padding:8px 12px;margin:12px 0;background:var(--code);border-radius:0 8px 8px 0;font-size:13px}
.log{margin-top:14px;background:var(--code);border-radius:10px;padding:10px;font:12px/1.6 ui-monospace,Menlo,monospace;max-height:260px;overflow:auto;word-break:break-all}.log em{color:var(--mu);font-style:normal;margin-right:6px}.log .ok{color:var(--ac)}.log .er{color:var(--er);font-weight:700}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(190px,1fr));gap:12px;margin:12px 0}.tile{border:1px solid var(--bd);border-radius:12px;padding:12px;background:var(--code)}.tile h3{margin:0 0 4px;font-size:15px;color:var(--ac)}.tile p{margin:0;font-size:13px;color:var(--mu)}
.toast{position:fixed;left:50%;bottom:calc(24px + env(safe-area-inset-bottom,0px));transform:translateX(-50%);background:var(--tx);color:var(--bg);padding:10px 18px;border-radius:99px;font-weight:600;box-shadow:var(--sh)}.t-enter-active,.t-leave-active{transition:.25s}.t-enter-from,.t-leave-to{opacity:0;transform:translate(-50%,10px)}
@media(max-width:520px){.linkrow{flex-direction:column}}
</style>
