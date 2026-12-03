'use strict';
// Zero-knowledge сервер: без зависимостей. Хранит только шифртекст и метаданные.
const http=require('http'),fs=require('fs'),path=require('path');
const PORT=+process.env.PORT||3000,MAX_FILE=50*1024*1024,MAX_CT=MAX_FILE+16;
const DIR=process.env.DATA_DIR||path.join(__dirname,'data'),DIST=path.join(__dirname,'dist');
const MAX_TTL=7*864e5+6e4,ID=/^t[0-9a-f]{32}$/;
fs.mkdirSync(DIR,{recursive:true});
const bin=i=>path.join(DIR,i+'.bin'),jsn=i=>path.join(DIR,i+'.json');
const rm=i=>{for(const f of [bin(i),jsn(i),bin(i)+'.part'])fs.rmSync(f,{force:true})};
const readMeta=i=>{try{return JSON.parse(fs.readFileSync(jsn(i),'utf8'))}catch{return null}};
const expired=m=>!m||Date.now()>m.exp;
setInterval(()=>{for(const f of fs.readdirSync(DIR)){const m=f.match(/^(t[0-9a-f]{32})\.json$/);if(m&&expired(readMeta(m[1])))rm(m[1])}},6e4).unref();
const SEC={'Content-Security-Policy':"default-src 'self'; style-src 'self' 'unsafe-inline'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'",
'X-Content-Type-Options':'nosniff','Referrer-Policy':'no-referrer','Cache-Control':'no-store','X-Frame-Options':'DENY'};
const send=(res,code,obj)=>{res.writeHead(code,{...SEC,'Content-Type':'application/json'});res.end(JSON.stringify(obj))};
const MIME={'.html':'text/html; charset=utf-8','.js':'text/javascript','.css':'text/css','.svg':'image/svg+xml'};
const hits=new Map();
function limited(ip){const n=Date.now(),a=(hits.get(ip)||[]).filter(t=>n-t<6e4);a.push(n);hits.set(ip,a);return a.length>120}
const server=http.createServer((req,res)=>{
 const url=new URL(req.url,'http://x');const p=url.pathname;
 if(limited(req.socket.remoteAddress))return send(res,429,{error:'rate_limited'});
 const m=p.match(/^\/api\/t\/([^/]+)(\/blob)?$/);
 if(p.startsWith('/api/')){
  if(!m||!ID.test(m[1]))return send(res,400,{error:'bad_id'});
  const id=m[1],isBlob=!!m[2];
  if(req.method==='PUT'&&isBlob){
   if(fs.existsSync(bin(id)))return send(res,409,{error:'exists'});
   const len=+req.headers['content-length'];if(!len||len>MAX_CT)return send(res,413,{error:'too_large'});
   let n=0,done=false;const part=bin(id)+'.part',ws=fs.createWriteStream(part);
   const fail=(c,e)=>{if(done)return;done=true;ws.destroy();fs.rmSync(part,{force:true});send(res,c,{error:e});req.destroy&&0};
   req.on('data',d=>{n+=d.length;if(n>MAX_CT){fail(413,'too_large')}});
   req.on('error',()=>fail(400,'aborted'));req.on('aborted',()=>fail(400,'aborted'));
   req.pipe(ws);ws.on('finish',()=>{if(done)return;done=true;fs.renameSync(part,bin(id));send(res,201,{ok:1})});
   return}
  if(req.method==='PUT'){
   if(!fs.existsSync(bin(id))||fs.existsSync(jsn(id)))return send(res,409,{error:'order'});
   let b='';req.on('data',d=>{b+=d;if(b.length>16384){req.destroy()}});
   req.on('end',()=>{let o;try{o=JSON.parse(b)}catch{return send(res,400,{error:'json'})}
    const S=k=>typeof o[k]==='string'&&o[k].length<2048;
    if(!(Number.isFinite(o.exp)&&o.exp>Date.now()&&o.exp<Date.now()+MAX_TTL)||!['ivF','ivM','ctM','wk'].every(S)||typeof o.burn!=='boolean')return send(res,400,{error:'invalid'});
    fs.writeFileSync(jsn(id),JSON.stringify({exp:o.exp,burn:o.burn,ivF:o.ivF,ivM:o.ivM,ctM:o.ctM,wk:o.wk}));send(res,201,{ok:1})});return}
  if(req.method==='GET'||req.method==='DELETE'){
   const meta=readMeta(id);if(!meta)return send(res,404,{error:'not_found'});
   if(expired(meta)){rm(id);return send(res,410,{error:'expired'})}
   if(req.method==='DELETE'){rm(id);return send(res,200,{ok:1})}
   if(!isBlob)return send(res,200,meta);
   const st=fs.statSync(bin(id));res.writeHead(200,{...SEC,'Content-Type':'application/octet-stream','Content-Length':st.size});
   return fs.createReadStream(bin(id)).pipe(res)}
  return send(res,405,{error:'method'})}
 if(req.method!=='GET')return send(res,405,{error:'method'});
 let f=path.normalize(path.join(DIST,p==='/'?'index.html':p));
 if(!f.startsWith(DIST+path.sep)||!fs.existsSync(f)||fs.statSync(f).isDirectory())f=path.join(DIST,'index.html');
 if(!fs.existsSync(f)){res.writeHead(404,SEC);return res.end('Сначала выполните: npm run build')}
 res.writeHead(200,{...SEC,'Content-Type':MIME[path.extname(f)]||'application/octet-stream'});fs.createReadStream(f).pipe(res)});
server.requestTimeout=30*60*1000;
if(require.main===module)server.listen(PORT,()=>console.log('SecureDrop: http://localhost:'+PORT));
module.exports=server;
