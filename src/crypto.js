// Вся криптография: Web Crypto API (браузер и Node 20+). Ключи не покидают клиент.
const S=globalThis.crypto.subtle,te=new TextEncoder(),td=new TextDecoder();
export const b64=u=>{let s='';for(let i=0;i<u.length;i+=32768)s+=String.fromCharCode.apply(null,u.subarray(i,i+32768));return btoa(s)};
export const unb=s=>Uint8Array.from(atob(s),c=>c.charCodeAt(0));
export const hex=u=>[...new Uint8Array(u)].map(x=>x.toString(16).padStart(2,'0')).join('');
export const rnd=n=>globalThis.crypto.getRandomValues(new Uint8Array(n));
export const sha256=async d=>hex(await S.digest('SHA-256',d));
export const fingerprint=async b=>(await sha256(unb(b))).match(/.{4}/g).join(' ');
export const newId=()=>'t'+hex(rnd(16));
export async function genKeys(){
 const k=await S.generateKey({name:'RSA-OAEP',modulusLength:3072,publicExponent:new Uint8Array([1,0,1]),hash:'SHA-256'},true,['encrypt','decrypt']);
 const pub=b64(new Uint8Array(await S.exportKey('spki',k.publicKey))),prv=b64(new Uint8Array(await S.exportKey('pkcs8',k.privateKey)));
 return {pub,prv,fp:await fingerprint(pub)}}
// срок действия входит в AAD: сервер не может его незаметно изменить
export async function encryptFor(pubB64,{name,type,buf},ttl){
 const pub=await S.importKey('spki',unb(pubB64.trim()),{name:'RSA-OAEP',hash:'SHA-256'},false,['encrypt']);
 const hash=await sha256(buf),key=await S.generateKey({name:'AES-GCM',length:256},true,['encrypt']);
 const exp=Date.now()+ttl,aad=te.encode('sdrop1|'+exp),ivF=rnd(12),ivM=rnd(12);
 const meta=te.encode(JSON.stringify({name,type,size:buf.byteLength,sha256:hash}));
 const ct=new Uint8Array(await S.encrypt({name:'AES-GCM',iv:ivF,additionalData:aad},key,buf));
 const ctM=new Uint8Array(await S.encrypt({name:'AES-GCM',iv:ivM,additionalData:aad},key,meta));
 const raw=new Uint8Array(await S.exportKey('raw',key));
 const wk=new Uint8Array(await S.encrypt({name:'RSA-OAEP'},pub,raw));raw.fill(0);
 return {ct,hash,head:{exp,ivF:b64(ivF),ivM:b64(ivM),ctM:b64(ctM),wk:b64(wk)}}}
export async function decryptFrom(prvB64,head,ct){
 const prv=await S.importKey('pkcs8',unb(prvB64.trim()),{name:'RSA-OAEP',hash:'SHA-256'},false,['decrypt']);
 const raw=new Uint8Array(await S.decrypt({name:'RSA-OAEP'},prv,unb(head.wk)));
 const key=await S.importKey('raw',raw,'AES-GCM',false,['decrypt']);raw.fill(0);
 const aad=te.encode('sdrop1|'+head.exp);let meta,plain;
 try{meta=JSON.parse(td.decode(await S.decrypt({name:'AES-GCM',iv:unb(head.ivM),additionalData:aad},key,unb(head.ctM))));
  plain=await S.decrypt({name:'AES-GCM',iv:unb(head.ivF),additionalData:aad},key,ct)}
 catch{throw new Error('ПРОВЕРКА ПРОВАЛЕНА: тег GCM не совпал (данные изменены, неверный ключ или подменён срок). Файл не выдан.')}
 const hash=await sha256(plain);
 if(hash!==meta.sha256)throw new Error('ПРОВЕРКА ПРОВАЛЕНА: SHA-256 не совпал');
 return {meta,plain,hash}}
