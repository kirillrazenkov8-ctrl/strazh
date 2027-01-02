// Расшифрованные записи лежат только в chrome.storage.session: это память браузера, на диск она не пишется.
const API='https://strazh-api.YOUR-SUBDOMAIN.workers.dev', LOCK_MS=5*60*1000;
const $=id=>document.getElementById(id);
const un=s=>Uint8Array.from(atob(s),c=>c.charCodeAt(0));
let items=[],tab=null,host='';
const say=t=>$('msg').textContent=t||'';
async function authFor(mail,pw){
  const base=await crypto.subtle.importKey('raw',new TextEncoder().encode(pw),'PBKDF2',false,['deriveBits']);
  const bits=await crypto.subtle.deriveBits({name:'PBKDF2',salt:new TextEncoder().encode('strazh-auth:'+mail),iterations:600000,hash:'SHA-256'},base,256);
  return [...new Uint8Array(bits)].map(x=>x.toString(16).padStart(2,'0')).join('');
}
async function derive(pw,s){
  const base=await crypto.subtle.importKey('raw',new TextEncoder().encode(pw),'PBKDF2',false,['deriveKey']);
  return crypto.subtle.deriveKey({name:'PBKDF2',salt:s,iterations:600000,hash:'SHA-256'},base,{name:'AES-GCM',length:256},true,['encrypt','decrypt']);
}
async function open_(text,pw){
  const v=JSON.parse(text), s=un(v.salt), k=await derive(pw,s);
  const plain=await crypto.subtle.decrypt({name:'AES-GCM',iv:un(v.iv)},k,un(v.data));
  return {k,s,list:JSON.parse(new TextDecoder().decode(plain))};
}
async function totpCode(text,now=Date.now()){
  let key=text,digits=6,period=30,algo='SHA-1';
  if(/^otpauth:/i.test(text)){const q=new URL(text).searchParams;key=q.get('secret')||'';digits=Number(q.get('digits'))||6;period=Number(q.get('period'))||30;algo=(q.get('algorithm')||'SHA1').toUpperCase().replace('SHA','SHA-')}
  key=key.replace(/[\s-]/g,'').replace(/=+$/,'').toUpperCase();
  if(!/^[A-Z2-7]{16,}$/.test(key))throw 0;
  let bits='';for(const c of key)bits+='ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'.indexOf(c).toString(2).padStart(5,'0');
  const raw=Uint8Array.from(bits.match(/.{8}/g),b=>parseInt(b,2));
  const msg=new DataView(new ArrayBuffer(8)),step=Math.floor(now/1000/period);msg.setUint32(0,Math.floor(step/2**32));msg.setUint32(4,step>>>0);
  const k=await crypto.subtle.importKey('raw',raw,{name:'HMAC',hash:algo},false,['sign']);
  const h=new Uint8Array(await crypto.subtle.sign('HMAC',k,msg.buffer)),o=h[h.length-1]&15;
  const n=((h[o]&127)<<24|h[o+1]<<16|h[o+2]<<8|h[o+3])%10**digits;
  return {code:String(n).padStart(digits,'0'),left:period-Math.floor(now/1000)%period};
}
const NAMES={'вк':'vk.com','vk':'vk.com','вконтакте':'vk.com','google':'google.com','гугл':'google.com','gmail':'gmail.com','яндекс':'yandex.ru','yandex':'yandex.ru','mail':'mail.ru','telegram':'telegram.org','телеграм':'telegram.org','steam':'steampowered.com','стим':'steampowered.com','discord':'discord.com','дискорд':'discord.com','youtube':'youtube.com','ютуб':'youtube.com','roblox':'roblox.com','роблокс':'roblox.com','github':'github.com','tiktok':'tiktok.com','тикток':'tiktok.com','ozon':'ozon.ru','озон':'ozon.ru','wildberries':'wildberries.ru','вб':'wildberries.ru'};
function domain(site){
  const t=site.trim().toLowerCase();if(NAMES[t])return NAMES[t];
  try{const h=new URL(/^https?:\/\//.test(t)?t:'https://'+t.split(' ')[0]).hostname.replace(/^www\./,'');
    return /\.([a-z]{2,}|xn--[a-z0-9-]+)$/.test(h)?h:''}catch(e){return ''}
}
// только точный адрес и обычные поддомены входа: чужой сайт на общем домене не подойдёт
function matches(entry,h){
  const d=domain(entry.site);
  return !!d&&(h===d||['www.','m.','login.','id.','auth.','account.','accounts.','passport.','store.'].some(p=>h===p+d));
}
// выполняется на странице, только после нажатия «Подставить»
function fillPage(user,pass,expected){
  if(location.hostname!==expected)return 'moved';
  const seen=e=>e.offsetParent!==null&&!e.disabled&&!e.readOnly;
  const put=(e,v)=>{Object.getOwnPropertyDescriptor(HTMLInputElement.prototype,'value').set.call(e,v);for(const t of ['input','change'])e.dispatchEvent(new Event(t,{bubbles:true}))};
  const all=[...document.querySelectorAll('input')].filter(seen),pw=all.find(e=>e.type==='password');
  const scope=pw?(pw.form?all.filter(e=>e.form===pw.form):all):all;
  const text=scope.filter(e=>['text','email','tel'].includes(e.type));
  const login=pw?text.filter(e=>scope.indexOf(e)<scope.indexOf(pw)).pop():text.find(e=>/user|login|email|mail|phone/i.test(e.autocomplete+' '+e.name+' '+e.id+' '+e.type));
  if(login&&user)put(login,user);
  if(pw){put(pw,pass);return 'ok'}
  return login?'login':'none';
}
async function deviceId(){
  let {device}=await chrome.storage.local.get('device');
  if(!device){device=[...crypto.getRandomValues(new Uint8Array(32))].map(b=>b.toString(16).padStart(2,'0')).join('');await chrome.storage.local.set({device})}
  return device;
}
async function lock(){await chrome.storage.session.clear();items=[];$('list').textContent='';$('main').hidden=true;$('login').hidden=false;$('master').value=$('code').value='';$('code').hidden=true}
const b64=a=>{let s='';new Uint8Array(a).forEach(c=>s+=String.fromCharCode(c));return btoa(s)};
// выполняется на странице после нажатия «Сохранить с этой страницы»
function readPage(){
  const seen=e=>e.offsetParent!==null,all=[...document.querySelectorAll('input')].filter(seen),pw=all.find(e=>e.type==='password'&&e.value);
  const text=all.filter(e=>['text','email','tel'].includes(e.type)&&e.value&&(!pw||all.indexOf(e)<all.indexOf(pw))).pop();
  return {user:text?text.value:'',pass:pw?pw.value:''};
}
// запись поверх свежей копии с сервера, чтобы не стереть изменения с других устройств
async function saveEntry(site,user,pass){
  const s=await chrome.storage.session.get(['auth','key','salt','mail','until']);
  if(!s.key||s.until<Date.now()){await lock();throw new Error('Войдите заново.')}
  const head={'X-Email':s.mail,'X-Auth':s.auth,'X-Device':await deviceId(),'X-Client':'ext','Content-Type':'application/json'};
  const r=await fetch(API+'/vault',{headers:head,cache:'no-store'});
  if(r.status!==200){await lock();throw new Error('Войдите заново.')}
  const data=await r.json(),key=await crypto.subtle.importKey('raw',un(s.key),'AES-GCM',false,['encrypt','decrypt']);
  let list=[];
  if(data.vault){const v=JSON.parse(data.vault);if(v.salt!==s.salt){await lock();throw new Error('Пароль изменён. Войдите заново.')}
    list=JSON.parse(new TextDecoder().decode(await crypto.subtle.decrypt({name:'AES-GCM',iv:un(v.iv)},key,un(v.data))))}
  const at=list.findIndex(i=>!i.del&&(i.type||'login')==='login'&&domain(i.site)===domain(site)&&i.user===user);
  if(at<0)list.push({site,user,pass,changed:Date.now()});else list[at]={...list[at],pass,changed:Date.now()};
  const iv=crypto.getRandomValues(new Uint8Array(12)),enc=await crypto.subtle.encrypt({name:'AES-GCM',iv},key,new TextEncoder().encode(JSON.stringify(list)));
  const put=await fetch(API+'/vault',{method:'PUT',headers:head,body:JSON.stringify({vault:JSON.stringify({salt:s.salt,iv:b64(iv),data:b64(enc)}),rev:data.rev,keep:true})});
  if(put.status!==200)throw new Error('Не удалось сохранить, попробуйте ещё раз.');
  items=list;await touch();return at<0?'Пароль сохранён.':'Пароль обновлён.';
}
const touch=()=>chrome.storage.session.set({items,until:Date.now()+LOCK_MS});
function btn(label,fn){const b=document.createElement('button');b.type='button';b.textContent=label;b.onclick=async()=>{const s=await chrome.storage.session.get('until');if(!s.until||s.until<Date.now())return lock();await touch();fn(b)};return b}
async function copy(text,b){try{await navigator.clipboard.writeText(text);b.textContent='Скопировано'}catch(e){say('Не удалось скопировать.')}}
function render(){
  const q=$('search').value.toLowerCase(),box=$('list');box.textContent='';
  const found=items.filter(i=>!i.del&&(i.type||'login')==='login'&&(q?(i.site+' '+i.user).toLowerCase().includes(q):matches(i,host)));
  if(!found.length){const p=document.createElement('p');p.textContent=q?'Ничего не найдено.':'Для этого сайта записей нет. Найдите нужную через поиск.';box.append(p)}
  for(const i of found){
    const d=document.createElement('div');d.className='item';
    const name=document.createElement('b'),user=document.createElement('small'),row=document.createElement('div');
    name.textContent=i.site;user.textContent=i.user;row.className='row';
    if(matches(i,host))row.append(btn('Подставить',async()=>{
      try{const [r]=await chrome.scripting.executeScript({target:{tabId:tab.id},func:fillPage,args:[i.user,i.pass,host]});
        say({ok:'Готово.',login:'Подставил логин. Пароль появится на следующем шаге.',none:'Полей для входа не нашлось.',moved:'Страница сменилась. Откройте расширение снова.'}[r.result])}
      catch(e){say('На этой странице подставить нельзя.')}
    }));
    row.append(btn('Копировать пароль',b=>copy(i.pass,b)));
    if(i.totp)row.append(btn('Код 2FA',async b=>{try{copy((await totpCode(i.totp)).code,b)}catch(e){say('Ключ 2FA не распознан.')}}));
    d.append(name,user,row);box.append(d);
  }
}
function show(){$('login').hidden=true;$('main').hidden=false;say();render()}
$('login').onsubmit=async e=>{
  e.preventDefault();say();$('go').disabled=true;
  try{
    const mail=$('email').value.trim().toLowerCase(),pw=$('master').value,code=$('code').value.trim(),token=await authFor(mail,pw);
    const r=await fetch(API+'/vault',{headers:{'X-Email':mail,'X-Auth':token,'X-Device':await deviceId(),'X-Client':'ext',...(code&&{'X-Code':code})},cache:'no-store'});
    const data=await r.json();
    if(r.status===428){$('code').hidden=false;$('code').focus();say(data.error==='totp'?'Введите код из приложения Authenticator.':'Мы отправили код на почту (или в Telegram). Введите его и нажмите «Войти».')}
    else if(r.status!==200)say({401:'Неверная почта или пароль.',410:'Код устарел, нажмите «Войти» ещё раз.',422:'Неверный код.',429:'Слишком много попыток. Подождите.'}[r.status]||'Ошибка сервера.');
    else{
      const salt=data.vault?un(JSON.parse(data.vault).salt):crypto.getRandomValues(new Uint8Array(16));
      const o=data.vault?await open_(data.vault,pw):{k:await derive(pw,salt),list:[]};items=o.list;
      await chrome.storage.session.set({auth:token,mail,salt:b64(salt),key:b64(await crypto.subtle.exportKey('raw',o.k))});
      await chrome.storage.local.set({email:mail});await touch();$('master').value=$('code').value='';show();
    }
  }catch(err){say('Не удалось войти. Проверьте интернет.')}
  $('go').disabled=false;
};
$('search').oninput=render;
$('grab').onclick=async()=>{
  say();if(!host)return say('Сохранять можно только на страницах https.');
  try{const [r]=await chrome.scripting.executeScript({target:{tabId:tab.id},func:readPage});
    $('nsite').value=host.replace(/^www\./,'');$('nuser').value=r.result.user;$('npass').value=r.result.pass;$('newform').hidden=false}
  catch(e){say('Эту страницу прочитать нельзя.')}
};
$('newform').onsubmit=async e=>{
  e.preventDefault();say();$('nsave').disabled=true;
  try{const done=await saveEntry($('nsite').value.trim(),$('nuser').value.trim(),$('npass').value);$('newform').hidden=true;$('newform').reset();render();say(done)}
  catch(x){say(x.message)}
  $('nsave').disabled=false;
};
$('lock').onclick=lock;
(async()=>{
  [tab]=await chrome.tabs.query({active:true,currentWindow:true});
  try{const u=new URL(tab.url);if(u.protocol==='https:')host=u.hostname}catch(e){}
  const {email}=await chrome.storage.local.get('email');if(email)$('email').value=email;
  const s=await chrome.storage.session.get(['items','until']);
  if(s.items&&s.until>Date.now()){items=s.items;await touch();show()}else await chrome.storage.session.clear();
})();
