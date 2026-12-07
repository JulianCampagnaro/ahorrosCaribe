const json=(data,status=200)=>Response.json(data,{status,headers:{'Cache-Control':'no-store'}});
const enc=new TextEncoder(), ttl=30*86400, cookie='__Host-caribe';
const hex=b=>Array.from(new Uint8Array(b),x=>x.toString(16).padStart(2,'0')).join('');
async function sign(secret,value){const key=await crypto.subtle.importKey('raw',enc.encode(secret),{name:'HMAC',hash:'SHA-256'},false,['sign']);return hex(await crypto.subtle.sign('HMAC',key,enc.encode('caribe-session-v1:'+value)));}
async function equal(a,b){const x=await crypto.subtle.digest('SHA-256',enc.encode(a)),y=await crypto.subtle.digest('SHA-256',enc.encode(b));return crypto.subtle.timingSafeEqual(x,y);}
const redirect=(path,token)=>new Response(null,{status:303,headers:{Location:path,'Cache-Control':'no-store',...(token!==undefined?{'Set-Cookie':`${cookie}=${token}; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=${token?ttl:0}`}:{})}});
async function valid(req,secret){const token=(req.headers.get('Cookie')||'').split(';').map(s=>s.trim()).find(s=>s.startsWith(cookie+'='))?.slice(cookie.length+1)||'';const [exp,nonce,mac,...rest]=token.split('.');const now=Math.floor(Date.now()/1000);return !rest.length&&/^\d{10}$/.test(exp||'')&&Number(exp)>now&&Number(exp)<=now+ttl&&/^[a-f0-9]{32}$/.test(nonce||'')&&/^[a-f0-9]{64}$/.test(mac||'')&&await equal(mac,await sign(secret,exp+'.'+nonce));}
export default {async fetch(req,env){
 if(!env.APP_PASSWORD)return new Response('Configurar APP_PASSWORD en Cloudflare',{status:503});
 const u=new URL(req.url), path=u.pathname;
 if((path==='/favicon.svg'||path==='/apple-touch-icon.png')&&(req.method==='GET'||req.method==='HEAD'))return env.ASSETS.fetch(req);
 const authenticated=await valid(req,env.APP_PASSWORD);
 if(path==='/login'||path==='/login.html'){
  if(req.method==='GET'){if(authenticated)return redirect('/');const r=await env.ASSETS.fetch(new Request(new URL('/login.html',u),{method:'GET'}));const h=new Headers(r.headers);h.set('Cache-Control','no-store');h.set('X-Content-Type-Options','nosniff');h.set('Content-Security-Policy',"default-src 'none'; style-src 'unsafe-inline'; script-src 'sha256-a4qpoVJPAbG8Ld6j6dtGwqlkpp9A8YPfliqXIBW3UmA='; img-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'");return new Response(r.body,{status:r.status,headers:h});}
  if(req.method!=='POST'||req.headers.get('Origin')!==u.origin)return json({error:'Solicitud no permitida'},403);
  if(!req.headers.get('Content-Type')?.startsWith('application/x-www-form-urlencoded'))return json({error:'Solicitud no permitida'},415);
  const reader=req.body?.getReader();if(!reader)return json({error:'Datos inválidos'},400);let chunks=[],size=0;while(true){const {done,value}=await reader.read();if(done)break;size+=value.length;if(size>4096){await reader.cancel();return json({error:'Datos inválidos'},413)}chunks.push(value)}const bytes=new Uint8Array(size);let offset=0;for(const chunk of chunks){bytes.set(chunk,offset);offset+=chunk.length}const password=new URLSearchParams(new TextDecoder().decode(bytes)).get('password')||'';
  // Optional Cloudflare rate limiting binding, configured separately if desired.
  if(env.LOGIN_LIMITER){const {success}=await env.LOGIN_LIMITER.limit({key:req.headers.get('CF-Connecting-IP')||'unknown'});if(!success)return new Response('Demasiados intentos. Probá más tarde.',{status:429,headers:{'Cache-Control':'no-store'}});}
  if(!await equal(password,env.APP_PASSWORD))return redirect('/login?error=1');
  const value=(Math.floor(Date.now()/1000)+ttl)+'.'+hex(crypto.getRandomValues(new Uint8Array(16)));return redirect('/',value+'.'+await sign(env.APP_PASSWORD,value));
 }
 if(path==='/logout'){if(req.method!=='POST'||req.headers.get('Origin')!==u.origin)return json({error:'Solicitud no permitida'},403);return redirect('/login','');}
 if(!authenticated)return path.startsWith('/api/')?json({error:'Sesión no iniciada'},401):redirect('/login');
 if(path!='/api/ahorros'){const r=await env.ASSETS.fetch(req);const h=new Headers(r.headers);h.set('Cache-Control','no-store');return new Response(r.body,{status:r.status,headers:h});}
 try{
 if(req.method==='GET'){const {results}=await env.DB.prepare('SELECT id, persona AS person, monto_centavos AS amount, fecha AS date, COALESCE(nota, \'\') AS note FROM ahorros ORDER BY id').all();return json(results)}
 if(req.headers.get('Origin')!==u.origin||!req.headers.get('Content-Type')?.startsWith('application/json'))return json({error:'Solicitud no permitida'},403);
 const x=await req.json();
 if(['PUT','DELETE'].includes(req.method)&&(!Number.isSafeInteger(x.id)||x.id<1))return json({error:'ID inválido'},400);
 if(req.method==='DELETE'){const r=await env.DB.prepare('DELETE FROM ahorros WHERE id=?').bind(x.id).run();return json({ok:!!r.meta.changes},r.meta.changes?200:404)}
 if(!['POST','PUT'].includes(req.method))return json({error:'Método inválido'},405);
 if(!['Juli','Cami'].includes(x.person)||!Number.isSafeInteger(x.amount)||x.amount<1||x.amount>1000000000||typeof x.date!=='string'||!/^\d{4}-\d{2}-\d{2}$/.test(x.date)||typeof x.note!=='string'||x.note.length>500)return json({error:'Datos inválidos'},400);
 const r=req.method==='POST'?await env.DB.prepare('INSERT INTO ahorros(persona,monto_centavos,fecha,nota) VALUES(?,?,?,?)').bind(x.person,x.amount,x.date,x.note).run():await env.DB.prepare('UPDATE ahorros SET persona=?,monto_centavos=?,fecha=?,nota=? WHERE id=?').bind(x.person,x.amount,x.date,x.note,x.id).run();return json({ok:!!r.meta.changes},r.meta.changes?200:404);
 }catch(e){return json({error:'No se pudo completar la operación'},500)}
}};
