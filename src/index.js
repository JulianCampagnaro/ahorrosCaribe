const json=(data,status=200)=>Response.json(data,{status,headers:{'Cache-Control':'no-store'}});
export default {async fetch(req,env){
 if(!env.APP_PASSWORD)return new Response('Configurar APP_PASSWORD en Cloudflare',{status:503});
 const expected='Basic '+btoa('caribe:'+env.APP_PASSWORD);
 const actual=req.headers.get('Authorization')||'';
 const enc=new TextEncoder(); const a=enc.encode(actual),b=enc.encode(expected);
 if(a.length!==b.length||!crypto.subtle.timingSafeEqual(a,b))return new Response('Acceso privado',{status:401,headers:{'WWW-Authenticate':'Basic realm="Ahorros Caribe", charset="UTF-8"','Cache-Control':'no-store'}});
 const u=new URL(req.url); if(u.pathname!='/api/ahorros')return env.ASSETS.fetch(req);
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
