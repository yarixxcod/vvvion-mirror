const http = require('node:http');
const https = require('node:https');
const crypto = require('node:crypto');
const origin = new URL('https://vvvion.space');
const agent = new https.Agent({keepAlive:true,maxSockets:128,maxFreeSockets:16});
const hop = new Set(['connection','keep-alive','proxy-authenticate','proxy-authorization','te','trailer','transfer-encoding','upgrade']);
const allowed = new Set((process.env.MIRROR_ALLOWED_HOSTS || 'rus.vvvion.space,vvvion-mirror.layero.app,sauerkraut-neat-kangaroo.abasthan.app').split(',').map(s=>s.trim().toLowerCase()));
const secret = process.env.MIRROR_PROXY_SECRET;
function clean(h){const out={...h};for(const k of [...hop,...String(h.connection||'').toLowerCase().split(',').map(x=>x.trim())])delete out[k];return out;}
http.createServer((req,res)=>{
 if(req.url==='/__mirror_health'){res.writeHead(200,{'content-type':'text/plain','cache-control':'no-store'});return res.end('ok');}
 const host=String(req.headers.host||'').toLowerCase().replace(/:443$/,'');
 if(!allowed.has(host)||!req.url.startsWith('/')||req.url.startsWith('//')||req.url.includes('\\')){res.writeHead(400);return res.end('Invalid request');}
 const headers=clean(req.headers);
 for(const k of Object.keys(headers))if(k.startsWith('x-vvvion-mirror-')||k.startsWith('x-forwarded-')||k.startsWith('x-vercel-')||['forwarded','cf-connecting-ip','true-client-ip','x-real-ip'].includes(k))delete headers[k];
 headers.host=origin.host;
 headers['x-forwarded-proto']='https';
 if(secret){
  const timestamp=String(Date.now());
  const signature=crypto.createHmac('sha256',secret).update(JSON.stringify([timestamp,host,req.method,req.url])).digest('hex');
  headers['x-vvvion-mirror-host']=host;
  headers['x-vvvion-mirror-time']=timestamp;
  headers['x-vvvion-mirror-signature']=signature;
 }
 // Keep the original Origin and Referer for upstream CSRF validation.
 const up=https.request({hostname:origin.hostname,port:443,path:req.url,method:req.method,headers,agent},r=>{
  const h=clean(r.headers);h['cache-control']='private, no-store';
  if(h.location?.startsWith(origin.origin+'/'))h.location=h.location.slice(origin.origin.length);
  if(h['set-cookie'])h['set-cookie']=h['set-cookie'].map(c=>c.replace(/;\s*domain=[^;]*/ig,''));
  res.writeHead(r.statusCode,h);r.on('error',()=>res.destroy());r.pipe(res);
 });
 up.setTimeout(180000,()=>up.destroy(new Error('Upstream idle timeout')));
 up.on('error',()=>{if(!res.headersSent){res.writeHead(502,{'cache-control':'no-store'});res.end('Upstream unavailable');}else res.destroy();});
 req.on('aborted',()=>up.destroy());req.on('error',()=>up.destroy());res.on('close',()=>{if(!res.writableEnded)up.destroy();});req.pipe(up);
}).listen(Number(process.env.PORT||3000),'0.0.0.0');
