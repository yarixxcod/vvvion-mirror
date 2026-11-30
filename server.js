const http=require('node:http'), https=require('node:https');
const origin=new URL('https://vvvion.space');
const hop=new Set(['connection','keep-alive','proxy-authenticate','proxy-authorization','te','trailer','transfer-encoding','upgrade']);
function clean(h){const out={...h};for(const k of [...hop,...String(h.connection||'').toLowerCase().split(',').map(x=>x.trim())])delete out[k];return out;}
http.createServer((req,res)=>{
if(req.url==='/__mirror_health'){res.writeHead(200,{'content-type':'text/plain'});return res.end('ok');}
if(!req.url.startsWith('/')||req.url.startsWith('//')){res.writeHead(400);return res.end();}
const headers=clean(req.headers);headers.host=origin.host;delete headers['x-forwarded-host'];delete headers['x-forwarded-for'];delete headers['forwarded'];headers['x-forwarded-proto']='https';
const host=req.headers.host;
if(headers.origin==='https://'+host)headers.origin=origin.origin;
if(headers.referer?.startsWith('https://'+host+'/'))headers.referer=origin.origin+headers.referer.slice(('https://'+host).length);
const up=https.request({hostname:origin.hostname,port:443,path:req.url,method:req.method,headers},r=>{
const h=clean(r.headers);h['cache-control']='private, no-store';
if(h.location?.startsWith(origin.origin+'/'))h.location=h.location.slice(origin.origin.length);
if(h['set-cookie'])h['set-cookie']=h['set-cookie'].map(c=>c.replace(/;\s*domain=[^;]*/ig,''));
res.writeHead(r.statusCode,h);r.pipe(res);
});up.on('error',()=>{if(!res.headersSent){res.writeHead(502);res.end('Upstream unavailable');}else res.destroy();});req.on('aborted',()=>up.destroy());res.on('close',()=>{if(!res.writableEnded)up.destroy();});req.pipe(up);
}).listen(Number(process.env.PORT||3000),'0.0.0.0');