const cors = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, HEAD, POST, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Range",
  "Access-Control-Expose-Headers": "Content-Length, Content-Range, Accept-Ranges"
};
const enc = new TextEncoder();
async function mac(secret, value) {
  const key = await crypto.subtle.importKey("raw", enc.encode(secret), {name:"HMAC",hash:"SHA-256"}, false, ["sign","verify"]);
  const sig = await crypto.subtle.sign("HMAC", key, enc.encode(value));
  return btoa(String.fromCharCode(...new Uint8Array(sig))).replace(/\+/g,"-").replace(/\//g,"_").replace(/=+$/,"");
}
async function sessionValid(req, env) {
  if (!env.SESSION_SECRET) return false;
  const c = req.headers.get("Cookie") || "";
  const m = c.match(/(?:^|;\s*)gee_session=([^;]+)/);
  if (!m) return false;
  const [exp, sig] = m[1].split(".");
  if (!exp || !sig || Number(exp) < Math.floor(Date.now()/1000)) return false;
  return (await mac(env.SESSION_SECRET, exp)) === sig;
}
function publicTarget(raw) {
  let u;
  try { u = new URL(raw); } catch { return false; }
  if (!["http:","https:"].includes(u.protocol) || u.username || u.password) return false;
  const h = u.hostname.toLowerCase().replace(/^\[|\]$/g,"");
  if (h === "localhost" || h.endsWith(".localhost") || h.endsWith(".local")) return false;
  if (/^(10\.|127\.|169\.254\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/.test(h)) return false;
  if (h === "::1" || h.startsWith("fc") || h.startsWith("fd") || h.startsWith("fe80:")) return false;
  return true;
}

function iptvTarget(raw, allowAnyPath=false) {
  let u; try { u = new URL(raw); } catch { return false; }
  if (!["http:","https:"].includes(u.protocol) || u.username || u.password) return false;
  const h=u.hostname.toLowerCase().replace(/^\[|\]$/g,"");
  if(!h || h==="localhost" || h.endsWith(".localhost") || h.endsWith(".local")) return false;
  if(/^(0\.|10\.|127\.|169\.254\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|192\.0\.0\.|192\.0\.2\.|198\.18\.|198\.19\.|198\.51\.100\.|203\.0\.113\.|224\.|240\.)/.test(h)) return false;
  if(h==="::" || h==="::1" || h.startsWith("fc") || h.startsWith("fd") || h.startsWith("fe80:") || h.startsWith("ff")) return false;
  if (allowAnyPath) return true;
  return /^\/(player_api\.php|xmltv\.php|get\.php|live\/|movie\/|series\/|hls\/|hlsr\/|stream\/|streaming\/|timeshift\/|play\/|channel\/|channels\/|tv\/|vod\/|playlist\/)/i.test(u.pathname);
}
async function iptvProxy(req) {
  const incoming=new URL(req.url), target=incoming.searchParams.get("url");
  if(!target || !iptvTarget(target)) return new Response("Invalid IPTV URL",{status:400,headers:cors});
  let current=target;
  const originalHost=new URL(target).hostname.toLowerCase();
  for(let i=0;i<6;i++){
    const sameHost=new URL(current).hostname.toLowerCase()===originalHost;
    if(!iptvTarget(current,sameHost)) return new Response("Blocked upstream redirect",{status:403,headers:cors});
    const headers=new Headers();
    for(const h of ["Range","Accept"]){const v=req.headers.get(h);if(v)headers.set(h,v)}
    const upstream=await fetch(current,{method:req.method==="HEAD"?"HEAD":"GET",headers,redirect:"manual"});
    if([301,302,303,307,308].includes(upstream.status)){
      const loc=upstream.headers.get("Location");
      if(!loc)return new Response("Upstream redirect missing location",{status:502,headers:cors});
      current=new URL(loc,current).toString();continue;
    }
    const out=new Headers(cors);
    for(const h of ["Content-Type","Content-Length","Content-Range","Accept-Ranges","Cache-Control","Last-Modified","ETag"]){const v=upstream.headers.get(h);if(v)out.set(h,v)}
    const ct=(upstream.headers.get("Content-Type")||"").toLowerCase(), path=new URL(current).pathname.toLowerCase();
    if(req.method!=="HEAD" && (path.endsWith(".m3u8") || ct.includes("mpegurl"))){
      let body=await upstream.text();
      const rewrite=raw=>{try{return "/iptv-proxy?url="+encodeURIComponent(new URL(raw,current).toString())}catch{return raw}};
      body=body.split(/\r?\n/).map(line=>{
        const t=line.trim();
        if(!t || t.startsWith("#")) return line.replace(/URI="([^"]+)"/g,(_,uri)=>'URI="'+rewrite(uri)+'"');
        return rewrite(t);
      }).join("\n");
      out.delete("Content-Length");out.set("Content-Type","application/vnd.apple.mpegurl");
      return new Response(body,{status:upstream.status,headers:out});
    }
    return new Response(upstream.body,{status:upstream.status,headers:out});
  }
  return new Response("Too many upstream redirects",{status:502,headers:cors});
}

function pinPage(){return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Gee Cablevision — Enter PIN</title><style>*{box-sizing:border-box}body{margin:0;min-height:100vh;display:grid;place-items:center;background:radial-gradient(ellipse at top,#12345a,#020a14 65%);font:16px system-ui;color:#e6f4ff}.card{width:min(92vw,390px);padding:30px;border:1px solid #16406a;border-radius:18px;background:#08182a;box-shadow:0 18px 60px #0008}h1{margin:0 0 8px;font-size:26px}p{color:#9dbbd5;margin:0 0 22px}input,button{width:100%;padding:14px;border-radius:10px;font:inherit}input{background:#020a14;border:1px solid #28527a;color:white;margin-bottom:12px}button{border:0;background:#168de0;color:white;font-weight:700;cursor:pointer}#msg{min-height:22px;margin-top:12px;color:#ff9aa8}</style></head><body><main class="card"><h1>Gee Cablevision</h1><p>Enter your access PIN to continue.</p><form id="pinForm"><input id="pin" type="password" inputmode="numeric" autocomplete="current-password" placeholder="Access PIN" required autofocus><button type="submit">Unlock Player</button></form><div id="msg" role="alert"></div></main><script>document.getElementById('pinForm').addEventListener('submit',async e=>{e.preventDefault();const b=e.currentTarget.querySelector('button'),m=document.getElementById('msg');b.disabled=true;m.textContent='Checking…';try{const r=await fetch('/auth',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({pin:document.getElementById('pin').value})});if(!r.ok)throw new Error(await r.text());location.reload()}catch(err){m.textContent=err.message==='Incorrect PIN'?'Incorrect PIN. Try again.':'Unable to unlock. Please try again.';document.getElementById('pin').select()}finally{b.disabled=false}});</script></body></html>`}
async function proxy(req, env) {
  if (!(await sessionValid(req, env))) return new Response("Access denied", {status:401,headers:cors});
  const incoming = new URL(req.url);
  const target = incoming.searchParams.get("url");
  if (!target || !publicTarget(target)) return new Response("Invalid upstream URL", {status:400,headers:cors});
  let current = target;
  for (let i=0; i<6; i++) {
    if (!publicTarget(current)) return new Response("Blocked redirect target", {status:403,headers:cors});
    const headers = new Headers();
    const range = req.headers.get("Range");
    if (range) headers.set("Range", range);
    const accept = req.headers.get("Accept");
    if (accept) headers.set("Accept", accept);
    const upstream = await fetch(current, {method:req.method === "HEAD" ? "HEAD" : "GET", headers, redirect:"manual"});
    if ([301,302,303,307,308].includes(upstream.status)) {
      const loc = upstream.headers.get("Location");
      if (!loc) return new Response("Upstream redirect missing location", {status:502,headers:cors});
      current = new URL(loc, current).toString();
      continue;
    }
    const out = new Headers(cors);
    for (const h of ["Content-Type","Content-Length","Content-Range","Accept-Ranges","Cache-Control","Last-Modified","ETag"]) {
      const v = upstream.headers.get(h); if (v) out.set(h,v);
    }
    return new Response(upstream.body, {status:upstream.status,headers:out});
  }
  return new Response("Too many upstream redirects", {status:502,headers:cors});
}
export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    if (req.method === "OPTIONS") return new Response(null,{status:204,headers:cors});
    if (url.pathname === "/auth" && req.method === "POST") {
      if (!env.ACCESS_PIN || !env.SESSION_SECRET) return new Response("Access service is not configured", {status:503,headers:cors});
      let body; try { body = await req.json(); } catch { return new Response("Bad request", {status:400,headers:cors}); }
      if (String(body.pin || "") !== env.ACCESS_PIN) return new Response("Incorrect PIN", {status:401,headers:cors});
      const exp = String(Math.floor(Date.now()/1000) + 60*60*24*30);
      const sig = await mac(env.SESSION_SECRET, exp);
      return new Response(JSON.stringify({ok:true}), {headers:{...cors,"Content-Type":"application/json","Set-Cookie":`gee_session=${exp}.${sig}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=2592000`}});
    }
    if (url.pathname === "/logout" && req.method === "POST") return new Response("ok",{headers:{...cors,"Set-Cookie":"gee_session=; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=0"}});
    if (url.pathname === "/proxy" && ["GET","HEAD"].includes(req.method)) return proxy(req,env);
    if (url.pathname === "/iptv-proxy" && ["GET","HEAD"].includes(req.method)) {
      if (!(await sessionValid(req, env))) return new Response("PIN required", {status:401,headers:cors});
      return iptvProxy(req);
    }
    if (!env.ASSETS) return new Response("Static assets binding is missing", {status:500});
    if (!(await sessionValid(req, env))) {
      const accept = req.headers.get("Accept") || "";
      if (req.method === "GET" && (url.pathname === "/" || url.pathname === "/index.html" || accept.includes("text/html"))) {
        return new Response(pinPage(), {status:200,headers:{"Content-Type":"text/html; charset=utf-8","Cache-Control":"no-store","X-Content-Type-Options":"nosniff"}});
      }
      return new Response("PIN required", {status:401,headers:{"Cache-Control":"no-store"}});
    }
    return env.ASSETS.fetch(req);
  }
};
// Production branch isolated for the original PIN-protected Gee Cablevision link.
