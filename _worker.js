const cors = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, HEAD, POST, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Range",
  "Access-Control-Expose-Headers": "Content-Length, Content-Range, Accept-Ranges, X-IPTV-Proxy-Stage"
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
  return /^\/(player_api\.php|xmltv\.php|get\.php|live\/|movie\/|series\/|hls\/|hlsr\/|stream\/|streaming\/|timeshift\/|play\/|channel\/|channels\/|tv\/|vod\/|playlist\/)/i.test(u.pathname) || /\.(?:m3u|m3u8|ts|m2ts|mp4|m4v|mkv|aac|mp3|m4s|mpd|key|vtt|srt)(?:$)/i.test(u.pathname) || /^\/(?:segment|segments|chunk|chunks|subtitle|subtitles|key|keys)\//i.test(u.pathname);
}
async function iptvProxy(req) {
  const incoming=new URL(req.url), target=incoming.searchParams.get("url");
  if(!target || !iptvTarget(target)) return new Response("Invalid IPTV URL",{status:400,headers:cors});
  let current=target;
  for(let i=0;i<6;i++){
    // The initial URL is restricted to known IPTV routes above. After that,
    // allow a provider redirect to a public CDN's arbitrary segment path;
    // CDN paths are not necessarily named .ts/.m4s or /segment/.
    if(!iptvTarget(current,true)) { const h=new Headers(cors);h.set("X-IPTV-Proxy-Stage","redirect-blocked");return new Response("Blocked upstream redirect",{status:403,headers:h}); }
    const headers=new Headers();
    // Xtream-style account API endpoints are commonly called by Android apps
    // using OkHttp. Use that identity only for player_api.php requests; leave
    // media playback headers and all other providers/routes unchanged.
    const apiUrl=new URL(current);
    const apiRequest=apiUrl.pathname.toLowerCase().endsWith("/player_api.php");
    const host=apiUrl.hostname.toLowerCase();
    const ck24Host=host==="ck24.ws" || host.endsWith(".ck24.ws");
    if(apiRequest && ck24Host){
      // CK24 requires the Android-style API identity; keep it scoped to CK24.
      headers.set("Accept","application/json");
      headers.set("User-Agent","okhttp/4.12.0");
    } else {
      // Other providers, including onionrouter.xyz, receive the browser's
      // original request headers rather than CK24's provider-specific identity.
      for(const h of ["Range","Accept","User-Agent","Accept-Language"]){
        const v=req.headers.get(h);
        if(v)headers.set(h,v);
      }
    }
    let upstream;
    try {
      upstream=await fetch(current,{method:req.method==="HEAD"?"HEAD":"GET",headers,redirect:"manual"});
    } catch {
      const h=new Headers(cors);h.set("X-IPTV-Proxy-Stage","upstream-fetch-failed");return new Response("Could not reach the IPTV provider",{status:502,headers:h});
    }
    if([301,302,303,307,308].includes(upstream.status)){
      const loc=upstream.headers.get("Location");
      if(!loc){const h=new Headers(cors);h.set("X-IPTV-Proxy-Stage","redirect-missing-location");return new Response("Upstream redirect missing location",{status:502,headers:h});}
      current=new URL(loc,current).toString();continue;
    }
    const out=new Headers(cors);
    out.set("X-IPTV-Proxy-Stage","upstream-response");
    for(const h of ["Content-Type","Content-Length","Content-Range","Accept-Ranges","Cache-Control","Last-Modified","ETag"]){const v=upstream.headers.get(h);if(v)out.set(h,v)}
    const ct=(upstream.headers.get("Content-Type")||"").toLowerCase(), path=new URL(current).pathname.toLowerCase();
    if(req.method!=="HEAD" && (path.endsWith(".m3u8") || ct.includes("mpegurl"))){
      let body=await upstream.text();
      // Some providers return an HTML/login/error page with HTTP 200 for a
      // stream URL. Do not mislabel that response as a valid HLS playlist.
      const playlist=body.replace(/^\uFEFF/,"").trimStart();
      if(!playlist.startsWith("#EXTM3U")){
        const invalid=new Headers(cors);
        invalid.set("X-IPTV-Proxy-Stage","invalid-hls-body");
        invalid.set("Content-Type","text/plain; charset=utf-8");
        return new Response("Provider did not return a valid HLS playlist",{status:502,headers:invalid});
      }
      body=playlist;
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
  const h=new Headers(cors);h.set("X-IPTV-Proxy-Stage","too-many-redirects");return new Response("Too many upstream redirects",{status:502,headers:h});
}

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
    if (url.pathname === "/friends-worker-check" && req.method === "GET") return new Response(JSON.stringify({service:"gee-cablevision-friends",worker:"2026-12-13-diagnostic-check-1"}),{headers:{...cors,"Content-Type":"application/json","Cache-Control":"no-store"}});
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
    if (url.pathname === "/iptv-proxy" && ["GET","HEAD"].includes(req.method)) return iptvProxy(req);
    if (!env.ASSETS) return new Response("Static assets binding is missing", {status:500});
    return env.ASSETS.fetch(req);
  }
};