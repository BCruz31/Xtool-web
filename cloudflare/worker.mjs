const origin = "https://bcruz31.github.io";
export default { async fetch(req, env) {
 const headers = {"Cache-Control":"no-store","Access-Control-Allow-Origin":origin,"Access-Control-Allow-Headers":"Authorization","Access-Control-Allow-Methods":"GET, OPTIONS","X-Content-Type-Options":"nosniff"};
 const reply = (status, body) => new Response(JSON.stringify(body),{status,headers:{...headers,"Content-Type":"application/json"}});
 if(req.method==="OPTIONS") return new Response(null,{status:204,headers});
 if(req.method!=="GET") return reply(405,{error:"Read only"});
 if(!env.XTOOL_API_TOKEN || env.XTOOL_API_TOKEN.length<32 || !env.CODEMAGIC_API_TOKEN || !env.LEGACY_BUILD_ID) return reply(503,{error:"Not configured"});
 const hash = async s=>new Uint8Array(await crypto.subtle.digest("SHA-256",new TextEncoder().encode(s)));
 const a=await hash(req.headers.get("Authorization")||""), b=await hash("Bearer "+env.XTOOL_API_TOKEN);
 let diff=0; for(let i=0;i<a.length;i++) diff|=a[i]^b[i];
 if(diff) return reply(401,{error:"Unauthorized"});
 const path=new URL(req.url).pathname;
 if(path!=="/build" && !/^\/ipa\/[0-9]{1,3}$/.test(path)) return reply(404,{error:"Unknown endpoint"});
 try {
 const auth={"x-auth-token":env.CODEMAGIC_API_TOKEN};
 const upstream=await fetch("https://api.codemagic.io/api/v3/builds/"+encodeURIComponent(env.LEGACY_BUILD_ID),{headers:auth,redirect:"manual"});
 if(!upstream.ok) return reply(502,{error:"Build lookup failed"});
 const data=await upstream.json(), build=data.build||data;
 if(!Array.isArray(build.artifacts)) return reply(502,{error:"Artifact schema not recognized"});
 const artifacts=build.artifacts.filter(x=>typeof x.name==="string" && /\.ipa$/i.test(x.name));
 if(path==="/build") return reply(200,{status:build.status,artifacts:artifacts.map((x,i)=>({index:i,name:x.name}))});
 const item=artifacts[Number(path.split("/").pop())];
 if(!item) return reply(404,{error:"IPA not found"});
 const u=new URL(item.url);
 if(u.origin!=="https://api.codemagic.io" || !u.pathname.startsWith("/artifacts/") || u.username || u.password) return reply(502,{error:"Unexpected artifact URL"});
 let res=await fetch(u,{headers:auth,redirect:"manual"});
 if(res.status>=300 && res.status<400){
 const dest=new URL(res.headers.get("Location"),u);
 if(dest.protocol!=="https:" || dest.username || dest.password) return reply(502,{error:"Unexpected redirect"});
 res=await fetch(dest,{redirect:"manual"});
 }
 if(!res.ok || !res.body) return reply(502,{error:"Artifact download failed"});
 return new Response(res.body,{headers:{...headers,"Content-Type":"application/octet-stream","Content-Disposition":"attachment; filename=Legacy-unsigned.ipa"}});
 } catch {return reply(502,{error:"Upstream request failed"});}
}};