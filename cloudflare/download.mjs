// Short-lived, artifact-scoped download capability; no public bucket required.
const enc=new TextEncoder();
const hex=b=>Array.from(new Uint8Array(b),x=>x.toString(16).padStart(2,"0")).join("");
const valid=k=>/^signed\/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\.ipa$/i.test(k);
async function mac(secret,key,expires){
 const k=await crypto.subtle.importKey("raw",enc.encode(secret),{name:"HMAC",hash:"SHA-256"},false,["sign"]);
 return hex(await crypto.subtle.sign("HMAC",k,enc.encode("download-v1:"+key+":"+expires)));
}
export async function issueDownload(req,env,reply){
 const key=new URL(req.url).searchParams.get("key")||"";
 if(!valid(key))return reply(400,{error:"Invalid artifact"});
 if(!await env.ARTIFACTS.head(key))return reply(404,{error:"Artifact missing"});
 const expires=Math.floor(Date.now()/1000)+600;
 const u=new URL("/signing/file",req.url);
 u.searchParams.set("key",key);u.searchParams.set("expires",String(expires));
 u.searchParams.set("signature",await mac(env.XTOOL_API_TOKEN,key,expires));
 return reply(200,{url:u.href,expires});
}
export async function serveDownload(req,env,reply){
 if(!env.XTOOL_API_TOKEN||env.XTOOL_API_TOKEN.length<32||!env.ARTIFACTS)return reply(503,{error:"Not configured"});
 const u=new URL(req.url),key=u.searchParams.get("key")||"",expires=Number(u.searchParams.get("expires")),sig=u.searchParams.get("signature")||"",now=Math.floor(Date.now()/1000);
 if(!valid(key)||!Number.isSafeInteger(expires)||expires<=now||expires>now+600||!/^[0-9a-f]{64}$/.test(sig))return reply(403,{error:"Invalid or expired link"});
 const expected=await mac(env.XTOOL_API_TOKEN,key,expires);let diff=0;
 for(let i=0;i<64;i++)diff|=expected.charCodeAt(i)^sig.charCodeAt(i);
 if(diff)return reply(403,{error:"Invalid or expired link"});
 const obj=await env.ARTIFACTS.get(key);
 if(!obj)return reply(404,{error:"Artifact missing"});
 return new Response(obj.body,{headers:{"Content-Type":"application/octet-stream","Content-Length":String(obj.size),"Content-Disposition":"attachment; filename=XTool-signed.ipa","Cache-Control":"no-store","Referrer-Policy":"no-referrer","X-Content-Type-Options":"nosniff"}});
}

const xml=s=>s.replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&apos;"}[c]));
export async function issueInstall(req,env,reply){
 const key=new URL(req.url).searchParams.get("key")||"";
 if(!valid(key))return reply(400,{error:"Invalid artifact"});
 const obj=await env.ARTIFACTS.head(key);
 const m=obj?.customMetadata;
 if(!m||!validMetadata(m))return reply(422,{error:"Signed bundle metadata unavailable"});
 const expires=Math.floor(Date.now()/1000)+600;
 const u=new URL("/signing/manifest",req.url);
 u.searchParams.set("key",key);u.searchParams.set("expires",String(expires));
 u.searchParams.set("signature",await mac(env.XTOOL_API_TOKEN,"manifest:"+key,expires));
 return reply(200,{url:u.href,expires});
}
function validMetadata(m){return /^[A-Za-z0-9.-]{1,255}$/.test(m.bundle||"")&&/^[0-9]+(?:\.[0-9]+){0,3}$/.test(m.version||"");}
export async function serveManifest(req,env,reply){
 if(!env.XTOOL_API_TOKEN||env.XTOOL_API_TOKEN.length<32||!env.ARTIFACTS)return reply(503,{error:"Not configured"});
 const u=new URL(req.url),key=u.searchParams.get("key")||"",expires=Number(u.searchParams.get("expires")),sig=u.searchParams.get("signature")||"",now=Math.floor(Date.now()/1000);
 if(!valid(key)||!Number.isSafeInteger(expires)||expires<=now||expires>now+600||!/^[0-9a-f]{64}$/.test(sig))return reply(403,{error:"Invalid or expired link"});
 const expected=await mac(env.XTOOL_API_TOKEN,"manifest:"+key,expires);let diff=0;
 for(let i=0;i<64;i++)diff|=expected.charCodeAt(i)^sig.charCodeAt(i);
 if(diff)return reply(403,{error:"Invalid or expired link"});
 const obj=await env.ARTIFACTS.head(key),m=obj?.customMetadata;
 if(!m||!validMetadata(m))return reply(404,{error:"Artifact metadata missing"});
 const file=new URL("/signing/file",req.url);file.searchParams.set("key",key);file.searchParams.set("expires",String(expires));file.searchParams.set("signature",await mac(env.XTOOL_API_TOKEN,key,expires));
 const plist='<?xml version="1.0" encoding="UTF-8"?><!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd"><plist version="1.0"><dict><key>items</key><array><dict><key>assets</key><array><dict><key>kind</key><string>software-package</string><key>url</key><string>'+xml(file.href)+'</string></dict></array><key>metadata</key><dict><key>bundle-identifier</key><string>'+xml(m.bundle)+'</string><key>bundle-version</key><string>'+xml(m.version)+'</string><key>kind</key><string>software</string><key>title</key><string>XTool App</string></dict></dict></array></dict></plist>';
 return new Response(plist,{headers:{"Content-Type":"application/xml","Cache-Control":"no-store","Referrer-Policy":"no-referrer"}});
}
