import {issueDownload,serveDownload,issueInstall,serveManifest} from "./download.mjs";
import {studio} from "./studio.mjs";
import {signingArtifact} from "./signing-artifact.mjs";
import {upload} from "./upload.mjs";
export default {async fetch(req,env){
 const headers={"Cache-Control":"no-store","Access-Control-Allow-Origin":"https://bcruz31.github.io","Access-Control-Allow-Headers":"Authorization, Content-Type, X-Upload-Session, X-Codemagic-Token","Access-Control-Allow-Methods":"GET, POST, OPTIONS"};
 const reply=(status,body)=>new Response(JSON.stringify(body),{status,headers:{...headers,"Content-Type":"application/json"}});
 if(req.method==="OPTIONS")return new Response(null,{status:204,headers});
 const path=new URL(req.url).pathname;
 if(req.method==="GET"&&path==="/health")return reply(200,{status:"reachable"});
 if(path==="/internal/signing/artifact")return signingArtifact(req,env);
 if(req.method==="GET"&&path==="/signing/file")return serveDownload(req,env,reply);
 if(req.method==="GET"&&path==="/signing/manifest")return serveManifest(req,env,reply);
 const recovery=req.method==="GET"&&path==="/artifacts/imports";
 const install=req.method==="POST"&&path==="/signing/install";
 const link=req.method==="POST"&&path==="/signing/link";
 const building=req.method==="POST"&&["/studio/apps","/studio/app","/studio/start","/studio/status","/studio/actions","/studio/cancel","/studio/artifact"].includes(path);
 const downloading=req.method==="GET"&&path==="/signing/download";
 const probe=req.method==="POST"&&path==="/health";
 const uploading=req.method==="POST"&&["/upload/start","/upload/part","/upload/complete","/upload/abort"].includes(path);
 if(!recovery&&!install&&!link&&!building&&!downloading&&!probe&&!uploading&&(req.method!=="POST"||path!=="/import"))return reply(404,{error:"Not found"});
 if(!env.XTOOL_API_TOKEN||env.XTOOL_API_TOKEN.length<32||!env.ARTIFACTS)return reply(503,{error:"Not configured"});
 const hash=async s=>new Uint8Array(await crypto.subtle.digest("SHA-256",new TextEncoder().encode(s)));
 const a=await hash(req.headers.get("Authorization")||""),b=await hash("Bearer "+env.XTOOL_API_TOKEN);let diff=0;for(let i=0;i<a.length;i++)diff|=a[i]^b[i];if(diff)return reply(401,{error:"Unauthorized"});
 if(recovery){
  try{
   const cursor=new URL(req.url).searchParams.get("cursor")||undefined;
   if(cursor&&cursor.length>4096)return reply(400,{error:"Invalid cursor"});
   const page=await env.ARTIFACTS.list({prefix:"imports/",limit:100,cursor});
   const artifacts=page.objects.filter(o=>/^imports\/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\.ipa$/i.test(o.key)&&o.size>32).map(o=>({key:o.key,bytes:o.size,uploaded:o.uploaded.toISOString()}));
   return reply(200,{artifacts,cursor:page.truncated?page.cursor:null});
  }catch{return reply(503,{error:"Artifact listing unavailable"});}
 }
 if(install)return issueInstall(req,env,reply);
 if(link)return issueDownload(req,env,reply);
 if(building)return studio(req,env,reply,path);
 if(downloading){
 const key=new URL(req.url).searchParams.get("key")||"";
 if(!/^signed\/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\.ipa$/i.test(key))return reply(400,{error:"Invalid artifact"});
 const obj=await env.ARTIFACTS.get(key);if(!obj)return reply(404,{error:"Artifact missing"});
 return new Response(obj.body,{headers:{...headers,"Content-Type":"application/octet-stream","Content-Disposition":"attachment; filename=Legacy-signed.ipa","Content-Length":String(obj.size)}});
 }
 if(uploading)return upload(req,env,reply,path);
 if(probe){
 const key="health/"+crypto.randomUUID();
 try{const value=crypto.randomUUID();await env.ARTIFACTS.put(key,value);const obj=await env.ARTIFACTS.get(key);if(!obj||await obj.text()!==value)throw Error("Mismatch");await env.ARTIFACTS.delete(key);if(await env.ARTIFACTS.head(key))throw Error("Cleanup");return reply(200,{authentication:"passed",storage:"passed"});}catch{try{await env.ARTIFACTS.delete(key)}catch{}return reply(503,{authentication:"passed",storage:"failed"});}
 }
 try{
 const reader=req.body?.getReader();if(!reader)return reply(400,{error:"Missing body"});
 let chunks=[],size=0;while(true){const {done,value}=await reader.read();if(done)break;size+=value.length;if(size>8192){await reader.cancel();return reply(413,{error:"Request too large"});}chunks.push(value);}
 const bytes=new Uint8Array(size);let offset=0;for(const c of chunks){bytes.set(c,offset);offset+=c.length;}
 const {url}=JSON.parse(new TextDecoder().decode(bytes));
 const allowed=new Set(["api.codemagic.io",...(env.ARTIFACT_HOSTS||"").split(",").map(s=>s.trim()).filter(Boolean)]);
 let u=new URL(url),res;
 for(let i=0;i<4;i++){
 if(u.protocol!=="https:"||u.username||u.password||u.port||!allowed.has(u.hostname))return reply(400,{error:"Artifact host not approved"});
 const upstreamHeaders={};
 if(u.hostname==="api.codemagic.io"&&/^\/artifacts\/[0-9a-f-]{36}\/[0-9a-f-]{36}\/[^/]+\.(ipa|zip)$/i.test(u.pathname)&&env.CODEMAGIC_API_TOKEN)upstreamHeaders["x-auth-token"]=env.CODEMAGIC_API_TOKEN;
 if(u.hostname==="api.codemagic.io"&&!u.pathname.startsWith("/artifacts/"))return reply(400,{error:"Only artifact downloads are permitted"});
 res=await fetch(u,{redirect:"manual",headers:upstreamHeaders});
 if(res.status>=300&&res.status<400){const loc=res.headers.get("Location");await res.body?.cancel();u=new URL(loc,u);continue;}break;
 }
 if(!res?.ok||!res.body){const status=res?.status||0;await res?.body?.cancel();return reply(502,{error:"Artifact unavailable",upstreamStatus:status,hint:status===401||status===403?"Download requires authorization or link has expired":status===404||status===410?"Artifact missing or expired":status>=300&&status<400?"Redirect limit reached":"Upstream download failed"});}
 const max=512*1024*1024;const length=Number(res.headers.get("Content-Length"));if(length>max){await res.body.cancel();return reply(413,{error:"Artifact too large"});}
 const stream=res.body.getReader();let total=0,prefix=[];
 while(prefix.length<4){const {done,value}=await stream.read();if(done)return reply(422,{error:"Invalid archive"});prefix.push(...value.subarray(0,4-prefix.length));if(prefix.length>=4){if(prefix.join(",")!=="80,75,3,4"){await stream.cancel();return reply(422,{error:"Not a ZIP archive"});}const key="imports/"+crypto.randomUUID()+".ipa";
 // Preserve all bytes by reconstructing the first four bytes and remaining current chunk.
 const consumed=4-(total);const head=new Uint8Array(4+value.length-consumed);head.set(prefix);head.set(value.subarray(consumed),4);
 total=head.length;
 const body=new ReadableStream({start(c){c.enqueue(head)},async pull(c){const n=await stream.read();if(n.done){c.close();return;}total+=n.value.length;if(total>max){await stream.cancel();c.error(new Error("Limit"));return;}c.enqueue(n.value)},cancel(){return stream.cancel()}});
 await env.ARTIFACTS.put(key,body,{httpMetadata:{contentType:"application/octet-stream"}});
 return reply(201,{key,bytes:total,status:"Imported; IPA structure and signing not verified"});
 }total+=value.length;}
 }catch{return reply(502,{error:"Import failed"});}
}};