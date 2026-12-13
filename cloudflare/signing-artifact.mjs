// Private signing-worker artifact access. Separate from browser authentication.
export async function signingArtifact(req, env) {
 const reply=(status,error)=>Response.json({error},{status,headers:{"Cache-Control":"no-store"}});
 if(!env.SIGNING_SERVICE_TOKEN || env.SIGNING_SERVICE_TOKEN.length<32 || !env.ARTIFACTS) return reply(503,"Not configured");
 const digest=async s=>new Uint8Array(await crypto.subtle.digest("SHA-256",new TextEncoder().encode(s)));
 const a=await digest(req.headers.get("Authorization")||""),b=await digest("Bearer "+env.SIGNING_SERVICE_TOKEN);
 let diff=0;for(let i=0;i<a.length;i++)diff|=a[i]^b[i];
 if(diff)return reply(401,"Unauthorized");
 const key=new URL(req.url).searchParams.get("key")||"";
 if(req.method!=="GET"||!/^imports\/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\.ipa$/i.test(key))return reply(400,"Invalid artifact request");
 const obj=await env.ARTIFACTS.get(key);
 if(!obj)return reply(404,"Artifact missing");
 if(obj.size>512*1024*1024){await obj.body.cancel();return reply(413,"Artifact too large");}
 return new Response(obj.body,{headers:{"Content-Type":"application/octet-stream","Content-Length":String(obj.size),"Cache-Control":"no-store"}});
}
