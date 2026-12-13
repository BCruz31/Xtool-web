export async function studio(req,env,reply,path){
 try{
 const token=req.headers.get("X-Codemagic-Token");
 if(!token||token.length>2048)return reply(400,{error:"Codemagic API token required"});
 const id=s=>typeof s==="string"&&/^[a-zA-Z0-9_-]{1,100}$/.test(s);
 const api=async(p,method="GET",body)=>{
 const res=await fetch("https://api.codemagic.io"+p,{method,redirect:"error",headers:{"x-auth-token":token,"Content-Type":"application/json"},...(body?{body:JSON.stringify(body)}:{})});
 if(!res.ok)throw {status:res.status};
 return res.status===204?{}:await res.json();
 };
 const reader=req.body?.getReader();let raw="",n=0;const decoder=new TextDecoder();
 if(reader){while(true){const {done,value}=await reader.read();if(done)break;n+=value.length;if(n>8192){await reader.cancel();return reply(413,{error:"Request too large"});}raw+=decoder.decode(value,{stream:true});}raw+=decoder.decode();}
 const b=JSON.parse(raw||"{}");
 if(path==="/studio/apps"){const a=await api("/apps");return reply(200,{applications:(a.applications||[]).map(x=>({id:x._id,name:x.appName}))});}
 if(path==="/studio/app"&&id(b.app)){const a=(await api("/apps/"+b.app)).application;return reply(200,{branches:a.branches||[],workflows:a.workflows||{}});}
 if(path==="/studio/start"&&id(b.app)&&id(b.workflow)&&typeof b.branch==="string"&&b.branch.length>0&&b.branch.length<=255){
 const a=await api("/api/v3/apps/"+b.app+"/builds","POST",{workflow_id:b.workflow,branch:b.branch});return reply(200,a);}
 if(!id(b.build))return reply(400,{error:"Invalid build ID"});
 if(path==="/studio/artifact"){
 const result=await api("/api/v3/builds/"+b.build);const build=result.build??result;
 if(!["finished","success"].includes(String(build.status).toLowerCase()))return reply(409,{error:"Build not finished successfully"});
 const artifacts=(build.artifacts??[]).filter(x=>typeof x.name==="string"&&/\.ipa$/i.test(x.name)&&typeof x.url==="string");
 if(artifacts.length!==1)return reply(409,{error:"Exactly one IPA artifact required"});
 const u=new URL(artifacts[0].url);if(u.origin!=="https://api.codemagic.io"||!/^\/artifacts\/[0-9a-f-]{36}\/[0-9a-f-]{36}\/[^/]+\.ipa$/i.test(u.pathname))return reply(400,{error:"Unapproved artifact URL"});
 const key="imports/"+crypto.randomUUID()+".ipa";let response;
 for(let i=0;i<4;i++){const allowed=new Set(["api.codemagic.io",...(env.ARTIFACT_HOSTS||"").split(",").map(x=>x.trim())]);if(u.protocol!=="https:"||u.username||u.password||u.port||!allowed.has(u.hostname))return reply(400,{error:"Unapproved download host"});response=await fetch(u,{redirect:"manual",headers:u.hostname==="api.codemagic.io"?{"x-auth-token":token}:{}});if(response.status>=300&&response.status<400){const next=new URL(response.headers.get("Location"),u);await response.body?.cancel();if(next.hostname==="api.codemagic.io")return reply(400,{error:"Unexpected API redirect"});u.href=next.href;continue;}break;}
 if(!response?.ok||!response.body)return reply(502,{error:"Artifact download failed"});
 const length=Number(response.headers.get("Content-Length"));if(!Number.isSafeInteger(length)||length<4||length>512*1024*1024){await response.body.cancel();return reply(413,{error:"Unsupported artifact length"});}
 const reader=response.body.getReader();const multipart=await env.ARTIFACTS.createMultipartUpload(key);const parts=[];let total=0,buffer=new Uint8Array(8*1024*1024),used=0;
 try{while(true){const {done,value}=await reader.read();if(done)break;total+=value.length;if(total>length)throw Error("Length mismatch");for(let offset=0;offset<value.length;){const n=Math.min(buffer.length-used,value.length-offset);buffer.set(value.subarray(offset,offset+n),used);used+=n;offset+=n;if(used===buffer.length){if(!parts.length&&buffer.subarray(0,4).join(",")!=="80,75,3,4")throw Error("Invalid ZIP");parts.push(await multipart.uploadPart(parts.length+1,buffer));used=0;}}}if(total!==length)throw Error("Length mismatch");if(!parts.length&&buffer.subarray(0,4).join(",")!=="80,75,3,4")throw Error("Invalid ZIP");if(used)parts.push(await multipart.uploadPart(parts.length+1,buffer.subarray(0,used)));await multipart.complete(parts);return reply(201,{key,bytes:total});}catch(e){await reader.cancel().catch(()=>{});await multipart.abort().catch(()=>{});throw e;}
 }
 if(path==="/studio/status"){const a=await api("/api/v3/builds/"+b.build);return reply(200,a);}
 if(path==="/studio/actions")return reply(200,await api("/api/v3/builds/"+b.build+"/actions"));
 if(path==="/studio/cancel"){await api("/api/v3/builds/"+b.build+"/cancel","POST");return reply(200,{canceled:true});}
 return reply(404,{error:"Unknown studio operation"});
 }catch(e){return reply(502,{error:"Codemagic request failed",upstreamStatus:e.status||0});}
}
