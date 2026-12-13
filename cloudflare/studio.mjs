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
 if(path==="/studio/status"){const a=await api("/api/v3/builds/"+b.build);return reply(200,a);}
 if(path==="/studio/actions")return reply(200,await api("/api/v3/builds/"+b.build+"/actions"));
 if(path==="/studio/cancel"){await api("/api/v3/builds/"+b.build+"/cancel","POST");return reply(200,{canceled:true});}
 return reply(404,{error:"Unknown studio operation"});
 }catch(e){return reply(502,{error:"Codemagic request failed",upstreamStatus:e.status||0});}
}
