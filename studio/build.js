(()=>{"use strict";
const $=id=>document.getElementById("cm-"+id);
const origin="https://xtool-import.earth2city.workers.dev";
let build=null,timer=null,busy=false;
async function call(action,data={}){
 const r=await fetch(origin+"/studio/"+action,{method:"POST",headers:{Authorization:"Bearer "+$("access").value,"X-Codemagic-Token":$("token").value,"Content-Type":"application/json"},body:JSON.stringify(data),redirect:"error",cache:"no-store"});
 const result=await r.json();if(!r.ok)throw Error("Request failed ("+r.status+")");return result;
}
function report(value){$("status").textContent=typeof value==="string"?value:JSON.stringify(value,null,2);}
function option(value,label){const o=document.createElement("option");o.value=value;o.textContent=label;return o;}
$("connect").onclick=async()=>{try{const a=await call("apps");$("app").replaceChildren(...a.applications.map(x=>option(x.id,x.name)));report("Applications loaded");}catch(e){report(e.message);}};
$("load").onclick=async()=>{try{const a=await call("app",{app:$("app").value});$("branches").replaceChildren(...a.branches.map(x=>option(typeof x==="string"?x:x.name,typeof x==="string"?x:x.name)));report({workflows:a.workflows});}catch(e){report(e.message);}};
async function poll(){try{const s=await call("status",{build});const actions=await call("actions",{build});report({status:s,steps:actions});const state=String(s.build?.status??s.status??"").toLowerCase();if(["finished","success"].includes(state)){try{report("Transferring IPA to private storage…");const artifact=await call("artifact",{build});if(!/^imports\/[0-9a-f-]{36}\.ipa$/i.test(artifact.key))throw Error("Invalid artifact key");document.getElementById("key").value=artifact.key;showPanel("sign");report("IPA transferred");}catch(e){report("Artifact transfer failed: "+e.message);}}if(["finished","failed","canceled","cancelled","success","timeout"].includes(state)){busy=false;$("start").disabled=false;$("cancel").disabled=true;$("progress").hidden=true;return;}}catch(e){report(e.message);}if(busy)timer=setTimeout(poll,5000);}
$("start").onclick=async()=>{if(busy)return;if(!confirm("Start a Codemagic build using your account's build minutes?"))return;busy=true;$("start").disabled=true;try{const a=await call("start",{app:$("app").value,branch:$("branch").value,workflow:$("workflow").value});build=a.buildId??a.build_id??a.build?._id;if(typeof build!=="string")throw Error("Build ID not returned; check Codemagic before retrying");$("cancel").disabled=false;$("progress").hidden=false;await poll();}catch(e){report(e.message);busy=false;$("start").disabled=false;}};
$("cancel").onclick=async()=>{if(!build)return;try{await call("cancel",{build});report("Cancellation requested; awaiting status");}catch(e){report(e.message);}};
})();