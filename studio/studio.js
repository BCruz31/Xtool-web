"use strict";
const $=id=>document.getElementById(id);
const API=null; // Set only to an approved HTTPS signing service after deployment verification.
const R2="https://xtool-import.earth2city.workers.dev";
const stages=["retrieving","authenticating","two_factor_required","authenticated","provisioning","provisioned","signed","packaging","returning","complete"];
let id=null,token=null,key=null,timer=null,busy=false;
async function request(action,data){
 if(!API)throw Error("Service unavailable");
 const res=await fetch(API+"/signing/"+action,{method:"POST",headers:{Authorization:"Bearer "+token,"Content-Type":"application/json"},body:JSON.stringify(data),redirect:"error",cache:"no-store",referrerPolicy:"no-referrer"});
 if(!res.ok)throw Error("Signing request failed ("+res.status+")");
 return res.json();
}
function render(s){
 $("status").textContent=s.stage.replaceAll("_"," ");
 $("progress").value=Math.max($("progress").value,stages.indexOf(s.stage));
 $("verify").hidden=s.stage!=="two_factor_required"||s.done;
 if(s.done){busy=false;clearTimeout(timer);token=null;$("cancel").disabled=true;$("fields").disabled=!API;key=s.stage==="complete"?s.key:null;$("download").disabled=$("downloadToken").disabled=!key;}
}
async function poll(){
 try{const s=await request("status",{id});render(s);if(!s.done)timer=setTimeout(poll,1000);}
 catch{$("status").textContent="Connection interrupted; retrying";if(busy)timer=setTimeout(poll,3000);}
}
$("start").onsubmit=async e=>{
 e.preventDefault();if(!API||busy)return;
 busy=true;token=$("token").value;key=null;$("download").disabled=$("downloadToken").disabled=true;$("fields").disabled=true;$("progress").value=0;
 const data={key:$("key").value,appleID:$("appleID").value,password:$("password").value,udid:$("udid").value,deviceName:$("deviceName").value,consent:$("consent").checked};
 $("password").value=$("token").value="";
 try{const pending=request("start",data);data.password="";id=(await pending).id;$("cancel").disabled=false;await poll();}
 catch{$("status").textContent="Unable to start signing";busy=false;token=null;$("fields").disabled=false;}
};
$("verify").onsubmit=async e=>{e.preventDefault();const code=$("code").value;$("code").value="";try{await request("2fa",{id,code});$("verify").hidden=true;}catch{$("status").textContent="Verification submission failed";}};
$("cancel").onclick=async()=>{try{await request("cancel",{id});$("status").textContent="Cancellation requested";}catch{$("status").textContent="Cancellation request failed";}};
$("download").onclick=async()=>{if(!key)return;const access=$("downloadToken").value;$("downloadToken").value="";try{const r=await fetch(R2+"/signing/download?key="+encodeURIComponent(key),{headers:{Authorization:"Bearer "+access},redirect:"error",cache:"no-store"});if(!r.ok)throw Error();const url=URL.createObjectURL(await r.blob());const a=document.createElement("a");a.href=url;a.download="Legacy-signed.ipa";a.click();setTimeout(()=>URL.revokeObjectURL(url),60000);}catch{$("status").textContent="Download failed";}};
if(API){$("fields").disabled=false;$("notice").textContent="Private signing service. Apple authentication uses XTool and its configured Anisette provider.";}
