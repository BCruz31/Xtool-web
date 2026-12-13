"use strict";
const $=id=>document.getElementById(id);
const API="https://xtool-signing.onrender.com";
let ready=false;
const R2="https://xtool-import.earth2city.workers.dev";
const stages=["retrieving","authenticating","two_factor_required","authenticated","provisioning","provisioned","signed","packaging","returning","complete"];
let id=null,token=null,key=null,timer=null,busy=false;
function failure(status){
 return ({401:"Signing access token rejected",403:"Request origin rejected",404:"Signing endpoint unavailable",422:"Application inspection failed",503:"Signing service or storage unavailable"})[status]||"Request failed ("+status+")";
}
async function request(action,data){
 if(!API)throw Error("Service unavailable");
 const res=await fetch(API+"/signing/"+action,{method:"POST",headers:{Authorization:"Bearer "+token,"Content-Type":"application/json"},body:JSON.stringify(data),redirect:"error",cache:"no-store",referrerPolicy:"no-referrer"});
 if(!res.ok){
  if(action==="ready"&&res.status===503){
   const data=await res.json().catch(()=>({}));
   const checks=data.checks;
   if(checks)throw Error(["r2_write","worker_retrieval","r2_delete","vault_configuration"].map(k=>k.replaceAll("_"," ")+": "+(["passed","failed","not_run"].includes(checks[k])?checks[k]:"unknown")).join("; "));
  }
  throw Error(failure(res.status));
 }
 return res.json();
}
function render(s){
 $("status").textContent=s.stage.replaceAll("_"," ");
 $("progress").value=Math.max($("progress").value,stages.indexOf(s.stage));
 $("verify").hidden=s.stage!=="two_factor_required"||s.done;
 if(s.done){busy=false;clearTimeout(timer);token=null;$("cancel").disabled=true;$("fields").disabled=true;ready=false;key=s.stage==="complete"?s.key:null;$("download").disabled=$("downloadToken").disabled=$("install").disabled=!key;}
}
async function poll(){
 try{const s=await request("status",{id});render(s);if(!s.done)timer=setTimeout(poll,1000);}
 catch{$("status").textContent="Connection interrupted; retrying";if(busy)timer=setTimeout(poll,3000);}
}
$("start").onsubmit=async e=>{
 e.preventDefault();if(!ready||busy)return;
 busy=true;key=null;$("download").disabled=$("downloadToken").disabled=$("install").disabled=true;$("fields").disabled=true;$("progress").value=0;
 const data={key:$("key").value,appleID:$("appleID").value,password:$("password").value,udid:$("udid").value,deviceName:$("deviceName").value,teamID:$("teamID")?.value.trim()||null,consent:$("consent").checked};
 $("password").value=$("token").value="";
 try{const pending=request("start",data);data.password="";id=(await pending).id;$("cancel").disabled=false;await poll();}
 catch{$("status").textContent="Unable to start signing";busy=false;token=null;$("fields").disabled=true;ready=false;}
};
$("verify").onsubmit=async e=>{e.preventDefault();const code=$("code").value;$("code").value="";try{await request("2fa",{id,code});$("verify").hidden=true;}catch{$("status").textContent="Verification submission failed";}};
$("cancel").onclick=async()=>{try{await request("cancel",{id});$("status").textContent="Cancellation requested";}catch{$("status").textContent="Cancellation request failed";}};
$("download").onclick=async()=>{if(!key)return;const access=$("downloadToken").value;$("downloadToken").value="";try{const r=await fetch(R2+"/signing/link?key="+encodeURIComponent(key),{method:"POST",headers:{Authorization:"Bearer "+access},redirect:"error",cache:"no-store",referrerPolicy:"no-referrer"});if(!r.ok)throw Error();const data=await r.json();const url=new URL(data.url);if(url.origin!==R2||url.pathname!=="/signing/file")throw Error();const a=document.createElement("a");a.href=url.href;a.rel="noreferrer";a.click();$("status").textContent="Download requested. Check Safari downloads.";}catch{$("status").textContent="Download failed";}};
const artifactField=$("key");
const artifactPattern=/^imports\/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\.ipa$/i;
try{const saved=localStorage.getItem("xtool.lastArtifact");if(artifactPattern.test(saved||""))artifactField.value=saved;}catch{}
artifactField.addEventListener("input",()=>{try{if(artifactPattern.test(artifactField.value))localStorage.setItem("xtool.lastArtifact",artifactField.value);else localStorage.removeItem("xtool.lastArtifact");}catch{}});
const gate=document.getElementById("sign-ready");
if(gate)gate.onclick=async()=>{
 if(busy)return;
 ready=false;$("fields").disabled=true;gate.disabled=true;
 token=$("ready-token").value.trim()||token;$("ready-token").value="";
 if(!token){$("notice").textContent="Enter your signing access token.";gate.disabled=false;return;}
 try{
 const result=await request("ready",{});
 if(result.authentication!=="passed"||result.storage!=="passed")throw Error();
 ready=true;$("fields").disabled=false;
 $("notice").textContent="Storage verified. Original XTool uses private Apple APIs and a third-party Anisette service to emulate a Mac. Your credentials pass through this signing backend. Consider using a secondary Apple ID.";
 }catch(e){$("notice").textContent=(e instanceof TypeError?"Unable to reach signing service":e.message||"Readiness verification failed")+". Apple credentials remain disabled.";}
 finally{gate.disabled=false;}
};

$("install").onclick=async()=>{
 if(!key)return;
 const access=$("downloadToken").value;$("downloadToken").value="";
 try{
 const r=await fetch(R2+"/signing/install?key="+encodeURIComponent(key),{method:"POST",headers:{Authorization:"Bearer "+access},redirect:"error",cache:"no-store",referrerPolicy:"no-referrer"});
 if(!r.ok)throw Error();
 const data=await r.json(),url=new URL(data.url);
 if(url.origin!==R2||url.pathname!=="/signing/manifest")throw Error();
 const link=document.createElement("a");link.href="itms-services://?action=download-manifest&url="+encodeURIComponent(url.href);link.textContent="Tap to request iOS installation";link.rel="noreferrer";
 $("status").textContent="Manifest ready. Installation is not yet verified. ";$("status").appendChild(link);
 }catch{$("status").textContent="Unable to prepare installation manifest";}
};

if(gate){
 const preview=document.createElement("button");
 preview.type="button";preview.textContent="Preview imported application";
 const result=document.createElement("div");
 gate.after(preview,result);
 preview.onclick=async()=>{
  if(busy)return;
  preview.disabled=true;result.textContent="Inspecting application…";
  try{
   if(!artifactPattern.test($("key").value))throw Error("Enter the complete imported artifact key");
   const access=$("ready-token").value.trim()||token;
   if(!access)throw Error("Enter your signing access token");
   const res=await fetch(API+"/signing/preview",{method:"POST",headers:{Authorization:"Bearer "+access,"Content-Type":"application/json"},body:JSON.stringify({key:$("key").value}),redirect:"error",cache:"no-store"});
   if(!res.ok)throw Error(failure(res.status));
   const m=await res.json();
   result.textContent=[m.name,m.version,m.bundle].filter(Boolean).join(" · ");
   if(typeof m.icon==="string"&&/^data:image\/png;base64,[A-Za-z0-9+/=]+$/.test(m.icon)){
    const img=document.createElement("img");img.src=m.icon;img.alt="Original application icon";img.width=80;img.height=80;result.prepend(img);
   }else result.append(document.createTextNode(" — Icon preview unavailable; compiled assets may be present."));
  }catch(e){result.textContent=e instanceof TypeError?"Unable to reach signing service":e.message||"Application preview unavailable.";}
  finally{preview.disabled=false;}
 };
}

if(gate){
 const recovery=document.createElement("section");
 const label=document.createElement("label");label.textContent="Recover uploaded IPA — XTool access token";
 const access=document.createElement("input");access.type="password";access.autocomplete="off";label.append(access);
 const find=document.createElement("button");find.type="button";find.textContent="Find uploaded applications";
 const status=document.createElement("p");status.setAttribute("role","status");
 const results=document.createElement("div");
 recovery.append(label,find,status,results);gate.before(recovery);
 find.onclick=async()=>{
  if(busy)return;
  const secret=access.value.trim();if(!secret){status.textContent="Enter your XTool access token.";return;}
  find.disabled=true;access.value="";results.replaceChildren();status.textContent="Searching private storage…";
  try{
   let cursor=null,count=0;
   for(let page=0;page<10;page++){
    const url=new URL(R2+"/artifacts/imports");if(cursor)url.searchParams.set("cursor",cursor);
    const res=await fetch(url,{headers:{Authorization:"Bearer "+secret},redirect:"error",cache:"no-store",referrerPolicy:"no-referrer"});
    if(!res.ok)throw Error(res.status===401?"XTool access token rejected":"Artifact recovery failed ("+res.status+")");
    const data=await res.json();
    for(const item of data.artifacts){
     if(!artifactPattern.test(item.key))continue;
     const b=document.createElement("button");b.type="button";
     b.textContent=new Date(item.uploaded).toLocaleString()+" · "+(item.bytes/1048576).toFixed(1)+" MiB · "+item.key;
     b.onclick=()=>{if(busy)return;artifactField.value=item.key;artifactField.dispatchEvent(new Event("input"));status.textContent="Artifact selected. Verify its application metadata before signing.";};
     results.append(b);count++;
    }
    cursor=data.cursor;if(!cursor)break;
   }
   status.textContent=count?count+" stored artifact(s). Select by upload date and size."+(cursor?" Listing limited to first 1000 objects.":""):"No uploaded artifacts found.";
  }catch(e){status.textContent=e instanceof TypeError?"Unable to reach private storage":e.message;}
  finally{find.disabled=false;}
 };
}
