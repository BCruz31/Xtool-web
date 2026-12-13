import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import vm from "node:vm";
const source=fs.readFileSync("studio/studio.js","utf8");
function setup(){
 const elements=new Map();
 const document={getElementById(id){if(!elements.has(id))elements.set(id,{value:0,disabled:true,hidden:true});return elements.get(id);}};
 const context=vm.createContext({document,clearTimeout(){},setTimeout(){},fetch(){throw Error("Unexpected network");}});
 vm.runInContext(source,context);
 return {context,elements};
}
test("unconfigured service rejects credential submission",async()=>{
 const {elements}=setup();
 await elements.get("start").onsubmit({preventDefault(){}});
 assert.equal(elements.get("fields")?.disabled??true,true);
});
test("2FA stage reveals verification controls",()=>{
 const {context,elements}=setup();
 vm.runInContext('render({stage:"two_factor_required",done:false})',context);
 assert.equal(elements.get("verify").hidden,false);
 assert.equal(elements.get("progress").value,2);
});
test("completed signing enables authenticated download",()=>{
 const {context,elements}=setup();
 vm.runInContext('render({stage:"complete",done:true,key:"signed/test.ipa"})',context);
 assert.equal(elements.get("download").disabled,false);
 assert.equal(elements.get("cancel").disabled,true);
 assert.equal(elements.get("progress").value,9);
});
