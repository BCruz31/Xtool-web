import test from "node:test";
import assert from "node:assert/strict";
import {issueDownload,serveDownload} from "./download.mjs";
const key="signed/12345678-1234-1234-1234-123456789abc.ipa";
const reply=(status,data)=>Response.json(data,{status});
const env={XTOOL_API_TOKEN:"x".repeat(40),ARTIFACTS:{async head(k){return k===key?{}:null},async get(k){return k===key?{body:new Uint8Array([1,2,3]),size:3}:null}}};
test("scoped link streams exact bytes and rejects tampering",async()=>{
 const res=await issueDownload(new Request("https://example.com/signing/link?key="+key),env,reply);
 assert.equal(res.status,200);
 const {url}=await res.json();
 const file=await serveDownload(new Request(url),env,reply);
 assert.equal(file.status,200);
 assert.deepEqual([...new Uint8Array(await file.arrayBuffer())],[1,2,3]);
 for(const [k,v] of [["signature","0".repeat(64)],["expires","1"],["key","signed/00000000-0000-0000-0000-000000000000.ipa"]]){
 const u=new URL(url);u.searchParams.set(k,v);
 assert.equal((await serveDownload(new Request(u),env,reply)).status,403);
 }
});
test("reject unsigned and missing artifacts",async()=>{
 for(const k of ["imports/12345678-1234-1234-1234-123456789abc.ipa","signed/00000000-0000-0000-0000-000000000000.ipa"]){
 const res=await issueDownload(new Request("https://example.com/signing/link?key="+k),env,reply);
 assert.ok([400,404].includes(res.status));
 }
});
