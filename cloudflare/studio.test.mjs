import test from "node:test";
import assert from "node:assert/strict";
import {studio} from "./studio.mjs";
const url="https://api.codemagic.io/artifacts/12345678-1234-1234-1234-123456789abc/12345678-1234-1234-1234-123456789abc/test.ipa";
const reply=(status,body)=>({status,body});
async function run({bytes=new Uint8Array([80,75,3,4,1]),status="finished",redirect=false}={}){
 const original=globalThis.fetch;let aborted=false,completed=false,parts=[];
 globalThis.fetch=async(u,opts)=>{
 if(String(u).includes("/api/v3/builds/"))return Response.json({build:{status,artifacts:[{name:"test.ipa",url}]}});
 assert.equal(opts.headers["x-auth-token"],"test-token");
 if(redirect)return new Response(null,{status:302,headers:{Location:"https://unapproved.example/test.ipa"}});
 return new Response(bytes,{headers:{"Content-Length":String(bytes.length)}});
 };
 try{
 const env={ARTIFACTS:{async createMultipartUpload(){return {async uploadPart(n,b){parts.push(b.slice());return {partNumber:n,etag:"test"};},async complete(){completed=true;},async abort(){aborted=true;}}}}};
 const req=new Request("https://worker/studio/artifact",{method:"POST",headers:{"X-Codemagic-Token":"test-token"},body:JSON.stringify({build:"build1"})});
 const result=await studio(req,env,reply,"/studio/artifact");return {result,aborted,completed,parts};
 }finally{globalThis.fetch=original;}
}
test("valid IPA transferred",async()=>{const a=await run();assert.equal(a.result.status,201);assert.equal(a.completed,true);assert.deepEqual([...a.parts[0]],[80,75,3,4,1]);});
test("multipart preserves bytes",async()=>{const bytes=new Uint8Array(8*1024*1024+7);bytes.set([80,75,3,4]);bytes[bytes.length-1]=42;const a=await run({bytes});assert.equal(a.result.status,201);assert.equal(a.parts.length,2);assert.equal(a.parts[1][6],42);});
test("invalid archive aborts",async()=>{const a=await run({bytes:new Uint8Array([1,2,3,4])});assert.equal(a.result.status,502);assert.equal(a.aborted,true);assert.equal(a.completed,false);});
test("failed build rejected",async()=>{const a=await run({status:"failed"});assert.equal(a.result.status,409);});
test("unapproved redirect rejected",async()=>{const a=await run({redirect:true});assert.equal(a.result.status,400);assert.equal(a.completed,false);});
