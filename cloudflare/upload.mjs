const PART=8*1024*1024,MAX=512*1024*1024;
const enc=new TextEncoder();
async function signature(secret,value){
 const k=await crypto.subtle.importKey("raw",enc.encode(secret),{name:"HMAC",hash:"SHA-256"},false,["sign"]);
 return Array.from(new Uint8Array(await crypto.subtle.sign("HMAC",k,enc.encode(value))),x=>x.toString(16).padStart(2,"0")).join("");
}
async function bounded(req,max){
 const reader=req.body?.getReader();if(!reader)throw Error("Missing body");
 const chunks=[];let n=0;
 while(true){const {done,value}=await reader.read();if(done)break;n+=value.length;if(n>max){await reader.cancel();throw Error("Body too large");}chunks.push(value);}
 const out=new Uint8Array(n);let i=0;for(const c of chunks){out.set(c,i);i+=c.length;}return out;
}
export async function upload(req,env,reply,path){
 try{
 const bucket=env.ARTIFACTS;
 if(path==="/upload/start"){
 const {size}=JSON.parse(new TextDecoder().decode(await bounded(req,1024)));
 if(!Number.isSafeInteger(size)||size<4||size>MAX)return reply(400,{error:"Invalid file size"});
 const key="imports/"+crypto.randomUUID()+".ipa";
 const m=await bucket.createMultipartUpload(key,{httpMetadata:{contentType:"application/octet-stream"}});
 const payload=btoa(JSON.stringify({key,id:m.uploadId,size,expires:Date.now()+86400000}));
 return reply(201,{session:payload+"."+await signature(env.XTOOL_API_TOKEN,payload),partSize:PART});
 }
 const session=req.headers.get("X-Upload-Session")||"";
 if(session.length>8192)return reply(400,{error:"Invalid session"});
 const [payload,mac,extra]=session.split(".");
 if(!payload||!mac||extra!==undefined)return reply(400,{error:"Invalid session"});
 const expected=await signature(env.XTOOL_API_TOKEN,payload);
 let diff=mac.length^expected.length;for(let i=0;i<expected.length;i++)diff|=expected.charCodeAt(i)^(mac.charCodeAt(i)||0);
 if(diff)return reply(403,{error:"Invalid session"});
 const s=JSON.parse(atob(payload));
 if(s.expires<Date.now())return reply(410,{error:"Upload expired"});
 const m=bucket.resumeMultipartUpload(s.key,s.id),count=Math.ceil(s.size/PART);
 if(path==="/upload/abort"){await m.abort();return reply(200,{aborted:true});}
 if(path==="/upload/part"){
 const number=Number(new URL(req.url).searchParams.get("number"));
 if(!Number.isInteger(number)||number<1||number>count)return reply(400,{error:"Invalid part"});
 const length=Math.min(PART,s.size-(number-1)*PART);
 const bytes=await bounded(req,length);
 if(bytes.length!==length)return reply(400,{error:"Incorrect part size"});
 if(number===1&&(bytes[0]!==80||bytes[1]!==75||bytes[2]!==3||bytes[3]!==4))return reply(422,{error:"Not a ZIP archive"});
 const part=await m.uploadPart(number,bytes);
 return reply(200,{partNumber:part.partNumber,etag:part.etag});
 }
 if(path==="/upload/complete"){
 const {parts}=JSON.parse(new TextDecoder().decode(await bounded(req,32768)));
 if(!Array.isArray(parts)||parts.length!==count||parts.some((p,i)=>p.partNumber!==i+1||typeof p.etag!=="string"||p.etag.length>256))return reply(400,{error:"Invalid parts"});
 const object=await m.complete(parts);
 if(object.size!==s.size){await bucket.delete(s.key);return reply(422,{error:"Size mismatch"});}
 return reply(201,{key:s.key,bytes:object.size,status:"Uploaded; IPA structure and signing not verified"});
 }
 return reply(404,{error:"Unknown upload operation"});
 }catch{return reply(502,{error:"Upload operation failed"});}
}
