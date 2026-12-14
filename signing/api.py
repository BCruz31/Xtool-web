"""Private single-owner signing API. Run behind an authenticated TLS reverse proxy."""
import hmac
import json
import os
import queue
import re
import tempfile
import threading
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from session import sign_session
from storage import download_artifact
from return_storage import return_signed_ipa

class Job:
    def __init__(self):
        self.id = str(uuid.uuid4())
        self.stage = "retrieving"
        self.key = None
        self.cancel = threading.Event()
        self.codes = queue.Queue(maxsize=1)
        self.done = False
        self.teams = []
        self.devices = []
        self.lookup_failed = False

class Service:
    def __init__(self, binary, download=download_artifact, sign=sign_session, upload=return_signed_ipa):
        self.binary, self.download, self.sign, self.upload = binary, download, sign, upload
        self.lock = threading.Lock()
        self.job = None

    def start(self, data):
        if data.get("consent") is not True:
            raise ValueError("Device registration consent required")
        key = data.get("key", "")
        if not isinstance(key,str) or not re.fullmatch(r"imports/[0-9a-fA-F-]{36}\.ipa",key):
            raise ValueError("Invalid artifact")
        credentials = {}
        for k in ("appleID","password","udid","deviceName"):
            v = data.get(k, "" if k == "udid" else None)
            if k == "udid" and v == "":
                credentials[k] = ""
                continue
            if not isinstance(v,str) or not 0 < len(v) <= 1024:
                raise ValueError("Invalid credentials")
            credentials[k] = v
        team = data.get("teamID")
        if team is not None:
            if not isinstance(team,str) or not re.fullmatch(r"[A-Za-z0-9]{1,64}",team):
                raise ValueError("Invalid team identifier")
            credentials["teamID"] = team
        with self.lock:
            if self.job and not self.job.done:
                raise RuntimeError("Signing busy")
            job = self.job = Job()
        threading.Thread(target=self.run,args=(job,key,credentials),daemon=True).start()
        return job.id

    def run(self, job, key, credentials):
        def stage(value, teams=None, devices=None, lookup_failed=False):
            with self.lock:
                job.stage = value
                job.teams = teams or []
                job.devices = devices or []
                job.lookup_failed = lookup_failed
        def code():
            try:
                return job.codes.get(timeout=120)
            except queue.Empty:
                return None
        try:
            with tempfile.TemporaryDirectory(prefix="xtool-api-") as d:
                source, output = Path(d)/"input.ipa", Path(d)/"signed.ipa"
                self.download(key,source)
                if job.cancel.is_set(): raise RuntimeError("Canceled")
                self.sign(self.binary,source,output,credentials,stage,code,cancel=job.cancel,timeout=300)
                credentials.clear()
                if job.cancel.is_set(): raise RuntimeError("Canceled")
                stage("returning")
                job.key = self.upload(output)
                stage("complete")
        except Exception:
            if job.stage != "revocation_blocked":
                stage("canceled" if job.cancel.is_set() else "failed")
        finally:
            credentials.clear()
            with self.lock:
                job.done = True

    def action(self, action, data):
        with self.lock:
            j = self.job
            if not j or data.get("id") != j.id:
                raise KeyError("Unknown session")
            if action == "status":
                return {"id":j.id,"stage":j.stage,"done":j.done,"key":j.key,"teams":j.teams,"devices":j.devices,"lookupFailed":j.lookup_failed}
            if j.done:
                raise ValueError("Session finished")
            if action == "cancel":
                j.cancel.set()
                try: j.codes.put_nowait(None)
                except queue.Full: pass
            elif action == "device":
                if j.stage != "device_required" or j.cancel.is_set():
                    raise ValueError("Device selection unavailable")
                index, udid = data.get("index"), data.get("udid")
                if type(index) is int and 0 <= index < len(j.devices) and udid is None:
                    reply = f"index:{index}"
                elif index is None and isinstance(udid, str) and re.fullmatch(r"(?:[0-9A-Fa-f]{8}-[0-9A-Fa-f]{16}|[0-9A-Fa-f]{40})", udid):
                    reply = udid
                else:
                    raise ValueError("Invalid device selection")
                j.codes.put_nowait(reply)
                j.devices = []
                j.stage = "provisioning"
            elif action == "team":
                if j.stage != "team_required" or data.get("teamID") not in j.teams or j.cancel.is_set():
                    raise ValueError("Invalid selection")
                j.codes.put_nowait(data["teamID"])
                j.stage = "provisioning"
            elif action == "2fa":
                v = data.get("code")
                if j.stage != "two_factor_required" or not isinstance(v,str) or not re.fullmatch(r"[0-9]{6}",v):
                    raise ValueError("Invalid verification")
                try: j.codes.put_nowait(v)
                except queue.Full: raise ValueError("Code already submitted")
                j.stage = "verifying"
            else:
                raise KeyError("Unknown action")
            return {"accepted":True}

def handler(service, token):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self,*args): pass
        def reply(self,status,body):
            raw=json.dumps(body).encode()
            self.send_response(status)
            self.send_header("Content-Type","application/json")
            self.send_header("Cache-Control","no-store")
            self.send_header("Content-Length",str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
        def do_POST(self):
            if not hmac.compare_digest(self.headers.get("Authorization","").encode(),("Bearer "+token).encode()):
                return self.reply(401,{"error":"Unauthorized"})
            try:
                self.connection.settimeout(10)
                n=int(self.headers.get("Content-Length","0"))
                if not 0<n<=16384: raise ValueError("Invalid length")
                data=json.loads(self.rfile.read(n))
                if not isinstance(data,dict): raise ValueError("Invalid request")
                action=self.path.removeprefix("/signing/")
                if self.path != "/signing/"+action: raise KeyError()
                result={"id":service.start(data)} if action=="start" else service.action(action,data)
                self.reply(200,result)
            except KeyError: self.reply(404,{"error":"Unknown session or endpoint"})
            except RuntimeError: self.reply(409,{"error":"Signing busy"})
            except (ValueError,TypeError,TimeoutError): self.reply(400,{"error":"Invalid request"})
    return Handler

if __name__ == "__main__":
    token=os.environ["SIGNING_API_TOKEN"]
    if len(token)<32: raise SystemExit("Token too short")
    server=ThreadingHTTPServer(("127.0.0.1",8788),handler(Service(os.environ["XTOOL_SIGNER_BINARY"]),token))
    server.serve_forever()
