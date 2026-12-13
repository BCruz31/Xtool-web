"""Render TLS ingress adapter; existing signing API stays unchanged."""
import os
import json
import re
import base64
from app_icons import inspect_app
from ipa_archive import extract_ipa
import hmac
import tempfile
import uuid
from pathlib import Path
from storage import download_artifact
import subprocess
from http.server import ThreadingHTTPServer
from api import Service, handler

ORIGIN = "https://bcruz31.github.io"
ROUTES = {"/signing/" + x for x in ("start", "status", "2fa", "cancel", "ready", "preview")}

def storage_probe():
    checks = dict(r2_write='not_run', worker_retrieval='not_run', r2_delete='not_run', vault_configuration='failed')
    try:
        if len(base64.b64decode(os.environ.get('SIGNING_VAULT_KEY',''), validate=True)) == 32:
            checks['vault_configuration'] = 'passed'
    except (ValueError, TypeError):
        pass
    import boto3
    from botocore.config import Config
    client = boto3.client("s3", endpoint_url="https://3f06e212924ca5f493f4929284435c2c.r2.cloudflarestorage.com",
        aws_access_key_id=os.environ["R2_ACCESS_KEY_ID"], aws_secret_access_key=os.environ["R2_SECRET_ACCESS_KEY"],
        region_name="auto", config=Config(signature_version="s3v4", connect_timeout=5, read_timeout=10, retries={"max_attempts":1}))
    key = "imports/" + str(uuid.uuid4()) + ".ipa"
    value = os.urandom(32)
    try:
        checks["r2_write"] = "failed"
        client.put_object(Bucket="xtool112", Key=key, Body=value)
        checks["r2_write"] = "passed"
        checks["worker_retrieval"] = "failed"
        with tempfile.TemporaryDirectory() as d:
            target = Path(d)/"probe"
            download_artifact(key,target)
            if target.read_bytes() != value:
                raise RuntimeError("Storage mismatch")
            checks["worker_retrieval"] = "passed"
    except Exception:
        pass
    finally:
        checks["r2_delete"] = "failed"
        try:
            client.delete_object(Bucket="xtool112", Key=key)
            checks["r2_delete"] = "passed"
        except Exception:
            pass
    return checks

def make_handler(service, token, probe=storage_probe):
    class RenderHandler(handler(service, token)):
        def end_headers(self):
            if self.headers.get("Origin") == ORIGIN:
                self.send_header("Access-Control-Allow-Origin", ORIGIN)
                self.send_header("Vary", "Origin")
            super().end_headers()

        def do_GET(self):
            if self.path == "/health":
                return self.reply(200, {"ok": True})
            self.reply(404, {"error": "Not found"})

        def do_OPTIONS(self):
            if self.path not in ROUTES or self.headers.get("Origin") != ORIGIN:
                return self.reply(403, {"error": "Forbidden"})
            self.send_response(204)
            self.send_header("Access-Control-Allow-Methods", "POST, OPTIONS")
            self.send_header("Access-Control-Allow-Headers", "Authorization, Content-Type")
            self.end_headers()

        def do_POST(self):
            if self.path not in ROUTES:
                return self.reply(404, {"error": "Not found"})
            if self.headers.get("Origin") not in (None, ORIGIN):
                return self.reply(403, {"error": "Forbidden"})
            if self.path == "/signing/preview":
                if not hmac.compare_digest(self.headers.get("Authorization","").encode(), ("Bearer "+token).encode()):
                    return self.reply(401, {"error":"Unauthorized"})
                try:
                    self.connection.settimeout(10)
                    n=int(self.headers.get("Content-Length","0"))
                    if not 0<n<=4096: raise ValueError()
                    key=json.loads(self.rfile.read(n))["key"]
                    if not isinstance(key,str) or not re.fullmatch(r"imports/[0-9a-fA-F-]{36}\.ipa",key): raise ValueError()
                    with tempfile.TemporaryDirectory() as d:
                        source=Path(d)/"input.ipa"
                        download_artifact(key,source)
                        app=extract_ipa(source,Path(d)/"archive")
                        meta=inspect_app(app)
                        meta["icon"]=None
                        for name in sorted(meta["resources"]):
                            p=app/name
                            if name.endswith(".png") and p.stat().st_size<=1024*1024:
                                data=p.read_bytes()
                                if data.startswith(b"\x89PNG\r\n\x1a\n"):
                                    meta["icon"]="data:image/png;base64,"+base64.b64encode(data).decode("ascii")
                                    break
                        return self.reply(200,meta)
                except Exception:
                    return self.reply(422,{"error":"Preview unavailable"})
            if self.path == "/signing/ready":
                if not hmac.compare_digest(self.headers.get("Authorization","").encode(), ("Bearer "+token).encode()):
                    return self.reply(401, {"error":"Unauthorized"})
                try:
                    checks = probe()
                    if checks is None:
                        return self.reply(200, {"authentication":"passed","storage":"passed"})
                    storage_ok = all(checks[k] == "passed" for k in ("r2_write","worker_retrieval","r2_delete"))
                    ok = storage_ok and checks["vault_configuration"] == "passed"
                    return self.reply(200 if ok else 503, {"authentication":"passed","storage":"passed" if storage_ok else "failed","checks":checks})
                except Exception:
                    return self.reply(503, {"authentication":"passed","storage":"failed"})
            super().do_POST()
    return RenderHandler

if __name__ == "__main__":
    for key in ("SIGNING_API_TOKEN", "SIGNING_SERVICE_TOKEN"):
        if len(os.environ.get(key, "")) < 32:
            raise SystemExit("Missing or short " + key)
    for key in ("R2_ACCESS_KEY_ID", "R2_SECRET_ACCESS_KEY"):
        if not os.environ.get(key):
            raise SystemExit("Missing " + key)
    binary = os.environ["XTOOL_SIGNER_BINARY"]
    result = subprocess.run([binary, "--web-self-test"], capture_output=True, timeout=20, check=True)
    if b"self_test_passed" not in result.stdout:
        raise SystemExit("Native self-test failed")
    ThreadingHTTPServer(("0.0.0.0", int(os.environ.get("PORT", "10000"))),
                        make_handler(Service(binary), os.environ["SIGNING_API_TOKEN"])).serve_forever()
