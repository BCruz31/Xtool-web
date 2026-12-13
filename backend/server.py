"""Private single-user macOS build service. Run behind authenticated HTTPS proxy.
No Apple credentials accepted over HTTP. No arbitrary source or shell input.
"""
import os, hmac, tempfile, shutil, subprocess, threading
from pathlib import Path
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROOT = Path(__file__).resolve().parent.parent / "ota"
TOKEN = os.environ["XTOOL_API_TOKEN"]
if len(TOKEN) < 32:
    raise RuntimeError("Use a random token of at least 32 characters")
LOCK = threading.Lock()
FILES = ("Test.m", "Info.plist", "build.sh", "sign-local.sh")

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass
    def reply(self, status, body, kind="text/plain"):
        self.send_response(status)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(body)
    def do_POST(self):
        if not hmac.compare_digest(self.headers.get("Authorization", "").encode(), ("Bearer " + TOKEN).encode()):
            return self.reply(401, b"Unauthorized")
        if self.path not in ("/build/unsigned", "/build/signed"):
            return self.reply(404, b"Unknown endpoint")
        if self.headers.get("Transfer-Encoding") or self.headers.get("Content-Length", "0") != "0":
            return self.reply(400, b"No request body accepted")
        if not LOCK.acquire(blocking=False):
            return self.reply(409, b"Build already running")
        try:
            with tempfile.TemporaryDirectory(prefix="xtool-") as tmp:
                for name in FILES:
                    shutil.copyfile(ROOT / name, Path(tmp) / name)
                env = {k:v for k,v in os.environ.items() if k in ("PATH","HOME","TMPDIR","DEVELOPER_DIR","XTOOL_PROFILE","XTOOL_IDENTITY")}
                subprocess.run(["/bin/bash", "build.sh"], cwd=tmp, env=env, check=True, timeout=180, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                signed = self.path.endswith("/signed")
                if signed:
                    subprocess.run(["/bin/bash", "sign-local.sh"], cwd=tmp, env=env, check=True, timeout=180, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                artifact = Path(tmp)/"build"/("XToolTest-signed.ipa" if signed else "XToolTest-unsigned.ipa")
                self.reply(200, artifact.read_bytes(), "application/octet-stream")
        except (OSError, subprocess.SubprocessError):
            self.reply(500, b"Build failed; inspect host configuration")
        finally:
            LOCK.release()

if __name__ == "__main__":
    ThreadingHTTPServer(("127.0.0.1", 8765), Handler).serve_forever()
