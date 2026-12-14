"""Render TLS ingress adapter; existing signing API stays unchanged."""

import re
import os
import json
from device_profile import Profiles, response_fields, read_response
from preview import preview, PreviewError
import hmac
import tempfile
import uuid
from pathlib import Path
from storage import BUCKET, download_artifact, r2_client
import subprocess
from http.server import ThreadingHTTPServer
from api import Service, handler

import threading
import time
import secrets
from http.cookies import SimpleCookie
from urllib.parse import urlsplit, parse_qs
import owner_auth as auth
from identity_vault import IdentityVault, configured_key, VaultConfigurationError
from artifacts import inventory, upload, delivery, PART

STUDIO = Path(__file__).resolve().parent / "studio"
if not STUDIO.exists():
    STUDIO = STUDIO.parent.parent / "studio"
LOGIN = "__Host-xtool"
STATE = "__Host-xtool-state"
ROUTES = {
    "/signing/" + x
    for x in (
        "start",
        "team",
        "status",
        "2fa",
        "cancel",
        "ready",
        "preview",
        "inventory",
        "links",
    )
}
UPLOAD = {"/upload/" + x for x in ("start", "part", "abort", "complete")}


def storage_probe():
    checks = dict(
        r2_write="failed",
        r2_read="not_run",
        r2_delete="not_run",
        vault_configuration="failed",
    )
    client = r2_client()
    key = "imports/" + str(uuid.uuid4()) + ".ipa"
    value = os.urandom(32)
    try:
        client.put_object(Bucket="xtool112", Key=key, Body=value, IfNoneMatch="*")
        checks["r2_write"] = "passed"
        checks["r2_read"] = "failed"
        with tempfile.TemporaryDirectory() as d:
            if download_artifact(key, Path(d) / "probe", client).read_bytes() == value:
                checks["r2_read"] = "passed"
    except Exception:
        pass
    if checks["r2_write"] == "passed":
        checks["r2_delete"] = "failed"
        try:
            client.delete_object(Bucket="xtool112", Key=key)
            checks["r2_delete"] = "passed"
        except Exception:
            pass
    try:
        vault = IdentityVault(client, configured_key())
        checks["vault_configuration"] = "passed"
        identity = "probe:" + secrets.token_hex(32)
        checks["vault_write"] = "failed"
        vault.save(identity, value)
        checks["vault_write"] = "passed"
        try:
            checks["vault_read"] = "failed"
            if vault.load(identity) == value:
                checks["vault_read"] = "passed"
        finally:
            checks["vault_cleanup"] = "failed"
            client.delete_object(Bucket=vault.bucket, Key=vault.location(identity))
            checks["vault_cleanup"] = "passed"
    except VaultConfigurationError as exc:
        checks["vault_configuration"] = str(exc)
    except Exception:
        pass
    return checks


def make_handler(service, token, probe=storage_probe):
    sessions = auth.Sessions()
    profiles = Profiles()
    lock = threading.Lock()
    limits = {}
    tickets = {}

    class RenderHandler(handler(service, token)):
        timeout = 30

        def allowed(self, category, maximum):
            # Global bounds for this single-owner process, independent of proxy headers.
            with lock:
                now = time.monotonic()
                recent = [t for t in limits.get(category, []) if t > now - 60]
                if len(recent) >= maximum:
                    return False
                limits[category] = recent + [now]
                return True

        def end_headers(self):
            for key, value in {
                "Content-Security-Policy": "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; worker-src 'self'; style-src 'self'; img-src data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
                "X-Content-Type-Options": "nosniff",
                "X-Frame-Options": "DENY",
                "Strict-Transport-Security": "max-age=31536000",
                "Referrer-Policy": "same-origin",
                "Cross-Origin-Resource-Policy": "same-origin",
            }.items():
                self.send_header(key, value)
            super().end_headers()

        def cookie(self, name):
            try:
                return SimpleCookie(self.headers.get("Cookie", ""))[name].value
            except Exception:
                return ""

        def redirect(self, target, **cookies):
            self.send_response(303)
            self.send_header("Location", target)
            self.send_header("Cache-Control", "no-store")
            for name, value in cookies.items():
                age = (600 if name == STATE else 28800) if value else 0
                self.send_header(
                    "Set-Cookie",
                    f"{name}={value}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age={age}",
                )
            self.end_headers()

        def send_bytes(self, mime, body, status=200):
            self.send_response(status)
            self.send_header("Content-Type", mime)
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

        def do_HEAD(self):
            if self.path.startswith(("/file/", "/manifest/")):
                return self.do_GET()
            self.send_error(404)

        def stream(self, key):
            args = {"Bucket": BUCKET, "Key": key}
            if "Range" in self.headers and self.command != "HEAD":
                value = self.headers["Range"]
                if not re.fullmatch(
                    r"bytes=(?:[0-9]{1,10}-[0-9]{0,10}|-[0-9]{1,10})", value
                ):
                    return self.send_error(416)
                args["Range"] = value
            try:
                client = r2_client()
                obj = (
                    client.head_object(**args)
                    if self.command == "HEAD"
                    else client.get_object(**args)
                )
            except Exception:
                return self.send_error(416 if "Range" in args else 502)
            body = obj.get("Body")
            try:
                self.send_response(206 if "ContentRange" in obj else 200)
                if "ContentRange" in obj:
                    self.send_header("Content-Range", obj["ContentRange"])
                self.send_header("Accept-Ranges", "bytes")
                self.send_header("Cache-Control", "no-store")
                self.send_header("Content-Length", str(obj["ContentLength"]))
                if key.endswith(".png"):
                    self.send_header("Content-Type", "image/png")
                else:
                    self.send_header("Content-Type", "application/octet-stream")
                    self.send_header(
                        "Content-Disposition", 'attachment; filename="XTool-signed.ipa"'
                    )
                self.end_headers()
                if body is not None:
                    while chunk := body.read(256 * 1024):
                        self.wfile.write(chunk)
            finally:
                if body is not None:
                    body.close()

        def do_GET(self):
            path = urlsplit(self.path).path
            if path == "/health":
                return self.reply(
                    200,
                    {"ok": True, "revision": os.getenv("RENDER_GIT_COMMIT", "")[:12]},
                )
            login = self.cookie(LOGIN)
            match = re.fullmatch(
                r"/device/([A-Za-z0-9_-]{43})/xtool[.]mobileconfig", path
            )
            if path == "/device/xtool.mobileconfig":
                return self.redirect("/#device-return")
            if match:
                try:
                    profile = profiles.download(match[1], auth.ORIGIN, sessions.valid)
                except (KeyError, ValueError):
                    return self.send_bytes(
                        "text/plain; charset=utf-8",
                        b"Profile link expired. Return to the original XTool tab, cancel detection and tap Detect my UDID again.",
                        410,
                    )
                return self.send_bytes("application/x-apple-aspen-config", profile)
            if path in ("/auth/github", "/auth/github/callback"):
                if not self.allowed("oauth", 30):
                    return self.reply(429, {"error": "Try again in a minute"})
                try:
                    if path == "/auth/github":
                        state = sessions.begin()
                        return self.redirect(
                            auth.authorization_url(state), **{STATE: state}
                        )
                    args = parse_qs(urlsplit(self.path).query, max_num_fields=10)
                    (state,) = args["state"]
                    if not hmac.compare_digest(
                        state, self.cookie(STATE)
                    ) or not sessions.consume(state):
                        raise PermissionError()
                    (code,) = args["code"]
                    if "error" in args or len(code) > 512:
                        raise PermissionError()
                    new = sessions.login(auth.github_profile(code))
                    sessions.logout(login)
                    return self.redirect("/", **{LOGIN: new, STATE: ""})
                except Exception:
                    return self.redirect("/?failed", **{STATE: ""})
            if path.startswith(("/manifest/", "/file/")):
                with lock:
                    expires, body = tickets.get(path, (0, None))
                if expires > time.monotonic():
                    if path.startswith("/file/"):
                        return self.stream(body)
                    return self.send_bytes("application/xml", body)
                return self.reply(404, {"error": "Link expired"})
            if path == "/":
                file = (
                    "owner.html"
                    if sessions.valid(login)
                    else "failed.html" if self.path == "/?failed" else "login.html"
                )
                return self.send_bytes(
                    "text/html; charset=utf-8", (STUDIO / file).read_bytes()
                )
            if path == "/studio.css":
                return self.send_bytes("text/css", (STUDIO / "studio.css").read_bytes())
            if path in (
                "/ocr/tesseract.min.js",
                "/ocr/worker.min.js",
                "/ocr/tesseract-core-lstm.wasm.js",
                "/ocr/eng.traineddata.gz",
            ) and sessions.valid(login):
                return self.send_bytes(
                    (
                        "text/javascript"
                        if path.endswith(".js")
                        else "application/octet-stream"
                    ),
                    (STUDIO / path[1:]).read_bytes(),
                )
            if path == "/studio.js" and sessions.valid(login):
                return self.send_bytes(
                    "text/javascript", (STUDIO / "studio.js").read_bytes()
                )
            self.reply(404, {"error": "Not found"})

        def do_POST(self):
            path = self.path
            callback = re.fullmatch(r"/device/receive/([a-f0-9]{64})", path)
            if callback:
                self.close_connection = True
                if not self.allowed("device-receive", 20):
                    return self.reply(429, {"error": "Try again later"})
                try:
                    nonce = profiles.resolve(callback[1], sessions.valid)
                except ValueError:
                    return self.reply(410, {"error": "Start detection again"})
                try:
                    body = read_response(self.headers, self.rfile)
                except (ValueError, OSError):
                    return self.reply(400, {"error": "Incomplete device response"})
                try:
                    udid = response_fields(body, nonce)
                except subprocess.SubprocessError:
                    return self.reply(
                        415, {"error": "Could not verify device signature"}
                    )
                except Exception:
                    return self.reply(422, {"error": "Invalid device fields"})
                try:
                    receipt = profiles.receive(nonce, udid, sessions.valid)
                except ValueError:
                    return self.reply(410, {"error": "Start detection again"})
                self.send_response(301)
                self.send_header("Location", auth.ORIGIN + "/#device-return=" + receipt)
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                return
            if path not in ROUTES | UPLOAD | {
                "/logout",
                "/device/begin",
                "/device/result",
                "/device/cancel",
            }:
                return self.reply(404, {"error": "Not found"})
            login = self.cookie(LOGIN)
            backend = (
                path in ROUTES
                and "Origin" not in self.headers
                and hmac.compare_digest(
                    self.headers.get("Authorization", "").encode(),
                    ("Bearer " + token).encode(),
                )
            )
            if not backend:
                if not sessions.valid(login):
                    return self.reply(401, {"error": "Sign in again"})
                # Browser-only custom header forces preflight. No CORS origins permitted.
                if (
                    self.headers.get("Origin") != auth.ORIGIN
                    or self.headers.get("X-XTool-CSRF") != "1"
                ):
                    return self.reply(403, {"error": "Forbidden"})
            if path == "/logout":
                profiles.clear(login)
                sessions.logout(login)
                return self.redirect("/", **{LOGIN: ""})
            if not self.allowed(
                path,
                {
                    "/device/begin": 5,
                    "/signing/start": 5,
                    "/signing/ready": 6,
                    "/signing/2fa": 8,
                    "/signing/links": 12,
                    "/signing/preview": 60,
                }.get(path, 180),
            ):
                return self.reply(429, {"error": "Try again in a minute"})
            try:
                size = int(self.headers["Content-Length"])
                if not 0 < size <= (PART if path == "/upload/part" else 32768):
                    raise ValueError()
                body = self.rfile.read(size)
                if len(body) != size:
                    raise ValueError()
                action = path.rsplit("/", 1)[1]
                if path in UPLOAD:
                    return self.reply(
                        200, upload(r2_client(), login, action, self.headers, body)
                    )
                data = json.loads(body)
                if not isinstance(data, dict):
                    raise ValueError()
                if path == "/device/begin":
                    ticket = profiles.begin(login)
                    return self.reply(
                        200,
                        {
                            "state": "waiting",
                            "profile": f"/device/{ticket}/xtool.mobileconfig",
                        },
                    )
                if path == "/device/result":
                    if "receipt" in data:
                        return self.reply(
                            200, profiles.redeem(data["receipt"], sessions.valid)
                        )
                    return self.reply(200, profiles.take(login))
                if path == "/device/cancel":
                    profiles.clear(login)
                    return self.reply(200, {"state": "canceled"})
                if action == "ready":
                    checks = probe() or {}
                    storage = all(
                        v == "passed" for k, v in checks.items() if k.startswith("r2_")
                    )
                    return self.reply(
                        200 if all(v == "passed" for v in checks.values()) else 503,
                        {
                            "authentication": "passed",
                            "storage": "passed" if storage else "failed",
                            "checks": checks,
                        },
                    )
                if action == "inventory":
                    return self.reply(200, inventory(r2_client(), data.get("cursor")))
                if action == "preview":
                    try:
                        meta = preview(r2_client(), data["key"])
                    except PreviewError as exc:
                        return self.reply(422, {"preview_error": str(exc)})
                    return self.reply(200, meta)
                if action == "links":
                    job = service.action("status", data)
                    if not job["done"] or job["stage"] != "complete":
                        raise ValueError()
                    # S3 presigned URLs include the R2 access key ID. Keep it server-side.
                    files = {}

                    def link(key):
                        path = "/file/" + secrets.token_urlsafe(32) + Path(key).suffix
                        files[path] = key
                        return auth.ORIGIN + path

                    url, manifest = delivery(r2_client(), job["key"], link)
                    path = "/manifest/" + secrets.token_urlsafe(32) + ".plist"
                    with lock:
                        now = time.monotonic()
                        for old in list(tickets):
                            if tickets[old][0] <= now:
                                del tickets[old]
                        tickets[path] = (now + 300, manifest)
                        for filename, key in files.items():
                            tickets[filename] = (now + 600, key)
                    return self.reply(
                        200, {"download": url, "manifest": auth.ORIGIN + path}
                    )
                result = (
                    {"id": service.start(data)}
                    if action == "start"
                    else service.action(action, data)
                )
                if not backend:
                    result.pop("key", None)
                self.reply(200, result)
            except Exception:
                if path == "/signing/ready":
                    return self.reply(
                        503, {"authentication": "passed", "storage": "failed"}
                    )
                self.reply(422, {"error": "Operation failed"})

    return RenderHandler


if __name__ == "__main__":
    for key in ("SIGNING_API_TOKEN",):
        if len(os.environ.get(key, "")) < 32:
            raise SystemExit("Missing or short " + key)
    for key in ("R2_ACCESS_KEY_ID", "R2_SECRET_ACCESS_KEY"):
        if not os.environ.get(key):
            raise SystemExit("Missing " + key)
    binary = os.environ["XTOOL_SIGNER_BINARY"]
    result = subprocess.run(
        [binary, "--web-self-test"], capture_output=True, timeout=20, check=True
    )
    if b"self_test_passed" not in result.stdout:
        raise SystemExit("Native self-test failed")
    ThreadingHTTPServer(
        ("0.0.0.0", int(os.environ.get("PORT", "10000"))),
        make_handler(Service(binary), os.environ["SIGNING_API_TOKEN"]),
    ).serve_forever()
