"""Single-job signing session, intended for a trusted local parent process."""
import json
import base64
from identity_vault import IdentityVault, configured_key
import os
import signal
import threading
import subprocess
import tempfile
from pathlib import Path
from app_icons import inspect_app, verify_icons
from ipa_archive import extract_ipa, package_ipa

def sign_session(binary, source, output, credentials, on_event, get_code, cancel=None, timeout=300, vault=None):
    # The caller must authenticate the user, obtain device-registration consent,
    # enforce a deadline, and provide trusted local paths.
    if vault is None:
        from storage import r2_client
        vault = IdentityVault(r2_client(), configured_key())
    account = credentials["appleID"].strip().casefold()
    output = Path(output).resolve()
    if output.exists():
        raise FileExistsError(output)
    with tempfile.TemporaryDirectory(prefix="xtool-sign-") as directory:
        root = Path(directory) / "archive"
        app = extract_ipa(source, root)
        icons = inspect_app(app)
        request = {k: credentials[k] for k in ("appleID", "password", "udid", "deviceName")}
        request["teamID"] = credentials.get("teamID")
        request["appPath"] = str(app)
        with subprocess.Popen([str(Path(binary).resolve())], stdin=subprocess.PIPE,
                              stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                              text=True, cwd=directory, start_new_session=True,
                              env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": directory, "LANG": "C.UTF-8"}) as proc:
            done = threading.Event()
            def terminate():
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
            def monitor():
                import time
                deadline = time.monotonic() + timeout
                while not done.wait(0.1):
                    if time.monotonic() >= deadline or (cancel is not None and cancel.is_set()):
                        terminate()
                        return
            watcher = threading.Thread(target=monitor, daemon=True)
            watcher.start()
            signed = False
            try:
                proc.stdin.write(json.dumps(request) + "\n")
                proc.stdin.flush()
                request.clear()
                for line in proc.stdout:
                    if not line.startswith("XTOOL_WEB "):
                        continue
                    event = json.loads(line[len("XTOOL_WEB "):])
                    name = event.get("event")
                    if name in {"identity_load", "identity_save"}:
                        identity = event.get("identity")
                        if not isinstance(identity, str) or not 0 < len(identity) <= 256:
                            raise ValueError("Invalid signing identity")
                        scope = json.dumps([account, identity], separators=(",", ":"))
                        if name == "identity_load":
                            record = vault.load(scope)
                            reply = "missing" if record is None else base64.b64encode(record).decode("ascii")
                        else:
                            vault.save(scope, base64.b64decode(event["data"], validate=True))
                            reply = "saved"
                        proc.stdin.write(reply + "\n")
                        proc.stdin.flush()
                        continue
                    if name == "revocation_blocked":
                        on_event(name)
                        raise RuntimeError("Certificate replacement blocked")
                    if name == "device_required":
                        labels = json.loads(event["labels"])
                        if not isinstance(labels, list) or not all(isinstance(v, str) and len(v) <= 512 for v in labels):
                            raise ValueError("Invalid device list")
                        on_event(name, devices=labels, lookup_failed=event.get("lookup") == "failed")
                        choice = get_code()
                        if not isinstance(choice, str) or not choice.isascii() or not choice.isprintable():
                            raise ValueError("Device selection canceled")
                        proc.stdin.write(choice + "\n")
                        proc.stdin.flush()
                        continue
                    if name == "team_required":
                        teams = event["ids"].split(",")
                        if not all(t.isascii() and t.isalnum() and len(t)<=64 for t in teams):
                            raise ValueError("Invalid personal teams")
                        on_event(name, teams)
                        choice = get_code()
                        if choice not in teams:
                            raise ValueError("Invalid team selection")
                        proc.stdin.write(choice + "\n")
                        proc.stdin.flush()
                        continue
                    if name not in {"finding_devices", "authenticating", "two_factor_required", "authenticated",
                                    "provisioning", "provisioned", "signed", "failed"}:
                        continue
                    on_event(name)
                    if name == "two_factor_required":
                        code = get_code()
                        if not isinstance(code, str) or len(code) != 6 or not code.isascii() or not code.isdigit():
                            raise ValueError("Verification canceled")
                        proc.stdin.write(code + "\n")
                        proc.stdin.flush()
                    elif name == "signed":
                        signed = True
                if proc.wait() != 0 or not signed:
                    raise RuntimeError("Signing failed")
                if not (app / "embedded.mobileprovision").is_file() or not (app / "_CodeSignature" / "CodeResources").is_file():
                    raise RuntimeError("Missing signing output")
                verify_icons(icons, app)
                on_event("packaging")
                package_ipa(root, output)
                on_event("packaged")
            finally:
                done.set()
                if proc.poll() is None:
                    terminate()
                    proc.wait()
                watcher.join()
