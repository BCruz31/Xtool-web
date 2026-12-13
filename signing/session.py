"""Single-job signing session, intended for a trusted local parent process."""
import json
import os
import signal
import threading
import subprocess
import tempfile
from pathlib import Path
from ipa_archive import extract_ipa, package_ipa

def sign_session(binary, source, output, credentials, on_event, get_code, cancel=None, timeout=300):
    # The caller must authenticate the user, obtain device-registration consent,
    # enforce a deadline, and provide trusted local paths.
    output = Path(output).resolve()
    if output.exists():
        raise FileExistsError(output)
    with tempfile.TemporaryDirectory(prefix="xtool-sign-") as directory:
        root = Path(directory) / "archive"
        app = extract_ipa(source, root)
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
                    if name not in {"authenticating", "two_factor_required", "authenticated",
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
                on_event("packaging")
                package_ipa(root, output)
                on_event("packaged")
            finally:
                done.set()
                if proc.poll() is None:
                    terminate()
                    proc.wait()
                watcher.join()
