"""Private R2 input transfer for the native signing runtime."""
import os
import re
import urllib.request
from pathlib import Path

MAX_BYTES = 512 * 1024**2
ENDPOINT = "https://xtool-import.earth2city.workers.dev/internal/signing/artifact"

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None

def download_artifact(key, destination):
    if not re.fullmatch(r"imports/[0-9a-fA-F-]{36}\.ipa", key):
        raise ValueError("Invalid artifact key")
    token = os.environ.get("SIGNING_SERVICE_TOKEN", "")
    if len(token) < 32:
        raise RuntimeError("Signing storage not configured")
    from urllib.parse import urlencode
    request = urllib.request.Request(ENDPOINT + "?" + urlencode({"key":key}),
        headers={"Authorization":"Bearer " + token})
    opener = urllib.request.build_opener(NoRedirect())
    destination = Path(destination)
    created = False
    try:
        with opener.open(request, timeout=30) as response:
            length = int(response.headers["Content-Length"])
            if not 0 < length <= MAX_BYTES:
                raise ValueError("Invalid artifact size")
            with destination.open("xb") as output:
                created = True
                total = 0
                while chunk := response.read(1024 * 1024):
                    total += len(chunk)
                    if total > length:
                        raise ValueError("Artifact size mismatch")
                    output.write(chunk)
                if total != length:
                    raise ValueError("Incomplete artifact")
        return destination
    except Exception:
        if created:
            destination.unlink(missing_ok=True)
        raise
