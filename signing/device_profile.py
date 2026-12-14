"""Temporary iOS Profile Service exchange. A UDID is a user input, never authentication."""

import plistlib
import re
import secrets
import subprocess
import threading
import time
import uuid

TTL = 480


def response_fields(body):
    # Verify CMS integrity, without assuming a trusted chain or device identity.
    # Only the one-time challenge authorizes submitting the form value.
    result = subprocess.run(
        ["openssl", "cms", "-verify", "-inform", "DER", "-noverify", "-binary"],
        input=body,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        env={"PATH": "/usr/bin:/bin"},
        timeout=5,
        check=True,
    )
    fields = plistlib.loads(result.stdout)
    challenge, udid = fields["CHALLENGE"], fields["UDID"]
    if not re.fullmatch(r"[A-Za-z0-9_-]{43}", challenge) or not re.fullmatch(
        r"(?:[0-9A-Fa-f]{8}-[0-9A-Fa-f]{16}|[0-9A-Fa-f]{40})", udid
    ):
        raise ValueError()
    return challenge, udid


class Profiles:
    def __init__(self):
        self.lock = threading.Lock()
        self.pending = {}

    def clear(self, login, challenge=None):
        with self.lock:
            entry = self.pending.get(login)
            if entry and (challenge is None or entry[0] == challenge):
                del self.pending[login]

    def begin(self, login):
        nonce = secrets.token_urlsafe(32)
        with self.lock:
            self.pending[login] = (nonce, time.monotonic() + TTL, None)
        timer = threading.Timer(TTL, self.clear, args=(login, nonce))
        timer.daemon = True
        timer.start()

    def download(self, login, origin):
        with self.lock:
            nonce, expires, value = self.pending[login]
            if expires <= time.monotonic() or value is not None:
                raise ValueError()
        return plistlib.dumps(
            {
                "PayloadType": "Profile Service",
                "PayloadVersion": 1,
                "PayloadUUID": str(uuid.uuid4()).upper(),
                "PayloadIdentifier": "com.onrender.xtool-signing.udid",
                "PayloadDisplayName": "XTool Web – UDID only",
                "PayloadOrganization": "XTool Web",
                "PayloadDescription": "Send this iPhone’s UDID to XTool Web to fill the device field. No device management.",
                "PayloadContent": {
                    "URL": origin + "/device/receive",
                    "DeviceAttributes": ["UDID"],
                    "Challenge": nonce,
                },
            }
        )

    def receive(self, nonce, udid, valid):
        with self.lock:
            for login, (key, expires, value) in self.pending.items():
                if (
                    secrets.compare_digest(key, nonce)
                    and value is None
                    and expires > time.monotonic()
                    and valid(login)
                ):
                    self.pending[login] = (key, expires, udid)
                    return
        raise ValueError()

    def take(self, login):
        with self.lock:
            entry = self.pending.get(login)
            if not entry or entry[1] <= time.monotonic():
                return {"state": "expired"}
            if entry[2] is None:
                return {"state": "waiting"}
            del self.pending[login]
            return {"state": "received", "udid": entry[2]}
