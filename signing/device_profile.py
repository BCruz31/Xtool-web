"""Temporary iOS Profile Service exchange. A UDID is a user input, never authentication."""

import hashlib
import plistlib
import re
import secrets
import subprocess
import threading
import time
import uuid

TTL = 480


def callback_id(nonce):
    return hashlib.sha256(nonce.encode("ascii")).hexdigest()


def read_response(headers, stream):
    limit = 65536
    lengths = headers.get_all("Content-Length", [])
    encodings = headers.get_all("Transfer-Encoding", [])

    def read_exact(size):
        data = stream.read(size)
        if len(data) != size:
            raise ValueError()
        return data

    if not encodings:
        if len(lengths) != 1 or not re.fullmatch("[0-9]{1,6}", lengths[0]):
            raise ValueError()
        size = int(lengths[0])
        if not 0 < size <= limit:
            raise ValueError()
        return read_exact(size)
    if lengths or len(encodings) != 1 or encodings[0].lower() != "chunked":
        raise ValueError()
    body = bytearray()
    for _ in range(257):
        line = stream.readline(16)
        if not re.fullmatch(rb"[a-fA-F0-9]{1,8}\r\n", line):
            raise ValueError()
        size = int(line, 16)
        if len(body) + size > limit:
            raise ValueError()
        body.extend(read_exact(size))
        if read_exact(2) != b"\r\n":
            raise ValueError()
        if not size:
            if not body:
                raise ValueError()
            return bytes(body)
    raise ValueError()


def response_fields(body, expected):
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
    # The profile-specific callback already identifies a pending exchange.
    # When iOS echoes the challenge, require it to match as well.
    for key in ("CHALLENGE", "Challenge"):
        if key in fields:
            value = fields[key]
            if isinstance(value, bytes):
                value = value.decode("ascii")
            if not isinstance(value, str) or not secrets.compare_digest(
                value, expected
            ):
                raise ValueError()
    udid = fields["UDID"]
    if isinstance(udid, bytes):
        udid = udid.decode("ascii")
    if not re.fullmatch(r"(?:[0-9A-Fa-f]{8}-[0-9A-Fa-f]{16}|[0-9A-Fa-f]{40})", udid):
        raise ValueError()
    return udid


class Profiles:
    def __init__(self):
        self.lock = threading.Lock()
        self.pending = {}
        self.downloads = {}
        self.returns = {}

    def clear(self, login, challenge=None):
        with self.lock:
            receipt = self.returns.get(login)
            if receipt and (challenge is None or receipt[0] == challenge):
                del self.returns[login]
            entry = self.pending.get(login)
            if entry and (challenge is None or entry[0] == challenge):
                del self.pending[login]
                self.downloads.pop(login, None)

    def begin(self, login):
        nonce = secrets.token_urlsafe(32)
        ticket = secrets.token_urlsafe(32)
        with self.lock:
            self.returns.pop(login, None)
            self.downloads[login] = (ticket, time.monotonic() + 120)
            self.pending[login] = (nonce, time.monotonic() + TTL, None)
        timer = threading.Timer(TTL, self.clear, args=(login, nonce))
        timer.daemon = True
        timer.start()
        return ticket

    def download(self, ticket, origin, valid):
        # iOS may fetch the same URL again in a separate cookie jar.
        with self.lock:
            for login, (key, deadline) in self.downloads.items():
                if secrets.compare_digest(key, ticket):
                    if deadline <= time.monotonic() or not valid(login):
                        raise ValueError()
                    break
            else:
                raise ValueError()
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
                    "URL": origin + "/device/receive/" + callback_id(nonce),
                    "DeviceAttributes": ["UDID"],
                    "Challenge": nonce,
                },
            }
        )

    def resolve(self, token, valid):
        with self.lock:
            for login, (nonce, expires, value) in self.pending.items():
                if (
                    value is None
                    and expires > time.monotonic()
                    and secrets.compare_digest(callback_id(nonce), token)
                    and valid(login)
                ):
                    return nonce
        raise ValueError()

    def receive(self, nonce, udid, valid):
        with self.lock:
            for login, (key, expires, value) in self.pending.items():
                if (
                    secrets.compare_digest(key, nonce)
                    and value is None
                    and expires > time.monotonic()
                    and valid(login)
                ):
                    self.downloads.pop(login, None)
                    self.pending[login] = (key, expires, udid)
                    # Settings may reopen Studio in another browser after
                    # the initiating tab has already collected its result.
                    receipt = secrets.token_urlsafe(32)
                    self.returns[login] = (key, expires, receipt, udid)
                    return receipt
        raise ValueError()

    def redeem(self, receipt, valid):
        # Called only after owner authentication and CSRF validation.
        if isinstance(receipt, str) and re.fullmatch(r"[A-Za-z0-9_-]{43}", receipt):
            with self.lock:
                for login, (_, expires, key, udid) in self.returns.items():
                    if secrets.compare_digest(key, receipt):
                        del self.returns[login]
                        if expires > time.monotonic() and valid(login):
                            return {"state": "received", "udid": udid}
                        break
        return {"state": "expired"}

    def take(self, login):
        with self.lock:
            entry = self.pending.get(login)
            if not entry or entry[1] <= time.monotonic():
                return {"state": "expired"}
            if entry[2] is None:
                return {"state": "waiting"}
            del self.pending[login]
            return {"state": "received", "udid": entry[2]}
