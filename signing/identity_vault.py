"""Encrypted identity records; callers must authenticate and isolate account/team scope."""

import hashlib
import hmac
import os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


class IdentityVault:
    def __init__(self, client, key, bucket="xtool112"):
        if len(key) != 32:
            raise ValueError("Expected 256-bit vault key")
        self.client, self.key, self.bucket = client, key, bucket
        self.cipher = AESGCM(key)

    def location(self, identity):
        if not isinstance(identity, str) or not 0 < len(identity.encode()) <= 1024:
            raise ValueError("Invalid identity")
        return (
            "identities/v1/"
            + hmac.new(
                self.key, b"identity:" + identity.encode(), hashlib.sha256
            ).hexdigest()
        )

    def save(self, identity, data):
        if not isinstance(data, bytes) or not 0 < len(data) <= 65536:
            raise ValueError("Invalid signing identity")
        path = self.location(identity)
        nonce = os.urandom(12)
        encrypted = b"XV1" + nonce + self.cipher.encrypt(nonce, data, path.encode())
        self.client.put_object(
            Bucket=self.bucket,
            Key=path,
            Body=encrypted,
            ContentType="application/octet-stream",
        )

    def load(self, identity):
        path = self.location(identity)
        try:
            obj = self.client.get_object(Bucket=self.bucket, Key=path)
        except self.client.exceptions.NoSuchKey:
            return None
        body = obj["Body"]
        try:
            data = body.read(65568)
        finally:
            body.close()
        if not 31 <= len(data) <= 65567 or data[:3] != b"XV1":
            raise ValueError("Invalid encrypted record")
        return self.cipher.decrypt(data[3:15], data[15:], path.encode())


class VaultConfigurationError(ValueError):
    """Safe diagnostic identifiers only."""


def configured_key():
    """Read only the dedicated Render secret. Never rotate or persist a new key."""
    import base64
    import re
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF

    raw = os.environ.get("SIGNING_VAULT_KEY")
    if raw is None:
        try:
            with open("/etc/secrets/SIGNING_VAULT_KEY", encoding="ascii") as f:
                raw = f.read(4097)
        except FileNotFoundError:
            raise VaultConfigurationError("missing") from None
        except (OSError, UnicodeError):
            raise VaultConfigurationError("unreadable") from None
    value = raw.strip().removeprefix("SIGNING_VAULT_KEY=").strip()
    if value[:1] in ("'", '"') and value[-1:] == value[:1]:
        value = value[1:-1].strip()
    if not value:
        raise VaultConfigurationError("empty")
    if len(value) > 4096:
        raise VaultConfigurationError("format")

    # Preserve every previously supported key byte-for-byte.
    encoded = "".join(value.split())
    if re.fullmatch(r"(?:hex:|0x)?[0-9a-fA-F]{64}", encoded):
        return bytes.fromhex(encoded[-64:])
    if re.fullmatch(r"(?:base64:)?[A-Za-z0-9+/_-]{43}=?", encoded):
        return base64.b64decode(
            encoded.removeprefix("base64:").rstrip("=") + "=",
            altchars=b"-_",
            validate=True,
        )

    # Render-generated random strings may be raw rather than encoded.
    # Fail closed for placeholders, truncated keys and malformed encoded values.
    if len(value) < 32:
        raise VaultConfigurationError("short")
    if (
        not re.fullmatch(r"[A-Za-z0-9_+/-]{32,256}={0,2}", value)
        or len(set(value)) < 12
        or len(value) not in (32, 48, 64, 86, 88, 96, 128, 256)
        or any(
            t in value.lower()
            for t in ("placeholder", "replace_me", "changeme", "your_key")
        )
    ):
        raise VaultConfigurationError("format")
    if len(value) == 32:
        return value.encode("ascii")
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=b"xtool-web/identity-vault/v1",
    ).derive(value.encode("ascii"))
