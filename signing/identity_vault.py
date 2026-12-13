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
        return "identities/v1/" + hmac.new(self.key, b"identity:" + identity.encode(), hashlib.sha256).hexdigest()

    def save(self, identity, data):
        if not isinstance(data, bytes) or not 0 < len(data) <= 65536:
            raise ValueError("Invalid signing identity")
        path = self.location(identity)
        nonce = os.urandom(12)
        encrypted = b"XV1" + nonce + self.cipher.encrypt(nonce, data, path.encode())
        self.client.put_object(Bucket=self.bucket, Key=path, Body=encrypted,
                               ContentType="application/octet-stream")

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
