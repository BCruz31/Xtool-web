import plistlib
import subprocess
import tempfile
import unittest
from unittest.mock import patch
from device_profile import Profiles, response_fields


class DeviceTests(unittest.TestCase):
    def test_exchange(self):
        profiles = Profiles()
        ticket = profiles.begin("owner")
        content = plistlib.loads(profiles.download(ticket, "https://example.org", bool))
        self.assertEqual(content["PayloadType"], "Profile Service")
        payload = content["PayloadContent"]
        self.assertEqual(set(payload), {"Challenge", "DeviceAttributes", "URL"})
        self.assertEqual(payload["DeviceAttributes"], ["UDID"])
        nonce = payload["Challenge"]
        udid = "00008110-123456789ABCDEF0"
        with tempfile.TemporaryDirectory() as tmp:
            subprocess.run(
                [
                    "openssl",
                    "req",
                    "-new",
                    "-x509",
                    "-newkey",
                    "rsa:2048",
                    "-nodes",
                    "-days",
                    "1",
                    "-subj",
                    "/CN=Fixture",
                    "-keyout",
                    "k",
                    "-out",
                    "c",
                ],
                cwd=tmp,
                check=True,
                stderr=subprocess.DEVNULL,
            )
            signed = subprocess.run(
                [
                    "openssl",
                    "cms",
                    "-sign",
                    "-binary",
                    "-nodetach",
                    "-outform",
                    "DER",
                    "-signer",
                    "c",
                    "-inkey",
                    "k",
                ],
                input=plistlib.dumps({"CHALLENGE": nonce, "UDID": udid}),
                cwd=tmp,
                check=True,
                stdout=subprocess.PIPE,
            ).stdout
            self.assertEqual(response_fields(signed), (nonce, udid))
            with self.assertRaises(subprocess.CalledProcessError):
                response_fields(signed.replace(udid.encode(), b"A" * len(udid)))
        for challenge, valid in [(nonce, False), ("wrong", True)]:
            with self.assertRaises(ValueError):
                profiles.receive(challenge, udid, lambda s: valid)
        profiles.receive(nonce, udid, lambda s: s == "owner")
        with self.assertRaises(ValueError):
            profiles.receive(nonce, udid, lambda s: True)
        self.assertEqual(profiles.take("other"), {"state": "expired"})
        self.assertEqual(profiles.take("owner")["udid"], udid)
        self.assertEqual(profiles.take("owner"), {"state": "expired"})

    def test_expiration_and_cancel(self):
        profiles = Profiles()
        ticket = profiles.begin("owner")
        self.assertEqual(profiles.take("owner"), {"state": "waiting"})
        with patch("device_profile.time.monotonic", return_value=10**12):
            self.assertEqual(profiles.take("owner"), {"state": "expired"})
        with self.assertRaises(ValueError):
            profiles.download(ticket, "https://example.org", lambda _: False)
        profiles.clear("owner")
        with self.assertRaises(ValueError):
            profiles.download(ticket, "https://example.org", bool)
