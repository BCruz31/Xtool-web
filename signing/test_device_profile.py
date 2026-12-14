import plistlib
import subprocess
import tempfile
import unittest
from unittest.mock import patch
from device_profile import Profiles, response_fields, read_response
from email.message import Message
from io import BytesIO


class DeviceTests(unittest.TestCase):
    def test_chunked(self):
        headers = Message()
        headers["Transfer-Encoding"] = "chunked"
        data = b"2\r\nab\r\n1\r\nc\r\n0\r\n\r\n"
        self.assertEqual(read_response(headers, BytesIO(data)), b"abc")
        for bad in (data[:-1], b"10001\r\n", b"-1\r\n"):
            with self.assertRaises(ValueError):
                read_response(headers, BytesIO(bad))
        headers["Content-Length"] = "3"
        with self.assertRaises(ValueError):
            read_response(headers, BytesIO(data))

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

            def sign(fields):
                return subprocess.run(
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
                    input=plistlib.dumps(fields),
                    cwd=tmp,
                    check=True,
                    stdout=subprocess.PIPE,
                ).stdout

            signed = sign({"CHALLENGE": nonce, "UDID": udid})
            self.assertEqual(response_fields(signed, nonce), udid)
            self.assertEqual(response_fields(sign({"UDID": udid}), nonce), udid)
            self.assertEqual(
                response_fields(
                    sign({"Challenge": nonce.encode(), "UDID": udid.encode()}), nonce
                ),
                udid,
            )
            with self.assertRaises(ValueError):
                response_fields(signed, "x" * 43)
            with self.assertRaises(subprocess.CalledProcessError):
                response_fields(signed.replace(udid.encode(), b"A" * len(udid)), nonce)
        for challenge, valid in [(nonce, False), ("wrong", True)]:
            with self.assertRaises(ValueError):
                profiles.receive(challenge, udid, lambda s: valid)
        receipt = profiles.receive(nonce, udid, lambda s: s == "owner")
        with self.assertRaises(ValueError):
            profiles.receive(nonce, udid, lambda s: True)
        self.assertEqual(profiles.take("other"), {"state": "expired"})
        self.assertEqual(profiles.take("owner")["udid"], udid)
        self.assertEqual(profiles.take("owner"), {"state": "expired"})

        self.assertEqual(profiles.redeem(receipt, bool)["udid"], udid)
        self.assertEqual(profiles.redeem(receipt, bool)["state"], "expired")

    def test_return_lifetime(self):
        profiles = Profiles()
        for action in ("logout", "expire", "replace", "cancel"):
            ticket = profiles.begin("owner")
            nonce = plistlib.loads(
                profiles.download(ticket, "https://example.org", bool)
            )["PayloadContent"]["Challenge"]
            receipt = profiles.receive(nonce, "a" * 40, bool)
            if action == "replace":
                profiles.begin("owner")
            if action == "cancel":
                profiles.clear("owner")
            with patch(
                "device_profile.time.monotonic",
                return_value=10**12 if action == "expire" else 0,
            ):
                self.assertEqual(
                    profiles.redeem(receipt, lambda _: action != "logout")["state"],
                    "expired",
                )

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
