import base64
import io
import os
import plistlib
import unittest
import zipfile
from unittest.mock import patch
from PIL import Image
from identity_vault import configured_key
from preview import preview
from test_direct_r2 import KEY


class PreviewTests(unittest.TestCase):
    def test_encodings_preserve_key(self):
        key = bytes(range(225, 256)) + b"\xff"
        for encoded in (
            base64.b64encode(key).decode(),
            base64.urlsafe_b64encode(key).decode().rstrip("="),
            key.hex(),
        ):
            with patch.dict(os.environ, SIGNING_VAULT_KEY=' "' + encoded + '" '):
                self.assertEqual(configured_key(), key)
        with patch.dict(os.environ, SIGNING_VAULT_KEY="bad"):
            with self.assertRaises(ValueError):
                configured_key()

    def test_ranges_and_icon(self):
        data = io.BytesIO()
        icon = io.BytesIO()
        Image.new("RGB", (32, 32)).save(icon, format="PNG")
        with zipfile.ZipFile(data, "w") as archive:
            prefix = "Payload/Example.app/"
            archive.writestr(
                prefix + "Info.plist",
                plistlib.dumps(dict(CFBundleName="Example", CFBundleIconFile="Icon")),
            )
            archive.writestr(prefix + "Icon@2x.png", icon.getvalue())
            archive.writestr(prefix + "Example", bytes(2**21))

        class Client:
            total = 0

            def head_object(self, **kwargs):
                return {"ContentLength": len(data.getvalue()), "ETag": "v1"}

            def get_object(self, Range, IfMatch, **kwargs):
                assert IfMatch == "v1"
                start, stop = map(int, Range[6:].split("-"))
                self.total += stop - start + 1
                return {"Body": io.BytesIO(data.getvalue()[start : stop + 1])}

        client = Client()
        result = preview(client, KEY)
        self.assertEqual(result["name"], "Example")
        self.assertEqual(
            base64.b64decode(result["icon"].split(",")[1]), icon.getvalue()
        )
        self.assertLess(client.total, 512 * 1024)
        with self.assertRaises(ValueError):
            preview(client, "identities/v1/example")

    def test_render_key_sources(self):
        from identity_vault import VaultConfigurationError
        from unittest.mock import mock_open

        key = "abcdefghijklmnop0123456789ABCDEF"
        for raw in (
            key,
            'SIGNING_VAULT_KEY="' + key + '"',
            "hex:" + key.encode().hex(),
            "base64:" + base64.b64encode(key.encode()).decode(),
        ):
            with patch.dict(os.environ, SIGNING_VAULT_KEY=raw):
                self.assertEqual(configured_key(), key.encode())
        with patch.dict(os.environ, {}, clear=True), patch(
            "builtins.open", mock_open(read_data=key)
        ):
            self.assertEqual(configured_key(), key.encode())
        with patch.dict(os.environ, {}, clear=True), patch(
            "builtins.open", side_effect=FileNotFoundError
        ):
            with self.assertRaisesRegex(VaultConfigurationError, "missing"):
                configured_key()
        with patch.dict(os.environ, SIGNING_VAULT_KEY=key + key):
            self.assertEqual(len(configured_key()), 32)
            self.assertEqual(configured_key(), configured_key())
        for value, reason in [
            ("", "empty"),
            ("fixture", "short"),
            ("x" * 32, "format"),
        ]:
            with patch.dict(os.environ, SIGNING_VAULT_KEY=value):
                with self.assertRaisesRegex(VaultConfigurationError, reason):
                    configured_key()

    def test_download_fallback_and_diagnostics(self):
        from preview import PreviewError
        from unittest.mock import Mock

        data = io.BytesIO()
        with zipfile.ZipFile(data, "w") as z:
            z.writestr(
                "Payload/Example.app/Info.plist",
                plistlib.dumps({"CFBundleVersion": "1"}),
            )
        client = Mock()
        client.head_object.side_effect = OSError("range unavailable")

        def setup(blob):
            client.get_object.return_value = {
                "ContentLength": len(blob),
                "Body": io.BytesIO(blob),
            }

        setup(data.getvalue())
        self.assertEqual(preview(client, KEY)["name"], "Example")
        setup(b"broken")
        with self.assertRaisesRegex(PreviewError, "zip"):
            preview(client, KEY)
        client.get_object.side_effect = OSError("hidden")
        with self.assertRaisesRegex(PreviewError, "^read$"):
            preview(client, KEY)
        client.delete_object.assert_not_called()
