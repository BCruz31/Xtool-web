import tempfile
import unittest
import plistlib
from pathlib import Path
from app_icons import inspect_app, verify_icons


class IconTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.app = Path(tmp.name)
        (self.app / "Info.plist").write_bytes(
            plistlib.dumps(
                {
                    "CFBundleDisplayName": "LEGACY",
                    "CFBundleIdentifier": "com.example.legacy",
                    "CFBundleVersion": "1",
                    "CFBundleIcons": {
                        "CFBundlePrimaryIcon": {"CFBundleIconFiles": ["AppIcon"]}
                    },
                }
            )
        )
        (self.app / "AppIcon@2x.png").write_bytes(b"icon fixture")
        (self.app / "Assets.car").write_bytes(b"catalog fixture")

    def test_preserved(self):
        before = inspect_app(self.app)
        self.assertEqual(before["name"], "LEGACY")
        self.assertEqual(set(before["resources"]), {"AppIcon@2x.png", "Assets.car"})
        verify_icons(before, self.app)

    def test_changed(self):
        before = inspect_app(self.app)
        (self.app / "AppIcon@2x.png").write_bytes(b"changed")
        with self.assertRaises(ValueError):
            verify_icons(before, self.app)

    def test_removed(self):
        before = inspect_app(self.app)
        (self.app / "Assets.car").unlink()
        with self.assertRaises(ValueError):
            verify_icons(before, self.app)

    def test_original_png_and_delivery(self):
        import io
        from PIL import Image
        from unittest.mock import Mock
        from ipa_archive import package_ipa
        from return_storage import return_signed_ipa
        from app_icons import original_png

        self.assertIsNone(original_png(self.app, inspect_app(self.app)))
        data = io.BytesIO()
        Image.new("RGB", (32, 32)).save(data, format="PNG")
        (self.app / "AppIcon@2x.png").write_bytes(data.getvalue())
        self.assertEqual(original_png(self.app, inspect_app(self.app)), data.getvalue())
        with tempfile.TemporaryDirectory() as root:
            import shutil

            bundle = Path(root) / "archive/Payload/Example.app"
            shutil.copytree(self.app, bundle)
            info = plistlib.loads((bundle / "Info.plist").read_bytes())
            info["CFBundleExecutable"] = "Example"
            (bundle / "Info.plist").write_bytes(plistlib.dumps(info))
            (bundle / "Example").write_bytes(b"fixture")
            ipa = Path(root) / "example.ipa"
            package_ipa(Path(root) / "archive", ipa)
            client = Mock()
            client.head_object.return_value = {"ContentLength": ipa.stat().st_size}
            key = return_signed_ipa(ipa, client)
            self.assertEqual(client.put_object.call_args.kwargs["Key"], key + ".png")
            self.assertEqual(
                client.put_object.call_args.kwargs["Body"], data.getvalue()
            )
