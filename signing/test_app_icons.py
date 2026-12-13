import tempfile
import unittest
import plistlib
from pathlib import Path
from app_icons import inspect_app, verify_icons

class IconTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.app=Path(tmp.name)
        (self.app/"Info.plist").write_bytes(plistlib.dumps({
            "CFBundleDisplayName":"LEGACY","CFBundleIdentifier":"com.example.legacy",
            "CFBundleVersion":"1","CFBundleIcons":{"CFBundlePrimaryIcon":{"CFBundleIconFiles":["AppIcon"]}}}))
        (self.app/"AppIcon@2x.png").write_bytes(b"icon fixture")
        (self.app/"Assets.car").write_bytes(b"catalog fixture")
    def test_preserved(self):
        before=inspect_app(self.app)
        self.assertEqual(before["name"],"LEGACY")
        self.assertEqual(set(before["resources"]),{"AppIcon@2x.png","Assets.car"})
        verify_icons(before,self.app)
    def test_changed(self):
        before=inspect_app(self.app)
        (self.app/"AppIcon@2x.png").write_bytes(b"changed")
        with self.assertRaises(ValueError): verify_icons(before,self.app)
    def test_removed(self):
        before=inspect_app(self.app)
        (self.app/"Assets.car").unlink()
        with self.assertRaises(ValueError): verify_icons(before,self.app)
