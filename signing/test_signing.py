import unittest
import tempfile
import zipfile
import plistlib
import stat
from pathlib import Path
from ipa_archive import extract_ipa, package_ipa
from session import sign_session

class ArchiveTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.ipa = self.root / "input.ipa"
    def fixture(self, extra=None):
        with zipfile.ZipFile(self.ipa, "w") as z:
            z.writestr("Payload/Test.app/Info.plist", plistlib.dumps({"CFBundleExecutable":"Test"}))
            z.writestr("Payload/Test.app/Test", b"fixture")
            if extra is not None:
                z.writestr(extra, b"bad")
    def test_roundtrip(self):
        self.fixture()
        app = extract_ipa(self.ipa, self.root / "extract")
        self.assertTrue(app.joinpath("Test").stat().st_mode & stat.S_IXUSR)
        out = self.root / "output.ipa"
        package_ipa(self.root / "extract", out)
        with zipfile.ZipFile(out) as z:
            self.assertIsNone(z.testzip())
            self.assertEqual(z.read("Payload/Test.app/Test"), b"fixture")
    def test_traversal(self):
        self.fixture("../escape")
        with self.assertRaises(ValueError):
            extract_ipa(self.ipa, self.root / "extract")
        self.assertFalse((self.root / "escape").exists())
    def test_symlink(self):
        info = zipfile.ZipInfo("Payload/Test.app/link")
        info.create_system = 3
        info.external_attr = (stat.S_IFLNK | 0o777) << 16
        self.fixture(info)
        with self.assertRaises(ValueError):
            extract_ipa(self.ipa, self.root / "extract")
    def test_existing_output(self):
        self.fixture()
        extract_ipa(self.ipa, self.root / "extract")
        out = self.root / "output.ipa"
        out.write_bytes(b"keep")
        with self.assertRaises(FileExistsError):
            package_ipa(self.root / "extract", out)
        self.assertEqual(out.read_bytes(), b"keep")
    def test_session_mock(self):
        self.fixture()
        mock = self.root / "mock"
        mock.write_text("""#!/usr/bin/env python3
import json
from pathlib import Path
r=json.loads(input())
print('XTOOL_WEB {"event":"two_factor_required"}',flush=True)
assert input()=="123456"
p=Path(r["appPath"])
(p/"embedded.mobileprovision").write_bytes(b"mock")
(p/"_CodeSignature").mkdir()
(p/"_CodeSignature"/"CodeResources").write_bytes(b"mock")
print('XTOOL_WEB {"event":"signed"}',flush=True)
""")
        mock.chmod(0o700)
        events=[]
        sign_session(mock,self.ipa,self.root/"signed.ipa",{"appleID":"fixture","password":"fixture","udid":"fixture","deviceName":"fixture"},events.append,lambda:"123456",vault=object())
        self.assertEqual(events,["two_factor_required","signed","packaging","packaged"])

if __name__ == "__main__":
    unittest.main()
