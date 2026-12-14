import tempfile
import unittest
import zipfile
import plistlib
from pathlib import Path
from session import sign_session
from identity_vault import IdentityVault
from test_identity_vault import FakeR2

class IdentitySessionTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.source = self.root / "input.ipa"
        with zipfile.ZipFile(self.source,"w") as z:
            z.writestr("Payload/Test.app/Info.plist",plistlib.dumps({"CFBundleExecutable":"Test"}))
            z.writestr("Payload/Test.app/Test",b"fixture")
        self.r2 = FakeR2()
        self.vault = IdentityVault(self.r2,b"k"*32)
        self.mock = self.root / "signer"
        self.mock.write_text("""#!/usr/bin/env python3
import json
from pathlib import Path
r=json.loads(input())
def emit(event,**fields):
    print("XTOOL_WEB "+json.dumps(dict(event=event,**fields)),flush=True)
if not r["udid"]:
    emit("finding_devices")
    emit("device_required", labels=json.dumps(["Phone"]), lookup="ok")
    assert input()=="index:0"
emit("identity_load",identity="team-a")
reply=input()
if reply=="missing":
    emit("identity_save",identity="team-a",data="c2lnbmluZy1pZGVudGl0eQ==")
    assert input()=="saved"
else:
    assert reply=="c2lnbmluZy1pZGVudGl0eQ=="
p=Path(r["appPath"])
(p/"embedded.mobileprovision").write_bytes(reply.encode())
(p/"_CodeSignature").mkdir()
(p/"_CodeSignature"/"CodeResources").write_bytes(b"fixture")
emit("signed")
""")
        self.mock.chmod(0o700)
    def run_job(self, account, name, vault=None):
        out=self.root / (name+".ipa")
        sign_session(self.mock,self.source,out,dict(appleID=account,password="fixture",udid="fixture",deviceName="fixture"),
                     lambda e:None,lambda:None,timeout=5,vault=vault or self.vault)
        with zipfile.ZipFile(out) as z:
            return z.read("Payload/Test.app/embedded.mobileprovision")
    def test_registered_phone(self):
        events = []
        sign_session(self.mock,self.source,self.root/"phone.ipa",
                     dict(appleID="test", password="fixture", udid="", deviceName="iPhone"),
                     lambda event, **data: events.append((event,data)),lambda:"index:0",timeout=5,vault=self.vault)
        self.assertIn(("device_required",dict(devices=["Phone"],lookup_failed=False)),events)

    def test_reuse_and_isolation(self):
        self.assertEqual(self.run_job("first","one"),b"missing")
        self.assertEqual(self.run_job("FIRST","two",IdentityVault(self.r2,b"k"*32)),b"c2lnbmluZy1pZGVudGl0eQ==")
        self.assertEqual(self.run_job("second","three"),b"missing")
        self.assertEqual(len(self.r2.objects),2)
    def test_corrupt_record(self):
        self.run_job("first","one")
        key=next(iter(self.r2.objects))
        self.r2.objects[key]=b"invalid"
        with self.assertRaises(ValueError):
            self.run_job("first","bad")
        self.assertFalse((self.root/"bad.ipa").exists())
    def test_storage_failure(self):
        class Broken:
            def load(self,scope): raise OSError("offline")
        with self.assertRaises(OSError):
            self.run_job("first","bad",Broken())
        self.assertFalse((self.root/"bad.ipa").exists())
