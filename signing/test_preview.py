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
        for encoded in (base64.b64encode(key).decode(), base64.urlsafe_b64encode(key).decode().rstrip("="), key.hex()):
            with patch.dict(os.environ, SIGNING_VAULT_KEY=' "'+encoded+'" '):
                self.assertEqual(configured_key(),key)
        with patch.dict(os.environ, SIGNING_VAULT_KEY="bad"):
            with self.assertRaises(ValueError):
                configured_key()

    def test_ranges_and_icon(self):
        data = io.BytesIO()
        icon = io.BytesIO()
        Image.new("RGB", (32,32)).save(icon,format="PNG")
        with zipfile.ZipFile(data,"w") as archive:
            prefix = "Payload/Example.app/"
            archive.writestr(prefix+"Info.plist",plistlib.dumps(dict(CFBundleName="Example",CFBundleIconFile="Icon")))
            archive.writestr(prefix+"Icon@2x.png",icon.getvalue())
            archive.writestr(prefix+"Example",bytes(2**21))
        class Client:
            total = 0
            def head_object(self,**kwargs):
                return {"ContentLength":len(data.getvalue()),"ETag":"v1"}
            def get_object(self,Range,IfMatch,**kwargs):
                assert IfMatch=="v1"
                start,stop=map(int,Range[6:].split("-"))
                self.total += stop-start+1
                return {"Body":io.BytesIO(data.getvalue()[start:stop+1])}
        client=Client()
        result=preview(client, KEY)
        self.assertEqual(result["name"],"Example")
        self.assertEqual(base64.b64decode(result["icon"].split(",")[1]),icon.getvalue())
        self.assertLess(client.total,512*1024)
        with self.assertRaises(ValueError):
            preview(client,"identities/v1/example")
