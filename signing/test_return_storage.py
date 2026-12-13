import tempfile
import zipfile
import plistlib
import unittest
from pathlib import Path
from unittest.mock import Mock
from return_storage import return_signed_ipa

class ReturnStorageTests(unittest.TestCase):
    def test_return(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d)/"signed.ipa"
            with zipfile.ZipFile(p,"w") as z:
                z.writestr("Payload/Test.app/Info.plist",plistlib.dumps({"CFBundleIdentifier":"com.test.app","CFBundleVersion":"1"}))
            client = Mock()
            client.head_object.return_value = {"ContentLength":p.stat().st_size}
            key = return_signed_ipa(p, client)
            self.assertTrue(key.startswith("signed/"))
            client.upload_file.assert_called_once()
            self.assertEqual(client.upload_file.call_args.kwargs["ExtraArgs"]["Metadata"],{"bundle":"com.test.app","version":"1"})
            client.delete_object.assert_not_called()
    def test_mismatch_cleanup(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d)/"signed.ipa"
            with zipfile.ZipFile(p,"w") as z:
                z.writestr("Payload/Test.app/Info.plist",plistlib.dumps({"CFBundleIdentifier":"com.test.app","CFBundleVersion":"1"}))
            client = Mock()
            client.head_object.return_value = {"ContentLength":1}
            with self.assertRaises(RuntimeError):
                return_signed_ipa(p, client)
            client.delete_object.assert_called_once()
