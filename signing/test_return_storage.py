import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock
from return_storage import return_signed_ipa

class ReturnStorageTests(unittest.TestCase):
    def test_return(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d)/"signed.ipa"
            p.write_bytes(b"fixture")
            client = Mock()
            client.head_object.return_value = {"ContentLength":7}
            key = return_signed_ipa(p, client)
            self.assertTrue(key.startswith("signed/"))
            client.upload_file.assert_called_once()
            client.delete_object.assert_not_called()
    def test_mismatch_cleanup(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d)/"signed.ipa"
            p.write_bytes(b"fixture")
            client = Mock()
            client.head_object.return_value = {"ContentLength":1}
            with self.assertRaises(RuntimeError):
                return_signed_ipa(p, client)
            client.delete_object.assert_called_once()
