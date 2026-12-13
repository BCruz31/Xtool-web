import io
import tempfile
import unittest
from pathlib import Path
from storage import download_artifact, MAX_BYTES

KEY = "imports/12345678-1234-1234-1234-123456789abc.ipa"

class Client:
    def __init__(self, data, length):
        self.body = io.BytesIO(data)
        self.length = length
        self.calls = []
    def get_object(self, **kwargs):
        self.calls.append(kwargs)
        return {"Body": self.body, "ContentLength": self.length}

class DirectR2Test(unittest.TestCase):
    def test_success(self):
        with tempfile.TemporaryDirectory() as d:
            target = Path(d)/"input"
            client = Client(b"test", 4)
            self.assertEqual(download_artifact(KEY, target, client), target)
            self.assertEqual(target.read_bytes(), b"test")
            self.assertEqual(client.calls, [{"Bucket":"xtool112","Key":KEY}])
            self.assertTrue(client.body.closed)

    def test_invalid_lengths(self):
        for length in (0, 3, 5, MAX_BYTES+1):
            with self.subTest(length=length), tempfile.TemporaryDirectory() as d:
                target = Path(d)/"input"
                client = Client(b"test", length)
                with self.assertRaises(ValueError):
                    download_artifact(KEY, target, client)
                self.assertFalse(target.exists())
                self.assertTrue(client.body.closed)

    def test_invalid_key(self):
        client = Client(b"test", 4)
        with self.assertRaises(ValueError):
            download_artifact("signed/secret.ipa", "unused", client)
        self.assertEqual(client.calls, [])

    def test_existing_file_preserved(self):
        with tempfile.TemporaryDirectory() as d:
            target = Path(d)/"input"
            target.write_bytes(b"original")
            client = Client(b"test", 4)
            with self.assertRaises(FileExistsError):
                download_artifact(KEY, target, client)
            self.assertEqual(target.read_bytes(), b"original")
            self.assertTrue(client.body.closed)
