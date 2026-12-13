import io
import unittest
from cryptography.exceptions import InvalidTag
from identity_vault import IdentityVault

class FakeR2:
    class exceptions:
        class NoSuchKey(Exception): pass
    def __init__(self): self.objects = {}
    def put_object(self, Bucket, Key, Body, **kwargs):
        self.objects[Bucket, Key] = Body
    def get_object(self, Bucket, Key):
        if (Bucket, Key) not in self.objects:
            raise self.exceptions.NoSuchKey()
        return {"Body": io.BytesIO(self.objects[Bucket, Key])}

class VaultTests(unittest.TestCase):
    def setUp(self):
        self.r2 = FakeR2()
        self.vault = IdentityVault(self.r2, b"k"*32)
    def test_reuse(self):
        self.assertIsNone(self.vault.load("team-a"))
        self.vault.save("team-a", b"private signing identity")
        self.assertEqual(IdentityVault(self.r2,b"k"*32).load("team-a"), b"private signing identity")
        self.assertNotIn(b"private signing identity", next(iter(self.r2.objects.values())))
    def test_tamper_and_scope(self):
        self.vault.save("team-a", b"secret")
        a = ("xtool112", self.vault.location("team-a"))
        b = ("xtool112", self.vault.location("team-b"))
        self.r2.objects[b] = self.r2.objects[a]
        with self.assertRaises(InvalidTag): self.vault.load("team-b")
        self.r2.objects[a] = self.r2.objects[a][:-1] + bytes([self.r2.objects[a][-1]^1])
        with self.assertRaises(InvalidTag): self.vault.load("team-a")
    def test_random_nonce(self):
        self.vault.save("team-a", b"secret")
        old = next(iter(self.r2.objects.values()))
        self.vault.save("team-a", b"secret")
        self.assertNotEqual(old, next(iter(self.r2.objects.values())))
