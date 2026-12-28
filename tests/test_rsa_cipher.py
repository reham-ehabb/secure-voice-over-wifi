"""Unit tests - the single RSA cipher (weak key) (8 case studies)."""
import math
import os
import unittest

import _bootstrap  # noqa: F401
import config
from secvoice.crypto import rsa_cipher


class TestRSACipher(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.key = rsa_cipher.generate_keypair(config.RSA_BITS)

    # Case 1 - modulus big enough for a 4-byte block, small enough for 8-byte ct.
    def test_01_modulus_range(self):
        self.assertGreater(self.key.n, 1 << (8 * rsa_cipher.BLOCK))
        self.assertLess(self.key.n, 1 << (8 * rsa_cipher.CT))

    # Case 2 - random payload round trip (encrypt pub, decrypt priv).
    def test_02_roundtrip_random(self):
        data = os.urandom(640)
        self.assertEqual(rsa_cipher.decrypt(rsa_cipher.encrypt(data, self.key.public()), self.key), data)

    # Case 3 - empty input.
    def test_03_empty(self):
        self.assertEqual(rsa_cipher.decrypt(rsa_cipher.encrypt(b"", self.key.public()), self.key), b"")

    # Case 4 - silence (all zero bytes).
    def test_04_silence(self):
        data = bytes(640)
        self.assertEqual(rsa_cipher.decrypt(rsa_cipher.encrypt(data, self.key), self.key), data)

    # Case 5 - odd length (not a multiple of the block size).
    def test_05_odd_length(self):
        data = os.urandom(641)
        self.assertEqual(rsa_cipher.decrypt(rsa_cipher.encrypt(data, self.key), self.key), data)

    # Case 6 - encryption needs only the public key; decryption needs the private one.
    def test_06_public_only(self):
        pub = self.key.public()
        self.assertIsNone(pub.d)
        ct = rsa_cipher.encrypt(b"voice", pub)              # public encrypt works
        with self.assertRaises(ValueError):
            rsa_cipher.decrypt(ct, pub)                     # public cannot decrypt

    # Case 7 - textbook RSA is deterministic: identical plaintext -> identical
    #          ciphertext (the weakness that makes this a teaching example).
    def test_07_deterministic(self):
        a = rsa_cipher.encrypt(b"same block!!", self.key.public())
        b = rsa_cipher.encrypt(b"same block!!", self.key.public())
        self.assertEqual(a, b)

    # Case 8 - ciphertext size is 4-byte length header + 8 bytes per 4-byte block.
    def test_08_ciphertext_size(self):
        data = os.urandom(100)
        ct = rsa_cipher.encrypt(data, self.key.public())
        self.assertEqual(len(ct), 4 + rsa_cipher.CT * math.ceil(len(data) / rsa_cipher.BLOCK))


if __name__ == "__main__":
    unittest.main(verbosity=2)
