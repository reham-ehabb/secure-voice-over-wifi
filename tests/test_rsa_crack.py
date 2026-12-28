"""Unit tests - the attacker's RSA cryptanalysis (factoring) (6 case studies)."""
import os
import unittest

import _bootstrap  # noqa: F401
import config
from secvoice.crypto import rsa_cipher
from secvoice.attack import rsa_crack


class TestRSACrack(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.key = rsa_cipher.generate_keypair(config.RSA_BITS)

    # Case 1 - factoring returns two primes whose product is n.
    def test_01_factor_semiprime(self):
        p, q = rsa_crack.factor_semiprime(self.key.n)
        self.assertEqual(p * q, self.key.n)
        self.assertTrue(rsa_cipher._is_prime(p) and rsa_cipher._is_prime(q))

    # Case 2 - recovered private key actually decrypts (m^e)^d = m.
    def test_02_recover_private_key(self):
        priv, info = rsa_crack.recover_private_key(self.key.public())
        self.assertEqual(info["p"] * info["q"], self.key.n)
        m = 123456789
        c = pow(m, self.key.e, self.key.n)
        self.assertEqual(pow(c, priv.d, self.key.n), m)

    # Case 3 - full attack from PUBLIC key + ciphertext recovers the plaintext.
    def test_03_crack_and_decrypt(self):
        data = os.urandom(320)
        ct = rsa_cipher.encrypt(data, self.key.public())
        recovered, info = rsa_crack.crack_and_decrypt(ct, self.key.public())
        self.assertEqual(recovered, data)

    # Case 4 - factoring the weak key is fast (the whole point).
    def test_04_fast(self):
        _priv, info = rsa_crack.recover_private_key(self.key.public())
        self.assertLess(info["seconds"], 15.0)

    # Case 5 - a second, independent key also factors correctly.
    def test_05_independent_key(self):
        k2 = rsa_cipher.generate_keypair(config.RSA_BITS)
        p, q = rsa_crack.factor_semiprime(k2.n)
        self.assertEqual(p * q, k2.n)

    # Case 6 - recovered d matches the key's real private exponent.
    def test_06_matches_real_d(self):
        priv, _ = rsa_crack.recover_private_key(self.key.public())
        self.assertEqual(priv.d, self.key.d)


if __name__ == "__main__":
    unittest.main(verbosity=2)
