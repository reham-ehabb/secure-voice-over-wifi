"""
Integration tests - wire protocol + end-to-end encrypt/decrypt/crack
without relying on live UDP sockets (deterministic).
"""
import os
import unittest

import _bootstrap  # noqa: F401
import config
from secvoice.net import broadcast
from secvoice.net.mitm import MitmCapture
from secvoice.crypto import rsa_cipher


class TestBroadcast(unittest.TestCase):

    # Case 1 - KEY datagram pack/unpack round trip.
    def test_01_key_packing(self):
        key = rsa_cipher.generate_keypair(config.RSA_BITS)
        n, e = broadcast.unpack_key(broadcast.pack_key(key.n, key.e))
        self.assertEqual((n, e), (key.n, key.e))

    # Case 2 - AUD datagram pack/unpack round trip.
    def test_02_aud_packing(self):
        ct = os.urandom(1284)
        seq, got = broadcast.unpack_aud(broadcast.pack_aud(42, ct))
        self.assertEqual(seq, 42)
        self.assertEqual(got, ct)

    # Case 3 - sender encrypts with the announced public key, receiver decrypts.
    def test_03_sender_to_receiver(self):
        key = rsa_cipher.generate_keypair(config.RSA_BITS)         # receiver's key
        n, e = broadcast.unpack_key(broadcast.pack_key(key.n, key.e))
        pub = rsa_cipher.RSAKey(n, e)                              # what the sender learns
        frames = [os.urandom(640) for _ in range(5)]
        for fr in frames:
            ct = rsa_cipher.encrypt(fr, pub)                      # sender side
            self.assertEqual(rsa_cipher.decrypt(ct, key), fr)     # receiver side

    # Case 4 - the attacker captures key + frames and reconstructs the whole message.
    def test_04_mitm_decipher(self):
        key = rsa_cipher.generate_keypair(config.RSA_BITS)
        pub = key.public()
        frames = [os.urandom(640) for _ in range(6)]
        cap = MitmCapture()
        cap.pub = rsa_cipher.RSAKey(pub.n, pub.e)                 # as captured off the air
        for seq, fr in enumerate(frames):
            cap.frames[seq] = rsa_cipher.encrypt(fr, pub)
        recovered, info = cap.decipher()
        self.assertEqual(recovered, b"".join(frames))
        self.assertEqual(info["p"] * info["q"], key.n)
        self.assertEqual(info["frames"], len(frames))

    # Case 5 - decipher refuses before anything is captured.
    def test_05_decipher_requires_capture(self):
        with self.assertRaises(RuntimeError):
            MitmCapture().decipher()


if __name__ == "__main__":
    unittest.main(verbosity=2)
