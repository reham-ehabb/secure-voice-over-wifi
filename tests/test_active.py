"""Unit tests - the ACTIVE attack (forged-voice injection) (5 case studies)."""
import unittest

import _bootstrap  # noqa: F401
import config
from secvoice.crypto import rsa_cipher
from secvoice.attack.tamper import Tamperer


class TestActiveAttack(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.key = rsa_cipher.generate_keypair(config.RSA_BITS)
        cls.n = config.FRAMES_PER_BUFFER

    # Case 1 - each forged frame is the right size (N samples * 2 bytes).
    def test_01_frame_size(self):
        for strat in Tamperer.STRATEGIES:
            t = Tamperer(strat, rate=config.SAMPLE_RATE, n=self.n)
            self.assertEqual(len(t(0)), self.n * 2)

    # Case 2 - silence is all zeros; tone/noise/alarm are not.
    def test_02_content(self):
        self.assertEqual(Tamperer("silence", n=self.n)(0), bytes(self.n * 2))
        for strat in ("tone", "noise", "alarm"):
            self.assertNotEqual(Tamperer(strat, n=self.n)(0), bytes(self.n * 2))

    # Case 3 - the attacker needs only the PUBLIC key to forge a playable frame:
    #          encrypt(forged, pub) decrypts back to the forged audio.
    def test_03_forge_with_public_key(self):
        pub = self.key.public()                       # as captured off the air
        forged = Tamperer("tone", rate=config.SAMPLE_RATE, n=self.n)(0)
        ct = rsa_cipher.encrypt(forged, pub)          # attacker encrypts with public key
        played = rsa_cipher.decrypt(ct, self.key)     # receiver decrypts with private key
        self.assertEqual(played, forged)

    # Case 4 - a continuous tone advances phase with the sequence number
    #          (use a frequency that is not frame-aligned so segments differ).
    def test_04_tone_is_continuous(self):
        t = Tamperer("tone", rate=config.SAMPLE_RATE, n=self.n, freq=733)
        self.assertNotEqual(t(0), t(1))

    # Case 5 - unknown strategy is rejected.
    def test_05_bad_strategy(self):
        with self.assertRaises(ValueError):
            Tamperer("banana")


if __name__ == "__main__":
    unittest.main(verbosity=2)
