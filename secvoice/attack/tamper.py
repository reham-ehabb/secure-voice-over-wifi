"""
Forged-audio generator for the ACTIVE attack.
============================================================================

For the active attack the attacker fabricates its own audio frames, encrypts
them with the receiver's (captured, public) RSA key, and broadcasts them - so
the receiver plays the attacker's content. No private key is needed: the public
key is broadcast in the clear, and nothing authenticates the sender.

Each call returns one PCM frame (N int16 samples) as raw bytes.
"""

from __future__ import annotations

import numpy as np

_MAX = 32767


class Tamperer:
    STRATEGIES = ("tone", "noise", "silence", "alarm")

    def __init__(self, strategy="tone", rate=8000, n=320, freq=700, intensity=0.6):
        if strategy not in self.STRATEGIES:
            raise ValueError(f"unknown strategy {strategy!r}")
        self.strategy = strategy
        self.rate = rate
        self.n = n
        self.freq = freq
        self.intensity = intensity

    def __call__(self, seq: int) -> bytes:
        t = (np.arange(self.n) + seq * self.n) / self.rate
        if self.strategy == "silence":
            out = np.zeros(self.n)
        elif self.strategy == "noise":
            out = np.random.uniform(-1, 1, self.n) * _MAX * self.intensity
        elif self.strategy == "alarm":                         # two-tone warble
            f = self.freq if (seq // 8) % 2 == 0 else self.freq * 1.5
            out = np.sin(2 * np.pi * f * t) * _MAX * self.intensity
        else:                                                  # steady tone
            out = np.sin(2 * np.pi * self.freq * t) * _MAX * self.intensity
        return np.clip(out, -_MAX, _MAX).astype("<i2").tobytes()
