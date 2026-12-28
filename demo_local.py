"""
Headless end-to-end demo (one machine, no sockets, no mic).
============================================================================

Runs the full RSA-only pipeline in-process and writes WAV artifacts to
demo_output/, proving the eavesdropper's RSA break:

  original_voice.wav  -> what PC1 speaks
  receiver.wav        -> what PC2 decrypts and plays   (identical)
  attacker.wav        -> what PC3 recovers by factoring the key (identical)

It also prints the factoring result. The Wi-Fi crack and IP discovery are live
network steps (run the real apps on the 3 laptops for those).

Run:  python demo_local.py
"""
from __future__ import annotations

import os
import sys
import wave

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import numpy as np

import config
from secvoice.crypto import rsa_cipher
from secvoice.net.mitm import MitmCapture

RATE = config.SAMPLE_RATE
BLOCK = config.FRAMES_PER_BUFFER
OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "demo_output")


def synth_voice(seconds=4.0, rate=RATE) -> np.ndarray:
    t = np.arange(int(seconds * rate)) / rate
    f0 = 120 + 8 * np.sin(2 * np.pi * 4.5 * t)
    phase = 2 * np.pi * np.cumsum(f0) / rate
    sig = sum(a * np.sin(k * phase) for k, a in [(1, 1), (2, .5), (3, .33), (4, .2)])
    syll = np.clip(0.5 + 0.5 * np.sin(2 * np.pi * 3 * t), 0.05, 1.0)
    sig *= syll
    sig /= np.max(np.abs(sig)) + 1e-9
    return (sig * 0.6 * 32767).astype("<i2")


def write_wav(path, samples):
    with wave.open(path, "wb") as w:
        w.setnchannels(1); w.setsampwidth(2); w.setframerate(RATE)
        w.writeframes(samples.tobytes())


def main():
    os.makedirs(OUT, exist_ok=True)
    voice = synth_voice(4.0)
    write_wav(os.path.join(OUT, "original_voice.wav"), voice)
    pcm = voice.tobytes()

    # PC2 generates the (weak) RSA key and announces the public half.
    key = rsa_cipher.generate_keypair(config.RSA_BITS)
    print(f"[PC2] weak RSA key: n={key.n} ({key.n.bit_length()} bits), e={key.e}")

    # PC1 encrypts each frame with the public key and 'broadcasts' it.
    frames = [pcm[i:i + BLOCK * 2] for i in range(0, len(pcm), BLOCK * 2)]
    cts = [rsa_cipher.encrypt(fr, key.public()) for fr in frames]
    print(f"[PC1] broadcast {len(cts)} RSA-encrypted frames")

    # PC2 decrypts.
    received = b"".join(rsa_cipher.decrypt(ct, key) for ct in cts)
    write_wav(os.path.join(OUT, "receiver.wav"), np.frombuffer(received, "<i2"))

    # PC3 captures the public key + ciphertext off the air, then breaks it.
    cap = MitmCapture()
    cap.pub = rsa_cipher.RSAKey(key.n, key.e)
    for seq, ct in enumerate(cts):
        cap.frames[seq] = ct
    recovered, info = cap.decipher()
    write_wav(os.path.join(OUT, "attacker.wav"), np.frombuffer(recovered, "<i2"))

    print(f"[PC3] FACTORED n: p={info['p']}, q={info['q']} in {info['seconds']:.3f}s")
    print(f"[PC3] recovered d={info['d']} and decrypted {info['frames']} frames")
    print(f"receiver == original : {received == pcm}")
    print(f"attacker == original : {recovered == pcm}")
    print(f"\nArtifacts in: {OUT}")


if __name__ == "__main__":
    main()
