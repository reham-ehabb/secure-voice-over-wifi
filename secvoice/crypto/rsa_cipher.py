"""
The one and only cipher: RSA (textbook), with a DELIBERATELY WEAK key.
============================================================================

This is the project's single cryptographic layer. The key is intentionally
small (default 64-bit modulus) so that the attacker can factor it; a real
system would use >= 2048-bit keys and OAEP padding. Standard libraries refuse
such tiny keys, so RSA is implemented here directly with Python big integers.

Data is encrypted block by block:  c = m^e mod n , recovered by  m = c^d mod n.
Each plaintext block is RSA_BLOCK_BYTES bytes (so m < n) and each ciphertext
block is stored in RSA_CT_BYTES bytes (so c < n < 2**(8*RSA_CT_BYTES)).
"""

from __future__ import annotations

import secrets
import struct
from dataclasses import dataclass

BLOCK = 4          # plaintext bytes per block (overridable via generate_keypair check)
CT = 8             # ciphertext bytes per block


# --------------------------------------------------------------------------
# Number-theory helpers
# --------------------------------------------------------------------------
def _is_prime(n: int, rounds: int = 24) -> bool:
    """Miller-Rabin primality test."""
    if n < 2:
        return False
    for p in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        if n % p == 0:
            return n == p
    d, r = n - 1, 0
    while d % 2 == 0:
        d //= 2
        r += 1
    for _ in range(rounds):
        a = 2 + secrets.randbelow(n - 3)
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(r - 1):
            x = x * x % n
            if x == n - 1:
                break
        else:
            return False
    return True


def _gen_prime(bits: int) -> int:
    """Random prime with the top bit set, so the product has the intended size."""
    while True:
        cand = secrets.randbits(bits) | (1 << (bits - 1)) | 1
        if _is_prime(cand):
            return cand


def _egcd(a: int, b: int):
    if b == 0:
        return a, 1, 0
    g, x, y = _egcd(b, a % b)
    return g, y, x - (a // b) * y


def modinv(a: int, m: int) -> int:
    g, x, _ = _egcd(a % m, m)
    if g != 1:
        raise ValueError("no modular inverse")
    return x % m


# --------------------------------------------------------------------------
# Keys
# --------------------------------------------------------------------------
@dataclass
class RSAKey:
    n: int
    e: int
    d: int | None = None        # None for a public-only key

    def public(self) -> "RSAKey":
        return RSAKey(self.n, self.e, None)


def generate_keypair(bits: int = 64, e: int = 65537) -> RSAKey:
    """Generate a weak RSA key. ``bits`` is the modulus size (two bits/2 primes)."""
    half = bits // 2
    while True:
        p = _gen_prime(half)
        q = _gen_prime(bits - half)
        if p == q:
            continue
        n = p * q
        phi = (p - 1) * (q - 1)
        if n <= (1 << (8 * BLOCK)):      # need n > max plaintext block value
            continue
        try:
            d = modinv(e, phi)
        except ValueError:
            continue
        return RSAKey(n, e, d)


# --------------------------------------------------------------------------
# Block encrypt / decrypt
# --------------------------------------------------------------------------
def encrypt(data: bytes, key: RSAKey) -> bytes:
    """Encrypt arbitrary bytes. Output = [orig_len:4][c0:8][c1:8]... (big-endian)."""
    out = bytearray(struct.pack(">I", len(data)))
    for i in range(0, len(data), BLOCK):
        chunk = data[i:i + BLOCK].ljust(BLOCK, b"\x00")
        m = int.from_bytes(chunk, "big")
        c = pow(m, key.e, key.n)
        out += c.to_bytes(CT, "big")
    return bytes(out)


def decrypt(blob: bytes, key: RSAKey) -> bytes:
    """Inverse of :func:`encrypt`. Requires the private exponent (key.d)."""
    if key.d is None:
        raise ValueError("private key required to decrypt")
    (orig_len,) = struct.unpack(">I", blob[:4])
    out = bytearray()
    for i in range(4, len(blob), CT):
        c = int.from_bytes(blob[i:i + CT], "big")
        m = pow(c, key.d, key.n)
        out += m.to_bytes(BLOCK, "big")
    return bytes(out[:orig_len])
