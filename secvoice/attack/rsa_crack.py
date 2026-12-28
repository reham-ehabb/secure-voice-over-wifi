"""
Attacker's RSA cryptanalysis: factor the public modulus, recover the key.
============================================================================

The attacker captures the broadcast public key (n, e) and the ciphertext.
Because n is deliberately small it can be FACTORED, which yields the private
exponent d and breaks the whole scheme:

    n = p * q   ->   phi = (p-1)(q-1)   ->   d = e^-1 mod phi

Factoring uses trial division for tiny factors and Pollard's rho (Brent's
variant) for the rest - fast for the ~64-bit demo modulus, utterly infeasible
for a real 2048-bit modulus (which is the point).
"""

from __future__ import annotations

import secrets
import time
from math import gcd

from ..crypto import rsa_cipher
from ..crypto.rsa_cipher import RSAKey


def _pollard_rho_brent(n: int) -> int:
    """Return a non-trivial factor of composite n (Brent's cycle detection)."""
    if n % 2 == 0:
        return 2
    while True:
        y = 1 + secrets.randbelow(n - 1)
        c = 1 + secrets.randbelow(n - 1)
        m = 128
        g = q = 1
        r = 1
        x = ys = y
        while g == 1:
            x = y
            for _ in range(r):
                y = (y * y + c) % n
            k = 0
            while k < r and g == 1:
                ys = y
                for _ in range(min(m, r - k)):
                    y = (y * y + c) % n
                    q = q * abs(x - y) % n
                g = gcd(q, n)
                k += m
            r *= 2
        if g == n:
            g = 1
            while g == 1:
                ys = (ys * ys + c) % n
                g = gcd(abs(x - ys), n)
        if g != n:
            return g


def factor_semiprime(n: int):
    """Factor n (expected to be p*q) into sorted prime factors [p, q]."""
    # trial division for small primes
    for p in range(2, 100000):
        if p * p > n:
            break
        if n % p == 0:
            return sorted([p, n // p])
    if rsa_cipher._is_prime(n):
        return [n]
    f = _pollard_rho_brent(n)
    return sorted([f, n // f])


def recover_private_key(pub: RSAKey) -> tuple[RSAKey, dict]:
    """Factor pub.n and return (full private key, info dict with p, q, d, seconds)."""
    t0 = time.time()
    factors = factor_semiprime(pub.n)
    if len(factors) != 2:
        raise ValueError(f"expected two prime factors, got {factors}")
    p, q = factors
    phi = (p - 1) * (q - 1)
    d = rsa_cipher.modinv(pub.e, phi)
    secs = time.time() - t0
    return RSAKey(pub.n, pub.e, d), {"p": p, "q": q, "d": d, "seconds": secs}


def crack_and_decrypt(ciphertext: bytes, pub: RSAKey) -> tuple[bytes, dict]:
    """Full attack: factor the key, then decrypt the captured ciphertext."""
    priv, info = recover_private_key(pub)
    plaintext = rsa_cipher.decrypt(ciphertext, priv)
    return plaintext, info
