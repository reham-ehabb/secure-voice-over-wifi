"""
UDP broadcast transport helpers and the datagram wire format.
============================================================================

Two datagram types are broadcast on the subnet:

    KEY : MSG_KEY | nlen(1) | n(nlen) | e(4)        (receiver -> everyone)
    AUD : MSG_AUD | seq(4)  | rsa_ciphertext        (sender   -> everyone)

Any host bound to the port receives every broadcast, which is exactly how the
receiver gets the audio and how the attacker, once on the network, captures it.
"""

from __future__ import annotations

import socket
import struct

import config

MSG_KEY = config.MSG_KEY
MSG_AUD = config.MSG_AUD


def make_socket(bind: bool = True, listen_ip: str | None = None,
                port: int | None = None) -> socket.socket:
    """A UDP socket that can both send broadcasts and receive them on the port."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    if bind:
        s.bind((listen_ip if listen_ip is not None else config.LISTEN_IP,
                port or config.PORT))
    return s


def broadcast_addr() -> tuple[str, int]:
    addr = config.LOCAL_ADDR if config.LOCAL_TEST else config.BROADCAST_ADDR
    return (addr, config.PORT)


# -- key announcement --------------------------------------------------------
def pack_key(n: int, e: int) -> bytes:
    nb = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return MSG_KEY + bytes([len(nb)]) + nb + struct.pack(">I", e)


def unpack_key(data: bytes) -> tuple[int, int]:
    ln = data[1]
    n = int.from_bytes(data[2:2 + ln], "big")
    (e,) = struct.unpack(">I", data[2 + ln:6 + ln])
    return n, e


# -- audio frame -------------------------------------------------------------
def pack_aud(seq: int, ciphertext: bytes) -> bytes:
    return MSG_AUD + struct.pack(">I", seq) + ciphertext


def unpack_aud(data: bytes) -> tuple[int, bytes]:
    (seq,) = struct.unpack(">I", data[1:5])
    return seq, data[5:]
