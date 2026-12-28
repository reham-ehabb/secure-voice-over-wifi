"""
PC1 - Sender. Waits for the receiver's broadcast public key, then RSA-encrypts
each live microphone frame and broadcasts it to the subnet.
"""
from __future__ import annotations

import threading
import time

import config
from . import broadcast
from ..crypto import rsa_cipher
from ..crypto.rsa_cipher import RSAKey


class SenderSession:
    def __init__(self, source_factory, on_status=None, on_frame=None,
                 wait_key_timeout=60.0):
        self.source_factory = source_factory
        self.on_status = on_status or (lambda m: None)
        self.on_frame = on_frame or (lambda i, n: None)
        self.wait_key_timeout = wait_key_timeout
        self._stop = threading.Event()
        self._thread = None
        self.frames = 0
        self.pub: RSAKey | None = None
        self.receiver_ip = None

    def start(self):
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, name="Sender", daemon=True)
        self._thread.start()

    def stop(self):
        self._stop.set()

    def join(self, t=None):
        if self._thread:
            self._thread.join(t)

    def _run(self):
        source = None
        sock = None
        try:
            sock = broadcast.make_socket(bind=True)
            sock.settimeout(0.5)
            self.on_status("Waiting for the receiver's public key ...")
            deadline = time.time() + self.wait_key_timeout
            while not self._stop.is_set() and self.pub is None:
                if time.time() > deadline:
                    self.on_status("No public key heard - is the receiver running?")
                    return
                try:
                    data, addr = sock.recvfrom(65535)
                except OSError:
                    continue
                if data[:1] == config.MSG_KEY:
                    n, e = broadcast.unpack_key(data)
                    self.pub = RSAKey(n, e)
                    self.receiver_ip = addr[0]
                    self.on_status(f"Got receiver key from {addr[0]} "
                                   f"(n={n}, e={e}). Broadcasting encrypted voice ...")

            source = self.source_factory()
            seq = 0
            dest = broadcast.broadcast_addr()
            while not self._stop.is_set():
                frame = source.read()
                if not frame:
                    break
                ct = rsa_cipher.encrypt(frame, self.pub)
                sock.sendto(broadcast.pack_aud(seq, ct), dest)
                seq += 1
                self.frames += 1
                self.on_frame(self.frames, len(ct))
            self.on_status(f"Stopped. Broadcast {self.frames} encrypted frames.")
        except Exception as exc:                                 # noqa: BLE001
            if not self._stop.is_set():
                self.on_status(f"Sender error: {exc}")
        finally:
            if source:
                source.close()
            if sock:
                try:
                    sock.close()
                except OSError:
                    pass
