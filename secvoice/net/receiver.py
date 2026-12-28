"""
PC2 - Receiver. Owns the (weak) RSA key, announces its public half, and
decrypts + plays the broadcast audio.
"""
from __future__ import annotations

import threading
import time

import config
from . import broadcast
from ..crypto import rsa_cipher
from ..crypto.rsa_cipher import RSAKey


class ReceiverSession:
    def __init__(self, sink_factory, key: RSAKey | None = None,
                 on_status=None, on_frame=None):
        self.key = key or rsa_cipher.generate_keypair(config.RSA_BITS)
        self.sink_factory = sink_factory
        self.on_status = on_status or (lambda m: None)
        self.on_frame = on_frame or (lambda i, n: None)
        self._stop = threading.Event()
        self._thread = None
        self.frames = 0

    def start(self):
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, name="Receiver", daemon=True)
        self._thread.start()

    def stop(self):
        self._stop.set()

    def join(self, t=None):
        if self._thread:
            self._thread.join(t)

    def _announce(self, sock):
        msg = broadcast.pack_key(self.key.n, self.key.e)
        while not self._stop.is_set():
            try:
                sock.sendto(msg, broadcast.broadcast_addr())
            except OSError:
                pass
            self._stop.wait(config.KEY_ANNOUNCE_SEC)

    def _run(self):
        sink = None
        sock = None
        try:
            sock = broadcast.make_socket(bind=True)
            sock.settimeout(0.5)
            self.on_status(f"Listening on UDP :{config.PORT}. Announcing public key "
                           f"(n={self.key.n}, e={self.key.e}) ...")
            threading.Thread(target=self._announce, args=(sock,), daemon=True).start()
            sink = self.sink_factory()
            while not self._stop.is_set():
                try:
                    data, addr = sock.recvfrom(65535)
                except OSError:
                    continue
                if data[:1] != config.MSG_AUD:
                    continue
                _seq, ct = broadcast.unpack_aud(data)
                try:
                    pcm = rsa_cipher.decrypt(ct, self.key)
                except Exception:
                    continue
                sink.write(pcm)
                self.frames += 1
                self.on_frame(self.frames, len(pcm))
            self.on_status(f"Stopped. Decrypted {self.frames} frames.")
        except Exception as exc:                                 # noqa: BLE001
            if not self._stop.is_set():
                self.on_status(f"Receiver error: {exc}")
        finally:
            if sink:
                sink.close()
            if sock:
                try:
                    sock.close()
                except OSError:
                    pass
