"""
Live audio I/O built on sounddevice (PortAudio).
============================================================================

Two tiny adapters give the sender/receiver a hardware-independent interface:

    source.read()  -> bytes   (one raw 16-bit PCM frame; b"" ends the stream)
    sink.write(bytes)         (play one raw PCM frame)

The sender/receiver only depend on this .read()/.write()/.close() shape, so the
integration test can inject synthetic sources/sinks and run with no microphone.
"""

from __future__ import annotations

import sounddevice as sd

# Defaults mirror config.py (kept here so this module is import-safe on its own).
DEFAULT_RATE = 16000
DEFAULT_CHANNELS = 1
DEFAULT_DTYPE = "int16"
DEFAULT_BLOCK = 1024


class MicCapture:
    """Blocking microphone source: each read() returns one PCM frame as bytes."""

    def __init__(self, rate=DEFAULT_RATE, channels=DEFAULT_CHANNELS,
                 dtype=DEFAULT_DTYPE, block=DEFAULT_BLOCK, device=None):
        self.block = block
        self._stream = sd.RawInputStream(samplerate=rate, blocksize=block,
                                         channels=channels, dtype=dtype, device=device)
        self._stream.start()

    def read(self) -> bytes:
        data, _overflowed = self._stream.read(self.block)
        return bytes(data)

    def close(self):
        try:
            self._stream.stop()
            self._stream.close()
        except Exception:
            pass


class SpeakerPlayback:
    """Speaker sink: write() plays one PCM frame."""

    def __init__(self, rate=DEFAULT_RATE, channels=DEFAULT_CHANNELS,
                 dtype=DEFAULT_DTYPE, block=DEFAULT_BLOCK, device=None):
        self._stream = sd.RawOutputStream(samplerate=rate, blocksize=block,
                                          channels=channels, dtype=dtype, device=device)
        self._stream.start()

    def write(self, data: bytes):
        self._stream.write(data)

    def close(self):
        try:
            self._stream.stop()
            self._stream.close()
        except Exception:
            pass


def list_devices() -> str:
    """Human-readable device table (for the GUI 'devices' button / debugging)."""
    return str(sd.query_devices())
