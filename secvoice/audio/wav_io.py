"""
WAV file source/sink - the same read()/write()/close() shape as the live
microphone adapters, used by the headless demo and for reproducible tests.
"""
from __future__ import annotations

import wave


class WavReaderSource:
    """Reads a mono 16-bit WAV one frame (block) at a time."""
    def __init__(self, path, block=1024):
        self.block = block
        self._wf = wave.open(path, "rb")
        assert self._wf.getsampwidth() == 2, "expected 16-bit PCM"
        assert self._wf.getnchannels() == 1, "expected mono"

    def read(self) -> bytes:
        return self._wf.readframes(self.block)   # b"" at end of file

    def close(self):
        try:
            self._wf.close()
        except Exception:
            pass


class WavWriterSink:
    """Writes incoming PCM frames to a mono 16-bit WAV."""
    def __init__(self, path, rate=16000):
        self._wf = wave.open(path, "wb")
        self._wf.setnchannels(1)
        self._wf.setsampwidth(2)
        self._wf.setframerate(rate)

    def write(self, data: bytes):
        self._wf.writeframes(data)

    def close(self):
        try:
            self._wf.close()
        except Exception:
            pass
