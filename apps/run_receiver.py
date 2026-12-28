"""
PC2 - RECEIVER GUI.
Generates a (weak) RSA key, broadcasts its public half, and decrypts + plays the
incoming broadcast audio with its private key.

Run:  python apps/run_receiver.py
"""
from __future__ import annotations

import time
import tkinter as tk

import gui_common as g
import config
from secvoice.net.receiver import ReceiverSession
from secvoice.audio.audio_io import SpeakerPlayback


class ReceiverApp:
    def __init__(self, root):
        self.root = root
        self.bridge = g.UIBridge(root)
        self.session = None
        self._t0 = 0.0
        g.style_root(root, "CS401 - PC2 Receiver", "640x600")
        g.header(root, "PC2  -  RSA Voice Receiver",
                 "Announce RSA public key  ->  receive broadcast  ->  RSA decrypt  ->  speaker")

        cfg = g.panel(root, "Transport")
        self.port = g.labeled_entry(cfg, "Port", str(config.PORT), width=8, row=0, col=0)
        tk.Label(cfg, text="Generates a deliberately weak RSA key so the attack is demonstrable.",
                 bg=g.PANEL, fg=g.MUTED, font=("Segoe UI", 8)).grid(
                 row=1, column=0, columnspan=4, sticky="w", padx=8)

        ctrl = tk.Frame(root, bg=g.BG); ctrl.pack(fill="x", padx=16, pady=6)
        self.btn_start = g.big_button(ctrl, "Start listening", self.start, g.OK)
        self.btn_start.pack(side="left")
        self.btn_stop = g.big_button(ctrl, "Stop", self.stop, g.BAD)
        self.btn_stop.pack(side="left", padx=8); self.btn_stop.configure(state="disabled")
        self.pill = g.status_pill(ctrl); self.pill.pack(side="right")

        met = g.panel(root, "Live metrics")
        self.lbl_frames = tk.Label(met, text="Frames: 0", bg=g.PANEL, fg=g.FG, font=g.MONO)
        self.lbl_frames.grid(row=0, column=0, sticky="w", padx=10, pady=6)
        self.lbl_time = tk.Label(met, text="Elapsed: 0.0 s", bg=g.PANEL, fg=g.FG, font=g.MONO)
        self.lbl_time.grid(row=0, column=1, sticky="w", padx=10, pady=6)
        self.lbl_key = tk.Label(met, text="RSA key: (not started)", bg=g.PANEL, fg=g.MUTED, font=g.MONO)
        self.lbl_key.grid(row=1, column=0, columnspan=2, sticky="w", padx=10, pady=6)

        self.log = g.make_log(root)
        g.log(self.log, "Ready. Press 'Start listening' before the sender talks.")
        self._tick()

    def start(self):
        try:
            config.PORT = int(self.port.get())
        except ValueError:
            g.log(self.log, "Invalid port."); return

        def sink_factory():
            return SpeakerPlayback(rate=config.SAMPLE_RATE, channels=config.CHANNELS,
                                   dtype=config.DTYPE, block=config.FRAMES_PER_BUFFER)

        self.session = ReceiverSession(
            sink_factory,
            on_status=lambda m: self.bridge.post(g.log, self.log, m),
            on_frame=lambda i, n: self.bridge.post(self._on_frame, i, n))
        self.lbl_key.configure(text=f"RSA key: n={self.session.key.n} "
                                    f"({self.session.key.n.bit_length()}-bit), e={self.session.key.e}",
                               fg=g.FG)
        self._t0 = time.time()
        g.set_pill(self.pill, "LISTENING", g.WARN)
        self.btn_start.configure(state="disabled"); self.btn_stop.configure(state="normal")
        self.session.start()

    def stop(self):
        if self.session:
            self.session.stop()
        g.set_pill(self.pill, "STOPPED", g.MUTED)
        self.btn_start.configure(state="normal"); self.btn_stop.configure(state="disabled")

    def _on_frame(self, i, n):
        g.set_pill(self.pill, "RECEIVING", g.OK)
        self.lbl_frames.configure(text=f"Frames: {i}")

    def _tick(self):
        if self.session and self.btn_stop["state"] == "normal":
            self.lbl_time.configure(text=f"Elapsed: {time.time() - self._t0:4.1f} s")
        self.root.after(200, self._tick)


if __name__ == "__main__":
    root = tk.Tk(); ReceiverApp(root); root.mainloop()
