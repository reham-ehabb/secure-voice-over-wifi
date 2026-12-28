"""
PC1 - SENDER GUI.
Waits for the receiver's broadcast RSA public key, then encrypts each live-mic
frame with RSA and broadcasts it to the Wi-Fi subnet.

Run:  python apps/run_sender.py
"""
from __future__ import annotations

import time
import tkinter as tk

import gui_common as g
import config
from secvoice.net.sender import SenderSession
from secvoice.audio.audio_io import MicCapture


class SenderApp:
    def __init__(self, root):
        self.root = root
        self.bridge = g.UIBridge(root)
        self.session = None
        self._t0 = 0.0
        g.style_root(root, "CS401 - PC1 Sender", "640x600")
        g.header(root, "PC1  -  RSA Voice Sender  (broadcast)",
                 "Live mic  ->  RSA encrypt (receiver's public key)  ->  UDP broadcast")

        cfg = g.panel(root, "Transport")
        self.addr = g.labeled_entry(cfg, "Broadcast", config.BROADCAST_ADDR, row=0, col=0)
        self.port = g.labeled_entry(cfg, "Port", str(config.PORT), width=8, row=0, col=2)
        tk.Label(cfg, text="Sender has no target IP - it broadcasts to everyone on the Wi-Fi.",
                 bg=g.PANEL, fg=g.MUTED, font=("Segoe UI", 8)).grid(
                 row=1, column=0, columnspan=4, sticky="w", padx=8)

        ctrl = tk.Frame(root, bg=g.BG); ctrl.pack(fill="x", padx=16, pady=6)
        self.btn_start = g.big_button(ctrl, "Start talking", self.start, g.OK)
        self.btn_start.pack(side="left")
        self.btn_stop = g.big_button(ctrl, "Stop", self.stop, g.BAD)
        self.btn_stop.pack(side="left", padx=8); self.btn_stop.configure(state="disabled")
        self.pill = g.status_pill(ctrl); self.pill.pack(side="right")

        met = g.panel(root, "Live metrics")
        self.lbl_frames = tk.Label(met, text="Frames: 0", bg=g.PANEL, fg=g.FG, font=g.MONO)
        self.lbl_frames.grid(row=0, column=0, sticky="w", padx=10, pady=6)
        self.lbl_time = tk.Label(met, text="Elapsed: 0.0 s", bg=g.PANEL, fg=g.FG, font=g.MONO)
        self.lbl_time.grid(row=0, column=1, sticky="w", padx=10, pady=6)
        self.lbl_key = tk.Label(met, text="Receiver key: (waiting)", bg=g.PANEL, fg=g.MUTED, font=g.MONO)
        self.lbl_key.grid(row=1, column=0, columnspan=2, sticky="w", padx=10, pady=6)

        self.log = g.make_log(root)
        g.log(self.log, "Ready. Start the Receiver first, then press 'Start talking'.")
        self._tick()

    def start(self):
        config.BROADCAST_ADDR = self.addr.get().strip()
        try:
            config.PORT = int(self.port.get())
        except ValueError:
            g.log(self.log, "Invalid port."); return

        def source_factory():
            return MicCapture(rate=config.SAMPLE_RATE, channels=config.CHANNELS,
                              dtype=config.DTYPE, block=config.FRAMES_PER_BUFFER)

        self.session = SenderSession(
            source_factory,
            on_status=lambda m: self.bridge.post(g.log, self.log, m),
            on_frame=lambda i, n: self.bridge.post(self._on_frame, i, n))
        self._t0 = time.time()
        g.set_pill(self.pill, "WAITING KEY", g.WARN)
        self.btn_start.configure(state="disabled"); self.btn_stop.configure(state="normal")
        self.session.start()

    def stop(self):
        if self.session:
            self.session.stop()
        g.set_pill(self.pill, "STOPPED", g.MUTED)
        self.btn_start.configure(state="normal"); self.btn_stop.configure(state="disabled")

    def _on_frame(self, i, n):
        g.set_pill(self.pill, "BROADCASTING", g.OK)
        self.lbl_frames.configure(text=f"Frames: {i}")
        if self.session and self.session.pub:
            self.lbl_key.configure(text=f"Receiver key: n={self.session.pub.n}, e={self.session.pub.e}",
                                   fg=g.FG)

    def _tick(self):
        if self.session and self.btn_stop["state"] == "normal":
            self.lbl_time.configure(text=f"Elapsed: {time.time() - self._t0:4.1f} s")
        self.root.after(200, self._tick)


if __name__ == "__main__":
    root = tk.Tk(); SenderApp(root); root.mainloop()
