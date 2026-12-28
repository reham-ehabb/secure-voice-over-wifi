"""
PC3 - ATTACKER GUI (off-network eavesdropper).
Four steps:
  1. Crack the Wi-Fi password by dictionary attack (netsh) and join.
  2. Scan the subnet to discover live hosts.
  3. Capture the broadcast traffic (public key + encrypted audio frames).
  4. Factor the weak RSA key, decrypt the captured voice, and play it.

Run:  python apps/run_mitm.py
"""
from __future__ import annotations

import os
import threading
import time
import tkinter as tk
from tkinter import ttk
import wave

import numpy as np
import sounddevice as sd

import gui_common as g
import config
from secvoice.net.mitm import MitmCapture, ForgedBroadcaster
from secvoice.attack import wifi_crack, net_scan
from secvoice.attack.tamper import Tamperer

OUT = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "demo_output")


class MitmApp:
    def __init__(self, root):
        self.root = root
        self.bridge = g.UIBridge(root)
        self.cap = None
        self.injector = None
        self._stop_crack = threading.Event()
        g.style_root(root, "CS401 - PC3 Attacker", "720x1000")
        g.header(root, "PC3  -  Wi-Fi-Cracking Attacker",
                 "crack Wi-Fi -> scan -> capture -> PASSIVE: factor RSA & read   /   ACTIVE: inject forged voice")

        # --- Step 1: Wi-Fi crack ---
        s1 = g.panel(root, "Step 1  -  Crack the Wi-Fi password (dictionary attack)")
        self.ssid = g.labeled_entry(s1, "SSID", config.WIFI_SSID, row=0, col=0)
        self.wl = g.labeled_entry(s1, "Wordlist", config.WORDLIST, width=24, row=0, col=2)
        self.btn_crack = g.big_button(s1, "Crack Wi-Fi", self.crack_wifi, g.ACCENT)
        self.btn_crack.grid(row=1, column=0, padx=8, pady=6, sticky="w")
        self.lbl_pw = tk.Label(s1, text="password: (not found)", bg=g.PANEL, fg=g.MUTED, font=g.MONO)
        self.lbl_pw.grid(row=1, column=1, columnspan=3, sticky="w", padx=8)

        # --- Step 2: scan ---
        s2 = g.panel(root, "Step 2  -  Join & scan the network")
        self.btn_scan = g.big_button(s2, "Scan network", self.scan, g.ACCENT)
        self.btn_scan.grid(row=0, column=0, padx=8, pady=6, sticky="w")
        self.lbl_hosts = tk.Label(s2, text="hosts: -", bg=g.PANEL, fg=g.FG, font=g.MONO,
                                  justify="left", wraplength=520)
        self.lbl_hosts.grid(row=0, column=1, sticky="w", padx=8)

        # --- Step 3: capture ---
        s3 = g.panel(root, "Step 3  -  Capture broadcast traffic")
        self.btn_cap = g.big_button(s3, "Start capture", self.start_capture, g.OK)
        self.btn_cap.grid(row=0, column=0, padx=8, pady=6, sticky="w")
        self.btn_capstop = g.big_button(s3, "Stop", self.stop_capture, g.BAD)
        self.btn_capstop.grid(row=0, column=1, padx=4, pady=6, sticky="w")
        self.btn_capstop.configure(state="disabled")
        self.lbl_cap = tk.Label(s3, text="key: -   frames: 0", bg=g.PANEL, fg=g.FG, font=g.MONO)
        self.lbl_cap.grid(row=1, column=0, columnspan=3, sticky="w", padx=8, pady=2)
        self.lbl_ips = tk.Label(s3, text="sender: -   receiver: -", bg=g.PANEL, fg=g.MUTED, font=g.MONO)
        self.lbl_ips.grid(row=2, column=0, columnspan=3, sticky="w", padx=8, pady=2)

        # --- Step 4: PASSIVE attack (eavesdrop) ---
        s4 = g.panel(root, "Step 4  -  PASSIVE attack: factor RSA & recover the voice (eavesdrop)")
        self.btn_dec = g.big_button(s4, "Crack RSA & play", self.decipher, g.BAD)
        self.btn_dec.grid(row=0, column=0, padx=8, pady=6, sticky="w")
        self.lbl_dec = tk.Label(s4, text="(capture some frames first)", bg=g.PANEL, fg=g.MUTED,
                                font=g.MONO, justify="left", wraplength=520)
        self.lbl_dec.grid(row=0, column=1, sticky="w", padx=8)

        # --- Step 5: ACTIVE attack (inject forged voice) ---
        s5 = g.panel(root, "Step 5  -  ACTIVE attack: inject forged voice (uses the captured public key)")
        tk.Label(s5, text="Audio:", bg=g.PANEL, fg=g.FG, font=g.H2).grid(row=0, column=0, sticky="e", padx=8)
        self.atk_strategy = tk.StringVar(value="alarm")
        ttk.Combobox(s5, textvariable=self.atk_strategy, values=list(Tamperer.STRATEGIES),
                     width=10, state="readonly").grid(row=0, column=1, sticky="w", padx=8, pady=6)
        self.btn_inject = g.big_button(s5, "Inject forged voice", self.inject, g.BAD)
        self.btn_inject.grid(row=0, column=2, padx=8, pady=6, sticky="w")
        self.btn_injstop = g.big_button(s5, "Stop inject", self.stop_inject, g.MUTED)
        self.btn_injstop.grid(row=0, column=3, padx=4, pady=6, sticky="w")
        self.btn_injstop.configure(state="disabled")
        self.lbl_atk = tk.Label(s5, text="(the receiver will play THIS instead of the real voice)",
                                bg=g.PANEL, fg=g.MUTED, font=g.MONO)
        self.lbl_atk.grid(row=1, column=0, columnspan=4, sticky="w", padx=8, pady=2)

        self.log = g.make_log(root, height=8)
        g.log(self.log, "Attacker ready. Start at Step 1 (needs a Wi-Fi adapter and the SSID in range).")

    # -- helpers --------------------------------------------------------------
    def _run(self, fn):
        threading.Thread(target=fn, daemon=True).start()

    def L(self, msg):
        self.bridge.post(g.log, self.log, msg)

    # -- step 1 ---------------------------------------------------------------
    def crack_wifi(self):
        ssid = self.ssid.get().strip()
        wl = self.wl.get().strip()
        if not os.path.exists(wl):
            g.log(self.log, f"Wordlist not found: {wl}"); return
        self.btn_crack.configure(state="disabled")
        self._stop_crack.clear()
        self.L(f"Dictionary attack on SSID '{ssid}' ...")

        def worker():
            def on_attempt(pw, ok, i, total):
                self.L(f"  [{i}/{total}] trying '{pw}' -> {'CONNECTED' if ok else 'no'}")
            try:
                found = wifi_crack.crack(ssid, wl, on_attempt=on_attempt,
                                         on_log=self.L, stop_event=self._stop_crack)
            except Exception as exc:                          # noqa: BLE001
                self.L(f"Wi-Fi crack error: {exc}"); found = None
            if found:
                self.bridge.post(self.lbl_pw.configure, {"text": f"password: {found}  (CONNECTED)"})
                self.bridge.post(self.lbl_pw.configure, {"fg": g.OK})
                self.L(f"PASSWORD FOUND: '{found}' - joined the network.")
            else:
                self.L("Password not in wordlist (or cancelled).")
            self.bridge.post(self.btn_crack.configure, {"state": "normal"})

        self._run(worker)

    # -- step 2 ---------------------------------------------------------------
    def scan(self):
        self.btn_scan.configure(state="disabled")
        self.L("Ping-sweeping the subnet ...")

        def worker():
            me = net_scan.local_ipv4()
            hosts = net_scan.ping_sweep(on_host=lambda ip: self.L(f"  host up: {ip}"))
            txt = f"me={me}  |  {len(hosts)} hosts: " + ", ".join(hosts)
            self.bridge.post(self.lbl_hosts.configure, {"text": txt})
            self.L(f"Scan done. {len(hosts)} hosts found.")
            self.bridge.post(self.btn_scan.configure, {"state": "normal"})

        self._run(worker)

    # -- step 3 ---------------------------------------------------------------
    def start_capture(self):
        self.cap = MitmCapture(
            on_status=self.L,
            on_key=lambda n, e, ip: self.bridge.post(self._on_key, n, e, ip),
            on_frame=lambda seq, ip, n: self.bridge.post(self._on_frame, seq, ip, n))
        self.cap.start()
        self.btn_cap.configure(state="disabled"); self.btn_capstop.configure(state="normal")

    def stop_capture(self):
        if self.cap:
            self.cap.stop()
        self.btn_cap.configure(state="normal"); self.btn_capstop.configure(state="disabled")

    def _on_key(self, n, e, ip):
        self.lbl_cap.configure(text=f"key: n={n}, e={e}   frames: {len(self.cap.frames)}")
        self.lbl_ips.configure(text=f"sender: {self.cap.sender_ip or '-'}   receiver: {ip}", fg=g.FG)
        self.L(f"Captured public key from {ip}: n={n}, e={e}")

    def _on_frame(self, seq, ip, n):
        self.lbl_cap.configure(text=(f"key: {'yes' if self.cap.pub else 'no'}   "
                                     f"frames: {len(self.cap.frames)}"))
        self.lbl_ips.configure(text=f"sender: {ip}   receiver: {self.cap.receiver_ip or '-'}", fg=g.FG)

    # -- step 4 ---------------------------------------------------------------
    def decipher(self):
        if not self.cap or not self.cap.pub or not self.cap.frames:
            g.log(self.log, "Nothing captured yet - do Step 3 while the sender talks."); return
        self.btn_dec.configure(state="disabled")
        self.L("Factoring the RSA modulus (Pollard's rho) ...")

        def worker():
            try:
                pcm, info = self.cap.decipher()
            except Exception as exc:                          # noqa: BLE001
                self.L(f"Decipher error: {exc}")
                self.bridge.post(self.btn_dec.configure, {"state": "normal"}); return
            self.L(f"CRACKED: p={info['p']}, q={info['q']}, d={info['d']} "
                   f"in {info['seconds']:.3f}s; {info['frames']} frames.")
            self.bridge.post(self.lbl_dec.configure,
                             {"text": f"p={info['p']}\nq={info['q']}\nd={info['d']}\n"
                                      f"factored in {info['seconds']:.3f}s", "fg": g.FG})
            os.makedirs(OUT, exist_ok=True)
            path = os.path.join(OUT, "attacker_live.wav")
            with wave.open(path, "wb") as w:
                w.setnchannels(1); w.setsampwidth(2); w.setframerate(config.SAMPLE_RATE)
                w.writeframes(pcm)
            self.L(f"Recovered audio saved to {path} - playing ...")
            try:
                sd.play(np.frombuffer(pcm, "<i2"), config.SAMPLE_RATE)
            except Exception as exc:                          # noqa: BLE001
                self.L(f"(playback failed: {exc})")
            self.bridge.post(self.btn_dec.configure, {"state": "normal"})

        self._run(worker)

    # -- step 5: active attack (inject forged voice) --------------------------
    def inject(self):
        if not self.cap or not self.cap.pub:
            g.log(self.log, "Capture the public key first (Step 3)."); return
        tamp = Tamperer(self.atk_strategy.get(), rate=config.SAMPLE_RATE,
                        n=config.FRAMES_PER_BUFFER)
        self.injector = ForgedBroadcaster(
            self.cap.pub, tamp, on_status=self.L,
            on_frame=lambda s: self.bridge.post(
                self.lbl_atk.configure, {"text": f"forged frames injected: {s}", "fg": g.BAD}))
        self.injector.start()
        self.btn_inject.configure(state="disabled"); self.btn_injstop.configure(state="normal")

    def stop_inject(self):
        if self.injector:
            self.injector.stop()
        self.btn_inject.configure(state="normal"); self.btn_injstop.configure(state="disabled")


if __name__ == "__main__":
    root = tk.Tk(); MitmApp(root); root.mainloop()
