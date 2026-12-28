"""
Generate all figures for the IEEE paper and the slides into docs/ieee/figures/.
Data-driven figures use the real artifacts produced by demo_local.py.

Run:  python demo_local.py  &&  python docs/make_figures.py
"""
from __future__ import annotations

import os
import sys
import wave

import numpy as np
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch, FancyArrowPatch

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from secvoice.crypto import layered

OUTA = os.path.join(ROOT, "demo_output")
FIG = os.path.join(ROOT, "docs", "ieee", "figures")
os.makedirs(FIG, exist_ok=True)

# palette
GREEN, RED, BLUE, INK, GREY = "#2e9e5b", "#d6455b", "#2f6fb0", "#1b2430", "#8a97a6"
plt.rcParams.update({"font.family": "DejaVu Sans", "font.size": 10, "figure.dpi": 150})


def _wav(p):
    with wave.open(os.path.join(OUTA, p), "rb") as w:
        return np.frombuffer(w.readframes(w.getnframes()), "<i2").astype(float)


def _box(ax, x, y, w, h, text, color, tc="white", fs=10):
    ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.02,rounding_size=0.06",
                                linewidth=1.5, edgecolor=color, facecolor=color, alpha=0.92))
    ax.text(x + w / 2, y + h / 2, text, ha="center", va="center", color=tc, fontsize=fs, weight="bold")


def _arrow(ax, x1, y1, x2, y2, color=INK, text=None, style="-|>", ls="-"):
    ax.add_patch(FancyArrowPatch((x1, y1), (x2, y2), arrowstyle=style, mutation_scale=16,
                                 linewidth=1.6, color=color, linestyle=ls))
    if text:
        ax.text((x1 + x2) / 2, (y1 + y2) / 2 + 0.06, text, ha="center", va="bottom",
                fontsize=8.5, color=color)


# --------------------------------------------------------------------------
def fig_architecture():
    fig, ax = plt.subplots(figsize=(8.2, 3.7))
    ax.set_xlim(0, 10); ax.set_ylim(0, 5); ax.axis("off")
    _box(ax, 0.3, 2.6, 2.3, 1.1, "PC1  SENDER\n(client)", GREEN)
    _box(ax, 3.85, 2.6, 2.3, 1.1, "PC3  MITM\n(relay)", RED)
    _box(ax, 7.4, 2.6, 2.3, 1.1, "PC2  RECEIVER\n(server)", BLUE)
    _arrow(ax, 2.6, 3.15, 3.85, 3.15, INK, "TCP :12347\nenc. frames")
    _arrow(ax, 6.15, 3.15, 7.4, 3.15, INK, "TCP :12347\nenc. frames")
    ax.text(1.45, 2.32, "mic -> Playfair -> AES", ha="center", fontsize=8, color=GREEN)
    ax.text(5.0, 2.18, "RSA key stolen (pubkey substitution)\npassive: read   active: forge",
            ha="center", fontsize=8, color=RED)
    ax.text(8.55, 2.32, "AES$^{-1}$ -> Playfair$^{-1}$ -> speaker", ha="center", fontsize=8, color=BLUE)
    _arrow(ax, 1.45, 1.35, 8.55, 1.35, GREY, None, style="-|>", ls="--")
    ax.text(5, 1.0, "secure baseline  (no attacker in path)", ha="center", fontsize=8.5, color=GREY)
    ax.text(5, 4.6, "Three-laptop secure voice channel with an in-path man-in-the-middle",
            ha="center", fontsize=11, weight="bold", color=INK)
    fig.tight_layout(); fig.savefig(os.path.join(FIG, "fig_architecture.png"), bbox_inches="tight"); plt.close(fig)


def fig_pipeline():
    fig, ax = plt.subplots(figsize=(8.2, 3.3)); ax.set_xlim(0, 10); ax.set_ylim(0, 4.2); ax.axis("off")
    _box(ax, 0.2, 2.3, 1.9, 1.0, "Voice frame\n(PCM int16)", BLUE, fs=9)
    _box(ax, 2.6, 2.3, 1.9, 1.0, "Layer 1\nPlayfair\n(16x16)", "#7a5bbf", fs=9)
    _box(ax, 5.0, 2.3, 1.9, 1.0, "Layer 2\nAES-256-CBC\n(+random IV)", "#c47a2b", fs=9)
    _box(ax, 7.4, 2.3, 2.3, 1.0, "Ciphertext\nframe -> TCP", GREEN, fs=9)
    for x in (2.1, 4.5, 6.9):
        _arrow(ax, x, 2.8, x + 0.5, 2.8)
    _box(ax, 2.7, 0.3, 4.1, 1.0, "Layer 3  RSA-2048 (OAEP)\nwraps {AES key, Playfair key} at handshake", RED, fs=9)
    _arrow(ax, 3.5, 1.3, 3.5, 2.3, RED, ls=":")
    _arrow(ax, 5.9, 1.3, 5.9, 2.3, RED, ls=":")
    ax.text(5, 3.9, "Sequential three-layer encryption pipeline", ha="center", fontsize=11, weight="bold", color=INK)
    fig.tight_layout(); fig.savefig(os.path.join(FIG, "fig_pipeline.png"), bbox_inches="tight"); plt.close(fig)


def fig_handshake():
    fig, ax = plt.subplots(figsize=(8.2, 4.6)); ax.set_xlim(0, 10); ax.set_ylim(0, 10.6); ax.axis("off")
    xs = {"PC1": 1.5, "PC3": 5.0, "PC2": 8.5}
    for name, x, c in [("PC1 Sender", 1.5, GREEN), ("PC3 MITM", 5.0, RED), ("PC2 Receiver", 8.5, BLUE)]:
        _box(ax, x - 1.0, 9.0, 2.0, 0.8, name, c, fs=9)
        ax.plot([x, x], [0.4, 9.0], color=GREY, lw=1, ls="--")
    steps = [
        (8.6, "PC3", "PC1", "1. PC3 sends its OWN public key", RED),
        (7.6, "PC1", "PC3", "2. wrapped session keys (to PC3)", GREEN),
        (6.7, "PC3", "PC3", "3. PC3 decrypts -> KEY STOLEN", RED),
        (5.7, "PC2", "PC3", "4. PC2 public key", BLUE),
        (4.7, "PC3", "PC2", "5. re-wrapped SAME keys (to PC2)", RED),
        (3.4, "PC1", "PC3", "6. encrypted voice frames", GREEN),
        (2.4, "PC3", "PC2", "7. (passive) forward / (active) forge", RED),
    ]
    for y, a, b, label, c in steps:
        if a == b:
            ax.text(xs[a], y, label, ha="center", fontsize=8.5, color=c,
                    bbox=dict(boxstyle="round", fc="white", ec=c))
        else:
            _arrow(ax, xs[a], y, xs[b], y, c, None)
            ax.text((xs[a] + xs[b]) / 2, y + 0.12, label, ha="center", fontsize=8.3, color=c)
    ax.text(5, 10.2, "Key-substitution man-in-the-middle on the RSA handshake",
            ha="center", fontsize=11, weight="bold", color=INK)
    fig.tight_layout(); fig.savefig(os.path.join(FIG, "fig_handshake.png"), bbox_inches="tight"); plt.close(fig)


def fig_waveforms():
    orig = _wav("original_voice.wav"); sec = _wav("receiver_secure.wav"); act = _wav("receiver_active.wav")
    rate = 16000; t = np.arange(len(orig)) / rate
    fig, axs = plt.subplots(3, 1, figsize=(8.2, 4.6), sharex=True)
    for ax, data, title, c in [(axs[0], orig, "Original voice (PC1 microphone)", GREEN),
                               (axs[1], sec, "Delivered to PC2 - secure channel (identical)", BLUE),
                               (axs[2], act, "Delivered to PC2 - ACTIVE attack (forged by PC3)", RED)]:
        ax.plot(t[:len(data)], data, color=c, lw=0.6)
        ax.set_title(title, fontsize=9.5, loc="left"); ax.set_ylim(-34000, 34000)
        ax.set_yticks([]); ax.grid(True, alpha=0.2)
    axs[2].set_xlabel("time (s)")
    fig.suptitle("Waveforms: secure delivery vs active tampering", fontsize=11, weight="bold")
    fig.tight_layout(); fig.savefig(os.path.join(FIG, "fig_waveforms.png"), bbox_inches="tight"); plt.close(fig)


def fig_entropy():
    orig = _wav("original_voice.wav").astype("<i2").tobytes()
    keys = layered.SessionKeys.generate()
    # encrypt frame by frame as on the wire
    block = 2048; cipher = bytearray()
    for i in range(0, len(orig) - block, block):
        cipher += layered.encrypt_frame(orig[i:i + block], keys)
    pt = np.frombuffer(orig, dtype=np.uint8)
    ct = np.frombuffer(bytes(cipher), dtype=np.uint8)

    def H(a):
        c = np.bincount(a, minlength=256) / len(a)
        c = c[c > 0]; return float(-(c * np.log2(c)).sum())

    fig, axs = plt.subplots(1, 2, figsize=(8.2, 3.3))
    axs[0].hist(pt, bins=256, range=(0, 256), color=BLUE)
    axs[0].set_title(f"Plaintext audio bytes\nentropy = {H(pt):.2f} bits/byte", fontsize=9.5)
    axs[1].hist(ct, bins=256, range=(0, 256), color=RED)
    axs[1].set_title(f"Ciphertext bytes (uniform)\nentropy = {H(ct):.2f} bits/byte", fontsize=9.5)
    for ax in axs:
        ax.set_xlabel("byte value"); ax.set_ylabel("count"); ax.set_xlim(0, 255)
    fig.suptitle("Byte distribution: encryption flattens the statistics (passive attack fails)",
                 fontsize=10.5, weight="bold")
    fig.tight_layout(); fig.savefig(os.path.join(FIG, "fig_entropy.png"), bbox_inches="tight"); plt.close(fig)


if __name__ == "__main__":
    fig_architecture(); fig_pipeline(); fig_handshake(); fig_waveforms(); fig_entropy()
    print("Figures written to", FIG)
    for f in sorted(os.listdir(FIG)):
        print("  ", f)
