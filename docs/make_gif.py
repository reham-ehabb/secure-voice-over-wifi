"""
Generate an animated GIF of the active man-in-the-middle attack for the slides.
A packet travels PC1 -> PC3 -> PC2; at PC3 the carried voice is replaced by an
attacker tone (green 'voice' turns into a red 'forged' signal).

Run:  python docs/make_gif.py   ->  docs/ieee/figures/anim_mitm.gif
"""
from __future__ import annotations

import os
import numpy as np
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.animation import FuncAnimation, PillowWriter
from matplotlib.patches import FancyBboxPatch

FIG = os.path.join(os.path.dirname(os.path.abspath(__file__)), "ieee", "figures")
os.makedirs(FIG, exist_ok=True)
GREEN, RED, BLUE, INK = "#2e9e5b", "#d6455b", "#2f6fb0", "#1b2430"

X1, X3, X2 = 1.5, 5.0, 8.5
Y = 2.4
N = 72

fig, ax = plt.subplots(figsize=(7.6, 3.2))
ax.set_xlim(0, 10); ax.set_ylim(0, 4); ax.axis("off")


def box(x, text, c):
    ax.add_patch(FancyBboxPatch((x - 1.0, Y - 0.5), 2.0, 1.0,
                 boxstyle="round,pad=0.02,rounding_size=0.08",
                 edgecolor=c, facecolor=c, alpha=0.92))
    ax.text(x, Y, text, ha="center", va="center", color="white", weight="bold", fontsize=9)


box(X1, "PC1\nSender", GREEN)
box(X3, "PC3\nMITM", RED)
box(X2, "PC2\nReceiver", BLUE)
ax.plot([X1, X2], [Y, Y], color="#b9c2cd", lw=2, zorder=0)
title = ax.text(5, 3.6, "", ha="center", fontsize=12, weight="bold", color=INK)

packet, = ax.plot([], [], "o", ms=16)
glyph, = ax.plot([], [], lw=1.6)
cap = ax.text(0, 0, "", ha="center", fontsize=8, weight="bold")


def payload(center_x, forged):
    xs = np.linspace(center_x - 0.42, center_x + 0.42, 60)
    tt = np.linspace(0, 1, 60)
    if forged:
        ys = Y + 0.72 + 0.16 * np.sign(np.sin(2 * np.pi * 7 * tt))   # harsh tone
    else:
        ys = Y + 0.72 + 0.16 * np.sin(2 * np.pi * 3 * tt) * (0.5 + 0.5 * np.sin(2 * np.pi * tt))
    return xs, ys


def frame(i):
    p = i / (N - 1)
    x = X1 + (X2 - X1) * p
    forged = x >= X3
    c = RED if forged else GREEN
    packet.set_data([x], [Y]); packet.set_color(c)
    gx, gy = payload(x, forged); glyph.set_data(gx, gy); glyph.set_color(c)
    cap.set_position((x, Y + 1.02)); cap.set_text("FORGED" if forged else "voice"); cap.set_color(c)
    title.set_text("Active MITM: the voice is replaced in transit"
                   if forged else "Active MITM: intercepting the voice")
    return packet, glyph, cap, title


anim = FuncAnimation(fig, frame, frames=N, interval=70, blit=True)
out = os.path.join(FIG, "anim_mitm.gif")
anim.save(out, writer=PillowWriter(fps=14))
plt.close(fig)
print("GIF written to", out, "(", os.path.getsize(out) // 1024, "KB )")
