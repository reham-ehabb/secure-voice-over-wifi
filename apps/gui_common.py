"""
Shared Tkinter helpers for the three role GUIs (sender / receiver / MITM).
Handles the project path bootstrap, a consistent look, and thread-safe UI
updates (worker threads must not touch Tk widgets directly).
"""
from __future__ import annotations

import os
import queue
import sys
import time
import tkinter as tk
from tkinter import ttk, scrolledtext

# --- make `import config` and `import secvoice...` work from apps/ -----------
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

# --- palette ----------------------------------------------------------------
BG = "#ffffff"
PANEL = "#f1f5f9"
FG = "#0f172a"
MUTED = "#64748b"
ACCENT = "#3ba3ff"
OK = "#2ecc71"
WARN = "#f1c40f"
BAD = "#e74c3c"
MONO = ("Consolas", 10)
H1 = ("Segoe UI Semibold", 16)
H2 = ("Segoe UI", 10)


class UIBridge:
    """Marshal worker-thread callbacks onto the Tk main thread via a queue."""

    def __init__(self, root: tk.Tk):
        self.root = root
        self.q: queue.Queue = queue.Queue()
        self.root.after(60, self._drain)

    def post(self, fn, *args):
        self.q.put((fn, args))

    def _drain(self):
        try:
            while True:
                fn, args = self.q.get_nowait()
                try:
                    fn(*args)
                except Exception:
                    pass
        except queue.Empty:
            pass
        self.root.after(60, self._drain)


def style_root(root: tk.Tk, title: str, size="640x560"):
    root.title(title)
    root.configure(bg=BG)
    root.geometry(size)
    root.minsize(560, 480)


def header(parent, title: str, subtitle: str):
    bar = tk.Frame(parent, bg=BG)
    bar.pack(fill="x", padx=16, pady=(14, 6))
    tk.Label(bar, text=title, font=H1, fg=FG, bg=BG).pack(anchor="w")
    tk.Label(bar, text=subtitle, font=H2, fg=MUTED, bg=BG, justify="left").pack(anchor="w")
    return bar


def panel(parent, text: str | None = None):
    frame = tk.LabelFrame(parent, text=text or "", bg=PANEL, fg=MUTED,
                          font=H2, bd=1, relief="solid", labelanchor="nw")
    frame.pack(fill="x", padx=16, pady=8)
    return frame


def labeled_entry(parent, label: str, default: str, width=18, row=0, col=0):
    tk.Label(parent, text=label, bg=PANEL, fg=FG, font=H2).grid(
        row=row, column=col, sticky="w", padx=8, pady=6)
    var = tk.StringVar(value=default)
    ent = tk.Entry(parent, textvariable=var, width=width, font=MONO,
                   bg="#ffffff", fg=FG, insertbackground=FG, relief="solid", bd=1)
    ent.grid(row=row, column=col + 1, sticky="w", padx=8, pady=6)
    return var


def status_pill(parent):
    pill = tk.Label(parent, text="IDLE", bg=MUTED, fg="#0b1220",
                    font=("Segoe UI Semibold", 10), padx=12, pady=3)
    return pill


def set_pill(pill, text, color):
    pill.configure(text=text, bg=color)


def make_log(parent, height=12):
    box = scrolledtext.ScrolledText(parent, height=height, font=MONO, bg="#f8fafc",
                                    fg=FG, insertbackground=FG, relief="solid", bd=1, wrap="word")
    box.pack(fill="both", expand=True, padx=16, pady=(4, 12))
    box.configure(state="disabled")
    return box


def log(box, msg: str):
    box.configure(state="normal")
    box.insert("end", f"[{time.strftime('%H:%M:%S')}] {msg}\n")
    box.see("end")
    box.configure(state="disabled")


# Modern button palette: map the semantic colors to cleaner shades (buttons only;
# the status pills keep using the ACCENT/OK/BAD/MUTED constants above unchanged).
_BTN_FILL = {OK: "#16a34a", BAD: "#ef4444", ACCENT: "#3b82f6", MUTED: "#64748b"}
_BTN_ACTIVE = {OK: "#15803d", BAD: "#dc2626", ACCENT: "#2563eb", MUTED: "#475569"}


def big_button(parent, text, command, color=ACCENT):
    fill = _BTN_FILL.get(color, color)
    active = _BTN_ACTIVE.get(color, fill)
    return tk.Button(parent, text=text, command=command, font=("Segoe UI Semibold", 11),
                     bg=fill, fg="#ffffff", activebackground=active, activeforeground="#ffffff",
                     disabledforeground="#cbd5e1", relief="flat",
                     padx=18, pady=8, cursor="hand2")
