"""
Generate the project PowerPoint (10 slides) into docs/slides/CS401_project.pptx.
Embeds the figures from docs/ieee/figures/ (run make_figures.py + make_gif.py first).

Run:  python docs/make_slides.py
"""
from __future__ import annotations

import os
from pptx import Presentation
from pptx.util import Inches, Pt, Emu
from pptx.dml.color import RGBColor
from pptx.enum.text import PP_ALIGN, MSO_ANCHOR

HERE = os.path.dirname(os.path.abspath(__file__))
FIG = os.path.join(HERE, "ieee", "figures")
OUT = os.path.join(HERE, "slides")
os.makedirs(OUT, exist_ok=True)

BG = RGBColor(0x0F, 0x17, 0x24)
PANEL = RGBColor(0x1B, 0x25, 0x35)
FG = RGBColor(0xE6, 0xED, 0xF6)
MUTED = RGBColor(0x9F, 0xB0, 0xC4)
GREEN = RGBColor(0x2E, 0x9E, 0x5B)
RED = RGBColor(0xD6, 0x45, 0x5B)
BLUE = RGBColor(0x3B, 0xA3, 0xFF)
ACCENT = RGBColor(0x3B, 0xA3, 0xFF)

prs = Presentation()
prs.slide_width = Inches(13.333)
prs.slide_height = Inches(7.5)
BLANK = prs.slide_layouts[6]
SW, SH = prs.slide_width, prs.slide_height


def slide():
    s = prs.slides.add_slide(BLANK)
    r = s.shapes.add_shape(1, 0, 0, SW, SH)       # rectangle background
    r.fill.solid(); r.fill.fore_color.rgb = BG; r.line.fill.background()
    r.shadow.inherit = False
    s.shapes._spTree.remove(r._element); s.shapes._spTree.insert(2, r._element)
    return s


def text(s, x, y, w, h, runs, size=18, color=FG, bold=False, align=PP_ALIGN.LEFT,
         anchor=MSO_ANCHOR.TOP, font="Segoe UI"):
    tb = s.shapes.add_textbox(x, y, w, h); tf = tb.text_frame
    tf.word_wrap = True; tf.vertical_anchor = anchor
    if isinstance(runs, str):
        runs = [runs]
    for i, line in enumerate(runs):
        p = tf.paragraphs[0] if i == 0 else tf.add_paragraph()
        p.alignment = align
        r = p.add_run(); r.text = line
        r.font.size = Pt(size); r.font.bold = bold; r.font.color.rgb = color; r.font.name = font
    return tb


def bullets(s, x, y, w, h, items, size=16, color=FG, gap=6):
    tb = s.shapes.add_textbox(x, y, w, h); tf = tb.text_frame; tf.word_wrap = True
    for i, (lvl, txt, col) in enumerate(items):
        p = tf.paragraphs[0] if i == 0 else tf.add_paragraph()
        p.level = lvl; p.space_after = Pt(gap)
        r = p.add_run(); r.text = ("• " if lvl == 0 else "– ") + txt
        r.font.size = Pt(size - lvl * 2); r.font.color.rgb = col or color; r.font.name = "Segoe UI"
    return tb


def bar(s, color=ACCENT):
    b = s.shapes.add_shape(1, 0, 0, SW, Inches(0.12))
    b.fill.solid(); b.fill.fore_color.rgb = color; b.line.fill.background(); b.shadow.inherit = False


def pic(s, name, x, y, w=None, h=None):
    p = os.path.join(FIG, name)
    if os.path.exists(p):
        return s.shapes.add_picture(p, x, y, width=w, height=h)
    return None


def heading(s, t):
    bar(s)
    text(s, Inches(0.5), Inches(0.28), Inches(12.3), Inches(0.8), t, size=30, bold=True)


# --- Slide 1: Title ---------------------------------------------------------
s = slide()
text(s, Inches(0.9), Inches(1.4), Inches(11.5), Inches(2.2),
     ["Secure Real-Time Voice Communication",
      "Three-Layer Cryptography & Man-in-the-Middle Cryptanalysis"],
     size=34, bold=True, align=PP_ALIGN.CENTER)
text(s, Inches(0.9), Inches(3.5), Inches(11.5), Inches(0.5),
     "Playfair  +  AES-256  +  RSA-2048     |     PC1 Sender · PC3 MITM · PC2 Receiver",
     size=18, color=ACCENT, align=PP_ALIGN.CENTER)
text(s, Inches(0.9), Inches(4.5), Inches(11.5), Inches(1.6),
     ["Student Name  —  student1@msa.edu.eg",
      "Student Name  —  student2@msa.edu.eg",
      "Faculty of Computer Science, MSA University",
      "CS401 Computer Security — Course Project, Fall 2026"],
     size=16, color=MUTED, align=PP_ALIGN.CENTER)
pic(s, "anim_mitm.gif", Inches(4.9), Inches(6.0), w=Inches(3.5))

# --- Slide 2: Contents + Problem -------------------------------------------
s = slide(); heading(s, "Contents & Problem")
bullets(s, Inches(0.7), Inches(1.4), Inches(6.0), Inches(5.5), [
    (0, "Introduction & objectives", FG),
    (0, "System architecture (3 laptops)", FG),
    (0, "Cryptographic model: 3 layers", FG),
    (0, "Man-in-the-middle key substitution", FG),
    (0, "Passive attack & cryptanalysis", FG),
    (0, "Active attack (forgery)", FG),
    (0, "Testing & results", FG),
    (0, "Conclusion & future work", FG),
], size=18)
text(s, Inches(7.0), Inches(1.4), Inches(5.6), Inches(0.6), "Problem", size=20, bold=True, color=ACCENT)
bullets(s, Inches(7.0), Inches(2.1), Inches(5.8), Inches(4.5), [
    (0, "Voice crosses untrusted networks", MUTED),
    (0, "An attacker in the path can listen (confidentiality)", MUTED),
    (0, "…or alter the message (integrity)", MUTED),
    (0, "Goal: build a secure voice channel, then attack it with a passive and an active MITM", FG),
], size=17)

# --- Slide 3: Introduction --------------------------------------------------
s = slide(); heading(s, "Introduction & Objectives")
bullets(s, Inches(0.7), Inches(1.5), Inches(12.0), Inches(5.3), [
    (0, "Encrypt live microphone audio through THREE sequential cryptographic algorithms", FG),
    (0, "Stream it over TCP (port 12347) between three laptops", FG),
    (0, "Demonstrate two cryptanalysis attacks from a man-in-the-middle:", FG),
    (1, "Passive — eavesdrop and attempt to break the ciphertext", MUTED),
    (1, "Active — intercept and change the message", MUTED),
    (0, "Measure confidentiality (entropy, IoC) and integrity (forgery) quantitatively", FG),
    (0, "Validate with 32 unit tests + 3 integration tests, and a 1-minute live voice run", FG),
], size=18, gap=10)

# --- Slide 4: Architecture --------------------------------------------------
s = slide(); heading(s, "System Architecture")
pic(s, "fig_architecture.png", Inches(0.8), Inches(1.5), w=Inches(11.7))
text(s, Inches(0.8), Inches(6.5), Inches(11.7), Inches(0.7),
     "PC1 (client) → PC3 (in-path relay) → PC2 (server). Dashed = attacker-free baseline. 16 kHz mono PCM, length-prefixed frames.",
     size=14, color=MUTED, align=PP_ALIGN.CENTER)

# --- Slide 5: Crypto model --------------------------------------------------
s = slide(); heading(s, "Cryptographic Model — 3 Sequential Layers")
pic(s, "fig_pipeline.png", Inches(0.8), Inches(1.4), w=Inches(8.3))
bullets(s, Inches(9.2), Inches(1.6), Inches(3.8), Inches(5.0), [
    (0, "L1 Playfair", GREEN),
    (1, "keyed 16×16 byte matrix", MUTED),
    (0, "L2 AES-256-CBC", RED),
    (1, "random IV per frame", MUTED),
    (1, "Ci = Ek(Pi ⊕ Ci-1)", MUTED),
    (0, "L3 RSA-2048", BLUE),
    (1, "OAEP wraps the keys", MUTED),
    (1, "c = OAEP(s)^e mod n", MUTED),
], size=16)

# --- Slide 6: Key substitution ----------------------------------------------
s = slide(); heading(s, "Man-in-the-Middle: Key Substitution")
pic(s, "fig_handshake.png", Inches(1.3), Inches(1.4), w=Inches(10.7))
text(s, Inches(0.8), Inches(6.6), Inches(11.7), Inches(0.6),
     "PC3 presents its OWN public key to PC1, steals the session key, then re-wraps it to PC2 — the unauthenticated exchange is the real weakness.",
     size=14, color=MUTED, align=PP_ALIGN.CENTER)

# --- Slide 7: Passive attack ------------------------------------------------
s = slide(); heading(s, "Passive Attack — Ciphertext Cryptanalysis")
pic(s, "fig_entropy.png", Inches(0.7), Inches(1.4), w=Inches(8.2))
bullets(s, Inches(9.1), Inches(1.6), Inches(3.9), Inches(5.0), [
    (0, "Entropy 8.00 / 8.0", FG),
    (0, "IoC 0.0039 (≈ random)", FG),
    (0, "Repeated blocks: 0.0", FG),
    (0, "Brute force 1.8×10⁵¹ yr", FG),
    (0, "Statistical, pattern & brute-force attacks all FAIL", RED),
    (0, "Attacker reads voice only because it STOLE the key", MUTED),
], size=16, gap=10)

# --- Slide 8: Active attack -------------------------------------------------
s = slide(); heading(s, "Active Attack — Undetected Forgery")
pic(s, "fig_waveforms.png", Inches(0.6), Inches(1.4), w=Inches(8.0))
pic(s, "anim_mitm.gif", Inches(8.9), Inches(1.6), w=Inches(4.1))
bullets(s, Inches(8.9), Inches(4.6), Inches(4.2), Inches(2.5), [
    (0, "No MAC → tampering not detected", RED),
    (0, "Receiver plays forged audio (ρ ≈ 0)", FG),
    (0, "Attacker still knows the true message", MUTED),
], size=15, gap=8)

# --- Slide 9: Testing & Results ---------------------------------------------
s = slide(); heading(s, "Testing & Results")
text(s, Inches(0.7), Inches(1.35), Inches(6), Inches(0.5), "Automated tests: 35 / 35 pass", size=18, bold=True, color=GREEN)
t1 = s.shapes.add_table(6, 2, Inches(0.7), Inches(1.9), Inches(5.6), Inches(3.2)).table
rows1 = [("Module", "Cases"), ("Playfair (L1)", "10"), ("AES (L2)", "8"),
         ("RSA (L3)", "6"), ("Layered pipeline", "8"), ("Integration (sockets)", "3")]
t2 = s.shapes.add_table(4, 4, Inches(6.7), Inches(1.9), Inches(6.0), Inches(2.6)).table
rows2 = [("Scenario", "Recv ρ", "Conf.", "Integ."), ("Secure", "+1.00", "kept", "kept"),
         ("Passive", "+1.00", "BROKEN", "kept"), ("Active", "≈0", "BROKEN", "BROKEN")]
for tbl, rows in [(t1, rows1), (t2, rows2)]:
    for i, row in enumerate(rows):
        for j, val in enumerate(row):
            cell = tbl.cell(i, j); cell.text = val
            para = cell.text_frame.paragraphs[0]; para.font.size = Pt(13)
            para.font.color.rgb = FG if i else RGBColor(0x07, 0x10, 0x1F)
            para.font.bold = (i == 0)
            cell.fill.solid(); cell.fill.fore_color.rgb = ACCENT if i == 0 else PANEL
text(s, Inches(6.7), Inches(4.8), Inches(6.0), Inches(1.5),
     "Real-environment acceptance: 1-minute live voice over 3 laptops confirms secure delivery, passive eavesdropping, and active forgery.",
     size=14, color=MUTED)

# --- Slide 10: Conclusion ---------------------------------------------------
s = slide(); heading(s, "Conclusion, Future Work & References")
bullets(s, Inches(0.7), Inches(1.4), Inches(7.1), Inches(5.5), [
    (0, "A working 3-layer secure voice channel (Playfair+AES+RSA) on 3 laptops", FG),
    (0, "Confidentiality held vs ciphertext-only attack (entropy 8.0)", FG),
    (0, "Confidentiality & integrity broken via the unauthenticated key exchange", FG),
    (0, "Future work:", ACCENT),
    (1, "Authenticated key exchange (signatures/certificates)", MUTED),
    (1, "Authenticated encryption (AES-GCM / HMAC) to detect tampering", MUTED),
    (1, "Full-duplex two-way voice", MUTED),
], size=16, gap=8)
text(s, Inches(8.1), Inches(1.4), Inches(4.7), Inches(0.5), "References", size=16, bold=True, color=ACCENT)
bullets(s, Inches(8.1), Inches(2.0), Inches(4.8), Inches(3.5), [
    (0, "FIPS-197 (AES), 2001", MUTED),
    (0, "Rivest–Shamir–Adleman, 1978 (RSA)", MUTED),
    (0, "Bellare–Rogaway, 1994 (OAEP)", MUTED),
    (0, "Diffie–Hellman, 1976 (MITM)", MUTED),
    (0, "Stallings, Crypto & Net Security", MUTED),
], size=13, gap=4)
text(s, Inches(8.1), Inches(5.9), Inches(4.8), Inches(1.0),
     "Acknowledgment: Faculty of Computer Science, MSA University, and the CS401 teaching team.",
     size=13, color=MUTED)

path = os.path.join(OUT, "CS401_project.pptx")
prs.save(path)
print("Saved", path, "with", len(prs.slides._sldIdLst), "slides")
