# CS401 — Secure Voice over Wi-Fi (RSA) with a Wi-Fi-Cracking Eavesdropper

A real-time voice system for **three laptops** where the voice is encrypted with
**one cipher — RSA** — and an attacker who is **not on the network** cracks the
Wi-Fi, joins, captures the broadcast ciphertext, and **breaks RSA by factoring**
to recover the message.

| Laptop | Role | Does |
|--------|------|------|
| **PC1** | Sender | Live mic → RSA-encrypt with the receiver's public key → UDP broadcast |
| **PC2** | Receiver | Generates the RSA key, broadcasts the public half, decrypts & plays |
| **PC3** | Attacker | Off-network: cracks Wi-Fi → joins → scans → captures → factors RSA |

### How it works

```
PC2 ──(broadcast public key n,e)──▶ everyone on the Wi-Fi
PC1 ──(RSA-encrypted voice frames)─▶ broadcast ─▶ PC2 decrypts with private key d

PC3 (knows only the SSID):
   1. dictionary-attacks the Wi-Fi password  (netsh)   → joins the network
   2. ping-sweeps the subnet                            → finds PC1 & PC2
   3. captures the broadcast  (public key + ciphertext)
   4. FACTORS n = p·q  (Pollard's rho) → d = e⁻¹ mod φ  → decrypts the voice
```

> **The RSA key is deliberately WEAK** (64-bit modulus) so that step 4 is
> possible — that is the whole cryptanalysis lesson. A real system uses
> ≥2048-bit keys, which cannot be factored. Because RSA encrypts only tiny
> blocks, the audio runs at a low bitrate (8 kHz).

---

## 1. Install (on each of the 3 laptops)

Python 3.9+ (`tkinter` ships with it).

```bash
python -m pip install -r requirements.txt
```

## 2. Configure — edit `config.py`

```python
WIFI_SSID = "CS401_DEMO"     # the SSID PC1 & PC2 are joined to
PORT = 12347                 # UDP port, same on all machines
BROADCAST_ADDR = "255.255.255.255"   # if your AP drops it, use the subnet
                                     # broadcast (e.g. 172.20.10.15)
RSA_BITS = 64                # weak on purpose; larger = slower to crack
```

Set a **weak Wi-Fi password** on the hotspot for the demo and add it to
`wordlists/common.txt` (there's a marked line for it).

## 3. Run the live demo (3 laptops)

**PC2 and PC1 must be on the Wi-Fi; PC3 starts off it.**

```bash
# PC2 (receiver) — start first
python apps/run_receiver.py        # Start listening
```

```bash
# PC1 (sender) — then talk
python apps/run_sender.py          # Start talking  (waits for PC2's key, then broadcasts)
```

```bash
# PC3 (attacker)
python apps/run_mitm.py
```

First, on **PC3** confirm the hotspot is visible (and see its exact name):

```bash
python diagnose_wifi.py
```

Then work down the five steps in the app:
1. **Crack Wi-Fi** — press *Crack Wi-Fi*; it clears any saved profile, tries the wordlist, and joins when a password actually authenticates. (It auto-matches the exact SSID, so the iOS curly apostrophe doesn't matter.)
2. **Scan network** — ping-sweeps the subnet and lists the hosts (PC1 & PC2).
3. **Start capture** — collects the broadcast public key and the encrypted audio frames (watch the counter climb while PC1 talks).
4. **PASSIVE attack — Crack RSA & play** — factors `n`, recovers the private key, decrypts the captured voice, saves `demo_output/attacker_live.wav`, and plays it. 🎧 *The attacker now hears the secret message (confidentiality broken).*
5. **ACTIVE attack — Inject forged voice** — pick an audio (tone/noise/alarm) and press *Inject forged voice*. The attacker encrypts its own audio with the captured **public** key and broadcasts it, so **PC2 plays the attacker's message instead of the real voice** (integrity / authentication broken). Note this needs only the public key — not even the RSA break.

## 4. Headless demo (one machine, no mic, no sockets)

```bash
python demo_local.py
```

Writes `demo_output/original_voice.wav`, `receiver.wav` (= original), and
`attacker.wav` (= original, recovered by factoring) and prints the factoring.

## 5. Tests

```bash
python -m unittest discover -s tests -v
```

24 cases: `test_rsa_cipher` (8), `test_rsa_crack` (6, factoring attack),
`test_broadcast` (5, protocol + passive decipher), `test_active` (5, forged-voice injection).

---

## Honest limitations (educational project)

- **Weak RSA is intentional.** 64-bit is trivially factorable; this demonstrates *why* real keys must be large.
- **Textbook RSA** (no padding) is used so tiny blocks fit — deterministic and insecure by design.
- **Wi-Fi cracking is a dictionary attack** — it only finds a weak password that's in the wordlist; strong WPA2 passphrases are infeasible to crack.
- The Wi-Fi crack parses **English-locale `netsh`** output and needs a Wi-Fi adapter with the SSID in range.
- UDP **broadcast** must be allowed by the access point (hotspots usually allow it; if not, set `BROADCAST_ADDR` to the subnet broadcast).

## Project layout

```
config.py                 SSID, broadcast, audio, weak-RSA settings
demo_local.py             headless end-to-end demo -> demo_output/*.wav
wordlists/common.txt      Wi-Fi dictionary (add your demo password)
secvoice/
  crypto/rsa_cipher.py    the single cipher: weak textbook RSA
  attack/rsa_crack.py     factor n -> recover d -> decrypt
  attack/wifi_crack.py    netsh dictionary attack
  attack/net_scan.py      ping sweep / host discovery
  net/broadcast.py        UDP datagram format + sockets
  net/sender.py  receiver.py  mitm.py
  audio/audio_io.py  wav_io.py
apps/ run_sender.py  run_receiver.py  run_mitm.py  gui_common.py
tests/ test_rsa_cipher.py  test_rsa_crack.py  test_broadcast.py
docs/  ieee/ (paper)  slides/     # NOTE: still describe the OLD 3-cipher design
```

> ⚠️ The IEEE paper (`docs/ieee/`) and slides still describe the previous
> 3-cipher / in-path-relay design. Ask to have them regenerated for this
> RSA-only / Wi-Fi-cracking version.
