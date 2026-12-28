"""
Audio self-test - run on each laptop to isolate mic vs speaker problems.
  python diagnose_audio.py
Records 3 s from the default microphone (speak!) and reports the level, then
plays a 1 s test tone to the default speaker (listen for a beep).
"""
import sounddevice as sd
import numpy as np

RATE = 16000

print("=== DEFAULT INPUT (microphone) ===")
try:
    print(sd.query_devices(kind="input"))
except Exception as e:
    print("no default input:", e)
print("\n=== DEFAULT OUTPUT (speaker) ===")
try:
    print(sd.query_devices(kind="output"))
except Exception as e:
    print("no default output:", e)

print("\n[1/2] Recording 3 seconds from the microphone - SPEAK NOW ...")
try:
    rec = sd.rec(int(3 * RATE), samplerate=RATE, channels=1, dtype="int16")
    sd.wait()
    peak = int(np.max(np.abs(rec)))
    rms = float(np.sqrt(np.mean(rec.astype(np.float64) ** 2)))
    print(f"    Mic peak = {peak}/32767   RMS = {rms:.0f}")
    if peak < 150:
        print("    >> MIC LOOKS SILENT: muted, wrong input device, or no mic permission.")
    else:
        print("    >> Mic is capturing sound OK.")
except Exception as e:
    print("    Mic error:", e)

print("\n[2/2] Playing a 1 second 440 Hz tone to the speaker - LISTEN ...")
try:
    t = np.arange(int(1.0 * RATE)) / RATE
    tone = (0.3 * 32767 * np.sin(2 * np.pi * 440 * t)).astype("int16")
    sd.play(tone, samplerate=RATE)
    sd.wait()
    print("    >> If you heard a beep, the speaker/output works.")
except Exception as e:
    print("    Speaker error:", e)
