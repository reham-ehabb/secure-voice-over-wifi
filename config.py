"""
CS401 - Secure Voice over Wi-Fi with RSA, and a Wi-Fi-cracking eavesdropper.
============================================================================

NEW DESIGN (single cipher = RSA, broadcast transport, off-network attacker)
--------------------------------------------------------------------------
* PC1 (sender) and PC2 (receiver) are joined to the SAME Wi-Fi network.
* The voice is encrypted with RSA ONLY:
    - the receiver owns an RSA key pair and broadcasts its PUBLIC key;
    - the sender encrypts each audio frame with that public key and
      broadcasts it (UDP) to the subnet;
    - the receiver decrypts with its PRIVATE key and plays the audio.
* PC3 (the attacker) is NOT on the network and knows only the Wi-Fi SSID.
  It must:
    1. brute-force / dictionary-crack the Wi-Fi password,
    2. join the network and discover the sender/receiver IPs,
    3. capture the broadcast ciphertext,
    4. FACTOR the (deliberately weak) RSA modulus to recover the private key
       and decipher the captured voice.

Because RSA must be breakable by the attacker, the key is intentionally SMALL
(see RSA_BITS below) and the audio runs at a low bitrate.
"""

# --------------------------------------------------------------------------
# 1. Wi-Fi / network
# --------------------------------------------------------------------------
WIFI_SSID = "retaj"          # the SSID PC1 & PC2 are on (edit for your lab)

# UDP broadcast transport
PORT = 12347                      # same UDP port on all machines
BROADCAST_ADDR = "255.255.255.255"  # limited broadcast; if your AP drops it,
                                     # use the subnet broadcast, e.g. 172.20.10.15
LISTEN_IP = ""                    # "" = bind all interfaces

# For running all three roles on ONE machine (local testing) over loopback.
LOCAL_TEST = False
LOCAL_ADDR = "127.0.0.1"

# --------------------------------------------------------------------------
# 2. Audio (low bitrate so RSA-only streaming stays real-time)
# --------------------------------------------------------------------------
SAMPLE_RATE = 8000       # Hz - 8 kHz telephone-quality speech
CHANNELS = 1             # mono
DTYPE = "int16"          # 16-bit PCM (2 bytes/sample)
FRAME_MS = 40            # 40 ms audio per broadcast frame
FRAMES_PER_BUFFER = int(SAMPLE_RATE * FRAME_MS / 1000)   # 320 samples

# --------------------------------------------------------------------------
# 3. RSA (DELIBERATELY WEAK so the attacker can factor it)
# --------------------------------------------------------------------------
RSA_BITS = 64            # modulus size in bits (two ~32-bit primes).
                         # Small enough for Pollard's rho to factor in seconds;
                         # NEVER use a key this small in the real world.
RSA_BLOCK_BYTES = 4      # plaintext bytes per RSA block (must satisfy
                         # 2**(8*RSA_BLOCK_BYTES) < n, i.e. 4 bytes < 64-bit n)
RSA_CT_BYTES = 8         # ciphertext bytes per block (n < 2**64 -> fits 8 bytes)

# --------------------------------------------------------------------------
# 4. Wire protocol (UDP datagrams)
# --------------------------------------------------------------------------
MSG_KEY = b"K"           # receiver -> all: public key announcement
MSG_AUD = b"A"           # sender   -> all: one encrypted audio frame
KEY_ANNOUNCE_SEC = 1.0   # receiver re-announces its public key this often

# --------------------------------------------------------------------------
# 5. Attacker defaults
# --------------------------------------------------------------------------
WORDLIST = "wordlists/common.txt"   # dictionary for the Wi-Fi attack
