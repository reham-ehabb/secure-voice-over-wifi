"""
Wi-Fi diagnostic for the attacker PC (PC3). Run BEFORE the crack to confirm the
hotspot is visible and to see its EXACT name (apostrophe!) and your connection.

  python diagnose_wifi.py
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import config
from secvoice.attack import wifi_crack

print(wifi_crack.diagnose(config.WIFI_SSID))
