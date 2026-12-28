"""
Attacker step 2: discover hosts on the joined network.
============================================================================

Once on the Wi-Fi the attacker enumerates live hosts with a threaded ping
sweep of its own /24, then reads the ARP table to list them. The sender and
receiver are finally identified by role from the captured broadcast packets
(the sender is the source of audio frames, the receiver the source of key
announcements) - see secvoice/net/mitm.py.
"""

from __future__ import annotations

import os
import re
import socket
import subprocess
from concurrent.futures import ThreadPoolExecutor

_NO_WINDOW = 0x08000000 if os.name == "nt" else 0


def local_ipv4() -> str:
    """Best-effort local IPv4 address of the active interface."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80))         # no packets sent; just picks the route
        return s.getsockname()[0]
    except OSError:
        return "127.0.0.1"
    finally:
        s.close()


def subnet_prefix(ip: str | None = None) -> str:
    """Return the /24 prefix, e.g. '172.20.10.' for '172.20.10.3'."""
    ip = ip or local_ipv4()
    return ip.rsplit(".", 1)[0] + "."


def _ping(ip: str, timeout_ms: int = 350) -> bool:
    flag = "-n" if os.name == "nt" else "-c"
    wflag = "-w" if os.name == "nt" else "-W"
    wval = str(timeout_ms) if os.name == "nt" else str(max(1, timeout_ms // 1000))
    try:
        r = subprocess.run(["ping", flag, "1", wflag, wval, ip],
                           capture_output=True, creationflags=_NO_WINDOW, timeout=5)
        out = (r.stdout or b"").decode("mbcs", "ignore").lower()
        return r.returncode == 0 and ("ttl=" in out or "ttl =" in out)
    except Exception:                                        # noqa: BLE001
        return False


def ping_sweep(prefix: str | None = None, on_host=None, stop_event=None,
               workers: int = 64) -> list[str]:
    """Ping .1-.254 of the subnet; return the list of responders."""
    prefix = prefix or subnet_prefix()
    on_host = on_host or (lambda ip: None)
    found: list[str] = []
    me = local_ipv4()

    def check(host: str):
        if stop_event is not None and stop_event.is_set():
            return
        if _ping(host):
            found.append(host)
            on_host(host)

    hosts = [f"{prefix}{i}" for i in range(1, 255)]
    with ThreadPoolExecutor(max_workers=workers) as ex:
        ex.map(check, hosts)
    return sorted(set(found) | {me}, key=lambda a: tuple(int(x) for x in a.split(".")))


def arp_table(prefix: str | None = None) -> dict[str, str]:
    """Map IP -> MAC from the local ARP cache (hosts seen on the subnet)."""
    prefix = prefix or subnet_prefix()
    try:
        out = subprocess.run(["arp", "-a"], capture_output=True,
                             creationflags=_NO_WINDOW, timeout=10)
        txt = (out.stdout or b"").decode("mbcs", "ignore")
    except Exception:                                        # noqa: BLE001
        return {}
    table = {}
    for ip, mac in re.findall(r"(\d+\.\d+\.\d+\.\d+)\s+([0-9A-Fa-f:-]{11,17})", txt):
        if ip.startswith(prefix):
            table[ip] = mac
    return table
