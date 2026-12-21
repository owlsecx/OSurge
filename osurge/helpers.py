from __future__ import annotations

import os
import socket
import sys
from typing import Optional

from .colours import C, color
from .ui import err, nfo

def require_root() -> None:
    if os.name != "nt" and os.geteuid() != 0:
        err("OSurge requires root privileges.")
        nfo("Run with: sudo python3 OSurge.py")
        sys.exit(1)

def prompt(label: str, default: str = "") -> str:
    hint = f" [{default}]" if default else ""
    val  = input(
        color("  [»] ", C.YELLOW) + color(f"{label}{hint}: ", C.WHITE)
    ).strip()
    return val if val else default

def prompt_bool(label: str, default: bool = False) -> bool:
    d   = "Y/n" if default else "y/N"
    raw = input(
        color("  [»] ", C.YELLOW) + color(f"{label} [{d}]: ", C.WHITE)
    ).strip().lower()
    if not raw:
        return default
    return raw in ("y", "yes", "1", "true")


# ─── NETWORK UTILITIES ───────────────────────────────────────
def get_local_ip() -> str:
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return "127.0.0.1"

def resolve_host(target: str) -> Optional[str]:
    try:
        return socket.gethostbyname(target)
    except socket.gaierror:
        err(f"Could not resolve: {target}")
        return None

def validate_ip(ip: str) -> bool:
    try:
        socket.inet_aton(ip)
        return True
    except socket.error:
        return False

def validate_port(p: int) -> bool:
    return 1 <= p <= 65535
