from __future__ import annotations

from .colours import C, color
from .constants import DEV, SITE, VERSION
from .deps import HAVE_SCAPY

def banner() -> None:
    print(color(r"""
   ██████╗ ███████╗██╗   ██╗██████╗  ██████╗ ███████╗
  ██╔═══██╗██╔════╝██║   ██║██╔══██╗██╔════╝ ██╔════╝
  ██║   ██║███████╗██║   ██║██████╔╝██║  ███╗█████╗
  ██║   ██║╚════██║██║   ██║██╔══██╗██║   ██║██╔══╝
  ╚██████╔╝███████║╚██████╔╝██║  ██║╚██████╔╝███████╗
   ╚═════╝ ╚══════╝ ╚═════╝ ╚═╝  ╚═╝ ╚═════╝ ╚══════╝
""", C.CYAN))
    print(color(f"          OSurge — Advanced Packet Crafter  {VERSION}", C.MAGENTA))
    print(color("    ICMP | TCP | UDP | Flood | Spoof | Traceroute", C.WHITE))
    print()
    engine_str = (
        color("Scapy ✔", C.GREEN)
        if HAVE_SCAPY
        else color("Scapy ✘  (raw-socket fallback)", C.YELLOW)
    )
    print(
        color("  Developer : ", C.DIM) + color(DEV, C.CYAN)
        + color("   |   Website : ", C.DIM) + color(SITE, C.CYAN)
    )
    print(color("  Engine   : ", C.DIM) + engine_str)
    print(color("─" * 62, C.CYAN))
    print()
