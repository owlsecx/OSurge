from __future__ import annotations

import sys

from .banner import banner
from .colours import C, color
from .constants import SITE
from .help_text import show_help
from .helpers import require_root
from .history import show_history
from .logging_setup import _log
from .modules import module_flood, module_icmp, module_port_sweep, module_tcp, module_traceroute, module_udp
from .ui import clear, err, pause, stamp

def main_menu() -> None:
    require_root()

    items = [
        ("1", "ICMP Ping",    "Custom echo with TTL/size control",  module_icmp),
        ("2", "TCP Probe",    "TCP with custom flags & port",        module_tcp),
        ("3", "UDP Probe",    "UDP datagram to target port",         module_udp),
        ("4", "Flood Mode",   "Rapid burst stress test",             module_flood),
        ("5", "Traceroute",   "TTL-based path discovery",            module_traceroute),
        ("6", "Port Sweep",   "TCP SYN sweep across port range",     module_port_sweep),
        ("7", "History",      "View past session results",           show_history),
    ]

    while True:
        clear()
        banner()
        print(color(f"  {stamp()}", C.DIM))
        print()

        for num, name, desc, _ in items:
            print(
                f"  {color(f'[{num}]', C.GREEN)}  "
                f"{color(name + ' ' * (18 - len(name)), C.WHITE)}"
                f"{color('─ ' + desc, C.DIM)}"
            )
        print()
        print(f"  {color('[H]', C.YELLOW)}  {color('Help', C.WHITE)}")
        print(f"  {color('[X]', C.RED)}  {color('Exit', C.WHITE)}")
        print()
        print(color("─" * 62, C.CYAN))

        choice = input(color("\n  [»] Select option: ", C.YELLOW)).strip().upper()

        if choice == "X":
            print(color(
                f"\n  [✔] Goodbye! — {SITE}  🦉\n", C.GREEN
            ))
            sys.exit(0)
        elif choice == "H":
            clear(); banner(); show_help(); pause()
        else:
            matched = next(
                ((fn, name) for num, name, _, fn in items if num == choice),
                None,
            )
            if matched:
                fn, name = matched
                clear(); banner()
                try:
                    fn()
                except KeyboardInterrupt:
                    print(color("\n  [!] Interrupted.", C.YELLOW))
                except EOFError:
                    raise
                except Exception as exc:
                    _log.exception("Module error")
                    err(f"Error: {exc}")
                pause()
            else:
                err("Invalid option.")
                pause()


# ─── ENTRY POINT ─────────────────────────────────────────────
