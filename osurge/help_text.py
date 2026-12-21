from __future__ import annotations

from .colours import C, color

def show_help() -> None:
    W   = 60
    bdr = color("║", C.CYAN)

    def _row(inner: str) -> str:
        import re
        vis = len(re.sub(r"\033\[[0-9;]*m", "", inner))
        return bdr + inner + " " * max(W - vis, 0) + bdr

    print()
    print(color("╔" + "═" * W + "╗", C.CYAN))
    print(_row(color("             OSurge — Help & Usage", C.BOLD + C.WHITE)))
    print(color("╠" + "═" * W + "╣", C.CYAN))

    sections = [
        ("DESCRIPTION", [
            "OSurge crafts and sends raw network packets for",
            "authorized testing: latency, firewall validation,",
            "path discovery, and protocol analysis.",
        ]),
        ("MENU", [
            "[1] ICMP Ping      — Custom echo with TTL/size",
            "[2] TCP Probe      — SYN/ACK/FIN/RST with custom port",
            "[3] UDP Probe      — UDP datagram to target port",
            "[4] Flood Mode     — Rapid burst stress test",
            "[5] Traceroute     — TTL-based path discovery",
            "[6] Port Sweep     — TCP SYN sweep across port range",
            "[7] History        — View past session results",
            "[H] Help           — This page",
            "[X] Exit",
        ]),
        ("COMMON OPTIONS", [
            "• Source IP spoofing  (Scapy mode only)",
            "• Custom TTL, TOS, packet size, payload",
            "• TCP flags: SYN / ACK / FIN / RST / PSH / URG",
            "• Fragment: DF bit, MF bit",
            "• JSON stats auto-saved to history",
        ]),
        ("CLI", [
            "--mode icmp|tcp|udp|flood|trace|sweep",
            "--target IP/HOST  --port N  --count N",
            "--ttl N  --size N  --source IP  --flood",
            "--interval F  --timeout F  --no-color",
        ]),
        ("DISCLAIMER", [
            "Use ONLY on networks/systems you own or have",
            "explicit written authorisation to test.",
            "Unauthorised use is illegal and unethical.",
        ]),
    ]

    for title, lines in sections:
        print(_row(color(f"  ┌─ {title}", C.YELLOW)))
        for line in lines:
            print(_row(f"  │  {line}"))
        print(_row(""))
    print(color("╚" + "═" * W + "╝", C.CYAN))
    print()
