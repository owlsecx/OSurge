from __future__ import annotations

import socket
import sys
import time
from typing import List, Optional

from .colours import C, color
from .deps import HAVE_SCAPY, ICMP, IP, TCP
from .engine import run_session
from .helpers import prompt, prompt_bool, resolve_host, validate_ip, validate_port
from .models import SessionConfig
from .safe_tx import send, sr1
from .ui import alert, err, nfo, ok, print_header, section

def ask_common() -> SessionConfig:
    cfg = SessionConfig()

    raw = prompt("Packet count [0=infinite]", "4")
    cfg.count = int(raw) if raw.isdigit() else 4

    raw = prompt("Interval seconds", "1")
    try:    cfg.interval = float(raw)
    except: cfg.interval = 1.0

    raw = prompt("Packet size bytes", "64")
    cfg.size = int(raw) if raw.isdigit() else 64

    raw = prompt("TTL", "64")
    cfg.ttl = int(raw) if raw.isdigit() else 64

    raw = prompt("TOS / DSCP byte [0]", "0")
    try:    cfg.tos = int(raw, 0)
    except: cfg.tos = 0

    src = prompt("Spoof source IP [leave blank to skip]")
    if src:
        if validate_ip(src):
            cfg.source = src
        else:
            alert("Invalid IP — source spoofing skipped.", "MED")

    cfg.verbose = prompt_bool("Verbose errors?", default=False)
    cfg.df      = prompt_bool("Set DF (Don't Fragment) bit?", default=False)
    cfg.timeout = 2.0
    return cfg


# ═══════════════════════════════════════════════════════════════
#   MODULES
# ═══════════════════════════════════════════════════════════════

def _get_target() -> Optional[str]:
    t = prompt("Target IP or hostname")
    if not t:
        err("No target provided.")
        return None
    return t


def module_icmp() -> None:
    print_header("ICMP Ping")
    print()
    t = _get_target()
    if not t: return

    cfg          = ask_common()
    cfg.target   = t
    cfg.protocol = "icmp"

    raw = prompt("ICMP type [8=echo]", "8")
    cfg.icmp_type = int(raw) if raw.isdigit() else 8
    cfg.icmp_code = 0
    cfg.flood     = prompt_bool("Flood mode?", default=False)

    run_session(cfg)


def module_tcp() -> None:
    print_header("TCP Probe")
    print()
    t = _get_target()
    if not t: return

    raw = prompt("Destination port", "80")
    try:
        port = int(raw)
        if not validate_port(port):
            raise ValueError
    except ValueError:
        err("Invalid port."); return

    print()
    print(color("  [*] TCP Flags:", C.DIM))
    flag_names = [
        ("1", "S", "SYN"), ("2", "A", "ACK"), ("3", "F", "FIN"),
        ("4", "R", "RST"), ("5", "P", "PSH"), ("6", "U", "URG"),
    ]
    for num, code, name in flag_names:
        print(f"  {color(f'[{num}]', C.GREEN)}  {color(code, C.WHITE)}  {color(name, C.DIM)}")
    print()

    flags_r = prompt("Flag numbers (e.g. 1 for SYN, 12 for SYN+ACK)", "1")
    flag_map = {"1": "S", "2": "A", "3": "F", "4": "R", "5": "P", "6": "U"}
    flags    = {flag_map[c] for c in flags_r if c in flag_map} or {"S"}

    raw_sp = prompt("Source port [0=random]", "0")
    try:   src_port = int(raw_sp)
    except: src_port = 0

    cfg             = ask_common()
    cfg.target      = t
    cfg.protocol    = "tcp"
    cfg.dest_port   = port
    cfg.flags       = flags
    cfg.source_port = src_port
    cfg.window      = 8192
    cfg.flood       = prompt_bool("Flood mode?", default=False)

    run_session(cfg)


def module_udp() -> None:
    print_header("UDP Probe")
    print()
    t = _get_target()
    if not t: return

    raw = prompt("Destination port", "53")
    try:
        port = int(raw)
        if not validate_port(port):
            raise ValueError
    except ValueError:
        err("Invalid port."); return

    cfg           = ask_common()
    cfg.target    = t
    cfg.protocol  = "udp"
    cfg.dest_port = port

    pl = prompt("Custom payload string [blank = random bytes]")
    cfg.payload = pl.encode() if pl else None
    cfg.flood   = prompt_bool("Flood mode?", default=False)

    run_session(cfg)


def module_flood() -> None:
    print_header("Flood Mode — Packet Burst")
    print()
    alert("Use ONLY on systems you own or have explicit authorisation to test.", "HIGH")
    print()

    t = _get_target()
    if not t: return

    print()
    choices = [
        ("1", "ICMP", "ICMP echo burst"),
        ("2", "TCP",  "TCP SYN burst"),
        ("3", "UDP",  "UDP datagram burst"),
    ]
    for num, proto, desc in choices:
        print(
            f"  {color(f'[{num}]', C.GREEN)}  "
            f"{color(proto, C.WHITE)}  "
            f"{color('─ ' + desc, C.DIM)}"
        )
    print()

    proto_r  = prompt("Protocol [1-3]", "1")
    proto    = {"1": "icmp", "2": "tcp", "3": "udp"}.get(proto_r, "icmp")

    port = 80
    if proto != "icmp":
        raw = prompt("Destination port", "80")
        try:
            port = int(raw)
            if not validate_port(port):
                port = 80
        except ValueError:
            pass

    raw = prompt("Packet count [0=infinite]", "0")
    count = int(raw) if raw.isdigit() else 0

    raw = prompt("Packet size bytes", "64")
    size = int(raw) if raw.isdigit() else 64

    src = prompt("Spoof source IP [blank to skip]")

    cfg             = SessionConfig()
    cfg.target      = t
    cfg.protocol    = proto
    cfg.dest_port   = port
    cfg.count       = count
    cfg.size        = size
    cfg.ttl         = 64
    cfg.interval    = 0.0
    cfg.source      = src if src and validate_ip(src) else ""
    cfg.flood       = True
    cfg.flags       = {"S"}
    cfg.icmp_type   = 8
    cfg.icmp_code   = 0
    cfg.timeout     = 1.0

    run_session(cfg)


def module_traceroute() -> None:
    print_header("Traceroute — TTL-based Path Discovery")
    print()

    t = _get_target()
    if not t: return

    ip = resolve_host(t)
    if not ip: return

    raw = prompt("Max hops", "30")
    max_hops = int(raw) if raw.isdigit() else 30

    raw = prompt("Timeout per hop (seconds)", "2")
    try:    hop_timeout = float(raw)
    except: hop_timeout = 2.0

    print()
    print(color("─" * 62, C.CYAN))
    section(f"Traceroute  →  {ip}")
    print(color(
        f"    {'Hop':<5} {'IP':<18} {'RTT':>10}   Host",
        C.DIM,
    ))
    print(color("  " + "─" * 55, C.DIM))

    if not HAVE_SCAPY:
        alert("Traceroute requires Scapy.  pip install scapy", "MED")
        return

    for ttl in range(1, max_hops + 1):
        pkt = IP(dst=ip, ttl=ttl) / ICMP()
        t0  = time.monotonic()
        try:
            ans = sr1(pkt, timeout=hop_timeout, verbose=False)
            rtt_ms = (time.monotonic() - t0) * 1000

            if ans:
                hop_ip  = ans.src
                rtt_col = (
                    C.GREEN  if rtt_ms < 50  else
                    C.YELLOW if rtt_ms < 150 else
                    C.RED
                )
                rtt_str = color(f"{rtt_ms:>8.2f} ms", rtt_col)
                try:
                    hostname = socket.gethostbyaddr(hop_ip)[0][:28]
                except Exception:
                    hostname = ""
                print(
                    f"    {color(str(ttl) + '.', C.DIM):<8}"
                    f"{color(hop_ip, C.CYAN):<20}"
                    f"{rtt_str}   "
                    f"{color(hostname, C.DIM)}"
                )
                if hop_ip == ip:
                    ok(f"Reached destination in {ttl} hop(s).")
                    break
            else:
                print(f"    {color(str(ttl) + '.', C.DIM):<8}{'* * *'}")

        except KeyboardInterrupt:
            print(color("\n  [!] Stopped.", C.YELLOW))
            break

    print()


def module_port_sweep() -> None:
    print_header("Port Sweep — TCP SYN Sweep")
    print()
    alert("Use ONLY on systems you own or have explicit authorisation.", "HIGH")
    print()

    if not HAVE_SCAPY:
        alert("Port sweep requires Scapy.  pip install scapy", "MED")
        return

    t = _get_target()
    if not t: return
    ip = resolve_host(t)
    if not ip: return

    raw_start = prompt("Start port", "1")
    raw_end   = prompt("End port",   "1024")
    try:
        p_start = max(1, int(raw_start))
        p_end   = min(65535, int(raw_end))
        if p_start > p_end:
            p_start, p_end = p_end, p_start
    except ValueError:
        err("Invalid port range."); return

    raw_t = prompt("Timeout per probe (seconds)", "0.5")
    try:   to = float(raw_t)
    except: to = 0.5

    total  = p_end - p_start + 1
    open_ports: List[int] = []

    print()
    nfo(f"Sweeping {ip}  ports {p_start}–{p_end}  ({total} ports)")
    print()

    try:
        for i, port in enumerate(range(p_start, p_end + 1), 1):
            sys.stdout.write(
                f"\r  {color('[»]', C.CYAN)}  "
                f"{i}/{total}  open={color(str(len(open_ports)), C.GREEN)}  "
                f"port={color(str(port), C.DIM)}" + " " * 10
            )
            sys.stdout.flush()

            pkt = IP(dst=ip) / TCP(dport=port, flags=0x02)
            ans = sr1(pkt, timeout=to, verbose=False)
            if ans and ans.haslayer(TCP):
                flags = ans.getlayer(TCP).flags
                if flags & 0x12:  # SYN-ACK
                    open_ports.append(port)
                    # Send RST to clean up
                    send(IP(dst=ip) / TCP(dport=port, flags=0x04), verbose=False)
    except KeyboardInterrupt:
        print(color("\n  [!] Stopped.", C.YELLOW))

    print()
    print()
    section(f"Open Ports on {ip}")
    if open_ports:
        for p in open_ports:
            try:
                svc = socket.getservbyport(p)
            except Exception:
                svc = "unknown"
            print(
                f"    {color(str(p) + '/tcp', C.GREEN):<20}  "
                f"{color(svc, C.DIM)}"
            )
    else:
        nfo("No open ports found in range.")
    print()
