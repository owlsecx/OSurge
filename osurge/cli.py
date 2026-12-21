from __future__ import annotations

import argparse
from typing import List, Optional

from .banner import banner
from .colours import C
from .constants import SITE, VERSION
from .deps import HAVE_SCAPY, ICMP, IP
from .engine import run_session
from .helpers import require_root, resolve_host
from .models import SessionConfig
from .modules import module_traceroute
from .safe_tx import sr1, unlock_live_transmission
from .self_test import run_self_test
from .ui import err

def cli_main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(
        prog="osurge",
        description=f"OSurge {VERSION} — Packet Crafter",
    )
    ap.add_argument("--target",   required=False, default="", metavar="HOST")
    ap.add_argument("--mode",     default="icmp",
                    choices=["icmp", "tcp", "udp", "flood", "trace", "sweep"])
    ap.add_argument("--port",     type=int, default=80)
    ap.add_argument("--count",    type=int, default=4)
    ap.add_argument("--size",     type=int, default=64)
    ap.add_argument("--ttl",      type=int, default=64)
    ap.add_argument("--interval", type=float, default=1.0)
    ap.add_argument("--timeout",  type=float, default=2.0)
    ap.add_argument("--source",   default="", metavar="IP")
    ap.add_argument("--flags",    default="S", metavar="FLAGS")
    ap.add_argument("--flood",    action="store_true", default=False)
    ap.add_argument("--no-color", action="store_true", default=False)
    ap.add_argument("--version",  action="version",
                    version=f"OSurge {VERSION} — {SITE}")

    args = ap.parse_args(argv)
    if getattr(args, 'self_test', False):
        return run_self_test()
    unlock_live_transmission(getattr(args, 'authorized', False))
    if not args.target:
        err('--target is required (except --self-test)')
        return 2

    if args.no_color:
        for attr in [a for a in dir(C) if not a.startswith("_")]:
            setattr(C, attr, "")

    require_root()
    banner()

    if args.mode in ("trace", "sweep"):
        if args.mode == "trace":
            module_traceroute.__module__  # just call directly
            # Inline quick traceroute
            ip = resolve_host(args.target)
            if not ip: return 1
            if not HAVE_SCAPY:
                err("Traceroute requires Scapy."); return 1
            for ttl in range(1, 31):
                pkt = IP(dst=ip, ttl=ttl) / ICMP()
                ans = sr1(pkt, timeout=args.timeout, verbose=False)
                if ans:
                    print(f"  {ttl:>3}  {ans.src}")
                    if ans.src == ip: break
                else:
                    print(f"  {ttl:>3}  *")
        return 0

    cfg          = SessionConfig()
    cfg.target   = args.target
    cfg.protocol = args.mode if args.mode not in ("flood",) else "icmp"
    cfg.count    = args.count
    cfg.size     = args.size
    cfg.ttl      = args.ttl
    cfg.interval = args.interval
    cfg.timeout  = args.timeout
    cfg.source   = args.source
    cfg.dest_port= args.port
    cfg.flood    = args.flood
    cfg.flags    = set(args.flags.upper())

    run_session(cfg)
    return 0


# ═══════════════════════════════════════════════════════════════
#   MAIN MENU
# ═══════════════════════════════════════════════════════════════
