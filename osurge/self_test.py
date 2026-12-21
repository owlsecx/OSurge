from __future__ import annotations

from . import safe_tx as safe_tx
from .banner import banner
from .colours import C, color
from .deps import HAVE_SCAPY
from .engine import _build_raw_packet, _build_scapy_packet
from .models import SessionConfig, TCP_FLAG_MAP
from .safe_tx import send
from .ui import err, ok

def run_self_test() -> int:
    """Offline sandboxed self-test — builds packets, never transmits."""
    banner()
    print(color("  OSurge Self-Test  (offline / SAFE-MODE)", C.CYAN + C.BOLD))
    print()
    passed = failed = 0
    def check(name, cond):
        nonlocal passed, failed
        if cond:
            passed += 1; ok(name)
        else:
            failed += 1; err(name)

    check("SAFE_MODE defaults to True", safe_tx.SAFE_MODE is True)
    check("HAVE_SCAPY is bool", isinstance(HAVE_SCAPY, bool))

    cfg = SessionConfig(protocol="icmp", count=1, size=64, flood=False)
    check("SessionConfig builds", cfg.protocol == "icmp")

    # Build packet without sending
    if HAVE_SCAPY:
        try:
            pkt = _build_scapy_packet("127.0.0.1", cfg)
            check("Scapy ICMP packet builds", pkt is not None)
        except Exception as e:
            check(f"Scapy ICMP packet builds ({e})", False)
        # Ensure send is suppressed
        before = safe_tx._SUPPRESSED_TX
        send(pkt, verbose=False)
        check("SAFE-MODE suppresses send()", safe_tx._SUPPRESSED_TX == before + 1)
    else:
        try:
            raw = _build_raw_packet("127.0.0.1", cfg)
            check("Raw ICMP packet builds", isinstance(raw, (bytes, bytearray)) and len(raw) > 20)
        except Exception as e:
            check(f"Raw ICMP packet builds ({e})", False)

    # Flag map sanity
    check("TCP SYN flag present", TCP_FLAG_MAP.get("S") == 2)

    print()
    if failed == 0:
        ok(f"ALL {passed} CHECKS PASSED — crafter healthy (SAFE-MODE on).")
        return 0
    err(f"{failed} FAILED, {passed} passed.")
    return 1

# ═══════════════════════════════════════════════════════════════
#   CLI NON-INTERACTIVE MODE
# ═══════════════════════════════════════════════════════════════
