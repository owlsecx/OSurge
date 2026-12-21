from __future__ import annotations

from .colours import C
from .deps import _raw_send, _raw_sr1

SAFE_MODE = True
_SUPPRESSED_TX = 0
def _pkt_summary(packet):
    try:
        return packet.summary()
    except Exception:
        try:
            return f"raw:{len(packet)}B"
        except Exception:
            return "packet"

def _safe_warn(packet, count=1):
    global _SUPPRESSED_TX
    _SUPPRESSED_TX += count
    try:
        print(f"  {C.ORANGE}[SAFE-MODE]{C.RESET} suppressed TX "
              f"(x{count}): {_pkt_summary(packet)}")
    except Exception:
        pass

def send(packet, *args, **kwargs):
    """Layer-3 send, gated by SAFE_MODE."""
    if SAFE_MODE:
        cnt = int(kwargs.get("count", 1) or 1)
        _safe_warn(packet, cnt)
        return None
    if _raw_send is None:
        raise RuntimeError("Scapy send unavailable")
    return _raw_send(packet, *args, **kwargs)

def sr1(packet, *args, **kwargs):
    """Single-probe send/receive, gated by SAFE_MODE (returns None when safe)."""
    if SAFE_MODE:
        _safe_warn(packet, 1)
        return None
    if _raw_sr1 is None:
        raise RuntimeError("Scapy sr1 unavailable")
    return _raw_sr1(packet, *args, **kwargs)

def unlock_live_transmission(authorized_flag: bool) -> bool:
    """Leave SAFE_MODE only with --i-am-authorized + typed confirmation."""
    global SAFE_MODE
    if not SAFE_MODE:
        return True
    print()
    print(f"  {C.RED}{C.BOLD}*** LIVE ATTACK TRANSMISSION IS DISABLED (SAFE MODE) ***{C.RESET}")
    if not authorized_flag:
        print(f"  {C.DIM}Re-run with  --i-am-authorized  to enable live transmission on a")
        print(f"  network you own or are explicitly authorized to test.{C.RESET}")
        return False
    print(f"  {C.ORANGE}You passed --i-am-authorized. Live packet injection can disrupt")
    print(f"  production networks and is illegal without written authorization.{C.RESET}")
    try:
        ans = input("  Type exactly  I HAVE AUTHORIZATION  to proceed: ").strip()
    except (EOFError, KeyboardInterrupt):
        ans = ""
    if ans == "I HAVE AUTHORIZATION":
        SAFE_MODE = False
        print(f"  {C.RED}Live transmission ENABLED for this session.{C.RESET}")
        return True
    print(f"  {C.GREEN}Staying in SAFE (dry-run) mode. No packets will be transmitted.{C.RESET}")
    return False
