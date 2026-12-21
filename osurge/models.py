from __future__ import annotations

import statistics
import threading
import time
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set

from .colours import C, color
from .ui import fmt_bytes, section, stamp

IP_PROTO: Dict[str, int] = {"icmp": 1, "tcp": 6, "udp": 17}

TCP_FLAG_MAP: Dict[str, int] = {
    "S": 0x02, "A": 0x10, "F": 0x01,
    "R": 0x04, "P": 0x08, "U": 0x20,
}


# ═══════════════════════════════════════════════════════════════
#   SESSION CONFIG DATACLASS
# ═══════════════════════════════════════════════════════════════

@dataclass
class SessionConfig:
    target:      str   = ""
    protocol:    str   = "icmp"
    count:       int   = 4          # 0 = infinite
    interval:    float = 1.0
    size:        int   = 64
    ttl:         int   = 64
    tos:         int   = 0
    source:      str   = ""         # spoof source IP
    source_port: int   = 0          # 0 = random
    dest_port:   int   = 80
    flags:       Set[str] = field(default_factory=lambda: {"S"})
    window:      int   = 8192
    seq:         int   = 0          # 0 = random
    ack:         int   = 0
    icmp_type:   int   = 8
    icmp_code:   int   = 0
    df:          bool  = False
    flood:       bool  = False
    verbose:     bool  = False
    timeout:     float = 2.0
    payload:     Optional[bytes] = None


# ═══════════════════════════════════════════════════════════════
#   PACKET STATISTICS
# ═══════════════════════════════════════════════════════════════

class PacketStats:
    def __init__(self) -> None:
        self.sent:       int   = 0
        self.received:   int   = 0
        self.bytes_sent: int   = 0
        self.errors:     int   = 0
        self._rtts:      List[float] = []
        self._lock               = threading.Lock()
        self._start:     float = time.monotonic()

    def add_sent(self, size: int) -> None:
        with self._lock:
            self.sent       += 1
            self.bytes_sent += size

    def add_rtt(self, rtt: float) -> None:
        with self._lock:
            self.received += 1
            self._rtts.append(rtt)

    def add_error(self) -> None:
        with self._lock:
            self.errors += 1

    def elapsed(self) -> float:
        return time.monotonic() - self._start

    def rate(self) -> float:
        e = self.elapsed()
        return self.sent / e if e > 0 else 0.0

    @property
    def rtts(self) -> List[float]:
        with self._lock:
            return list(self._rtts)

    def display(self, target: str, protocol: str) -> None:
        rtts    = self.rtts
        elapsed = self.elapsed()
        loss    = ((self.sent - self.received) / max(self.sent, 1)) * 100
        loss_clr = (
            C.GREEN  if loss == 0   else
            C.ORANGE if loss < 50   else
            C.RED
        )

        print()
        print(color("─" * 62, C.CYAN))
        section("Session Statistics")
        rows = [
            ("Target",      target,                                    C.WHITE),
            ("Protocol",    protocol.upper(),                         C.CYAN),
            ("Sent",        str(self.sent),                           C.WHITE),
            ("Received",    str(self.received),                       C.GREEN if self.received else C.DIM),
            ("Bytes Sent",  fmt_bytes(self.bytes_sent),               C.WHITE),
            ("Packet Loss", f"{loss:.1f}%",                           loss_clr),
            ("Rate",        f"{self.rate():.1f} pkt/s",               C.WHITE),
            ("Duration",    f"{elapsed:.3f}s",                        C.DIM),
        ]
        if self.errors:
            rows.append(("Errors", str(self.errors), C.RED))

        for key, val, clr in rows:
            print(f"    {color(key + ' :', C.CYAN):<28} {color(val, clr)}")

        if rtts:
            print()
            rtt_ms = [r * 1000 for r in rtts]
            jitter = statistics.stdev(rtt_ms) if len(rtt_ms) > 1 else 0.0
            print(f"    {color('RTT Min    :', C.CYAN):<28} {color(f'{min(rtt_ms):.3f} ms', C.GREEN)}")
            print(f"    {color('RTT Avg    :', C.CYAN):<28} {color(f'{sum(rtt_ms)/len(rtt_ms):.3f} ms', C.WHITE)}")
            print(f"    {color('RTT Max    :', C.CYAN):<28} {color(f'{max(rtt_ms):.3f} ms', C.RED)}")
            print(f"    {color('RTT Jitter :', C.CYAN):<28} {color(f'{jitter:.3f} ms', C.YELLOW)}")
        print()

    def to_dict(self, target: str, protocol: str) -> dict:
        rtts   = self.rtts
        rtt_ms = [r * 1000 for r in rtts]
        d: dict = {
            "timestamp":  stamp(),
            "target":     target,
            "protocol":   protocol,
            "sent":       self.sent,
            "received":   self.received,
            "bytes_sent": self.bytes_sent,
            "errors":     self.errors,
            "duration_s": round(self.elapsed(), 3),
            "rate_pps":   round(self.rate(), 2),
            "loss_pct":   round(
                (self.sent - self.received) / max(self.sent, 1) * 100, 2
            ),
        }
        if rtt_ms:
            d["rtt_min_ms"]    = round(min(rtt_ms), 3)
            d["rtt_avg_ms"]    = round(sum(rtt_ms) / len(rtt_ms), 3)
            d["rtt_max_ms"]    = round(max(rtt_ms), 3)
            d["rtt_jitter_ms"] = round(
                statistics.stdev(rtt_ms) if len(rtt_ms) > 1 else 0.0, 3
            )
        return d


# ═══════════════════════════════════════════════════════════════
#   SESSION HISTORY
# ═══════════════════════════════════════════════════════════════
