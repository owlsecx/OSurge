from __future__ import annotations

# ─── SCAPY (OPTIONAL) ────────────────────────────────────────
try:
    from scapy.all import (
        IP, ICMP, TCP, UDP, Raw,
        send, sr1, conf as scapy_conf,
    )
    scapy_conf.verb = 0          # silence Scapy globally
    HAVE_SCAPY = True
except ImportError:
    HAVE_SCAPY = False

if HAVE_SCAPY:
    _raw_send = send
    _raw_sr1 = sr1
else:
    IP = ICMP = TCP = UDP = Raw = None
    _raw_send = None
    _raw_sr1 = None
