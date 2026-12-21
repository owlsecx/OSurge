from __future__ import annotations

import json
import os
import random
import socket
import struct
import sys
import threading
import time
from pathlib import Path
from typing import Callable

from . import safe_tx as safe_tx
from .colours import C, color
from .deps import HAVE_SCAPY, ICMP, IP, Raw, TCP, UDP
from .helpers import get_local_ip, prompt_bool, resolve_host
from .history import log_session
from .models import IP_PROTO, PacketStats, SessionConfig, TCP_FLAG_MAP
from .safe_tx import _safe_warn, send, sr1
from .ui import err, fmt_bytes, ok, section, ts_compact

def _build_scapy_packet(target_ip: str, cfg: SessionConfig):
    """Build and return a Scapy packet object."""
    src = cfg.source or get_local_ip()
    ip  = IP(
        dst=target_ip,
        src=src,
        ttl=cfg.ttl,
        tos=cfg.tos,
    )
    if cfg.df:
        ip.flags = "DF"

    if cfg.protocol == "icmp":
        layer = ICMP(type=cfg.icmp_type, code=cfg.icmp_code)
    elif cfg.protocol == "tcp":
        flag_val = sum(TCP_FLAG_MAP.get(f, 0) for f in cfg.flags) or 0x02
        layer = TCP(
            dport=cfg.dest_port,
            sport=cfg.source_port or random.randint(1024, 65535),
            flags=flag_val,
            seq=cfg.seq or random.randint(0, 2**32 - 1),
            ack=cfg.ack,
            window=cfg.window,
        )
    else:  # udp
        layer = UDP(
            dport=cfg.dest_port,
            sport=cfg.source_port or random.randint(1024, 65535),
        )

    payload = cfg.payload or os.urandom(max(0, cfg.size - 40))
    return (ip / layer / Raw(load=payload)) if payload else (ip / layer)


def _scapy_send(
    target_ip: str,
    cfg:       SessionConfig,
    stats:     PacketStats,
    stop_evt:  threading.Event,
) -> None:
    try:
        pkt = _build_scapy_packet(target_ip, cfg)
    except Exception as exc:
        err(f"Packet build failed: {exc}")
        stop_evt.set()
        return

    while not stop_evt.is_set():
        try:
            # For TCP/UDP floods, rebuild with new random sport each time
            if cfg.flood and cfg.protocol != "icmp":
                pkt = _build_scapy_packet(target_ip, cfg)

            t0 = time.monotonic()
            send(pkt, verbose=False)
            stats.add_sent(len(pkt))

            if cfg.protocol == "icmp" and not cfg.flood:
                ans = sr1(pkt, timeout=cfg.timeout, verbose=False)
                if ans:
                    stats.add_rtt(time.monotonic() - t0)

        except Exception as exc:
            stats.add_error()
            if cfg.verbose:
                err(str(exc))

        if cfg.count and stats.sent >= cfg.count:
            stop_evt.set()
            break

        if not cfg.flood:
            time.sleep(cfg.interval)


# ═══════════════════════════════════════════════════════════════
#   PACKET ENGINE — RAW SOCKET FALLBACK
# ═══════════════════════════════════════════════════════════════

def _checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    s = sum(struct.unpack(f"!{len(data)//2}H", data))
    s = (s >> 16) + (s & 0xFFFF)
    s += (s >> 16)
    return ~s & 0xFFFF


def _build_raw_packet(target_ip: str, cfg: SessionConfig) -> bytes:
    src_ip   = cfg.source or get_local_ip()
    ip_id    = random.randint(1, 65535)
    proto_n  = IP_PROTO.get(cfg.protocol, 1)
    ip_saddr = socket.inet_aton(src_ip)
    ip_daddr = socket.inet_aton(target_ip)
    df_flag  = (1 << 14) if cfg.df else 0

    if cfg.protocol == "tcp":
        sport    = cfg.source_port or random.randint(1024, 65535)
        dport    = cfg.dest_port
        seq      = cfg.seq or random.randint(0, 2**32 - 1)
        flag_val = sum(TCP_FLAG_MAP.get(f, 0) for f in cfg.flags) or 2
        tcp_hdr  = struct.pack(
            "!HHLLBBHHH",
            sport, dport, seq, cfg.ack,
            (5 << 4), flag_val, cfg.window, 0, 0,
        )
        transport = tcp_hdr
    elif cfg.protocol == "udp":
        sport     = cfg.source_port or random.randint(1024, 65535)
        dport     = cfg.dest_port
        udp_hdr   = struct.pack("!HHHH", sport, dport, 8, 0)
        transport = udp_hdr
    else:  # icmp
        icmp_hdr  = struct.pack(
            "!BBHHH",
            cfg.icmp_type, cfg.icmp_code,
            0, random.randint(1, 65535), 1,
        )
        cs        = _checksum(icmp_hdr)
        icmp_hdr  = struct.pack(
            "!BBHHH",
            cfg.icmp_type, cfg.icmp_code,
            cs, random.randint(1, 65535), 1,
        )
        transport = icmp_hdr

    payload   = cfg.payload or os.urandom(max(0, cfg.size - 20 - len(transport)))
    body      = transport + (payload if isinstance(payload, bytes) else payload.encode())
    total_len = 20 + len(body)

    ip_hdr = struct.pack(
        "!BBHHHBBH4s4s",
        (4 << 4) + 5, cfg.tos, total_len, ip_id,
        df_flag, cfg.ttl, proto_n, 0,
        ip_saddr, ip_daddr,
    )
    return ip_hdr + body


def _socket_send(
    target_ip: str,
    cfg:       SessionConfig,
    stats:     PacketStats,
    stop_evt:  threading.Event,
) -> None:
    while not stop_evt.is_set():
        try:
            pkt  = _build_raw_packet(target_ip, cfg)
            sock = socket.socket(
                socket.AF_INET, socket.SOCK_RAW,
                IP_PROTO.get(cfg.protocol, 1),
            )
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
            if safe_tx.SAFE_MODE:
                _safe_warn(pkt, 1)
                sock.close()
            else:
                sock.sendto(pkt, (target_ip, 0))
                stats.add_sent(len(pkt))
                sock.close()
        except PermissionError:
            err("Raw socket requires root privileges.")
            stop_evt.set()
            break
        except Exception as exc:
            stats.add_error()
            if cfg.verbose:
                err(str(exc))

        if cfg.count and stats.sent >= cfg.count:
            stop_evt.set()
            break

        if not cfg.flood:
            time.sleep(cfg.interval)


# ═══════════════════════════════════════════════════════════════
#   PROGRESS BAR THREAD
# ═══════════════════════════════════════════════════════════════

def _progress_loop(
    stats:    PacketStats,
    cfg:      SessionConfig,
    stop_evt: threading.Event,
) -> None:
    count = cfg.count
    while not stop_evt.is_set():
        sent = stats.sent
        rate = stats.rate()
        recv = stats.received

        if count > 0:
            pct    = min(sent / count, 1.0)
            filled = int(pct * 30)
            bar    = (
                color("█" * filled,       C.CYAN)
                + color("░" * (30 - filled), C.DIM)
            )
            sys.stdout.write(
                f"\r  {color('[»]', C.CYAN)} {bar}  "
                f"{color(str(sent), C.WHITE)}/{color(str(count), C.DIM)} "
                f"recv={color(str(recv), C.GREEN)}  "
                f"{color(f'{rate:.1f} pkt/s', C.DIM)}   "
            )
        else:
            sys.stdout.write(
                f"\r  {color('[»]', C.CYAN)}  "
                f"sent={color(str(sent), C.WHITE)}  "
                f"recv={color(str(recv), C.GREEN)}  "
                f"{color(fmt_bytes(stats.bytes_sent), C.DIM)}  "
                f"{color(f'{rate:.1f} pkt/s', C.CYAN)}   "
            )
        sys.stdout.flush()
        time.sleep(0.2)
    print()


# ═══════════════════════════════════════════════════════════════
#   CORE RUN SESSION
# ═══════════════════════════════════════════════════════════════

def run_session(cfg: SessionConfig) -> PacketStats:
    """
    Execute a packet session.
    Returns PacketStats after completion.
    """
    target_ip = resolve_host(cfg.target)
    if not target_ip:
        return PacketStats()

    stats    = PacketStats()
    stop_evt = threading.Event()

    send_fn: Callable = _scapy_send if HAVE_SCAPY else _socket_send

    # ── Config display ────────────────────────────────────────
    print()
    print(color("─" * 62, C.CYAN))
    section("Session Config")
    display_rows = [
        ("Target",    target_ip + (f"  ({cfg.target})" if cfg.target != target_ip else ""), C.WHITE + C.BOLD),
        ("Protocol",  cfg.protocol.upper(),   C.CYAN),
    ]
    if cfg.source:
        display_rows.append(("Source (spoofed)", cfg.source, C.YELLOW))
    if cfg.protocol in ("tcp", "udp"):
        display_rows.append(("Port", str(cfg.dest_port), C.WHITE))
    if cfg.protocol == "tcp":
        display_rows.append(("Flags", "".join(sorted(cfg.flags)), C.YELLOW))
    display_rows += [
        ("Size",     f"{cfg.size} bytes",  C.WHITE),
        ("TTL",      str(cfg.ttl),         C.WHITE),
        ("Count",    str(cfg.count) if cfg.count else color("∞  infinite", C.DIM), C.WHITE),
        ("Interval", f"{cfg.interval}s",   C.DIM),
        ("Flood",    color("yes  (burst mode)", C.ORANGE) if cfg.flood else color("no", C.DIM), ""),
        ("Engine",   color("Scapy", C.GREEN) if HAVE_SCAPY else color("raw socket", C.YELLOW), ""),
    ]
    for key, val, clr in display_rows:
        print(f"    {color(key + ' :', C.CYAN):<28} {color(val, clr) if clr else val}")

    print()
    print(color("  [*] Press Ctrl+C to stop\n", C.DIM))

    # ── Threads ───────────────────────────────────────────────
    send_t = threading.Thread(
        target=send_fn,
        args=(target_ip, cfg, stats, stop_evt),
        daemon=True,
    )
    prog_t = threading.Thread(
        target=_progress_loop,
        args=(stats, cfg, stop_evt),
        daemon=True,
    )

    try:
        send_t.start()
        prog_t.start()
        while send_t.is_alive():
            time.sleep(0.1)
    except KeyboardInterrupt:
        print(color("\n  [!] Interrupted by user.", C.YELLOW))
    finally:
        stop_evt.set()
        send_t.join(timeout=3)

    stats.display(cfg.target, cfg.protocol)

    record = stats.to_dict(cfg.target, cfg.protocol)
    log_session(record)

    if prompt_bool("Export stats to JSON?", default=False):
        fname = f"osurge_{target_ip.replace('.','_')}_{cfg.protocol}_{ts_compact()}.json"
        try:
            Path(fname).write_text(json.dumps(record, indent=2), encoding="utf-8")
            ok(f"Saved: {fname}")
        except OSError as exc:
            err(f"Export failed: {exc}")

    return stats


# ═══════════════════════════════════════════════════════════════
#   COMMON OPTION COLLECTOR
# ═══════════════════════════════════════════════════════════════
