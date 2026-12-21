from __future__ import annotations

import json
from pathlib import Path

from .colours import C, color
from .logging_setup import _log
from .ui import err, nfo, print_header, section

HISTORY_FILE = Path.home() / ".osurge_history.json"
HISTORY_LIMIT = 200          # keep last N records


def log_session(record: dict) -> None:
    try:
        history: list = []
        if HISTORY_FILE.exists():
            try:
                history = json.loads(HISTORY_FILE.read_text(encoding="utf-8"))
            except (json.JSONDecodeError, OSError):
                history = []
        history.append(record)
        # Trim to limit
        if len(history) > HISTORY_LIMIT:
            history = history[-HISTORY_LIMIT:]
        HISTORY_FILE.write_text(
            json.dumps(history, indent=2), encoding="utf-8"
        )
    except Exception as exc:
        _log.warning("History write failed: %s", exc)


def show_history() -> None:
    print_header("Session History")
    if not HISTORY_FILE.exists():
        nfo("No history found."); return
    try:
        history: list = json.loads(
            HISTORY_FILE.read_text(encoding="utf-8")
        )
    except Exception:
        err("Could not read history file."); return

    section(f"Records — {len(history)} stored  (showing last 30)")
    print(color(
        f"    {'Timestamp':<21} {'Proto':<6} {'Sent':<7} "
        f"{'Recv':<7} {'Loss':<8} {'Target'}",
        C.DIM,
    ))
    print(color("  " + "─" * 58, C.DIM))

    for e in history[-30:]:
        proto = f"{e.get('protocol', '?').upper():<6}"
        sent  = f"{e.get('sent', 0):<7}"
        recv  = f"{e.get('received', 0):<7}"
        loss  = f"{e.get('loss_pct', '?'):<7}%"
        r_clr = C.GREEN if e.get("received", 0) > 0 else C.DIM
        l_clr = C.GREEN if e.get("loss_pct", 100) == 0 else C.ORANGE
        print(
            f"    {color(e.get('timestamp', '')[:19], C.WHITE)}  "
            f"{color(proto, C.CYAN)}"
            f"{color(sent, C.WHITE)}"
            f"{color(recv, r_clr)}"
            f"{color(loss, l_clr)}"
            f"{color(e.get('target', ''), C.YELLOW)}"
        )
    print()


# ═══════════════════════════════════════════════════════════════
#   PACKET ENGINE — SCAPY
# ═══════════════════════════════════════════════════════════════
