from __future__ import annotations

import os
import sys

_HAS_COLOR = sys.stdout.isatty() and os.environ.get("NO_COLOR") is None

def _cc(code: str) -> str:
    return code if _HAS_COLOR else ""

class C:
    RED     = _cc("\033[91m")
    GREEN   = _cc("\033[92m")
    YELLOW  = _cc("\033[93m")
    CYAN    = _cc("\033[96m")
    WHITE   = _cc("\033[97m")
    BOLD    = _cc("\033[1m")
    RESET   = _cc("\033[0m")
    MAGENTA = _cc("\033[95m")
    BLUE    = _cc("\033[94m")
    DIM     = _cc("\033[2m")
    ORANGE  = _cc("\033[38;5;214m")

def color(text: object, clr: str) -> str:
    if not _HAS_COLOR:
        return str(text)
    return clr + str(text) + C.RESET
