from __future__ import annotations

import os
from datetime import datetime

from .colours import C, color

def clear() -> None:
    os.system("cls" if os.name == "nt" else "clear")

def pause() -> None:
    input(color("\n  [↩] Press Enter to continue...", C.YELLOW))

def print_header(title: str) -> None:
    print()
    print(color("─" * 62, C.CYAN))
    print(color(f"  {title}", C.BOLD + C.CYAN))
    print(color("─" * 62, C.CYAN))

def section(title: str) -> None:
    print()
    print(color(f"  ┌─ {title}", C.YELLOW + C.BOLD))

def alert(msg: str, level: str = "HIGH") -> None:
    clr = (
        C.RED    if level == "HIGH" else
        C.ORANGE if level == "MED"  else
        C.YELLOW
    )
    print(f"  {color(f'[!] {level}:', clr + C.BOLD)} {color(msg, C.WHITE)}")

def ok(msg: str) -> None:
    print(f"  {color('[✔]', C.GREEN)}  {color(msg, C.WHITE)}")

def err(msg: str) -> None:
    print(f"  {color('[✘]', C.RED)}  {color(msg, C.RED)}")

def nfo(msg: str) -> None:
    print(f"  {color('[*]', C.CYAN)}  {color(msg, C.DIM + C.WHITE)}")

def fmt_bytes(n: float) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024:
            return f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} TB"

def stamp() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")

def ts_compact() -> str:
    return datetime.now().strftime("%Y%m%d_%H%M%S")
