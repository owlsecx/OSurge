from __future__ import annotations

import sys

from .colours import C, color
from .dispatch import main as _run
from .safe_tx import unlock_live_transmission
from .self_test import run_self_test


def main() -> None:
    if "--self-test" in sys.argv:
        sys.exit(run_self_test())
    _auth = "--i-am-authorized" in sys.argv
    # Strip auth flag so argparse/menu logic is undisturbed for interactive
    if _auth and "--target" not in sys.argv:
        sys.argv = [a for a in sys.argv if a != "--i-am-authorized"]
        unlock_live_transmission(True)
    elif "--target" not in sys.argv:
        # Interactive: stay SAFE unless user re-runs with flag
        print(color("  [SAFE-MODE] Live TX disabled. Pass --i-am-authorized to unlock.", C.ORANGE))
    _run()
