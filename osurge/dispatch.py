from __future__ import annotations

import signal
import sys

from .cli import cli_main
from .colours import C, color
from .constants import SITE
from .logging_setup import _log
from .menu import main_menu
from .ui import err

def _sigint_handler(sig: int, frame: object) -> None:  # noqa: ARG001
    print(color(f"\n\n  [!] Interrupted — {SITE}  🦉\n", C.YELLOW))
    sys.exit(0)


def main() -> None:
    signal.signal(signal.SIGINT, _sigint_handler)

    cli_flags = {"--target", "--mode", "--port", "--count", "--size",
                 "--ttl", "--interval", "--timeout", "--source",
                 "--flags", "--flood", "--no-color", "--version"}
    has_cli = any(
        a in cli_flags or a.startswith("--target=")
        for a in sys.argv[1:]
    )

    if has_cli:
        sys.exit(cli_main())
    else:
        try:
            main_menu()
        except KeyboardInterrupt:
            print(color(f"\n\n  [✔] Terminated — {SITE}  🦉\n", C.YELLOW))
        except EOFError:
            print(color(f"\n\n  [✔] Goodbye! — {SITE}  🦉\n", C.GREEN))
            sys.exit(0)
        except SystemExit:
            pass
        except Exception as exc:
            _log.exception("Fatal error")
            err(f"Fatal: {exc}")
            sys.exit(1)
