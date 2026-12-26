"""DebloatStudio entry point.

Usage:
    python -m debloat_studio [--port N] [--no-browser] [--home PATH] [--program PATH]

Starts the loopback dashboard server and opens the browser. The server only
listens on 127.0.0.1; nothing is exposed to the network.
"""
from __future__ import annotations

import argparse
import os
import sys

from . import config
from .orchestrator import Orchestrator
from .server import run_server


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="debloat-studio",
        description="DebloatStudio - local-first Windows debloat studio (read-only scan, "
                    "explicit submit, explicit apply, cooperative cancel).")
    parser.add_argument("--port", type=int, default=8765,
                        help="preferred loopback port (default 8765; next free ports are tried)")
    parser.add_argument("--no-browser", action="store_true",
                        help="do not open a browser window")
    parser.add_argument("--home", default=None,
                        help="home root for data/logs/submissions/backups (default: program root)")
    parser.add_argument("--program", default=None,
                        help="program root holding engine/ and ui/ (default: auto-detected)")
    args = parser.parse_args(argv)

    if args.home:
        os.environ["DEBLOAT_STUDIO_HOME"] = os.path.abspath(args.home)
    if args.program:
        os.environ["DEBLOAT_STUDIO_PROGRAM"] = os.path.abspath(args.program)

    paths = config.Paths()
    paths.ensure()
    orch = Orchestrator(paths)
    return run_server(paths, orch, port=args.port, browser=not args.no_browser)


if __name__ == "__main__":
    raise SystemExit(main())