"""Entry shim for source runs and the PyInstaller build.

Source mode:  python run_studio.py  (adds src/ to sys.path)
Frozen mode:  dist/DebloatStudio/DebloatStudio.exe (package is bundled)
"""
import os
import sys


def main():
    here = os.path.dirname(os.path.abspath(__file__))
    src = os.path.join(here, "src")
    if os.path.isdir(src) and src not in sys.path:
        sys.path.insert(0, src)
    from debloat_studio.__main__ import main as run
    return run()


if __name__ == "__main__":
    raise SystemExit(main())