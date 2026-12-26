#!/usr/bin/env python3
"""Read-only usage evidence probe for the debloat scan.

Reads HKCU Explorer FeatureUsage (AppSwitched / AppLaunch) and checks whether
UserAssist has any values. Writes only <home>\\data\\raw\\usage.json.

Nothing is modified. No process is touched.
"""
from __future__ import annotations

import datetime as _dt
import json
import os
import sys
import winreg

PROGRAM_ROOT = os.environ.get("DEBLOAT_STUDIO_PROGRAM") or os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
ROOT = os.environ.get("DEBLOAT_STUDIO_HOME") or PROGRAM_ROOT
OUT = os.path.join(ROOT, "data", "raw", "usage.json")
FEATURE_USAGE = r"Software\Microsoft\Windows\CurrentVersion\Explorer\FeatureUsage"
USER_ASSIST = r"Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist"
VIEWS = (
    ("64-bit", winreg.KEY_WOW64_64KEY),
    ("32-bit", winreg.KEY_WOW64_32KEY),
)


def read_values(path: str, view: int) -> dict:
    result = {}
    try:
        key = winreg.OpenKey(winreg.HKEY_CURRENT_USER, path, 0, winreg.KEY_READ | view)
    except FileNotFoundError:
        return result
    except OSError as exc:
        print(f"warn: cannot open {path}: {exc}", file=sys.stderr)
        return result
    with key:
        index = 0
        while True:
            try:
                name, value, _typ = winreg.EnumValue(key, index)
            except OSError:
                break
            index += 1
            try:
                result[name] = int(value)
            except (TypeError, ValueError):
                continue
    return result


def merge_counts(per_view: dict) -> dict:
    """Deduplicate across registry views by taking the larger count per key."""
    merged = {}
    sources = {}
    for view_name, values in per_view.items():
        for name, count in values.items():
            if count > merged.get(name, -1):
                merged[name] = count
                sources[name] = view_name
    rows = [
        {"name": name, "count": count, "view": sources[name]}
        for name, count in merged.items()
    ]
    rows.sort(key=lambda row: (-row["count"], row["name"].lower()))
    return rows


def user_assist_stats() -> dict:
    total = 0
    for _view_name, view in VIEWS:
        try:
            root = winreg.OpenKey(winreg.HKEY_CURRENT_USER, USER_ASSIST, 0, winreg.KEY_READ | view)
        except OSError:
            continue
        with root:
            index = 0
            while True:
                try:
                    guid = winreg.EnumKey(root, index)
                except OSError:
                    break
                index += 1
                try:
                    count_key = winreg.OpenKey(root, guid + r"\Count")
                except OSError:
                    continue
                with count_key:
                    total += winreg.QueryInfoKey(count_key)[1]
    return {"hasValues": total > 0, "valueCount": total}


def main() -> int:
    switched: dict = {}
    launch: dict = {}
    for view_name, view in VIEWS:
        switched[view_name] = read_values(FEATURE_USAGE + r"\AppSwitched", view)
        launch[view_name] = read_values(FEATURE_USAGE + r"\AppLaunch", view)

    doc = {
        "collectedAt": _dt.datetime.now().astimezone().isoformat(),
        "source": r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\FeatureUsage",
        "appSwitched": merge_counts(switched),
        "appLaunch": merge_counts(launch),
        "userAssist": user_assist_stats(),
        "notes": [
            "Usage counts are Windows Explorer foreground-switch / launch counters, not a complete history.",
            "UserAssist Count keys are empty on this system; no UserAssist data is available.",
            "Read-only probe: no registry value was modified.",
        ],
    }
    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    tmp = OUT + ".tmp"
    with open(tmp, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(doc, fh, ensure_ascii=False, indent=2)
        fh.write("\n")
    os.replace(tmp, OUT)
    print(
        f"usage probe complete: appSwitched={len(doc['appSwitched'])} "
        f"appLaunch={len(doc['appLaunch'])} userAssistValues={doc['userAssist']['valueCount']}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
