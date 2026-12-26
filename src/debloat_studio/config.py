r"""Path resolution and user settings for DebloatStudio.

Nothing in this module touches the system beyond reading/writing the app's own
files under the program root and the home root.

Resolution order (highest priority first):
  * DEBLOAT_STUDIO_HOME / DEBLOAT_STUDIO_PROGRAM / DEBLOAT_STUDIO_ENGINE env vars
  * frozen (PyInstaller) layout: exe directory, bundled assets under _MEIPASS
  * source layout: <root>\src\debloat_studio -> <root>
"""
from __future__ import annotations

import json
import os
import sys

APP_NAME = "DebloatStudio"
VERSION = "0.1.0"

_LOG_LEVELS = ("standard", "verbose")
_VERDICT_FILTERS = ("review", "recommended", "caution", "hold", "kept", "all", "disabled")

DEFAULT_SETTINGS = {
    "schemaVersion": 1,
    "apply": {
        "logLevel": "standard",
        "prepareOnly": False,
        "keepRecentRuns": 10,
        "openLogsAfterApply": False,
    },
    "ui": {
        "defaultVerdictFilter": "review",
        "pageSize": 25,
    },
}


def is_frozen() -> bool:
    return bool(getattr(sys, "frozen", False))


def program_root() -> str:
    """Directory that holds the app itself (engine/, ui/, ...)."""
    env = os.environ.get("DEBLOAT_STUDIO_PROGRAM")
    if env:
        return os.path.abspath(env)
    if is_frozen():
        return os.path.dirname(os.path.abspath(sys.executable))
    here = os.path.dirname(os.path.abspath(__file__))
    return os.path.abspath(os.path.join(here, "..", ".."))


def home_root(program: str | None = None) -> str:
    """Directory that holds runtime data (data/, logs/, submissions/, backups/)."""
    env = os.environ.get("DEBLOAT_STUDIO_HOME")
    if env:
        return os.path.abspath(env)
    return os.path.abspath(program or program_root())


def engine_tools_dir(program: str | None = None) -> str:
    env = os.environ.get("DEBLOAT_STUDIO_ENGINE")
    if env:
        return os.path.abspath(env)
    if is_frozen():
        meipass = getattr(sys, "_MEIPASS", None)
        if meipass:
            candidate = os.path.join(meipass, "engine", "tools")
            if os.path.isdir(candidate):
                return candidate
    return os.path.join(program or program_root(), "engine", "tools")


def ui_dir(program: str | None = None) -> str:
    if is_frozen():
        meipass = getattr(sys, "_MEIPASS", None)
        if meipass:
            candidate = os.path.join(meipass, "ui")
            if os.path.isdir(candidate):
                return candidate
    return os.path.join(program or program_root(), "ui")


def _clean_bool(value, fallback):
    return value if isinstance(value, bool) else fallback


def _clean_int(value, fallback, lo, hi):
    if isinstance(value, bool):
        return fallback
    try:
        n = int(value)
    except (TypeError, ValueError):
        return fallback
    return max(lo, min(hi, n))


def clean_settings(raw) -> dict:
    """Validate/merge a user settings blob onto the defaults. Never raises."""
    out = json.loads(json.dumps(DEFAULT_SETTINGS))
    if not isinstance(raw, dict):
        return out
    apply_in = raw.get("apply")
    if isinstance(apply_in, dict):
        level = str(apply_in.get("logLevel", "")).lower()
        if level in _LOG_LEVELS:
            out["apply"]["logLevel"] = level
        out["apply"]["prepareOnly"] = _clean_bool(apply_in.get("prepareOnly"), out["apply"]["prepareOnly"])
        out["apply"]["keepRecentRuns"] = _clean_int(apply_in.get("keepRecentRuns"), out["apply"]["keepRecentRuns"], 1, 100)
        out["apply"]["openLogsAfterApply"] = _clean_bool(apply_in.get("openLogsAfterApply"), out["apply"]["openLogsAfterApply"])
    ui_in = raw.get("ui")
    if isinstance(ui_in, dict):
        if str(ui_in.get("defaultVerdictFilter", "")) in _VERDICT_FILTERS:
            out["ui"]["defaultVerdictFilter"] = str(ui_in["defaultVerdictFilter"])
        out["ui"]["pageSize"] = _clean_int(ui_in.get("pageSize"), out["ui"]["pageSize"], 10, 200)
    return out


class Paths:
    """All runtime paths for one home root."""

    def __init__(self, home: str | None = None, program: str | None = None):
        self.program = os.path.abspath(program or program_root())
        self.home = os.path.abspath(home or home_root(self.program))
        self.engine = engine_tools_dir(self.program)
        self.ui = ui_dir(self.program)
        self.data = os.path.join(self.home, "data")
        self.raw = os.path.join(self.data, "raw")
        self.runtime = os.path.join(self.data, "runtime")
        self.logs = os.path.join(self.home, "logs")
        self.submissions = os.path.join(self.home, "submissions")
        self.backups = os.path.join(self.home, "backups")
        self.report = os.path.join(self.data, "report.json")
        self.settings_file = os.path.join(self.data, "settings.json")
        self.cancel_flag = os.path.join(self.data, "cancel-apply.flag")
        self.server_info = os.path.join(self.runtime, "server-info.json")

    def ensure(self) -> None:
        for d in (self.data, self.raw, self.runtime, self.logs, self.submissions, self.backups):
            os.makedirs(d, exist_ok=True)

    def load_settings(self) -> dict:
        try:
            with open(self.settings_file, "r", encoding="utf-8") as fh:
                return clean_settings(json.load(fh))
        except (OSError, ValueError):
            return json.loads(json.dumps(DEFAULT_SETTINGS))

    def save_settings(self, settings: dict) -> dict:
        cleaned = clean_settings(settings)
        os.makedirs(self.data, exist_ok=True)
        tmp = self.settings_file + ".tmp"
        with open(tmp, "w", encoding="utf-8", newline="\n") as fh:
            json.dump(cleaned, fh, ensure_ascii=False, indent=2)
            fh.write("\n")
        os.replace(tmp, self.settings_file)
        return cleaned