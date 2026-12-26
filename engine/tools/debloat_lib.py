#!/usr/bin/env python3
"""Shared helpers for the read-only debloat classification report.

No function in this module modifies the system. It builds finding dictionaries
that are consumed by build_report.py and rendered by the local dashboard.
"""
from __future__ import annotations

import hashlib
import json
import os
import re

TOOLS_DIR = os.path.dirname(os.path.abspath(__file__))
PROGRAM_ROOT = os.environ.get("DEBLOAT_STUDIO_PROGRAM") or os.path.dirname(os.path.dirname(TOOLS_DIR))
HOME_ROOT = os.environ.get("DEBLOAT_STUDIO_HOME") or PROGRAM_ROOT
ROOT = HOME_ROOT
DATA = os.path.join(ROOT, "data")
RAW = os.path.join(DATA, "raw")
LOGS = os.path.join(ROOT, "logs")
SUBMISSIONS = os.path.join(ROOT, "submissions")
BACKUPS = os.path.join(ROOT, "backups")

VERDICT_RECOMMENDED = "BLOAT-RECOMMENDED"
VERDICT_CAUTION = "BLOAT-CAUTION"
VERDICT_KEEP_REQUIRED = "KEEP-REQUIRED"
VERDICT_KEEP_IN_USE = "KEEP-IN-USE"
VERDICT_HOLD = "UNKNOWN-HOLD"

VERDICTS = [
    VERDICT_RECOMMENDED,
    VERDICT_CAUTION,
    VERDICT_KEEP_REQUIRED,
    VERDICT_KEEP_IN_USE,
    VERDICT_HOLD,
]
SELECTABLE_VERDICTS = {VERDICT_RECOMMENDED, VERDICT_CAUTION}

VERDICT_LABELS = {
    VERDICT_RECOMMENDED: "Bloat - recommended",
    VERDICT_CAUTION: "Bloat - caution",
    VERDICT_KEEP_REQUIRED: "Keep - required",
    VERDICT_KEEP_IN_USE: "Keep - in use",
    VERDICT_HOLD: "Unknown - on hold",
}


def short_hash(*parts: object, n: int = 12) -> str:
    text = "|".join("" if p is None else str(p) for p in parts)
    return hashlib.sha1(text.encode("utf-8", errors="replace")).hexdigest()[:n]


def load_raw(name: str):
    with open(os.path.join(RAW, name), "r", encoding="utf-8") as fh:
        return json.load(fh)


def fmt_mb(value) -> str:
    if value is None:
        return "size unknown"
    value = float(value)
    if value >= 1024:
        return f"{value / 1024.0:,.2f} GB"
    if value >= 10:
        return f"{value:,.0f} MB"
    return f"{value:,.1f} MB"


def format_usage(usage) -> str:
    if not usage:
        return "no FeatureUsage record"
    bits = []
    if usage.get("switched"):
        bits.append(f"{usage['switched']} foreground switches")
    if usage.get("launch"):
        bits.append(f"{usage['launch']} launches")
    if not bits:
        return "no FeatureUsage record"
    return ", ".join(bits) + " (HKCU Explorer FeatureUsage)"


class UsageIndex:
    """Lookup helper over the read-only AppSwitched / AppLaunch counters."""

    def __init__(self, doc: dict):
        self.switched = doc.get("appSwitched") or []
        self.launch = doc.get("appLaunch") or []
        self.collected_at = doc.get("collectedAt")

    def lookup(self, patterns, exclude=()):
        pats = [p.lower() for p in patterns if p]
        excl = [x.lower() for x in exclude if x]
        if not pats:
            return None

        def matches(name: str) -> bool:
            low = name.lower()
            return any(p in low for p in pats) and not any(x in low for x in excl)

        switched = launch = 0
        hits = []
        seen = set()
        for entry in self.switched:
            name = str(entry.get("name") or "")
            low = name.lower()
            if matches(low) and low not in seen:
                seen.add(low)
                switched += int(entry.get("count") or 0)
                hits.append(f"{name} x{entry.get('count')} (AppSwitched)")
        seen = set()
        for entry in self.launch:
            name = str(entry.get("name") or "")
            low = name.lower()
            if matches(low) and low not in seen:
                seen.add(low)
                launch += int(entry.get("count") or 0)
                hits.append(f"{name} x{entry.get('count')} (AppLaunch)")
        if not (switched or launch or hits):
            return None
        return {"switched": switched, "launch": launch, "entries": hits}


class RunningIndex:
    """Lookup helper over the read-only process snapshot."""

    def __init__(self, processes):
        self.processes = processes

    def find(self, needles, exclude=()):
        nd = [n.lower() for n in needles if n]
        ex = [x.lower() for x in exclude if x]
        out = []
        for proc in self.processes:
            hay = ((proc.get("ExecutablePath") or "") + "|" + (proc.get("Name") or "")).lower()
            if any(n in hay for n in nd) and not any(x in hay for x in ex):
                out.append(proc)
        return out

    def summary(self, needles, exclude=()):
        hits = self.find(needles, exclude)
        return {
            "count": len(hits),
            "workingSetMB": round(sum(float(h.get("WorkingSetMB") or 0) for h in hits), 1),
            "pids": [h.get("Id") for h in hits][:12],
            "visible": any(bool(h.get("HasVisibleWindow")) for h in hits),
        }

    def evidence(self, label: str, needles, exclude=()) -> str | None:
        s = self.summary(needles, exclude)
        if not s["count"]:
            return None
        vis = " (visible window)" if s["visible"] else ""
        pids = ", ".join(str(p) for p in s["pids"][:6])
        more = "+" if s["count"] > 6 else ""
        return f"Running at scan time [{label}]: {s['count']} process(es){vis}, working set {fmt_mb(s['workingSetMB'])}, PID {pids}{more}"

    def count(self, needles, exclude=()) -> int:
        return len(self.find(needles, exclude))


def make_finding(
    *,
    category: str,
    item_id: str,
    name: str,
    verdict: str,
    reason: str,
    action: str = "No action - keep as is.",
    action_type: str = "none",
    risk: str = "none",
    rollback: str = "Not applicable - no change proposed.",
    owner: str | None = None,
    usage: dict | None = None,
    size_mb=None,
    size_label: str | None = None,
    evidence=None,
    details: dict | None = None,
    tags=None,
    already_disabled: bool = False,
    kept_locked: bool = False,
) -> dict:
    if verdict not in VERDICTS:
        raise ValueError(f"bad verdict: {verdict}")

    evidence_list = [str(e) for e in (evidence or []) if e]
    if usage and usage.get("entries"):
        evidence_list.append("Usage: " + format_usage(usage))
        for hit in usage["entries"][:8]:
            evidence_list.append(f"Usage record: {hit}")

    if verdict == VERDICT_HOLD:
        status = "on-hold"
    elif verdict in SELECTABLE_VERDICTS:
        if action_type == "none":
            status = "already-disabled" if already_disabled else "no-action"
        else:
            status = "actionable"
    else:
        status = "kept"

    selectable = (
        verdict in SELECTABLE_VERDICTS
        and action_type != "none"
        and status == "actionable"
        and not kept_locked
    )
    locked = not selectable
    if selectable and risk == "none":
        risk = "low"
    if not selectable and action_type == "none":
        risk = "none"
    if size_label is None:
        size_label = fmt_mb(size_mb) if size_mb is not None else "size unknown"

    finding = {
        "id": item_id,
        "category": category,
        "name": name,
        "verdict": verdict,
        "verdictLabel": VERDICT_LABELS[verdict],
        "status": status,
        "selectable": selectable,
        "locked": locked,
        "confirmRequired": bool(selectable and verdict == VERDICT_CAUTION),
        "alreadyDisabled": bool(already_disabled),
        "reason": reason,
        "action": action,
        "actionType": action_type,
        "risk": risk,
        "rollback": rollback,
        "owner": owner or "",
        "usage": usage or None,
        "sizeMB": round(float(size_mb), 2) if isinstance(size_mb, (int, float)) else None,
        "sizeLabel": size_label,
        "evidence": evidence_list,
        "details": details or {},
        "tags": list(tags or []),
    }
    hay = [
        finding["name"],
        finding["category"],
        finding["verdict"],
        finding["owner"],
        finding["reason"],
        finding["action"],
        finding["rollback"],
        finding["sizeLabel"],
        " ".join(finding["tags"]),
        " ".join(evidence_list),
        json.dumps(finding["details"], ensure_ascii=False, sort_keys=True),
    ]
    finding["searchText"] = " ".join(hay).lower()
    return finding


def normalize_display(name: str | None) -> str:
    """Remove duplicate whitespace and mojibake-prone spacing for matching."""
    if not name:
        return ""
    return re.sub(r"\s+", " ", name).strip()


def humanize_state(state: str | None, start_mode: str | None = None) -> str:
    base = state or "Unknown"
    if start_mode:
        return f"{base} / {start_mode}"
    return base
