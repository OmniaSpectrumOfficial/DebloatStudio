#!/usr/bin/env python3
"""Build the evidence-based debloat classification report (read-only stage).

Inputs (all under <home>\\data\\raw):
  system.json, hardware.json, devices.json, installed_apps.json, appx.json,
  services.json, drivers.json, startup.json, scheduled_tasks.json, processes.json,
  disk_residue.json, optional_features.json, context.json, updates.json, usage.json,
  _meta.json

Outputs:
  <home>\\data\\report.json          (dashboard data source)
  <home>\\logs\\*.txt                (human-readable evidence logs)

<home> is DEBLOAT_STUDIO_HOME (or the program folder when unset).

This script NEVER modifies the system. It only reads scan data and writes the
files above. Removal happens only after the user records intent and explicitly
applies it in the DebloatStudio dashboard.
"""
from __future__ import annotations

import datetime as _dt
import json
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from debloat_lib import (  # noqa: E402
    ROOT,
    RAW,
    SELECTABLE_VERDICTS,
    VERDICT_CAUTION,
    VERDICT_HOLD,
    VERDICT_KEEP_IN_USE,
    VERDICT_KEEP_REQUIRED,
    VERDICT_LABELS,
    VERDICT_RECOMMENDED,
    VERDICTS,
    RunningIndex,
    UsageIndex,
    load_raw,
    normalize_display,
)
from classify_apps import classify_appx, classify_programs  # noqa: E402
from classify_infra import (  # noqa: E402
    classify_cleanup,
    classify_drivers,
    classify_processes,
    classify_services,
)
from classify_system import TELEMETRY_TASKS, classify_startup, classify_tasks  # noqa: E402
import report_logs  # noqa: E402

OUT = os.path.join(ROOT, "data", "report.json")
GEN_TS = _dt.datetime.now().astimezone().isoformat(timespec="seconds")

CATEGORY_DEFS = [
    ("appx", "Store Apps (AppX)", "Per-user Store / system packages from Get-AppxPackage (current user)."),
    ("programs", "Installed Programs", "Win32 / MSI programs from the Uninstall registry."),
    ("startup", "Startup Entries", "Run / RunOnce values and Startup-folder shortcuts."),
    ("tasks", "Scheduled Tasks", "Task Scheduler tasks (Win11Debloat telemetry list used as reference)."),
    ("cleanup", "Disk Residue & Cleanup", "Read-only footprint of known temp / cache locations."),
    ("services", "Services", "Windows and third-party service registrations."),
    ("drivers", "Drivers", "Installed kernel / file-system drivers (all kept; no driver removals)."),
    ("processes", "Running Processes", "Read-only process snapshot (never terminated; kept as in-use)."),
]
CATEGORY_IDS = [c[0] for c in CATEGORY_DEFS]
VERDICT_DEFINITIONS = [
    {"verdict": VERDICT_RECOMMENDED,
     "label": VERDICT_LABELS[VERDICT_RECOMMENDED],
     "definition": "Bloat with strong evidence and low risk. Selectable; recommended for removal."},
    {"verdict": VERDICT_CAUTION,
     "label": VERDICT_LABELS[VERDICT_CAUTION],
     "definition": "Optional bloat with a trade-off or data/hardware caveat. Selectable only after an explicit confirmation prompt."},
    {"verdict": VERDICT_KEEP_REQUIRED,
     "label": VERDICT_LABELS[VERDICT_KEEP_REQUIRED],
     "definition": "Required, standard, hardware/OEM, runtime, developer or user-installed component. Locked (not selectable)."},
    {"verdict": VERDICT_KEEP_IN_USE,
     "label": VERDICT_LABELS[VERDICT_KEEP_IN_USE],
     "definition": "Observed running or used in FeatureUsage. Locked (not selectable); live processes are never stopped."},
    {"verdict": VERDICT_HOLD,
     "label": VERDICT_LABELS[VERDICT_HOLD],
     "definition": "Unverified provenance, insufficient evidence or elevation-limited data. Locked (fail-closed)."},
]

METHODOLOGY = [
    "Read-only scan: only metadata is read (registry, AppX manifest data, service/task/driver metadata, file metadata, FeatureUsage counters, process metadata, folder footprints). Nothing is removed, disabled, uninstalled, terminated or reconfigured until the user records a selection, reviews the pre-apply options, and explicitly presses Apply.",
    "Evidence sources: engine/tools/collect_scan.ps1 (PowerShell 5.1, no elevation) and engine/tools/collect_usage.py (HKCU Explorer FeatureUsage AppSwitched/AppLaunch; UserAssist Count keys are empty on this system). Raw JSON is kept under data/raw.",
    "Verdicts: BLOAT-RECOMMENDED (strong evidence, low risk, selectable), BLOAT-CAUTION (selectable only with explicit confirmation), KEEP-REQUIRED / KEEP-IN-USE (locked, non-selectable), UNKNOWN-HOLD (locked, fail-closed).",
    "Fail-closed rules: an AppX package with no explicit rule is held; an access-denied residue location is held; unknown startup entries, tasks and drivers are kept. Already-disabled junk entries are marked alreadyDisabled with no action required.",
    "Usage evidence: HKCU Explorer FeatureUsage counts foreground switches (AppSwitched) and taskbar/shortcut launches (AppLaunch) only; a missing record is not proof of non-use, so optional apps with no record are at most BLOAT-CAUTION unless the reference marks them safe and they hold no data.",
    "Win11Debloat is used as reference data only (Config/Apps.json and Scripts/Features/Telemetry-ScheduledTasks.ps1). None of its scripts were run. Its labels: safe = safe for most users; optional = safe if not needed; unsafe = only remove if you know what you are doing.",
    "Hardware/OEM stacks (AMD, Realtek, Corsair, Logitech, MSI, MediaTek, Epson printer/scanner drivers), Windows baseline, developer toolchains (Visual Studio/SDKs/WDK, Git, Node, Python, Rust, PostgreSQL, Wireshark, IDA, HWiNFO, OCAT/OCCT, WSL), game launchers, personal files and projects are never classified as bloat.",
    "Startup approval: StartupApproved binary values use the low bit of the first byte (0 = enabled, 1 = disabled). SecurityHealth's raw value 06 00 ... has low bit 0, so the scan's Enabled state is correct; the earlier concern about a discrepancy was resolved by reading the raw bytes.",
    "Cleanup: user Temp cleanup is gated by a 7-day last-write age filter, skips locked/in-use files, and never closes apps. Elevated-only locations are not guessed.",
    "After submission: the submission is recorded without changing the system. Only when you explicitly press Apply are selections re-validated against this report and live state, backup/rollback artifacts written under backups/ first, UAC elevation requested only then, and approved actions applied without terminating any open app. Cancellation stops at the next safe point and preserves the scan report, selections and settings.",
]

EXTRA_LIMITATIONS = [
    "AppX package sizes are not measured; they are shown as 'size unknown'. Known-size totals understate actual reclaimable space.",
    "Some Epson components were used during setup (ENPApp 6x, Epson installer/firmware updater); this is recorded as evidence, not as ongoing need.",
    "Process window titles and command lines are excluded from report details to avoid capturing personal content; PID, name, path, company, signature and memory are recorded.",
    "Windows optional features and provisioned AppX packages require elevation and were not enumerated; they appear as limitations, not findings.",
]


def _load_docs():
    names = {
        "_meta": "_meta.json", "system": "system.json", "hardware": "hardware.json",
        "devices": "devices.json", "installed_apps": "installed_apps.json", "appx": "appx.json",
        "services": "services.json", "drivers": "drivers.json", "startup": "startup.json",
        "scheduled_tasks": "scheduled_tasks.json", "processes": "processes.json",
        "disk_residue": "disk_residue.json", "optional_features": "optional_features.json",
        "context": "context.json", "updates": "updates.json", "usage": "usage.json",
    }
    return {key: load_raw(fn) for key, fn in names.items()}


def _load_win11debloat():
    path = os.environ.get("DEBLOAT_WIN11DEBLOAT_REF") or os.path.join(
        os.path.expanduser("~"), ".config", "opencode", "skills", "Win11Debloat", "Config", "Apps.json")
    out = {}
    meta = {"referencePath": path, "loaded": False, "appEntries": 0}
    try:
        with open(path, "r", encoding="utf-8-sig") as fh:
            cfg = json.load(fh)
    except (OSError, ValueError):
        return out, meta
    meta["loaded"] = True
    for entry in cfg.get("Apps", []):
        ids = entry.get("AppId")
        ids = ids if isinstance(ids, list) else [ids]
        value = {
            "recommendation": entry.get("Recommendation"),
            "selectedByDefault": entry.get("SelectedByDefault"),
            "removalMethod": entry.get("RemovalMethod"),
        }
        for app_id in ids:
            if isinstance(app_id, str):
                out.setdefault(app_id.lower(), value)
    meta["appEntries"] = len(cfg.get("Apps", []))
    return out, meta


def _host_summary(docs):
    system = docs["system"]
    hardware = docs["hardware"]
    devices = docs["devices"]
    context = docs["context"]
    updates = docs["updates"]
    sys_fields = [
        "computerName", "userName", "osCaption", "osVersion", "osBuild", "osArchitecture",
        "osInstallDate", "lastBootUpTime", "uptimeHours", "timeZone", "culture",
        "powerShellVersion", "biosVendor", "biosVersion",
    ]
    sys_out = {k: system.get(k) for k in sys_fields}
    gpus = []
    for g in hardware.get("gpus") or []:
        gpus.append({k: g.get(k) for k in ("Name", "DriverVersion", "DriverDate", "AdapterRAM_MB", "Status")})
    cpus = [normalize_display(c.get("Name")) for c in hardware.get("cpus") or []]
    volumes = [
        {k: v.get(k) for k in ("DriveLetter", "FileSystem", "DriveType", "Health", "SizeGB", "FreeGB")}
        for v in hardware.get("volumes") or []
    ]
    disks = [
        {k: d.get(k) for k in ("FriendlyName", "MediaType", "BusType", "SizeGB", "Health", "Model")}
        for d in hardware.get("physicalDisks") or []
    ]
    mem = hardware.get("memory") or {}
    printers = [{k: p.get(k) for k in ("Name", "PrinterStatus", "DriverName", "PortName")} for p in devices.get("printers") or []]
    keywords = ("corsair", "logitech", "epson", "lifecam", "camera", "realtek", "radeon", "bluetooth",
                "wd ", "wd_black", "verbatim", "voicemod", "steam streaming", "amd high definition",
                "amd streaming", "wi-fi", "ethernet", "ryzen")
    key_devices, seen = [], set()
    for d in devices.get("presentDevices") or []:
        fn = d.get("FriendlyName") or ""
        if any(k in fn.lower() or k in (d.get("Manufacturer") or "").lower() for k in keywords):
            rec = {"Class": d.get("Class"), "FriendlyName": fn, "Manufacturer": d.get("Manufacturer"),
                   "Status": d.get("Status")}
            sig = json.dumps(rec, sort_keys=True)
            if sig not in seen:
                seen.add(sig)
                key_devices.append(rec)
    hotfixes = [
        {"id": h.get("HotFixID"), "description": h.get("Description"), "installedOn": h.get("InstalledOn")}
        for h in updates.get("recentHotfixes") or []
    ]
    return {
        "system": sys_out,
        "cpus": cpus,
        "gpus": gpus,
        "memoryTotalGB": mem.get("TotalGB"),
        "memoryModules": mem.get("Modules") or [],
        "physicalDisks": disks,
        "volumes": volumes,
        "printers": printers,
        "keyDevices": key_devices,
        "presentDeviceCount": len(devices.get("presentDevices") or []),
        "context": {
            "systemDrive": context.get("systemDrive") or "",
            "systemDriveRootFolders": context.get("systemDriveRootFolders") or [],
            "programFilesFolders": context.get("programFilesFolders") or [],
            "programFilesX86Folders": context.get("programFilesX86Folders") or [],
            "documentsFolders": context.get("documentsFolders") or [],
        },
        "recentHotfixes": hotfixes,
    }


def _sort_key(item):
    v_order = {VERDICT_RECOMMENDED: 0, VERDICT_CAUTION: 1, VERDICT_HOLD: 2,
               VERDICT_KEEP_REQUIRED: 3, VERDICT_KEEP_IN_USE: 4}
    return (CATEGORY_IDS.index(item["category"]), v_order[item["verdict"]], item["name"].lower(), item["id"])


def _validate(items):
    ids = [i["id"] for i in items]
    if len(ids) != len(set(ids)):
        raise SystemExit("duplicate finding ids detected")
    for it in items:
        if it["verdict"] in (VERDICT_KEEP_REQUIRED, VERDICT_KEEP_IN_USE, VERDICT_HOLD):
            if it["selectable"] or not it["locked"]:
                raise SystemExit(f"locked verdict is selectable: {it['id']}")
        if it["verdict"] in SELECTABLE_VERDICTS and it["selectable"] and it["actionType"] == "none":
            raise SystemExit(f"selectable item without action: {it['id']}")
        if it["selectable"] and it["alreadyDisabled"]:
            raise SystemExit(f"already disabled item is selectable: {it['id']}")


def _summarize(items):
    by_v = {v: 0 for v in VERDICTS}
    for it in items:
        by_v[it["verdict"]] += 1
    selectable = [i for i in items if i["selectable"]]
    rec_sel = [i for i in selectable if i["verdict"] == VERDICT_RECOMMENDED]
    cau_sel = [i for i in selectable if i["verdict"] == VERDICT_CAUTION]
    known_rec = round(sum(i["sizeMB"] for i in rec_sel if isinstance(i.get("sizeMB"), (int, float))), 1)
    known_cau = round(sum(i["sizeMB"] for i in cau_sel if isinstance(i.get("sizeMB"), (int, float))), 1)
    noops = [i for i in items if i["status"] == "already-disabled"]
    return {
        "total": len(items),
        "byVerdict": by_v,
        "selectableTotal": len(selectable),
        "selectableRecommended": len(rec_sel),
        "selectableCaution": len(cau_sel),
        "lockedKeep": by_v[VERDICT_KEEP_REQUIRED] + by_v[VERDICT_KEEP_IN_USE],
        "onHold": by_v[VERDICT_HOLD],
        "alreadyDisabledNoAction": len(noops),
        "knownSizeMB": {
            "recommendedSelectable": known_rec,
            "cautionSelectable": known_cau,
            "note": "Sums of measured sizes only; AppX sizes are unknown and not included.",
        },
    }


def _build_categories(items):
    out = []
    for cid, label, desc in CATEGORY_DEFS:
        subset = [i for i in items if i["category"] == cid]
        counts = {v: 0 for v in VERDICTS}
        for it in subset:
            counts[it["verdict"]] += 1
        out.append({
            "id": cid, "label": label, "description": desc, "count": len(subset),
            "counts": counts, "actionable": sum(1 for i in subset if i["selectable"]),
            "holds": counts[VERDICT_HOLD],
            "keep": counts[VERDICT_KEEP_REQUIRED] + counts[VERDICT_KEEP_IN_USE],
        })
    return out


def _telemetry_coverage(items, tasks_doc):
    raw = {(t.get("FullName") or "").lower(): t for t in tasks_doc.get("items") or []}
    finding_by_id = {f["id"]: f for f in items if f["category"] == "tasks"}
    out = []
    for key, name in TELEMETRY_TASKS:
        t = raw.get(key)
        f = finding_by_id.get("task:" + t["FullName"]) if t else None
        out.append({
            "name": name, "fullName": t.get("FullName") if t else None,
            "present": bool(t), "state": t.get("State") if t else None,
            "verdict": f["verdict"] if f else None,
            "status": f["status"] if f else "not-present",
            "selectable": bool(f and f["selectable"]),
        })
    return out


def _limitations(docs):
    lim = []
    opt_err = ((docs["optional_features"].get("error") or "").strip().splitlines() or [""])[0]
    if opt_err:
        lim.append(f"Windows optional features were not scanned: '{opt_err}' (0 items returned). Needs an elevated read-only pass after approval.")
    prov_err = ((docs["appx"].get("provisionedError") or "").strip().splitlines() or [""])[0]
    if prov_err:
        lim.append(f"Provisioned AppX packages were not enumerated: '{prov_err}'. Only the current user's {len(docs['appx'].get('currentUser') or [])} packages were assessed.")
    meta = docs["_meta"]
    for err in meta.get("errors") or []:
        msg = str(err).strip().splitlines()[0] if str(err).strip() else ""
        if msg and not any(msg in x for x in lim):
            lim.append("Collector reported: '" + msg + "'.")
    lim.extend(EXTRA_LIMITATIONS)
    return lim


def main():
    started = time.time()
    docs = _load_docs()
    win11, win11_meta = _load_win11debloat()
    ctx = {
        "usage": UsageIndex(docs["usage"]),
        "running": RunningIndex(docs["processes"].get("items") or []),
        "win11debloat": win11,
        "usageDoc": docs["usage"],
    }
    findings = []
    findings += classify_appx(docs["appx"], ctx)
    findings += classify_programs(docs["installed_apps"], ctx)
    findings += classify_startup(docs["startup"], ctx)
    findings += classify_tasks(docs["scheduled_tasks"], ctx)
    findings += classify_cleanup(docs["disk_residue"], ctx)
    findings += classify_services(docs["services"], ctx)
    findings += classify_drivers(docs["drivers"], ctx)
    findings += classify_processes(docs["processes"], ctx)
    findings.sort(key=_sort_key)
    _validate(findings)

    coverage = _telemetry_coverage(findings, docs["scheduled_tasks"])
    summary = _summarize(findings)
    categories = _build_categories(findings)
    limitations = _limitations(docs)
    meta = docs["_meta"]
    scan = {
        "startedAt": meta.get("startedAt"), "finishedAt": meta.get("finishedAt"),
        "durationSeconds": meta.get("durationSeconds"),
        "collector": "engine/tools/collect_scan.ps1 (read-only, PowerShell 5.1, no elevation)",
        "usageCollectedAt": docs["usage"].get("collectedAt"),
        "usageTool": "engine/tools/collect_usage.py (read-only)",
        "rawCounts": {
            "installedApps": len(docs["installed_apps"].get("items") or []),
            "appxCurrentUser": len(docs["appx"].get("currentUser") or []),
            "services": len(docs["services"].get("items") or []),
            "drivers": len(docs["drivers"].get("items") or []),
            "startup": len(docs["startup"].get("items") or []),
            "scheduledTasks": len(docs["scheduled_tasks"].get("items") or []),
            "processes": len(docs["processes"].get("items") or []),
            "residueLocations": len(docs["disk_residue"].get("items") or []),
            "optionalFeatures": len(docs["optional_features"].get("items") or []),
            "provisionedAppx": len(docs["appx"].get("provisioned") or []),
        },
        "errors": [str(e).strip() for e in meta.get("errors") or []],
    }
    report = {
        "schemaVersion": 1,
        "generatedAt": GEN_TS,
        "title": "Windows Debloat Scan - Evidence Report",
        "readOnlyStage": True,
        "scan": scan,
        "host": _host_summary(docs),
        "win11Debloat": {
            "meta": win11_meta,
            "referenceNote": "Used as reference data only; no Win11Debloat script was executed.",
            "telemetryTaskList": [name for _, name in TELEMETRY_TASKS],
            "telemetryCoverage": coverage,
        },
        "methodology": METHODOLOGY,
        "limitations": limitations,
        "verdictDefinitions": VERDICT_DEFINITIONS,
        "categories": categories,
        "summary": summary,
        "telemetryCoverage": coverage,
        "items": findings,
        "dashboard": {
            "submissionDir": os.path.join(ROOT, "submissions"),
            "note": "Recording a submission only writes a JSON file. Changes begin only when the user explicitly presses Apply in the local DebloatStudio dashboard.",
        },
    }
    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    tmp = OUT + ".tmp"
    with open(tmp, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(report, fh, ensure_ascii=False, indent=1)
        fh.write("\n")
    os.replace(tmp, OUT)
    report["_docs"] = docs
    report["_ctx"] = ctx
    log_files = report_logs.write_logs(report)
    report.pop("_docs", None)
    report.pop("_ctx", None)

    print(f"report written: {OUT} ({os.path.getsize(OUT):,} bytes) in {time.time() - started:.1f}s")
    print(json.dumps(summary, ensure_ascii=False, indent=1))
    print("categories:", {c["id"]: (c["count"], c["actionable"], c["holds"]) for c in categories})
    print("telemetry coverage:", [(c["name"], c["present"], c["state"], c["status"]) for c in coverage])
    print("logs:", log_files)


if __name__ == "__main__":
    main()
