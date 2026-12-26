#!/usr/bin/env python3
"""Write human-readable .txt evidence logs for the read-only debloat report."""
from __future__ import annotations

import json
import os
import textwrap
from collections import Counter, defaultdict

from debloat_lib import (
    ROOT,
    VERDICT_CAUTION,
    VERDICT_HOLD,
    VERDICT_KEEP_IN_USE,
    VERDICT_KEEP_REQUIRED,
    VERDICT_RECOMMENDED,
    VERDICTS,
    fmt_mb,
)

LOGS = os.path.join(ROOT, "logs")
WIDTH = 118


def _clip(text, limit=400):
    text = "" if text is None else str(text)
    return text if len(text) <= limit else text[: limit - 3] + "..."


def _one_line(text, limit=None):
    text = " ".join(str("" if text is None else text).split())
    return _clip(text, limit) if limit else text


def _wrapped(label, text, indent="  ", width=WIDTH):
    return textwrap.wrap(str(text), width=width, initial_indent=indent + label,
                         subsequent_indent=indent + " " * len(label)) or [indent + label]


def _write(name, lines):
    os.makedirs(LOGS, exist_ok=True)
    path = os.path.join(LOGS, name)
    with open(path, "w", encoding="utf-8", newline="\r\n") as fh:
        fh.write("\n".join(lines).rstrip() + "\n")
    return path


def _table(headers, rows, widths=None):
    """Simple pipe-aligned text table."""
    cols = len(headers)
    rows = [[str(c) for c in r] for r in rows]
    if widths is None:
        widths = [max(len(headers[i]), *(len(r[i]) for r in rows)) if rows else len(headers[i]) for i in range(cols)]
    widths = [min(w, 70) for w in widths]
    out = ["  ".join(headers[i].ljust(widths[i]) for i in range(cols)).rstrip(),
           "  ".join("-" * widths[i] for i in range(cols))]
    for r in rows:
        out.append("  ".join(_clip(r[i], widths[i]).ljust(widths[i]) for i in range(cols)).rstrip())
    return out


def _quick_state(it):
    c, d = it["category"], it.get("details") or {}
    if c == "appx":
        return f"v{d.get('version')} {d.get('architecture')} {d.get('signatureKind')}"
    if c == "programs":
        return f"v{d.get('displayVersion') or '?'} / {d.get('publisher') or 'no publisher'}"
    if c == "startup":
        base = f"{d.get('approvedState')} {d.get('kind')}"
        return base + (" / already-disabled" if it.get("alreadyDisabled") else "")
    if c == "tasks":
        return f"state={d.get('state')}"
    if c == "services":
        return f"{d.get('state')}/{d.get('startMode')}"
    if c == "drivers":
        return f"{d.get('state')}/{d.get('startMode')}"
    if c == "processes":
        return f"PID {d.get('pid')} / {d.get('workingSetMB')} MB"
    if c == "cleanup":
        return f"exists={d.get('exists')}" + (" / access-denied" if d.get("accessDenied") else "")
    return ""


def _host_lines(report):
    host = report["host"]
    sysd = host["system"]
    scan = report["scan"]
    out = [
        "HOST & SCAN CONTEXT",
        "-" * WIDTH,
        f"Computer: {sysd.get('computerName')} | User: {sysd.get('userName')} | OS: {sysd.get('osCaption')} "
        f"{sysd.get('osVersion')} (build {sysd.get('osBuild')}, {sysd.get('osArchitecture')})",
        f"OS installed: {sysd.get('osInstallDate')} | Last boot: {sysd.get('lastBootUpTime')} | "
        f"Uptime: {sysd.get('uptimeHours')} h | Locale: {sysd.get('culture')} | TZ: {sysd.get('timeZone')}",
        f"CPU: {', '.join(host.get('cpus') or [])} | RAM: {host.get('memoryTotalGB')} GB | "
        f"GPU(s): {', '.join(str(g.get('Name')) for g in host.get('gpus') or [])}",
        f"Volumes: " + "; ".join(
            f"{v.get('DriveLetter')} {v.get('FileSystem')} {v.get('SizeGB')} GB ({v.get('FreeGB')} GB free, {v.get('Health')})"
            for v in host.get("volumes") or []
        ),
        f"Scan window: {scan.get('startedAt')} -> {scan.get('finishedAt')} ({scan.get('durationSeconds')} s), "
        f"collector: {scan.get('collector')}",
        f"Usage counters collected: {scan.get('usageCollectedAt')} via {scan.get('usageTool')}",
        f"Raw items: {json.dumps(scan.get('rawCounts'), ensure_ascii=False)}",
        f"Printers: " + "; ".join(f"{p.get('Name')} ({p.get('PrinterStatus')})" for p in host.get("printers") or []),
        f"Present devices scanned: {host.get('presentDeviceCount')} | Recent hotfixes: "
        + ", ".join(f"{h.get('id')} ({h.get('installedOn')})" for h in (host.get("recentHotfixes") or [])[:6]),
    ]
    return out


def _readme(report):
    scan = report["scan"]
    lines = [
        "WINDOWS DEBLOAT SCAN - LOG INDEX (READ-ONLY STAGE)",
        "=" * WIDTH,
        f"Generated: {report['generatedAt']}",
        f"Scan: {scan.get('startedAt')} -> {scan.get('finishedAt')} ({scan.get('durationSeconds')} s), no elevation",
        "STATUS: read-only scan only. Nothing has been removed, disabled, uninstalled, terminated or reconfigured.",
        "",
        "VERDICT LEGEND",
        "-" * WIDTH,
    ]
    for v in report["verdictDefinitions"]:
        lines.extend(_wrapped(v["verdict"] + " - ", v["definition"], indent="  "))
    lines += [
        "",
        "LOG FILES (logs/)",
        "-" * WIDTH,
        "  00-README.txt ............ this file (legend, index, privacy notes)",
        "  01-executive-summary.txt . host/scan context, totals, recommended & caution lists, holds, limitations",
        "  02-findings-actionable.txt  full evidence, reasoning, action, risk and rollback for every BLOAT/HOLD item",
        "  03-kept-items.txt ........ one line per kept item with reason and owner",
        "  04-system-evidence.txt ... startup approval bytes, telemetry task coverage, services, drivers, processes, residue, usage, devices",
        "  05-full-inventory.txt .... one line for every classified item",
        "",
        "MACHINE DATA (data/)",
        "-" * WIDTH,
        "  report.json .............. full structured report consumed by the dashboard",
        "  raw\\*.json ............... raw read-only scan output from collect_scan.ps1 and collect_usage.py",
        "",
        "HOW SELECTION WORKS",
        "-" * WIDTH,
        "  The local DebloatStudio dashboard lists every item with its verdict, reasoning and evidence.",
        "  Only BLOAT-RECOMMENDED and BLOAT-CAUTION items are selectable; KEEP-* and UNKNOWN-HOLD items are locked.",
        "  CAUTION items require an explicit confirmation before they can be selected.",
        "  Pressing Submit only writes a JSON selection file under submissions/ (intent record). Nothing is changed",
        "  until you press Apply separately in the dashboard: selections are re-validated, backups/rollback are",
        "  written first, UAC elevation is requested only then, and no open app is closed or terminated.",
        "",
        "PRIVACY",
        "-" * WIDTH,
        "  Only metadata is reported: names, publishers, versions, registry/service/task metadata, signature status,",
        "  sizes, FeatureUsage counters and process names/PIDs. Window titles and command lines are not included.",
        "  Personal files, projects and game folders are never classified as bloat.",
        "",
    ]
    return _write("00-README.txt", lines)


def _exec_summary(report):
    items = report["items"]
    s = report["summary"]
    docs = report["_docs"]
    lines = ["WINDOWS DEBLOAT SCAN - EXECUTIVE SUMMARY (READ-ONLY)", "=" * WIDTH,
             f"Generated: {report['generatedAt']}", ""]
    lines += _host_lines(report)
    lines += ["", "VERDICT TOTALS", "-" * WIDTH]
    for v in VERDICTS:
        lines.append(f"  {v:20} {s['byVerdict'][v]:5}")
    lines += [
        f"  {'TOTAL':20} {s['total']:5}",
        f"  Selectable: {s['selectableTotal']} (recommended {s['selectableRecommended']}, caution {s['selectableCaution']}); "
        f"locked keep: {s['lockedKeep']}; on hold: {s['onHold']}; already-disabled no-ops: {s['alreadyDisabledNoAction']}",
        f"  Known measured size of selectable recommended items: {fmt_mb(s['knownSizeMB']['recommendedSelectable'])} "
        f"(AppX sizes unknown); selectable caution: {fmt_mb(s['knownSizeMB']['cautionSelectable'])}",
        "",
        "PER CATEGORY",
        "-" * WIDTH,
    ]
    rows = []
    for c in report["categories"]:
        cnt = c["counts"]
        rows.append([c["id"], c["label"], c["count"], c["actionable"], cnt[VERDICT_RECOMMENDED], cnt[VERDICT_CAUTION],
                     cnt[VERDICT_HOLD], c["keep"]])
    lines += _table(["Category", "Label", "Total", "Selectable", "Rec", "Caution", "Hold", "Keep"], rows)
    lines += ["", "RECOMMENDED FOR REMOVAL (selectable, low risk)", "-" * WIDTH]
    rec = [i for i in items if i["verdict"] == VERDICT_RECOMMENDED and i["selectable"]]
    if not rec:
        lines.append("  (none)")
    for i in rec:
        lines.append(f"  - [{i['category']}] {i['name']}  ({i['owner'] or 'n/a'}; {i['sizeLabel']}; action={i['actionType']})")
        lines.extend(_wrapped("", _one_line(i["reason"]), indent="      "))
    lines += ["", "CAUTION - SELECTABLE ONLY WITH CONFIRMATION", "-" * WIDTH]
    cau = [i for i in items if i["verdict"] == VERDICT_CAUTION and i["selectable"]]
    if not cau:
        lines.append("  (none)")
    for i in cau:
        lines.append(f"  - [{i['category']}] {i['name']}  ({i['owner'] or 'n/a'}; {i['sizeLabel']}; action={i['actionType']})")
        lines.extend(_wrapped("", _one_line(i["reason"]), indent="      "))
    lines += ["", "ALREADY DISABLED - NO ACTION NEEDED (locked no-ops)", "-" * WIDTH]
    noops = [i for i in items if i["status"] == "already-disabled"]
    for i in noops:
        lines.append(f"  - [{i['category']}] {i['name']}  ({i['owner'] or 'n/a'})")
    if not noops:
        lines.append("  (none)")
    lines += ["", "ON HOLD - UNKNOWN / UNVERIFIED (locked, fail-closed)", "-" * WIDTH]
    holds = [i for i in items if i["verdict"] == VERDICT_HOLD]
    for i in holds:
        lines.append(f"  - [{i['category']}] {i['name']}  ({i['sizeLabel']}; {i['owner'] or 'n/a'})")
        lines.extend(_wrapped("", _one_line(i["reason"]), indent="      "))
    if not holds:
        lines.append("  (none)")

    lines += ["", "ALREADY-HARDENED / TELEMETRY OBSERVATIONS", "-" * WIDTH]
    svc_by_name = {x.get("Name"): x for x in docs["services"].get("items") or []}
    watch = ["DiagTrack", "MapsBroker", "RetailDemo", "WMPNetworkSvc", "lfsvc", "dmwappushservice",
             "WerSvc", "Fax", "SysMain", "WSearch", "Spooler", "WinDefend", "MDCoreSvc", "WdNisSvc",
             "wuauserv", "DoSvc", "XblAuthManager", "XblGameSave", "XboxGipSvc", "XboxNetApiSvc",
             "AppVClient", "UevAgentService", "WpcMonSvc", "NetTcpPortSharing"]
    for name in watch:
        svc = svc_by_name.get(name)
        if svc:
            lines.append(f"  service {name:22} {svc.get('State')}/{svc.get('StartMode')}")
        else:
            lines.append(f"  service {name:22} not present")
    lines.append("  Telemetry scheduled tasks (Win11Debloat list):")
    for c in report["telemetryCoverage"]:
        if c["present"]:
            lines.append(f"    {c['name']:42} {c['state']:8} -> {c['verdict']} / {c['status']}")
        else:
            lines.append(f"    {c['name']:42} not present -> no action")
    started = docs["startup"].get("items") or []
    disabled_startup = [x.get("Name") for x in started if x.get("ApprovedState") == "Disabled"]
    lines.append(f"  Startup entries already disabled by user: {', '.join(disabled_startup) or 'none'}")

    lines += ["", "CLEANUP / DISK RESIDUE QUICK VIEW", "-" * WIDTH]
    for i in items:
        if i["category"] == "cleanup":
            lines.append(f"  {i['details'].get('residueId'):16} exists={str(i['details'].get('exists')):5} "
                         f"size={i['sizeLabel']:28} verdict={i['verdict']:18} status={i['status']}")

    lines += ["", "LIMITATIONS / SCAN GAPS", "-" * WIDTH]
    for lim in report["limitations"]:
        lines.extend(_wrapped("- ", lim, indent="  "))
    lines += ["", "HOW TO PROCEED", "-" * WIDTH,
              "  1. Open the local DebloatStudio dashboard (data/runtime/server-info.json holds URL/PID once started).",
              "  2. Review evidence and select only the items you approve. Recommended items are low-risk; caution items",
              "     ask for explicit confirmation; kept and held items are locked.",
              "  3. Press Review & submit in the dashboard; Submit records intent under submissions/submission-<timestamp>.json.",
              "  4. Review the pre-apply options and press Apply only if you approve. Backups are written first, then UAC",
              "     elevation is requested, then only the approved actions run (no open app is closed or terminated).",
              ""]
    return _write("01-executive-summary.txt", lines)


def _findings_actionable(report):
    lines = ["FINDINGS REQUIRING ATTENTION - BLOAT-RECOMMENDED, BLOAT-CAUTION, UNKNOWN-HOLD",
             "=" * WIDTH, f"Generated: {report['generatedAt']}", ""]
    sel = [i for i in report["items"] if i["verdict"] in (VERDICT_RECOMMENDED, VERDICT_CAUTION, VERDICT_HOLD)]
    for it in sel:
        lines.append("=" * WIDTH)
        lines.append(f"[{it['verdict']}] {it['name']}")
        lines.append(f"  ID: {it['id']} | Category: {it['category']} | Status: {it['status']}")
        lines.append(f"  Selectable: {'yes' if it['selectable'] else 'no (locked)'} | Requires confirmation: "
                     f"{'yes' if it['confirmRequired'] else 'no'} | Already disabled: {'yes' if it['alreadyDisabled'] else 'no'}")
        lines.append(f"  Owner: {it['owner'] or 'n/a'} | Size: {it['sizeLabel']} | Risk: {it['risk']} | "
                     f"Action type: {it['actionType']}")
        lines.append(f"  Usage: {it['usage'] if it['usage'] else 'none recorded'}")
        lines.extend(_wrapped("Reason: ", _one_line(it["reason"])))
        lines.append("  Evidence:")
        for ev in it["evidence"]:
            for w in textwrap.wrap(_one_line(ev), width=WIDTH - 6) or [""]:
                lines.append("    - " + w)
        lines.extend(_wrapped("Action if selected: ", _one_line(it["action"])))
        lines.extend(_wrapped("Rollback: ", _one_line(it["rollback"])))
        det = _one_line(json.dumps(it.get("details") or {}, ensure_ascii=False, sort_keys=True), 900)
        lines.append("  Details: " + det)
        lines.append("  Tags: " + ", ".join(it.get("tags") or []))
        lines.append("")
    return _write("02-findings-actionable.txt", lines)


def _kept_items(report):
    lines = ["KEPT ITEMS - LOCKED, NOT SELECTABLE", "=" * WIDTH, f"Generated: {report['generatedAt']}",
             "Every KEEP-REQUIRED and KEEP-IN-USE item is listed here; full evidence is in report.json and log 05.", ""]
    items = report["items"]
    for cid in [c[0] for c in __import__("build_report").CATEGORY_DEFS]:
        group = [i for i in items if i["category"] == cid and i["verdict"] in (VERDICT_KEEP_REQUIRED, VERDICT_KEEP_IN_USE)]
        if not group:
            continue
        lines.append(f"## {cid} ({len(group)})")
        for i in group:
            lines.append(f"- {i['name']} | {i['verdict']} | {_one_line(_quick_state(i))} | {i['sizeLabel']} | "
                         f"owner={i['owner'] or 'n/a'} | {_one_line(i['reason'], 190)}")
        lines.append("")
    return _write("03-kept-items.txt", lines)


def _system_evidence(report):
    docs = report["_docs"]
    items = report["items"]
    lines = ["SYSTEM EVIDENCE (READ-ONLY)", "=" * WIDTH, f"Generated: {report['generatedAt']}", ""]

    lines += ["A. STARTUP ENTRIES & STARTUP-APPROVED BYTES", "-" * WIDTH]
    lines += _table(
        ["Scope", "Kind", "Name", "Approved", "Raw first bytes", "TargetExists", "Verdict", "Status"],
        [[e.get("Scope"), e.get("Kind"), e.get("Name"), e.get("ApprovedState"),
          (e.get("ApprovedRaw") or "-")[:24], e.get("TargetExists"),
          next((i["verdict"] for i in items if i["id"] == f"startup:{e.get('Scope')}:{e.get('Kind')}:{e.get('Name')}"), ""),
          next((i["status"] for i in items if i["id"] == f"startup:{e.get('Scope')}:{e.get('Kind')}:{e.get('Name')}"), "")]
         for e in docs["startup"].get("items") or []],
        widths=[6, 13, 42, 10, 24, 12, 19, 14],
    )
    lines += ["", "Interpretation: StartupApproved low bit 0 = enabled, 1 = disabled. SecurityHealth raw value 06 00 ... has",
              "low bit 0 -> enabled (JSON Enabled is correct). RunOnce entries have no StartupApproved key.", ""]

    lines += ["B. WIN11DEBLOAT TELEMETRY TASK COVERAGE (8 names from Telemetry-ScheduledTasks.ps1)", "-" * WIDTH]
    lines += _table(["Task", "Present", "State", "Verdict", "Status", "Selectable"],
                    [[c["name"], c["present"], c["state"] or "-", c["verdict"] or "-", c["status"],
                      "yes" if c["selectable"] else "no"] for c in report["telemetryCoverage"]])
    lines.append("")

    finding_by_id = {i["id"]: i for i in items}
    lines += ["C. THIRD-PARTY / NON-WINDOWS SCHEDULED TASKS", "-" * WIDTH]
    for t in sorted(docs["scheduled_tasks"].get("items") or [], key=lambda x: (x.get("FullName") or "").lower()):
        full = t.get("FullName") or ""
        if (t.get("TaskPath") or "").lower().startswith("\\microsoft\\windows\\"):
            continue
        f = finding_by_id.get("task:" + full)
        lines.append(f"  {full} | state={t.get('State')} | author={t.get('Author') or 'n/a'} | "
                     f"action={t.get('ExecutablePath') or (t.get('Actions') or [{}])[0].get('Execute') or 'n/a'}")
        lines.append(f"      -> {f['verdict'] if f else 'UNCLASSIFIED'} / {f['status'] if f else '-'} / "
                     f"{f['actionType'] if f else '-'} | {_one_line(f['reason'] if f else '', 220)}")
    lines.append("")

    lines += ["D. SERVICES", "-" * WIDTH]
    svcs = docs["services"].get("items") or []
    counts = Counter((s.get("State"), s.get("StartMode")) for s in svcs)
    lines.append("  State/StartMode counts: " + "; ".join(f"{k[0]}/{k[1]}={v}" for k, v in sorted(counts.items(), key=lambda kv: str(kv[0]))))
    lines.append("  Third-party services observed Running (non-Microsoft company):")
    for s in sorted(svcs, key=lambda x: (x.get("Name") or "").lower()):
        company = s.get("Company") or ""
        if s.get("State") == "Running" and not s.get("IsMicrosoft") and "microsoft" not in company.lower():
            lines.append(f"    {s.get('Name')} | {s.get('DisplayName')} | {s.get('StartMode')} | {company or 'company n/a'} | "
                         f"{s.get('ExecutablePath') or 'path n/a'}")
    lines.append("")

    lines += ["E. DRIVERS", "-" * WIDTH]
    drv = docs["drivers"].get("items") or []
    lines.append(f"  Total drivers: {len(drv)}. All kept (driver removal is out of scope for debloat).")
    flag_false = [d for d in drv if not d.get("IsMicrosoft")]
    lines.append(f"  Drivers with IsMicrosoft flag = false ({len(flag_false)}); flag is heuristic, not a bloat signal:")
    for d in flag_false:
        f = finding_by_id.get("drv:" + (d.get("Name") or ""))
        lines.append(f"    {d.get('Name')} | {d.get('DisplayName')} | {d.get('State')}/{d.get('StartMode')} | "
                     f"company={d.get('Company') or 'n/a'} | exists={d.get('TargetExists')} | {d.get('ExecutablePath') or 'path n/a'}")
    comp = Counter((d.get("Company") or "(none)") for d in drv if d.get("Company") and "microsoft" not in (d.get("Company") or "").lower())
    lines.append("  Non-Microsoft driver companies (counts): " + "; ".join(f"{k}={v}" for k, v in comp.most_common(25)))
    lines.append("")

    lines += ["F. RUNNING PROCESSES", "-" * WIDTH]
    procs = docs["processes"].get("items") or []
    groups = defaultdict(lambda: [0, 0.0, False])
    for p in procs:
        key = p.get("ExecutablePath") or ("?" + (p.get("Name") or "unknown"))
        groups[key][0] += 1
        groups[key][1] += float(p.get("WorkingSetMB") or 0)
        groups[key][2] = groups[key][2] or bool(p.get("HasVisibleWindow"))
    lines.append(f"  Processes in snapshot: {len(procs)} across {len(groups)} distinct executable paths. "
                 f"All are KEEP-IN-USE; none are terminated.")
    lines.append("  Top 30 process groups by working set:")
    for k, v in sorted(groups.items(), key=lambda kv: -kv[1][1])[:30]:
        lines.append(f"    {v[1]:8.1f} MB | x{v[0]:<2} | {'visible-window ' if v[2] else ''}{k}")
    vis = sorted({p.get("Name") for p in procs if p.get("HasVisibleWindow") and p.get("Name")})
    lines.append("  Process names with a visible window (titles intentionally not recorded): " + ", ".join(vis))
    lines.append("")

    lines += ["G. DISK RESIDUE (all 11 locations)", "-" * WIDTH]
    res_find = {i["details"].get("residueId"): i for i in items if i["category"] == "cleanup"}
    lines += _table(["ID", "Exists", "AccessDenied", "SizeMB", "Files", "Verdict", "Status"],
                    [[r.get("Id"), r.get("Exists"), r.get("AccessDenied"), r.get("SizeMB"), r.get("FileCount"),
                      res_find.get(r.get("Id"), {}).get("verdict", ""), res_find.get(r.get("Id"), {}).get("status", "")]
                     for r in docs["disk_residue"].get("items") or []])
    lines.append("")

    lines += ["H. USAGE EVIDENCE (HKCU Explorer FeatureUsage; not a full history)", "-" * WIDTH]
    usage = docs["usage"]
    lines.append(f"  Source: {usage.get('source')} | Collected: {usage.get('collectedAt')}")
    lines.append(f"  UserAssist: {usage.get('userAssist')}")
    for note in usage.get("notes") or []:
        lines.append("  Note: " + note)
    lines.append(f"  AppSwitched entries: {len(usage.get('appSwitched') or [])} (top 35 shown)")
    for row in (usage.get("appSwitched") or [])[:35]:
        lines.append(f"    {row.get('count'):>4}  {row.get('name')}")
    lines.append(f"  AppLaunch entries: {len(usage.get('appLaunch') or [])} (all shown)")
    for row in usage.get("appLaunch") or []:
        lines.append(f"    {row.get('count'):>4}  {row.get('name')}")
    lines.append("")

    lines += ["I. HARDWARE / DEVICES / CONTEXT / UPDATES", "-" * WIDTH]
    host = report["host"]
    lines.append("  Key devices observed:")
    for d in host.get("keyDevices") or []:
        lines.append(f"    {d.get('Class')} | {d.get('FriendlyName')} | {d.get('Manufacturer')} | {d.get('Status')}")
    lines.append("  Printers: " + "; ".join(f"{p.get('Name')} [{p.get('PrinterStatus')}]" for p in host.get("printers") or []))
    ctx = host.get("context") or {}
    lines.append("  " + (ctx.get("systemDrive") or "System drive") + " top-level folders (names only): " + ", ".join(ctx.get("systemDriveRootFolders") or []))
    lines.append("  Program Files folders: " + ", ".join(ctx.get("programFilesFolders") or []))
    lines.append("  Program Files (x86) folders: " + ", ".join(ctx.get("programFilesX86Folders") or []))
    lines.append("  Documents folders: " + ", ".join(ctx.get("documentsFolders") or []))
    lines.append("  Recent hotfixes: " + "; ".join(
        f"{h.get('id')} {h.get('description')} ({h.get('installedOn')})" for h in host.get("recentHotfixes") or []))
    opt = docs["optional_features"]
    lines.append(f"  Optional Windows features: count={opt.get('count')} error={opt.get('error')!r}")
    lines.append("")
    return _write("04-system-evidence.txt", lines)


def _full_inventory(report):
    lines = ["FULL INVENTORY - EVERY CLASSIFIED ITEM", "=" * WIDTH, f"Generated: {report['generatedAt']}",
             "Format: category | verdict | status | selectable | name | owner | size | id", ""]
    current = None
    for i in report["items"]:
        if i["category"] != current:
            current = i["category"]
            lines.append("")
            lines.append(f"## {current}")
        lines.append(f"{i['category']} | {i['verdict']} | {i['status']} | "
                     f"{'selectable' if i['selectable'] else 'locked'} | {i['name']} | {i['owner'] or 'n/a'} | "
                     f"{i['sizeLabel']} | {i['id']}")
    return _write("05-full-inventory.txt", lines)


def write_logs(report):
    files = [
        _readme(report),
        _exec_summary(report),
        _findings_actionable(report),
        _kept_items(report),
        _system_evidence(report),
        _full_inventory(report),
    ]
    return [os.path.basename(f) for f in files]
