#!/usr/bin/env python3
"""Classify services, drivers, running processes and disk-residue locations."""
from __future__ import annotations

from debloat_lib import (
    VERDICT_CAUTION,
    VERDICT_HOLD,
    VERDICT_KEEP_IN_USE,
    VERDICT_KEEP_REQUIRED,
    VERDICT_RECOMMENDED,
    fmt_mb,
    make_finding,
)

SERVICE_STARTMODE_ACTION = (
    "Set this service's start mode to Manual (Set-Service -StartupType Manual). The running service and its "
    "process are left running; the change only stops it from auto-starting at the next boot."
)
SERVICE_STARTMODE_ROLLBACK = (
    "Automatic: previous service start mode and configuration are exported under the DebloatStudio backups folder before the "
    "change; restore with Set-Service -StartupType Automatic."
)


def _svc_owner(company: str, name: str, display: str) -> tuple[str, list[str]]:
    low = ((company or "") + " " + (name or "") + " " + (display or "")).lower()
    table = [
        ("advanced micro devices", "AMD", ["amd", "hardware"]),
        ("amd", "AMD", ["amd", "hardware"]),
        ("bravesoftware", "Brave", ["brave", "browser"]),
        ("brave", "Brave", ["brave", "browser"]),
        ("corsair", "Corsair iCUE", ["corsair", "hardware"]),
        ("discord", "Discord", ["discord"]),
        ("epic games", "Epic Games", ["epic", "game-launcher"]),
        ("seiko epson", "EPSON Scan", ["epson", "scanner", "hardware"]),
        ("logitech", "Logitech G HUB", ["logitech", "hardware"]),
        ("document foundation", "LibreOffice", ["libreoffice"]),
        ("micro-star", "MSI Center", ["msi", "hardware"]),
        ("musehub", "MuseHub", ["musehub"]),
        ("muse group", "MuseHub", ["musehub"]),
        ("mediatek", "MediaTek Bluetooth", ["mediatek", "bluetooth", "hardware"]),
        ("nextdns", "NextDNS", ["nextdns", "network"]),
        ("postgresql", "PostgreSQL", ["postgresql", "dev-toolchain"]),
        ("protonvpn", "Proton VPN", ["proton", "vpn"]),
        ("realtek", "Realtek Audio", ["realtek", "hardware"]),
        ("valve", "Steam", ["steam", "game-launcher"]),
        ("ubisoft", "Ubisoft Connect", ["ubisoft", "game-launcher"]),
        ("mozilla", "Mozilla Firefox", ["firefox", "browser"]),
    ]
    for needle, owner, tags in table:
        if needle in low:
            return owner, list(tags)
    return (company or ""), []


SPECIAL_SERVICES = {
    "MuseAuthService": dict(
        verdict=VERDICT_CAUTION, owner="MuseHub", tags=["musehub", "autostart", "service-owner"],
        reason="MuseHub Authorization Service is set to Automatic and running, while the MuseHub startup entry is "
               "disabled by the user and there is no FeatureUsage record. Optional app service; setting it to Manual "
               "stops automatic start at next boot without touching the running process.",
        running=["museauthservice"],
    ),
}


def classify_services(services_doc, ctx):
    findings = []
    running = ctx["running"]
    for s in services_doc.get("items") or []:
        name = s.get("Name") or "?"
        display = s.get("DisplayName") or name
        state = s.get("State") or "Unknown"
        mode = s.get("StartMode") or "Unknown"
        delayed = bool(s.get("DelayedAutoStart"))
        company = s.get("Company") or ""
        desc = s.get("Description")
        exe = s.get("ExecutablePath")
        size_kb = s.get("SizeKB")
        size_mb = (float(size_kb) / 1024.0) if isinstance(size_kb, (int, float)) else None
        item_id = f"svc:{name}"
        evidence = [
            f"Service: {name} ({display}) - State={state}, StartMode={mode}" + (" (delayed auto-start)" if delayed else ""),
            f"Process ID at scan: {s.get('ProcessId')}; logon account: {s.get('StartName')}",
            f"Path: {s.get('PathName') or 'not exposed'}",
            f"Executable: {exe or 'not exposed'}; exists={s.get('TargetExists')}; signature={s.get('SignatureStatus')}; company={company or 'n/a'}",
        ]
        if desc:
            evidence.append("Description: " + str(desc))
        details = {
            "name": name, "displayName": display, "state": state, "startMode": mode,
            "delayedAutoStart": delayed, "processId": s.get("ProcessId"),
            "startName": s.get("StartName"), "pathName": s.get("PathName"),
            "executablePath": exe, "targetExists": s.get("TargetExists"),
            "signer": s.get("Signer"), "signatureStatus": s.get("SignatureStatus"),
            "company": company, "product": s.get("Product"), "fileDescription": s.get("FileDescription"),
            "fileVersion": s.get("FileVersion"), "sizeKB": size_kb, "description": desc,
            "isMicrosoftFlag": s.get("IsMicrosoft"), "isDriver": s.get("IsDriver"),
        }

        special = SPECIAL_SERVICES.get(name)
        if special:
            ev = running.evidence("running", special["running"]) if special.get("running") else None
            if ev:
                evidence.append(ev)
            findings.append(make_finding(
                category="services", item_id=item_id, name=display, verdict=special["verdict"],
                reason=special["reason"], action=SERVICE_STARTMODE_ACTION, action_type="service_startmode_manual",
                risk="low", rollback=SERVICE_STARTMODE_ROLLBACK, owner=special["owner"], evidence=evidence,
                details=details, tags=special["tags"], size_mb=size_mb,
            ))
            continue

        is_ms = bool(s.get("IsMicrosoft")) or "microsoft" in company.lower() or "microsoft" in (s.get("Product") or "").lower()
        if is_ms:
            if not exe and name in ("LSM", "NetSetupSvc"):
                reason = ("Windows core service (service API exposes no executable path, so signature metadata is "
                          "empty; LSM/NetSetupSvc are Windows components). Running; kept.")
                tags = ["windows-core", "service"]
            elif name in ("WinDefend", "MDCoreSvc", "WdNisSvc", "SecurityHealthService", "wscsvc", "mpssvc", "Sense"):
                reason = "Windows Security / Defender service. Required for antivirus, firewall or security health; kept."
                tags = ["windows-security", "service"]
            elif state == "Disabled":
                reason = ("Microsoft Windows service, already disabled in this installation (hardening already "
                          "present). Kept as observed.")
                tags = ["windows-baseline", "already-disabled", "service"]
            else:
                reason = "Microsoft Windows service (" + state + "/" + mode + "). Windows baseline; kept."
                tags = ["windows-baseline", "service"]
            findings.append(make_finding(
                category="services", item_id=item_id, name=display, verdict=VERDICT_KEEP_REQUIRED,
                reason=reason, owner="Microsoft Windows", evidence=evidence, details=details, tags=tags,
                size_mb=size_mb, already_disabled=(state == "Disabled"),
            ))
            continue

        owner, tags = _svc_owner(company, name, display)
        if state == "Running":
            reason = (f"Third-party hardware/companion service for {owner or 'an installed app'} is running; "
                      "observed in active use and kept.")
            verdict = VERDICT_KEEP_IN_USE
            tags = tags + ["service", "in-use"]
        else:
            reason = (f"Third-party service ({state}/{mode}) belonging to {owner or 'an installed app'}; "
                      "stopped/manual or not currently needed but kept with its owner app (no service removals in this pass).")
            verdict = VERDICT_KEEP_REQUIRED
            tags = tags + ["service"]
        findings.append(make_finding(
            category="services", item_id=item_id, name=display, verdict=verdict, reason=reason,
            owner=owner, evidence=evidence, details=details, tags=tags, size_mb=size_mb,
        ))
    return findings


# ---------------------------------------------------------------------------
# Drivers (all kept; driver removal is out of scope for debloat)
# ---------------------------------------------------------------------------

def _driver_reason(drv: dict):
    company = (drv.get("Company") or "").strip()
    low = company.lower()
    signer = drv.get("Signer") or ""
    name = drv.get("Name") or ""
    path = drv.get("PathName") or ""
    state = drv.get("State") or ""
    mode = drv.get("StartMode") or ""
    if "advanced micro devices" in low or "advanced micro devices" in signer.lower() or low == "amd":
        return "AMD hardware/driver stack (CPU/GPU/chipset). Vendor driver; never treated as bloat; kept.", ["amd", "driver"]
    if "micro-star" in low or "ntiolib" in name.lower() or "ntiolib" in path.lower() or "mystic" in name.lower():
        return "MSI hardware driver (NTIOLib / Mystic Light subsystem for the MSI board). Hardware driver; kept.", ["msi", "driver"]
    if "proton" in low:
        return "Proton VPN WFP callout driver; VPN tunnel is up and the driver is running/manual. Required by Proton VPN; kept.", ["proton", "vpn", "driver"]
    if "nextdns" in low or "nextdns" in path.lower():
        return "NextDNS DNS engine driver (running/auto); NextDNS is the active DNS filtering client. Kept.", ["nextdns", "network", "driver"]
    if "usbpcap" in low or "usbpcap" in path.lower():
        return "USBPcap USB capture driver (running/manual); part of the Wireshark toolchain. Kept.", ["wireshark", "dev-toolchain", "driver"]
    if "hwinfo" in low or "hwinfo" in name.lower() or "hwinfo" in path.lower():
        return ("HWiNFO kernel driver (stopped/manual; image path under Temp not found, so it is not loaded). "
                "Kept; driver removal is out of scope in this pass."), ["hwinfo", "driver", "not-loaded"]
    if "microsoft" in low or "microsoft" in signer.lower():
        if state == "Running":
            return "Microsoft Windows hardware driver (running). OS/driver baseline; kept.", ["windows", "driver"]
        return "Microsoft Windows driver (" + state + "/" + mode + "). OS/driver baseline; kept.", ["windows", "driver"]
    if company:
        return f"Hardware/software driver from {company} ({state}/{mode}). Drivers are kept by default; kept.", ["oem", "driver"]
    return "Driver without company metadata (" + state + "/" + mode + "); fail-closed driver baseline: kept.", ["driver"]


def classify_drivers(drivers_doc, ctx):
    findings = []
    for d in drivers_doc.get("items") or []:
        name = d.get("Name") or "?"
        display = d.get("DisplayName") or name
        size_kb = d.get("SizeKB")
        size_mb = (float(size_kb) / 1024.0) if isinstance(size_kb, (int, float)) else None
        reason, tags = _driver_reason(d)
        evidence = [
            f"Driver service: {name} ({display}) - State={d.get('State')}, StartMode={d.get('StartMode')}, Type={d.get('ServiceType')}",
            f"Path: {d.get('PathName') or 'n/a'} (exists={d.get('TargetExists')})",
            f"Company: {d.get('Company') or 'n/a'}; product: {d.get('Product') or 'n/a'}; version: {d.get('FileVersion') or 'n/a'}",
            f"Signer: {d.get('Signer') or 'n/a'}; signature={d.get('SignatureStatus')}",
        ]
        details = {
            "name": name, "displayName": display, "state": d.get("State"), "startMode": d.get("StartMode"),
            "serviceType": d.get("ServiceType"), "pathName": d.get("PathName"),
            "executablePath": d.get("ExecutablePath"), "targetExists": d.get("TargetExists"),
            "description": d.get("Description"), "company": d.get("Company"), "product": d.get("Product"),
            "fileVersion": d.get("FileVersion"), "signer": d.get("Signer"),
            "signatureStatus": d.get("SignatureStatus"), "sizeKB": size_kb, "isMicrosoftFlag": d.get("IsMicrosoft"),
        }
        findings.append(make_finding(
            category="drivers", item_id=f"drv:{name}", name=display, verdict=VERDICT_KEEP_REQUIRED,
            reason=reason, owner=(d.get("Company") or ""), evidence=evidence, details=details,
            tags=tags, size_mb=size_mb,
        ))
    return findings


# ---------------------------------------------------------------------------
# Running processes (all KEEP-IN-USE; never terminated)
# ---------------------------------------------------------------------------

def _proc_owner(p: dict) -> str:
    text = " ".join([p.get("Company") or "", p.get("Name") or "", p.get("ExecutablePath") or ""]).lower()
    for needle, owner in (
        ("brave", "Brave"), ("discord", "Discord"), ("proton", "Proton VPN"), ("nextdns", "NextDNS"),
        ("logitech", "Logitech G HUB"), ("lghub", "Logitech G HUB"), ("corsair", "Corsair iCUE"),
        ("advanced micro devices", "AMD"), ("amdrsserv", "AMD"), ("radeon", "AMD"), ("amd", "AMD"),
        ("realtek", "Realtek Audio"), ("micro-star", "MSI Center"), ("msi", "MSI Center"),
        ("seiko epson", "Epson"), ("escsrv", "Epson"), ("eppccmon", "Epson"), ("eeventmanager", "Epson"),
        ("postgres", "PostgreSQL"), ("pg_ctl", "PostgreSQL"), ("opencode", "OpenCode"),
        ("muse", "MuseHub"), ("electron", ""), ("microsoft", "Microsoft"), ("windows", "Microsoft"),
    ):
        if needle in text:
            return owner
    return p.get("Company") or ""


def classify_processes(procs_doc, ctx):
    findings = []
    for p in procs_doc.get("items") or []:
        name = p.get("Name") or "?"
        pid = p.get("Id")
        wsm = p.get("WorkingSetMB")
        exe = p.get("ExecutablePath")
        evidence = [
            f"PID {pid} (parent PID {p.get('ParentId')}); session {p.get('SessionId')}; "
            f"working set {wsm} MB; private {p.get('PrivateMB')} MB",
            f"Executable: {exe or 'path not exposed (protected/system process)'}",
            f"Company: {p.get('Company') or 'n/a'}; product: {p.get('Product') or 'n/a'}; "
            f"signature={p.get('SignatureStatus')}",
        ]
        details = {
            "pid": pid, "parentPid": p.get("ParentId"), "name": name, "executablePath": exe,
            "company": p.get("Company"), "product": p.get("Product"), "description": p.get("Description"),
            "signatureStatus": p.get("SignatureStatus"), "workingSetMB": wsm, "privateMB": p.get("PrivateMB"),
            "threads": p.get("Threads"), "handles": p.get("Handles"), "sessionId": p.get("SessionId"),
            "hasVisibleWindow": bool(p.get("HasVisibleWindow")), "owner": p.get("Owner"),
            "createdAt": p.get("CreatedAt"),
        }
        findings.append(make_finding(
            category="processes", item_id=f"proc:{pid}:{name}", name=f"{name} (PID {pid})",
            verdict=VERDICT_KEEP_IN_USE,
            reason="Process observed running during the read-only snapshot. Live processes are never terminated or "
                   "closed by this tool; kept as in-use.",
            owner=_proc_owner(p), evidence=evidence, details=details,
            tags=["live-process", "in-use"], size_mb=wsm,
        ))
    return findings


# ---------------------------------------------------------------------------
# Disk residue / cleanup candidates
# ---------------------------------------------------------------------------

TEMP_USER_ACTION = (
    "Delete files in the current user's Temp folder whose last-write time is older than 7 days. Locked or in-use "
    "files are skipped (no app is closed or terminated); every removed path is logged for audit. Files newer than "
    "7 days are left untouched."
)
TEMP_USER_ROLLBACK = (
    "Temporary files are deleted permanently (no backup of file contents). A removal manifest is written to "
    "the DebloatStudio logs folder; do not select if you keep working files in %TEMP%."
)
WU_ACTION = (
    "After elevation, delete readable files under C:\\Windows\\SoftwareDistribution\\Download (skip files in use; "
    "no Windows Update service is stopped). Windows re-downloads payloads when an update needs them."
)
WU_ROLLBACK = "Update payloads are re-downloaded by Windows on demand; nothing needs restoring. A manifest is logged."

RESIDUE_RULES = {
    "RES-TEMP-USER": dict(
        verdict=VERDICT_RECOMMENDED, action_type="cleanup_temp_user", owner="User temp files",
        action=TEMP_USER_ACTION, risk="low", rollback=TEMP_USER_ROLLBACK,
        reason="User temp folder holds about 14.8 GB in 8,949 files. Read-only review found a ~9.8 GB WPR trace "
               "(2026-12-08) and multi-GB old installer/update caches; only files older than 7 days are removed and "
               "in-use files are skipped. Footprint may be a lower bound because some subfolders deny listing.",
        tags=["cleanup", "temp", "user-profile"],
    ),
    "RES-WU-DOWNLOAD": dict(
        verdict=VERDICT_CAUTION, action_type="cleanup_wu_download", owner="Windows Update",
        action=WU_ACTION, risk="low", rollback=WU_ROLLBACK,
        reason="Windows Update download cache is readable and small (about 16.8 MB in 25 files). Low value; "
               "clearing it is optional and requires elevation; Windows re-downloads payloads if needed. Only "
               "readable, not-in-use files would be removed.",
        tags=["cleanup", "cache", "windows-update", "low-value"],
    ),
}

HOLD_REASON = (
    "Content/size could not be read without elevation (AccessDenied; 0 files visible in this non-admin scan). "
    "Fail-closed: held for an elevated review, not selectable and not counted as cleanup savings."
)
NOT_PRESENT_REASON = "Path does not exist on this system; no residue to clean (nothing to do)."


def classify_cleanup(residue_doc, ctx):
    findings = []
    for item in residue_doc.get("items") or []:
        rid = item.get("Id") or "?"
        exists = bool(item.get("Exists"))
        denied = bool(item.get("AccessDenied"))
        size_mb = item.get("SizeMB")
        count = item.get("FileCount")
        label = item.get("Label") or rid
        evidence = [
            f"Path: {item.get('Path')}",
            f"Exists={exists}; AccessDenied={denied}; truncated={bool(item.get('Truncated'))}",
            f"Footprint: SizeMB={size_mb if size_mb is not None else 'n/a'}, FileCount={count if count is not None else 'n/a'}",
            f"Scan note: {item.get('Note') or 'n/a'}",
        ]
        details = {
            "residueId": rid, "label": label, "path": item.get("Path"), "note": item.get("Note"),
            "exists": exists, "sizeMB": size_mb, "fileCount": count, "accessDenied": denied,
            "truncated": bool(item.get("Truncated")),
        }
        if not exists:
            findings.append(make_finding(
                category="cleanup", item_id="cleanup:" + rid, name=label, verdict=VERDICT_KEEP_REQUIRED,
                reason=NOT_PRESENT_REASON, owner="Disk residue", evidence=evidence, details=details,
                tags=["cleanup", "not-present"], size_label="not present",
            ))
            continue

        rule = RESIDUE_RULES.get(rid)
        if rule:
            if size_mb is not None:
                size_label = fmt_mb(size_mb)
            else:
                size_label = "size unknown"
            if rid == "RES-TEMP-USER":
                size_label = f"{size_label} (lower bound)"
            findings.append(make_finding(
                category="cleanup", item_id="cleanup:" + rid, name=label, verdict=rule["verdict"],
                reason=rule["reason"], action=rule["action"], action_type=rule["action_type"],
                risk=rule["risk"], rollback=rule["rollback"], owner=rule["owner"],
                size_mb=size_mb if isinstance(size_mb, (int, float)) else None, size_label=size_label,
                evidence=evidence, details=details, tags=rule["tags"],
            ))
            continue

        if denied:
            findings.append(make_finding(
                category="cleanup", item_id="cleanup:" + rid, name=label, verdict=VERDICT_HOLD,
                reason=HOLD_REASON, owner="Disk residue", size_label="unknown (access denied)",
                evidence=evidence, details=details, tags=["cleanup", "access-denied", "elevation-needed"],
            ))
            continue

        findings.append(make_finding(
            category="cleanup", item_id="cleanup:" + rid, name=label, verdict=VERDICT_HOLD,
            reason="No classification rule for this residue location; fail-closed: held for manual review.",
            owner="Disk residue", size_label=fmt_mb(size_mb) if isinstance(size_mb, (int, float)) else "size unknown",
            evidence=evidence, details=details, tags=["cleanup", "unclassified"],
        ))
    return findings
