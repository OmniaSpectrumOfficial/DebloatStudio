#!/usr/bin/env python3
"""Classify startup entries and scheduled tasks."""
from __future__ import annotations

from debloat_lib import (
    VERDICT_CAUTION,
    VERDICT_HOLD,
    VERDICT_KEEP_IN_USE,
    VERDICT_KEEP_REQUIRED,
    VERDICT_RECOMMENDED,
    make_finding,
    short_hash,
)

STARTUP_DISABLE_ACTION = (
    "Disable at startup by writing the StartupApproved 'disabled' value for this entry (same switch as Task "
    "Manager > Startup); the Run value itself is left in place. No running process is stopped."
)
STARTUP_ROLLBACK = (
    "Automatic: the current registry value and StartupApproved bytes are exported to the DebloatStudio backups folder before "
    "the change; restoring the .reg backup re-enables autostart."
)
RUNONCE_REMOVE_ACTION = (
    "Remove this one-shot RunOnce value (it would launch once at the next logon). No running process is stopped."
)
RUNONCE_ROLLBACK = "Automatic: .reg backup of HKCU RunOnce is written under the DebloatStudio backups folder before removal."
SHORTCUT_REMOVE_ACTION = "Delete the broken .lnk shortcut from the user Startup folder (its target is empty/missing)."
SHORTCUT_ROLLBACK = "Automatic: a copy of the .lnk is saved under the DebloatStudio backups folder before deletion."

STARTUP_RULES = {
    ("HKLM", "Run", "SecurityHealth"): dict(
        verdict=VERDICT_KEEP_REQUIRED, owner="Windows Security",
        reason="Windows Security (Defender) systray at logon. Windows Security is the active antivirus/firewall; kept. "
               "StartupApproved raw value 0x06... has low bit 0 = enabled, matching the JSON state (no discrepancy).",
        tags=["windows-security"],
    ),
    ("HKLM", "Run", "RtkAudUService"): dict(
        verdict=VERDICT_KEEP_REQUIRED, owner="Realtek Audio",
        reason="Realtek audio driver companion at logon; RtkAudioUniversalService is running and Realtek USB Audio is "
               "present. Hardware driver companion; kept.",
        tags=["realtek", "hardware"],
    ),
    ("HKLM", "Run", "NextDNS"): dict(
        verdict=VERDICT_KEEP_IN_USE, owner="NextDNS",
        reason="NextDNS client at logon; NextDNS.exe and NextDNSService.exe are running and the system DNS uses it. Kept.",
        tags=["network", "in-use"], running=["nextdns"],
    ),
    ("HKLM", "Run", "Corsair iCUE5 Software"): dict(
        verdict=VERDICT_KEEP_IN_USE, owner="Corsair iCUE",
        reason="Corsair iCUE launcher at logon; iCUE is used and a CORSAIR VOID MAX WIRELESS headset is present. Kept.",
        tags=["corsair", "hardware", "in-use"], running=["icue"],
    ),
    ("HKLM", "Run", "MuseHub"): dict(
        verdict=VERDICT_CAUTION, owner="MuseHub", already_disabled=True,
        reason="MuseHub autostart is already disabled by the user in StartupApproved (raw 0x03..., low bit 1). "
               "No action needed; listed as an optional-app autostart that is already off.",
        tags=["musehub", "already-disabled"],
    ),
    ("HKLM", "Run", "EPPCCMON"): dict(
        verdict=VERDICT_CAUTION, owner="Epson Printer Connection Checker",
        reason="Epson Printer Connection Checker runs at every logon. No FeatureUsage record for it; it is a "
               "troubleshooting helper, not needed for printing or scanning (EPSON Scan/Event Manager and the "
               "printer driver are separate and kept). Disabling only removes the logon helper.",
        tags=["epson", "helper"], running=["eppccmon"],
    ),
    ("HKLM", "Run", "SunJavaUpdateSched"): dict(
        verdict=VERDICT_RECOMMENDED, owner="Oracle Java",
        reason="Oracle Java Update scheduler (jusched.exe) at logon; jusched.exe is currently running. Removing the "
               "autostart does not remove Java 8 or JDK 27 and stops the background update checker only.",
        tags=["java", "updater"], running=["jusched"],
    ),
    ("HKLM", "Run", "EEventManager"): dict(
        verdict=VERDICT_CAUTION, owner="Epson Event Manager",
        reason="Epson Event Manager helper at logon (EProjManager used 5x, EEventManager.exe running). It supports "
               "scanner-panel buttons; EPSON Scan still works when started manually, but panel-button integration "
               "may not start by itself. Optional logon autostart; caution.",
        tags=["epson", "scanner", "autostart"], running=["eeventmanager"],
    ),
    ("HKCU", "Run", "SCSKiller"): dict(
        verdict=VERDICT_HOLD, owner="SCSKiller", already_disabled=True,
        reason="SCSKiller autostart is already disabled, but the app itself is unsigned and its purpose is unverified "
               "(see SCSKiller program). Fail-closed: held, not selectable.",
        tags=["unverified", "already-disabled"],
    ),
    ("HKCU", "Run", "Proton VPN"): dict(
        verdict=VERDICT_KEEP_IN_USE, owner="Proton VPN",
        reason="Proton VPN autostart; the VPN tunnel is up, ProtonVPN services/client are running and FeatureUsage "
               "shows 19 switches. Kept.",
        tags=["vpn", "in-use"], running=["protonvpn"],
    ),
    ("HKCU", "Run", "Discord"): dict(
        verdict=VERDICT_CAUTION, owner="Discord", already_disabled=True,
        reason="Discord autostart is already disabled by the user (raw 0x03..., low bit 1). No action needed; the "
               "Discord app itself is heavily used and kept.",
        tags=["discord", "already-disabled"],
    ),
    ("HKCU", "Run", "LGHUB"): dict(
        verdict=VERDICT_KEEP_IN_USE, owner="Logitech G HUB",
        reason="Logitech G HUB tray at logon; LGHUB processes are running, FeatureUsage shows G HUB launches and a "
               "Logitech virtual keyboard device is present. Kept.",
        tags=["logitech", "hardware", "in-use"], running=["lghub"],
    ),
    ("HKCU", "Run", "AMDNoiseSuppression"): dict(
        verdict=VERDICT_CAUTION, owner="AMD Software", already_disabled=True,
        reason="AMD Noise Suppression autostart is already disabled by the user (raw 0x03...). No action needed.",
        tags=["amd", "already-disabled"],
    ),
    ("HKCU", "Run", "Steam"): dict(
        verdict=VERDICT_CAUTION, owner="Steam", already_disabled=True,
        reason="Steam autostart is already disabled by the user (raw 0x03...). No action needed; Steam is kept.",
        tags=["steam", "already-disabled"],
    ),
    ("HKCU", "Run", "EpicGamesLauncher"): dict(
        verdict=VERDICT_CAUTION, owner="Epic Games", already_disabled=True,
        reason="Epic Games Launcher autostart is already disabled by the user (raw 0x03...). No action needed.",
        tags=["epic", "already-disabled"],
    ),
    ("HKCU", "RunOnce", "Application Restart #1"): dict(
        verdict=VERDICT_CAUTION, owner="Brave",
        reason="Brave 'Application Restart' RunOnce entry with --restore-last-session/--restart arguments, queued by "
               "Brave's restart flow. It runs once at the next logon; removing it only cancels that pending relaunch "
               "(Brave is kept and currently open).",
        tags=["brave", "runonce"], running=["brave.exe"],
    ),
    ("User", "StartupFolder", None): dict(  # AMD shortcut matched by name prefix below
        verdict=VERDICT_RECOMMENDED, owner="AMD Software",
        reason="Dead Startup-folder shortcut: the .lnk target path is empty and TargetExists=False (broken "
               "shortcut for AMD Software: Adrenalin Edition). Removing the .lnk deletes no working app; AMD "
               "Software is installed and launched by its own mechanisms.",
        tags=["amd", "broken-shortcut"],
    ),
}


def _clip(text, limit=320):
    text = "" if text is None else str(text)
    return text if len(text) <= limit else text[: limit - 3] + "..."


def classify_startup(startup_doc, ctx):
    findings = []
    running = ctx["running"]
    for e in startup_doc.get("items") or []:
        name = e.get("Name") or "(unnamed)"
        scope = e.get("Scope") or "?"
        kind = e.get("Kind") or "?"
        approved = e.get("ApprovedState") or "Unknown"
        rawv = e.get("ApprovedRaw")
        item_id = f"startup:{scope}:{kind}:{name}"
        rule = STARTUP_RULES.get((scope, kind, name))
        if rule is None and scope == "User" and kind == "StartupFolder" and "adrenalin" in name.lower():
            rule = STARTUP_RULES[("User", "StartupFolder", None)]
        if rule is None and scope == "HKCU" and kind == "Run" and name.startswith("EPLTarget\\"):
            rule = dict(
                verdict=VERDICT_CAUTION, owner="Epson XP-510 status monitor",
                reason="Epson printer status-monitor helper launched at logon for the XP-510 (E_IATILRE.EXE). "
                       "Optional tray/status helper; the printer driver and spooler handle printing without it. "
                       "Disabling removes only the logon helper.",
                tags=["epson", "status-monitor", "autostart"],
            )
        if rule is None and scope == "HKCU" and kind == "Run" and name.startswith("MicrosoftEdgeAutoLaunch_"):
            rule = dict(
                verdict=VERDICT_CAUTION, owner="Microsoft Edge", already_disabled=True,
                reason="Microsoft Edge pre-launch autostart is already disabled by the user (raw 0x03...). No action "
                       "needed; Edge is kept and in use.",
                tags=["edge", "already-disabled"],
            )

        already_disabled = approved == "Disabled"
        evidence = [
            f"Location: {e.get('Location')} ({scope}, view {e.get('View')}, {kind})",
            f"Command: {_clip(e.get('Command') or '(empty)', 300)}",
            f"Target exists: {e.get('TargetExists')}; signature: {e.get('SignatureStatus')}; company: {e.get('Company') or 'n/a'}",
            f"StartupApproved: {approved}" + (f" (raw bytes {rawv}; low bit 0 = enabled, 1 = disabled)" if rawv else " (no StartupApproved record)"),
        ]
        if rule is None:
            findings.append(make_finding(
                category="startup", item_id=item_id, name=name, verdict=VERDICT_KEEP_REQUIRED,
                reason="Unclassified startup entry; kept by default (fail-closed).",
                owner=e.get("Company") or "", evidence=evidence,
                details={"scope": scope, "kind": kind, "approvedState": approved, "command": _clip(e.get("Command"), 600)},
                tags=["startup", "unclassified"],
            ))
            continue

        if rule.get("running"):
            ev = running.evidence("running", rule["running"])
            if ev:
                evidence.append(ev)
        if already_disabled and not rule.get("already_disabled"):
            # Be honest if live state disagrees with the rule assumption.
            evidence.append("Note: scan reports this entry as already disabled; no action is proposed.")

        verdict = rule["verdict"]
        tags = list(rule.get("tags") or [])
        if already_disabled:
            action_type = "none"
            risk = "none"
            if verdict == VERDICT_HOLD:
                action = ("No action - on hold pending manual verification (fail-closed); the startup entry is "
                          "already disabled by the user.")
            else:
                action = "No action needed - already disabled by the user at startup (StartupApproved low bit = 1)."
            rollback = "Not applicable - no change proposed."
        elif verdict == VERDICT_RECOMMENDED and kind == "StartupFolder":
            action_type = "startup_shortcut_remove"
            action, risk, rollback = SHORTCUT_REMOVE_ACTION, "low", SHORTCUT_ROLLBACK
        elif verdict in (VERDICT_RECOMMENDED, VERDICT_CAUTION) and kind == "RunOnce":
            action_type = "startup_runonce_remove"
            action, risk, rollback = RUNONCE_REMOVE_ACTION, "low", RUNONCE_ROLLBACK
        elif verdict in (VERDICT_RECOMMENDED, VERDICT_CAUTION):
            action_type = "startup_disable"
            action, risk, rollback = STARTUP_DISABLE_ACTION, "low", STARTUP_ROLLBACK
        else:
            action_type = "none"
            action = "No action - keep as is."
            risk = "none"
            rollback = "Not applicable - no change proposed."

        details = {
            "name": name, "scope": scope, "view": e.get("View"), "kind": kind,
            "sourceType": e.get("SourceType"), "location": e.get("Location"),
            "command": _clip(e.get("Command"), 800), "executablePath": e.get("ExecutablePath"),
            "arguments": _clip(e.get("Arguments"), 400), "targetExists": e.get("TargetExists"),
            "signer": e.get("Signer"), "signatureStatus": e.get("SignatureStatus"),
            "company": e.get("Company"), "fileDescription": e.get("FileDescription"),
            "approvedState": approved, "approvedRaw": rawv,
        }
        findings.append(make_finding(
            category="startup", item_id=item_id, name=name, verdict=verdict, reason=rule["reason"],
            action=action, action_type=action_type, risk=risk, rollback=rollback,
            owner=rule.get("owner") or e.get("Company") or "", evidence=evidence, details=details,
            tags=tags, already_disabled=already_disabled,
        ))
    return findings


# ---------------------------------------------------------------------------
# Scheduled tasks
# ---------------------------------------------------------------------------

TELEMETRY_TASKS = [
    ("\\microsoft\\windows\\application experience\\microsoft compatibility appraiser",
     "Microsoft Compatibility Appraiser"),
    ("\\microsoft\\windows\\application experience\\microsoft compatibility appraiser exp",
     "Microsoft Compatibility Appraiser Exp"),
    ("\\microsoft\\windows\\application experience\\programdataupdater",
     "ProgramDataUpdater"),
    ("\\microsoft\\windows\\application experience\\startupapptask",
     "StartupAppTask"),
    ("\\microsoft\\windows\\customer experience improvement program\\consolidator",
     "Consolidator"),
    ("\\microsoft\\windows\\customer experience improvement program\\usbceip",
     "UsbCeip"),
    ("\\microsoft\\windows\\diskdiagnostic\\microsoft-windows-diskdiagnosticdatacollector",
     "Microsoft-Windows-DiskDiagnosticDataCollector"),
    ("\\microsoft\\windows\\autochk\\proxy",
     "Autochk Proxy"),
]
TELEMETRY_TASK_LOOKUP = {k: v for k, v in TELEMETRY_TASKS}
# Win11Debloat script spells the second entry like this; match leniently on contains.
TELEMETRY_NAME_FRAGMENTS = {
    "compatibility appraiser exp": "Microsoft Compatibility Appraiser Exp",
}

TASK_DISABLE_ACTION = (
    "Disable this scheduled task (Disable-ScheduledTask). The existing running instance, if any, is not killed; "
    "the trigger is disabled for future runs. Task XML is backed up first."
)
TASK_ROLLBACK = (
    "Automatic: full task XML export and previous Enabled state are saved under the DebloatStudio backups folder before the "
    "change; Enable-ScheduledTask (or re-import) restores it."
)

TASK_RULES = {
    "\\amdryzenmastersdktask": dict(
        verdict=VERDICT_KEEP_REQUIRED, owner="AMD Ryzen Master",
        reason="AMD Ryzen Master SDK task (cpumetricsserver.exe), currently running; provides CPU metrics for the AMD "
               "Ryzen Master tool. Hardware companion; kept.",
        tags=["amd", "hardware"],
    ),
    "\\git for windows updater": dict(
        verdict=VERDICT_CAUTION, owner="Git for Windows",
        reason="Daily Git for Windows update check (git-bash.exe ... update-git-for-windows --quiet --gui). It only "
               "checks for Git updates; Git keeps working if disabled and can still be updated manually. Optional "
               "developer-toolchain updater; caution.",
        tags=["git", "updater", "dev-toolchain"],
    ),
    "\\microsoft\\visualstudio\\updates\\backgrounddownload": dict(
        verdict=VERDICT_KEEP_REQUIRED, owner="Visual Studio",
        reason="Visual Studio Installer BackgroundDownload task; part of the installed/in-use Visual Studio "
               "toolchain and its update servicing. Kept.",
        tags=["visual-studio", "dev-toolchain"],
    ),
    "\\mozilla\\firefox background update": dict(
        verdict=VERDICT_CAUTION, owner="Mozilla Firefox",
        reason="Firefox background update task (launches firefox.exe with background update args on a time trigger). "
               "Optional: disabling only stops silent background updates; Firefox remains installed and usable and "
               "can update on launch/manually.",
        tags=["firefox", "updater"],
    ),
    "\\mozilla\\firefox default browser agent": dict(
        verdict=VERDICT_RECOMMENDED, owner="Mozilla Firefox",
        reason="Firefox Default Browser Agent scheduled task (default-browser-agent.exe do-task ...). It reports "
               "default-browser status/telemetry and does not make Firefox the default or affect browsing. Safe to "
               "disable.",
        tags=["firefox", "telemetry"],
    ),
    "\\platformexperienceshelper_daily": dict(
        verdict=VERDICT_CAUTION, owner="Microsoft Edge",
        reason="Microsoft Edge Platform Experiences Helper daily task (platform_experiences_helper.exe, "
               "Microsoft-signed, installed beside Edge 159). Optional Edge companion; disabling does not affect "
               "browsing.",
        tags=["edge", "companion"],
    ),
    "\\platformexperienceshelper_metrics": dict(
        verdict=VERDICT_RECOMMENDED, owner="Microsoft Edge",
        reason="Microsoft Edge Platform Experiences Helper metrics task runs platform_experiences_helper.exe "
               "--edge-upload-metrics daily (uploads usage metrics). No browsing or update function; safe to disable.",
        tags=["edge", "telemetry"],
    ),
    "\\platformexperienceshelper_onunlock": dict(
        verdict=VERDICT_CAUTION, owner="Microsoft Edge",
        reason="Microsoft Edge Platform Experiences Helper task triggered on session unlock. Optional companion "
               "launch; disabling does not affect browsing.",
        tags=["edge", "companion"],
    ),
    "\\startcn": dict(
        verdict=VERDICT_KEEP_REQUIRED, owner="AMD Software",
        reason="AMD Software 'StartCN' logon task (cncmd.exe startwithdelay); starts AMD Software at logon for the "
               "Radeon driver stack. Hardware/OEM task; kept.",
        tags=["amd", "hardware"],
    ),
    "\\startdvr": dict(
        verdict=VERDICT_KEEP_REQUIRED, owner="AMD Software",
        reason="AMD DVR logon task (RSServCmd.exe); part of the AMD Radeon driver/DVR feature set. Hardware/OEM "
               "task; kept.",
        tags=["amd", "hardware"],
    ),
    "\\ubisoft\\ubisoft connect background update": dict(
        verdict=VERDICT_CAUTION, owner="Ubisoft Connect",
        reason="Ubisoft Connect Background Update task (daily; -upc_scheduled_task update). Optional background "
               "updater: Ubisoft Connect stays installed and can update when launched. Caution because it is a "
               "used game launcher.",
        tags=["ubisoft", "updater", "game-launcher"],
    ),
}


def _task_rule_for(full_name: str):
    low = (full_name or "").lower()
    for prefix, rule in TELEMETRY_NAME_FRAGMENTS.items():
        if prefix in low:
            return dict(verdict=VERDICT_RECOMMENDED, owner="Windows Telemetry (Win11Debloat list)",
                        telemetry_name=rule,
                        reason="Telemetry/compability task listed in Win11Debloat's Telemetry-ScheduledTasks.ps1 "
                               "(" + rule + "). No user-facing function; disabling is the standard telemetry cleanup.")
    if low in TELEMETRY_TASK_LOOKUP:
        disp = TELEMETRY_TASK_LOOKUP[low]
        return dict(
            verdict=VERDICT_RECOMMENDED, owner="Windows Telemetry (Win11Debloat list)", telemetry_name=disp,
            reason="Telemetry/diagnostic task listed in Win11Debloat's Telemetry-ScheduledTasks.ps1 (" + disp + "). "
                   "It feeds Microsoft telemetry/compatibility collection, not a user-facing Windows function; "
                   "disabling is the standard telemetry cleanup.",
            tags=["telemetry", "win11debloat"],
        )
    if low in TASK_RULES:
        return TASK_RULES[low]
    # Lenient match for Mozilla / PlatformExperiences names with SIDs in them.
    for key, rule in TASK_RULES.items():
        if key.startswith("\\mozilla\\") or key.startswith("\\platformexperienceshelper_"):
            if low.startswith(key.split(" ")[0]) and key.split(" ")[-1] in low:
                return rule
    return None


def _fmt_triggers(triggers):
    out = []
    for t in triggers or []:
        bits = [str(t.get("Type") or "Trigger")]
        bits.append("enabled" if t.get("Enabled") else "disabled")
        if t.get("StartBoundary"):
            bits.append("start " + str(t.get("StartBoundary")))
        if t.get("EndBoundary"):
            bits.append("end " + str(t.get("EndBoundary")))
        out.append(" ".join(bits))
    return "; ".join(out) if out else "no triggers declared"


def classify_tasks(tasks_doc, ctx):
    findings = []
    for t in tasks_doc.get("items") or []:
        full = t.get("FullName") or "\\" + (t.get("TaskName") or "?")
        enabled = bool(t.get("Enabled")) and (t.get("State") != "Disabled")
        already_disabled = not enabled
        rule = _task_rule_for(full)
        actions = t.get("Actions") or []
        first = actions[0] if actions else {}
        exe = t.get("ExecutablePath") or first.get("ExecutablePath") or ""
        args = _clip(first.get("Arguments"), 220)
        trig = _fmt_triggers(t.get("Triggers"))
        evidence = [
            f"Task: {full}",
            f"State: {t.get('State')} (Enabled={t.get('Enabled')}), RunLevel={t.get('RunLevel')}, hidden={t.get('Hidden')}",
            f"Author: {t.get('Author') or 'n/a'}; principal: {t.get('PrincipalUser') or 'n/a'}",
            "Action: " + (_clip(first.get("Execute"), 220) or "(none)") + ((" " + args) if args else ""),
            f"Executable: {exe or 'n/a'}; exists={t.get('TargetExists')}; signature={t.get('SignatureStatus')}",
            f"Triggers: {trig}",
            f"Last run: {t.get('LastRunTime') or 'never'}; next run: {t.get('NextRunTime') or 'n/a'}; last result: {t.get('LastTaskResult')}",
        ]
        if rule and rule.get("telemetry_name"):
            evidence.append("Reference: Win11Debloat Scripts/Features/Telemetry-ScheduledTasks.ps1 includes '"
                            + rule["telemetry_name"] + "'")

        details = {
            "fullName": full, "taskPath": t.get("TaskPath"), "taskName": t.get("TaskName"),
            "state": t.get("State"), "enabled": t.get("Enabled"), "author": t.get("Author"),
            "description": t.get("Description"), "runLevel": t.get("RunLevel"),
            "principalUser": t.get("PrincipalUser"), "hidden": t.get("Hidden"),
            "actions": [{"execute": _clip(a.get("Execute"), 260), "arguments": _clip(a.get("Arguments"), 260),
                         "executablePath": a.get("ExecutablePath"), "targetExists": a.get("TargetExists")}
                        for a in actions],
            "triggers": t.get("Triggers") or [],
            "lastRunTime": t.get("LastRunTime"), "nextRunTime": t.get("NextRunTime"),
            "lastTaskResult": t.get("LastTaskResult"), "isMicrosoftTaskFlag": t.get("IsMicrosoftTask"),
            "executablePath": exe, "signatureStatus": t.get("SignatureStatus"),
        }

        if rule is None:
            if full.lower().startswith("\\microsoft\\windows\\"):
                reason = (
                    "Windows baseline task under \\Microsoft\\Windows\\. It is not in the Win11Debloat telemetry "
                    "list (Windows servicing, Defender, maintenance, diagnostics or shell components). Kept."
                )
                tags = ["windows-baseline"]
            elif full.lower().startswith("\\microsoft\\"):
                reason = "Microsoft/Visual Studio component task not identified as bloat; kept by default."
                tags = ["microsoft"]
            else:
                reason = "Scheduled task has no bloat evidence; kept by default (fail-closed)."
                tags = ["unclassified"]
            findings.append(make_finding(
                category="tasks", item_id=f"task:{full}", name=t.get("TaskName") or full,
                verdict=VERDICT_KEEP_REQUIRED, reason=reason, owner=(
                    t.get("Author") or ("Windows" if full.lower().startswith("\\microsoft\\windows\\") else "")
                ), evidence=evidence, details=details, tags=tags,
            ))
            continue

        verdict = rule["verdict"]
        tags = list(rule.get("tags") or ["telemetry", "win11debloat"])
        owner = rule.get("owner") or ""
        if verdict == VERDICT_KEEP_REQUIRED:
            action_type, action, risk, rollback = "none", "No action - keep as is.", "none", "Not applicable - no change proposed."
        elif already_disabled:
            action_type = "none"
            action = ("No action needed - task is already disabled (State=Disabled). Selecting is not possible; "
                      "nothing to change.")
            risk, rollback = "none", "Not applicable - no change proposed."
        else:
            action_type = "task_disable"
            action, risk, rollback = TASK_DISABLE_ACTION, "low", TASK_ROLLBACK

        findings.append(make_finding(
            category="tasks", item_id=f"task:{full}", name=t.get("TaskName") or full,
            verdict=verdict, reason=rule["reason"], action=action, action_type=action_type,
            risk=risk, rollback=rollback, owner=owner, evidence=evidence, details=details,
            tags=tags, already_disabled=already_disabled,
        ))
    return findings
