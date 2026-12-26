#!/usr/bin/env python3
"""Classify Store (AppX) packages and installed Win32 programs.

Rules are explicit and evidence-based. Unknown AppX packages fail closed to
UNKNOWN-HOLD; unknown programs are kept by default (never auto-bloated).
"""
from __future__ import annotations

import re

from debloat_lib import (
    VERDICT_CAUTION,
    VERDICT_HOLD,
    VERDICT_KEEP_IN_USE,
    VERDICT_KEEP_REQUIRED,
    VERDICT_RECOMMENDED,
    format_usage,
    make_finding,
    normalize_display,
    short_hash,
)

APPX_REMOVAL_ACTION = (
    "Remove the AppX package for the current user (Remove-AppxPackage) after approval. "
    "Provisioned-package state is unknown without elevation; no other account is touched."
)
APPX_REINSTALL = "Reinstall the app from Microsoft Store if needed (per-user package)."
PROGRAM_REMOVAL_ACTION = (
    "Uninstall via the program's registered uninstaller after approval. If any file is in use, "
    "removal is deferred to avoid closing open apps; nothing is force-terminated."
)


def _appx(verdict, reason, owner, *, action_type="none", risk="low", rollback=None,
          usage=None, running=None, tags=None):
    if verdict in (VERDICT_RECOMMENDED, VERDICT_CAUTION):
        action_type = "appx_remove"
        if rollback is None:
            rollback = APPX_REINSTALL
    return {
        "verdict": verdict,
        "reason": reason,
        "owner": owner,
        "action_type": action_type,
        "risk": risk,
        "rollback": rollback,
        "usage": usage or [],
        "running": running or [],
        "tags": tags or [],
    }


# Exact package-name rules for non-framework, non-System packages.
APPX_RULES = {
    "Microsoft.Getstarted": _appx(
        VERDICT_RECOMMENDED,
        "Tips / Get Started app. No FeatureUsage record; Win11Debloat lists it as safe and selected by default. "
        "Nothing in the printing, scanning, dev or hardware workflows depends on it.",
        "Tips (Get Started)", tags=["appx", "win11debloat:safe"],
    ),
    "Microsoft.GetHelp": _appx(
        VERDICT_CAUTION,
        "Microsoft Help/support app. No FeatureUsage record. Win11Debloat labels it 'unsafe - only remove if you "
        "know what you are doing', so it is not recommended by default; removing it only removes the Help entry point.",
        "Get Help", risk="low", tags=["appx", "win11debloat:unsafe"],
    ),
    "Microsoft.MicrosoftStickyNotes": _appx(
        VERDICT_CAUTION,
        "Sticky Notes. No FeatureUsage record and Win11Debloat marks it safe, but notes are stored inside the app's "
        "package data, so removing the package can discard saved notes. Remove only if you have no notes to keep.",
        "Sticky Notes", risk="medium", tags=["appx", "win11debloat:safe", "data-risk"],
    ),
    "Microsoft.MixedReality.Portal": _appx(
        VERDICT_CAUTION,
        "Windows Mixed Reality Portal. No VR headset is present in the device scan and there is no FeatureUsage "
        "record; Win11Debloat marks it safe. Optional feature app; reinstallable from Store.",
        "Mixed Reality Portal", risk="low", tags=["appx", "win11debloat:safe", "no-hardware"],
    ),
    "Microsoft.WindowsAlarms": _appx(
        VERDICT_CAUTION,
        "Alarms & Clock app. No FeatureUsage record; Win11Debloat marks it safe. Optional clock/alarm/timer app; "
        "removal does not affect system time or scheduled tasks.",
        "Alarms & Clock", risk="low", tags=["appx", "win11debloat:safe"],
    ),
    "Microsoft.XboxGamingOverlay": _appx(
        VERDICT_CAUTION,
        "Xbox Game Bar overlay. No FeatureUsage record; Win11Debloat marks it optional. Only the Win+G overlay and "
        "its widgets are affected; games and GPU drivers do not depend on it.",
        "Xbox Game Bar", risk="low", tags=["appx", "win11debloat:optional"],
    ),
    "Microsoft.XboxSpeechToTextOverlay": _appx(
        VERDICT_CAUTION,
        "Xbox speech-to-text overlay. No FeatureUsage record; Win11Debloat labels it 'unsafe - only remove if you "
        "know what you are doing'. Only assistive overlay functionality is affected.",
        "Xbox Speech To Text Overlay", risk="low", tags=["appx", "win11debloat:unsafe"],
    ),
    "Microsoft.YourPhone": _appx(
        VERDICT_CAUTION,
        "Phone Link (Your Phone) companion. No FeatureUsage record; Win11Debloat marks it optional. Optional "
        "phone-linking app; removing it does not affect Bluetooth or the network stack.",
        "Phone Link", risk="low", tags=["appx", "win11debloat:optional"],
    ),
    "Microsoft.Windows.Photos": _appx(
        VERDICT_KEEP_IN_USE,
        "Photos is the registered image viewer and has FeatureUsage evidence; keep as the default photo app.",
        "Photos", usage=["microsoft.windows.photos"], tags=["appx", "in-use"],
    ),
    "Microsoft.MSPaint": _appx(
        VERDICT_KEEP_REQUIRED,
        "Classic Paint. Standard Windows tool; Win11Debloat marks it optional, but there is no bloat evidence and it "
        "is widely used for quick edits. Kept (non-selectable) in this pass.",
        "Paint", tags=["appx", "standard-tool"],
    ),
    "Microsoft.ScreenSketch": _appx(
        VERDICT_KEEP_REQUIRED,
        "Snipping Tool (ScreenSketch). Standard screenshot tool; Win11Debloat marks it optional. Kept to preserve "
        "built-in screenshot/annotation functionality.",
        "Snipping Tool", tags=["appx", "standard-tool"],
    ),
    "Microsoft.WindowsCalculator": _appx(
        VERDICT_KEEP_REQUIRED,
        "Windows Calculator. Standard built-in tool; Win11Debloat marks it optional. Kept to preserve built-in "
        "calculator functionality.",
        "Calculator", tags=["appx", "standard-tool"],
    ),
    "Microsoft.WindowsCamera": _appx(
        VERDICT_KEEP_REQUIRED,
        "Camera app. A Microsoft LifeCam VX-800 camera is present and OK in the device scan, so the built-in camera "
        "app is kept; Win11Debloat marks it optional.",
        "Camera", tags=["appx", "hardware", "standard-tool"],
    ),
    "Microsoft.WindowsStore": _appx(
        VERDICT_KEEP_REQUIRED,
        "Microsoft Store. Required for app installation, licensing and updates; Win11Debloat labels it 'unsafe'. "
        "Kept.",
        "Microsoft Store", tags=["appx", "win11debloat:unsafe", "store-infrastructure"],
    ),
    "Microsoft.StorePurchaseApp": _appx(
        VERDICT_KEEP_REQUIRED,
        "Store Purchase App. Dependency of Microsoft Store purchase/licensing flows; kept.",
        "Microsoft Store", tags=["appx", "store-infrastructure"],
    ),
    "Microsoft.DesktopAppInstaller": _appx(
        VERDICT_KEEP_REQUIRED,
        "App Installer / winget package. Infrastructure for MSIX installation and winget; kept.",
        "App Installer (winget)", tags=["appx", "store-infrastructure", "dev-toolchain"],
    ),
    "Microsoft.Winget.Source": _appx(
        VERDICT_KEEP_REQUIRED,
        "winget source catalog package. Required by winget; kept.",
        "winget", tags=["appx", "dev-toolchain"],
    ),
    "Microsoft.HEIFImageExtension": _appx(
        VERDICT_KEEP_REQUIRED,
        "HEIF image codec extension. Removing it breaks HEIF/HEIC image viewing in Photos and other apps.",
        "Windows codecs", tags=["appx", "codec"],
    ),
    "Microsoft.VP9VideoExtensions": _appx(
        VERDICT_KEEP_REQUIRED,
        "VP9 video codec extension. Removing it can break VP9 video playback in apps and browsers.",
        "Windows codecs", tags=["appx", "codec"],
    ),
    "Microsoft.WebMediaExtensions": _appx(
        VERDICT_KEEP_REQUIRED,
        "Web media extensions (codecs). Removing it can break media playback in Store apps.",
        "Windows codecs", tags=["appx", "codec"],
    ),
    "Microsoft.WebpImageExtension": _appx(
        VERDICT_KEEP_REQUIRED,
        "WebP image codec extension. Removing it breaks WebP image viewing in apps.",
        "Windows codecs", tags=["appx", "codec"],
    ),
    "Microsoft.MicrosoftEdge.Stable": _appx(
        VERDICT_KEEP_REQUIRED,
        "Microsoft Edge package registered for the user (Developer signature, version 158) while Win32 Edge 159 is "
        "installed and in use. Likely an older/duplicate Edge registration; removing it could affect browser "
        "integration and updates, so it is kept.",
        "Microsoft Edge", tags=["appx", "browser", "duplicate-version"],
    ),
    "MicrosoftCorporationII.WindowsSubsystemForLinux": _appx(
        VERDICT_KEEP_IN_USE,
        "Windows Subsystem for Linux package (Developer signature). FeatureUsage shows WSL in use and the Win32 "
        "'Windows Subsystem for Linux' entry is installed; dev toolchain is exempt from debloat.",
        "WSL", usage=["microsoft.wsl"], tags=["appx", "dev-toolchain", "in-use"],
    ),
    "PythonSoftwareFoundation.PythonManager": _appx(
        VERDICT_KEEP_IN_USE,
        "Python Install Manager package. FeatureUsage shows it launched once; Python 3.15.2 is installed as a "
        "developer toolchain, which is exempt from debloat.",
        "Python", usage=["pythonsoftwarefoundation.pythonmanager"], tags=["appx", "dev-toolchain", "in-use"],
    ),
    "9426MICRO-STARINTERNATION.MSICenter": _appx(
        VERDICT_KEEP_IN_USE,
        "MSI Center (hardware companion). In use per FeatureUsage; DCv2.exe and MSI services (Center, Case, Mystic "
        "Light, LightKeeper) are running and the MSI motherboard/hardware stack depends on it.",
        "MSI Center", usage=["9426micro-starinternation.msicenter"],
        running=["msi.centralserver", "msi_core_service", "msi_center_service", "dcv2.exe", "msi.terminalserver"],
        tags=["appx", "hardware", "in-use"],
    ),
    "CB3018A9.CatSIS2GO": _appx(
        VERDICT_KEEP_IN_USE,
        "Cat SIS 2GO (user application). FeatureUsage shows it was opened; kept as a user app.",
        "Cat SIS 2GO", usage=["cb3018a9.catsis2go"], tags=["appx", "user-app", "in-use"],
    ),
    "Microsoft.DiagnosticDataViewer": _appx(
        VERDICT_KEEP_IN_USE,
        "Diagnostic Data Viewer. FeatureUsage shows it was opened; kept as a used diagnostic tool.",
        "Diagnostic Data Viewer", usage=["microsoft.diagnosticdataviewer"], tags=["appx", "in-use"],
    ),
    "RealtekSemiconductorCorp.RealtekAudioControl": _appx(
        VERDICT_KEEP_IN_USE,
        "Realtek Audio Console (hardware companion). Running (RtkUWP.exe, visible window) and used per FeatureUsage; "
        "required to control the Realtek audio device.",
        "Realtek Audio", usage=["realteksemiconductorcorp.realtexaudiocontrol"],
        running=["rtkuwp.exe"], tags=["appx", "hardware", "in-use"],
    ),
}


def classify_appx(appx_doc, ctx):
    findings = []
    win11 = ctx.get("win11debloat") or {}
    for pkg in appx_doc.get("currentUser") or []:
        name = pkg.get("Name") or "Unknown"
        full = pkg.get("PackageFullName") or name
        item_id = f"appx:{full}"
        is_fw = bool(pkg.get("IsFramework"))
        sig = pkg.get("SignatureKind") or "Unknown"
        evidence = [
            f"Package: {full}",
            f"Publisher: {pkg.get('Publisher') or 'unknown'}",
            f"Version {pkg.get('Version')} / {pkg.get('Architecture')} / SignatureKind={sig} / Status={pkg.get('Status')}",
            f"Framework package: {'yes' if is_fw else 'no'}",
        ]
        if pkg.get("InstallLocation"):
            evidence.append(f"Install location: {pkg.get('InstallLocation')}")
        w11 = win11.get(name.lower()) if win11 else None
        if w11:
            evidence.append(
                f"Win11Debloat Apps.json: recommendation={w11.get('recommendation')}, "
                f"selectedByDefault={w11.get('selectedByDefault')}, removalMethod={w11.get('removalMethod')}"
            )
        details = {
            "packageFullName": full,
            "packageFamilyName": pkg.get("PackageFamilyName"),
            "publisher": pkg.get("Publisher"),
            "version": pkg.get("Version"),
            "architecture": pkg.get("Architecture"),
            "signatureKind": sig,
            "isFramework": is_fw,
            "status": pkg.get("Status"),
            "installLocation": pkg.get("InstallLocation"),
            "win11Debloat": w11,
        }
        rule = APPX_RULES.get(name)
        if rule:
            usage = ctx["usage"].lookup(rule["usage"]) if rule.get("usage") else None
            if rule.get("running"):
                ev = ctx["running"].evidence("companion processes", rule["running"])
                if ev:
                    evidence.append(ev)
            findings.append(make_finding(
                category="appx", item_id=item_id, name=name, verdict=rule["verdict"],
                reason=rule["reason"], action=(
                    APPX_REMOVAL_ACTION if rule["verdict"] in (VERDICT_RECOMMENDED, VERDICT_CAUTION)
                    else "No action - keep as is."
                ),
                action_type=rule["action_type"],
                risk=rule["risk"] if rule["verdict"] in (VERDICT_RECOMMENDED, VERDICT_CAUTION) else "none",
                rollback=rule["rollback"] or "Not applicable - no change proposed.",
                owner=rule["owner"], usage=usage, size_label="size unknown", evidence=evidence,
                details=details, tags=rule["tags"],
            ))
        elif is_fw:
            findings.append(make_finding(
                category="appx", item_id=item_id, name=name, verdict=VERDICT_KEEP_REQUIRED,
                reason="Framework package (IsFramework=true) used by Store apps. Removing it breaks dependent apps; kept.",
                owner="AppX framework", evidence=evidence, details=details,
                tags=["appx", "framework", "dependency"], size_label="size unknown",
            ))
        elif sig == "System":
            findings.append(make_finding(
                category="appx", item_id=item_id, name=name, verdict=VERDICT_KEEP_REQUIRED,
                reason="Windows system package (SignatureKind=System, Microsoft Windows publisher). Part of the OS shell/security stack; kept.",
                owner="Windows", evidence=evidence, details=details,
                tags=["appx", "system"], size_label="size unknown",
            ))
        else:
            findings.append(make_finding(
                category="appx", item_id=item_id, name=name, verdict=VERDICT_HOLD,
                reason="No explicit rule for this non-system Store/Developer package and no usage evidence; fail-closed: held for manual review, not selectable.",
                owner=rule["owner"] if rule else "", evidence=evidence, details=details,
                tags=["appx", "unclassified"], size_label="size unknown",
            ))
    return findings


# ---------------------------------------------------------------------------
# Installed Win32 / MSI programs
# ---------------------------------------------------------------------------

def _prog(verdict, reason, owner, *, risk="low", rollback=None, tags=None, running=None):
    if verdict in (VERDICT_RECOMMENDED, VERDICT_CAUTION):
        action_type = "program_uninstall"
        if rollback is None:
            rollback = "Reinstall from the vendor's installer/download if needed."
    else:
        action_type = "none"
        rollback = "Not applicable - no change proposed."
        risk = "none"
    return {
        "verdict": verdict, "reason": reason, "owner": owner, "risk": risk,
        "rollback": rollback, "tags": tags or [], "running": running or [],
    }


EPSON_ROLLBACK = "Reinstall the Epson utility from the Epson XP-510 installer or Epson support site."

# (compiled regex on lowercased, whitespace-normalized DisplayName, rule dict)
PROGRAM_RULES = [
    (re.compile(r"^epson manuals$"), _prog(
        VERDICT_RECOMMENDED,
        "Documentation-only Epson manual viewer. No FeatureUsage record; printing and scanning do not depend on it.",
        "Epson XP-510", rollback=EPSON_ROLLBACK, tags=["epson", "documentation"],
    )),
    (re.compile(r"^epson connect printer setup$"), _prog(
        VERDICT_CAUTION,
        "Epson Connect cloud-print setup wizard. FeatureUsage shows ENPApp.exe ran 6 times (setup), but it is not "
        "needed for daily USB/WSD printing. Remove only if you do not need to reconfigure Epson Connect.",
        "Epson XP-510", rollback=EPSON_ROLLBACK, tags=["epson", "setup-utility"],
    )),
    (re.compile(r"^epson event manager$"), _prog(
        VERDICT_KEEP_IN_USE,
        "Epson Event Manager (scanner/button events). FeatureUsage shows EProjManager used and EEventManager.exe is "
        "running; it belongs to the EPSON Scan workflow. Kept as in-use.",
        "EPSON Scan", tags=["epson", "scanner", "in-use"], running=["eeventmanager.exe"],
    )),
    (re.compile(r"^epson photo\+$"), _prog(
        VERDICT_CAUTION,
        "Epson Photo+ printing/editing companion. No FeatureUsage record; optional photo utility that is not needed "
        "for driver-level printing.",
        "Epson XP-510", rollback=EPSON_ROLLBACK, tags=["epson", "optional-utility"],
    )),
    (re.compile(r"^epson printer connection checker$"), _prog(
        VERDICT_CAUTION,
        "Epson Printer Connection Checker. No FeatureUsage record; a network-troubleshooting helper that is also "
        "registered to start at logon (EPPCCMON). Not needed for normal printing; can be reinstalled for setup.",
        "Epson XP-510", rollback=EPSON_ROLLBACK, tags=["epson", "troubleshooting"],
    )),
    (re.compile(r"^epson software updater$"), _prog(
        VERDICT_CAUTION,
        "Epson Software Updater. No FeatureUsage record for the app itself (an Epson firmware updater only ran "
        "during initial setup). Removing it stops update prompts; keep if you rely on Epson update notifications.",
        "Epson XP-510", rollback=EPSON_ROLLBACK, tags=["epson", "updater"],
    )),
    (re.compile(r"^epsonnet config( v4)?$"), _prog(
        VERDICT_CAUTION,
        "EpsonNet Config network configuration tool. No FeatureUsage record; only needed to change the printer's "
        "network settings from this PC.",
        "Epson XP-510", rollback=EPSON_ROLLBACK, tags=["epson", "network-utility"],
    )),
    (re.compile(r"^epson scan$"), _prog(
        VERDICT_KEEP_IN_USE,
        "EPSON Scan (TWAIN scanning application/driver UI). FeatureUsage shows escndv.exe/escfg.exe in use and "
        "EpsonScanSvc is running; scanner hardware depends on it. Kept as in-use.",
        "EPSON Scan", tags=["epson", "scanner", "in-use"], running=["escsvc64.exe", "escndv.exe"],
    )),
    (re.compile(r"^epson xp-510 series printer uninstall$"), _prog(
        VERDICT_KEEP_REQUIRED,
        "Driver-package registration/uninstaller for the installed EPSON XP-510 Series printer (spool driver "
        "store). Not a standalone bloat app; removing the printer driver is out of scope.",
        "Epson XP-510", tags=["epson", "printer-driver"],
    )),
    (re.compile(r"^java 8 update \d+ \(64-bit\)$"), _prog(
        VERDICT_CAUTION,
        "Legacy Oracle JRE 8 (about 241 MB). No FeatureUsage record in this session; may be required by older "
        "Java apps. JDK 27 is installed separately. Remove only if you know nothing depends on Java 8.",
        "Oracle Java", risk="medium", rollback="Reinstall Java 8 from Oracle or keep the downloaded installer.",
        tags=["java", "legacy-runtime"],
    )),
    (re.compile(r"^java auto updater$"), _prog(
        VERDICT_RECOMMENDED,
        "Oracle Java Update Scheduler shim (jusched.exe). Removing it stops the Java auto-update launcher but does "
        "not remove the Java 8 runtime; jusched.exe is currently running in the background.",
        "Oracle Java", rollback="Reinstall Java 8 from Oracle, which includes Java Auto Updater.",
        tags=["java", "updater"], running=["jusched.exe"],
    )),
    (re.compile(r"^musehub$"), _prog(
        VERDICT_CAUTION,
        "MuseHub (Muse Group music software hub). No FeatureUsage record; its startup entry is already disabled by "
        "the user, while MuseAuthService still runs automatically. Optional app; may hold downloaded instruments.",
        "MuseHub", risk="medium", rollback="Reinstall MuseHub from the vendor site.",
        tags=["optional-app", "service-owner"],
    )),
    (re.compile(r"^scskiller$"), _prog(
        VERDICT_HOLD,
        "SCSKiller: third-party app by 'The SCSKiller authors', unsigned, about 267 MB, bundles CUE4Parse, "
        "ValvePak, FMOD and fossilize-replay components. Startup entry is disabled and there is no FeatureUsage "
        "record; purpose/provenance unverified, so it is held (fail-closed) and not selectable.",
        "SCSKiller", tags=["unsigned", "unverified"],
    )),
    (re.compile(r"^open capture and analytics tool \(ocat\)"), _prog(
        VERDICT_CAUTION,
        "AMD OCAT (GPU capture/profiling developer tool), installed twice (two versions). No FeatureUsage record; "
        "not required by Radeon drivers. Keep if you profile graphics workloads.",
        "AMD OCAT", rollback="Reinstall OCAT from AMD/GPUOpen if needed.", tags=["dev-tool", "amd"],
    )),
    (re.compile(r"^migration toolkit "), _prog(
        VERDICT_CAUTION,
        "EnterpriseDB Migration Toolkit (PostgreSQL migration helper), about 3.5 MB. No FeatureUsage record; "
        "optional developer tooling. PostgreSQL 19 and pgAdmin are separate and remain.",
        "PostgreSQL tooling", rollback="Reinstall from EDB or PostgreSQL Stack Builder.", tags=["dev-tool"],
    )),
    (re.compile(r"^amd ryzen master$"), _prog(
        VERDICT_KEEP_IN_USE,
        "AMD Ryzen Master (CPU tuning/monitoring). FeatureUsage shows it was launched; AMDRyzenMasterSDKTask is "
        "running and the Ryzen Master SDK/drivers are installed. Kept.",
        "AMD Ryzen Master", tags=["amd", "hardware", "in-use"],
    )),
    (re.compile(r"^amd software$"), _prog(
        VERDICT_KEEP_IN_USE,
        "AMD Software: Adrenalin Edition control suite for the Radeon RX 7800 XT. FeatureUsage shows ongoing use and "
        "Radeon processes are running; required for GPU control. Kept.",
        "AMD Radeon Software", tags=["amd", "hardware", "in-use"],
        running=["radeonsoftware.exe", "amdrsserv", "amdrssrcext.exe"],
    )),
    (re.compile(r"^amd install manager$"), _prog(
        VERDICT_KEEP_IN_USE,
        "AMD Install Manager (driver installer/updater). FeatureUsage shows it launched 8 times and "
        "AMDInstallManager.exe is running. Part of the AMD driver stack; kept.",
        "AMD Software", tags=["amd", "hardware", "in-use"], running=["amdinstallmanager.exe"],
    )),
    (re.compile(r"^amd ryzen master sdk$|^ryzenmastersdk$"), _prog(
        VERDICT_KEEP_REQUIRED,
        "Ryzen Master SDK component (metrics/driver companion for AMD Ryzen Master). Kept with the AMD stack.",
        "AMD Ryzen Master", tags=["amd", "hardware", "sdk"],
    )),
    (re.compile(r"^msi center sdk$"), _prog(
        VERDICT_KEEP_REQUIRED,
        "MSI Center SDK. Supports the in-use MSI Center hardware companion; kept.",
        "MSI Center", tags=["msi", "hardware", "sdk"],
    )),
    (re.compile(r"^voicemod$"), _prog(
        VERDICT_KEEP_IN_USE,
        "Voicemod (voice changer, virtual audio). FeatureUsage shows 11 foreground switches; kept as an in-use app.",
        "Voicemod", tags=["user-app", "in-use"],
    )),
    (re.compile(r"^corsair icue5 software$"), _prog(
        VERDICT_KEEP_IN_USE,
        "Corsair iCUE 5. FeatureUsage shows iCUE launches and it is running at logon; a CORSAIR VOID MAX WIRELESS "
        "headset and Corsair drivers are present. Kept.",
        "Corsair iCUE", tags=["corsair", "hardware", "in-use"], running=["icue"],
    )),
    (re.compile(r"^logitech g hub$"), _prog(
        VERDICT_KEEP_IN_USE,
        "Logitech G HUB. FeatureUsage shows launches, LGHUB processes are running and a Logitech G HUB virtual "
        "keyboard device is present. Kept.",
        "Logitech G HUB", tags=["logitech", "hardware", "in-use"], running=["lghub"],
    )),
    (re.compile(r"^brave$"), _prog(
        VERDICT_KEEP_IN_USE,
        "Brave browser. The most-used app in FeatureUsage and running with a visible window; kept.",
        "Brave", tags=["browser", "in-use"], running=["brave.exe"],
    )),
    (re.compile(r"^discord$"), _prog(
        VERDICT_KEEP_IN_USE,
        "Discord. FeatureUsage shows heavy use and Discord.exe is running with a visible window; kept.",
        "Discord", tags=["user-app", "in-use"], running=["discord.exe"],
    )),
    (re.compile(r"^fluxer$"), _prog(
        VERDICT_KEEP_IN_USE,
        "Fluxer. FeatureUsage shows repeated launches/switches; kept as an in-use user app.",
        "Fluxer", tags=["user-app", "in-use"],
    )),
    (re.compile(r"^libreoffice "), _prog(
        VERDICT_KEEP_IN_USE,
        "LibreOffice. FeatureUsage shows LibreOffice Draw in use; kept as an in-use office suite.",
        "LibreOffice", tags=["user-app", "in-use"],
    )),
    (re.compile(r"^microsoft visual studio code \(user\)$"), _prog(
        VERDICT_KEEP_IN_USE,
        "Visual Studio Code. FeatureUsage shows it in use; developer toolchains are exempt and kept.",
        "VS Code", tags=["dev-toolchain", "in-use"],
    )),
    (re.compile(r"^audacity \d"), _prog(
        VERDICT_KEEP_IN_USE,
        "Audacity. FeatureUsage shows Audacity in use; kept with its FFmpeg companion.",
        "Audacity", tags=["user-app", "in-use"],
    )),
    (re.compile(r"^obs studio$"), _prog(
        VERDICT_KEEP_IN_USE,
        "OBS Studio. FeatureUsage shows obs64.exe launched; kept with its StreamElements plugin.",
        "OBS Studio", tags=["user-app", "in-use"],
    )),
    (re.compile(r"^wireshark "), _prog(
        VERDICT_KEEP_IN_USE,
        "Wireshark. FeatureUsage shows it in use; kept with Npcap/USBPcap capture drivers.",
        "Wireshark", tags=["dev-toolchain", "in-use"],
    )),
    (re.compile(r"^telegram desktop$"), _prog(
        VERDICT_KEEP_IN_USE,
        "Telegram Desktop. FeatureUsage shows use; kept as a user app.",
        "Telegram", tags=["user-app", "in-use"],
    )),
    (re.compile(r"^ubisoft connect$"), _prog(
        VERDICT_KEEP_IN_USE,
        "Ubisoft Connect. FeatureUsage shows it in use and H:\\Ubisoft holds its game launcher data; kept.",
        "Ubisoft Connect", tags=["game-launcher", "in-use"],
    )),
    (re.compile(r"utorrent$"), _prog(
        VERDICT_KEEP_IN_USE,
        "uTorrent. FeatureUsage shows past launches and the executable was observed in use; kept as a user app.",
        "uTorrent", tags=["user-app", "in-use"],
    )),
    (re.compile(r"^pgadmin 4 "), _prog(
        VERDICT_KEEP_IN_USE,
        "pgAdmin 4. FeatureUsage shows pgAdmin4.exe in use; part of the PostgreSQL developer tooling and kept.",
        "PostgreSQL tooling", tags=["dev-toolchain", "in-use"],
    )),
    (re.compile(r"^proton vpn$"), _prog(
        VERDICT_KEEP_IN_USE,
        "Proton VPN. FeatureUsage shows 19 foreground switches and the VPN tunnel is up with ProtonVPN services and "
        "client running. Kept.",
        "Proton VPN", tags=["vpn", "in-use"], running=["protonvpn"],
    )),
    (re.compile(r"^nextdns$"), _prog(
        VERDICT_KEEP_IN_USE,
        "NextDNS (DNS-over-HTTPS filtering client). No FeatureUsage record, but NextDNS.exe and NextDNSService.exe "
        "are running and the system DNS relies on it. Kept.",
        "NextDNS", tags=["network", "in-use"], running=["nextdns"],
    )),
    (re.compile(r"^opencode$"), _prog(
        VERDICT_KEEP_IN_USE,
        "OpenCode. FeatureUsage shows the desktop app in use and the OpenCode desktop process is running; kept.",
        "OpenCode", tags=["dev-toolchain", "in-use"], running=["opencode-desktop.exe", "opencode-cli.exe"],
    )),
    (re.compile(r"^steam$"), _prog(
        VERDICT_KEEP_IN_USE,
        "Steam. FeatureUsage shows a Steam client launch and Steam is installed on H:\\Steam; kept as a game launcher.",
        "Steam", tags=["game-launcher", "in-use"],
    )),
    (re.compile(r"^microsoft edge$"), _prog(
        VERDICT_KEEP_IN_USE,
        "Microsoft Edge (Win32). FeatureUsage shows MSEdge use and Edge/Edge Update processes are running; kept.",
        "Microsoft Edge", tags=["browser", "in-use"], running=["msedge"],
    )),
    (re.compile(r"^windows subsystem for linux$"), _prog(
        VERDICT_KEEP_IN_USE,
        "Windows Subsystem for Linux. FeatureUsage shows WSL in use; developer toolchain, kept.",
        "WSL", tags=["dev-toolchain", "in-use"],
    )),
]

# Usage lookups applied to every program (independent of verdict) for evidence.
PROGRAM_USAGE_RULES = [
    (r"^brave$", ["brave"], []),
    (r"^discord$", ["com.squirrel.discord.discord"], []),
    (r"^fluxer$", ["fluxer.fluxer"], []),
    (r"^libreoffice ", ["libredocumentfoundation.libreoffice"], []),
    (r"^microsoft visual studio code", ["microsoft.visualstudiocode"], []),
    (r"^audacity ", ["audacity"], []),
    (r"^obs studio$", ["obs64.exe"], []),
    (r"^wireshark ", ["wireshark"], []),
    (r"^telegram desktop$", ["telegram.telegramdesktop"], []),
    (r"^ubisoft connect$", ["ubisoft.upc.mainprocess"], []),
    (r"utorrent$", ["utorrent"], []),
    (r"^voicemod$", ["voicemod"], []),
    (r"^corsair icue5 software$", ["icue.exe"], []),
    (r"^logitech g hub$", ["lghub.exe"], []),
    (r"^opencode$", ["ai.opencode.desktop"], []),
    (r"^proton vpn$", ["proton.vpn"], []),
    (r"^steam$", ["valve.steam.client"], []),
    (r"^pgadmin 4 ", ["pgadmin4.exe"], []),
    (r"^amd ryzen master$", ["ryzenmaster"], []),
    (r"^amd software$", ["amdraedonsoftware"], []),
    (r"^amd install manager$", ["amd.amdinstallmanager"], []),
    (r"^microsoft edge$", ["msedge"], []),
    (r"^windows subsystem for linux$", ["microsoft.wsl"], []),
    (r"^epson scan$", ["escndv", "escfg"], []),
    (r"^epson event manager$", ["eprojmanager"], []),
    (r"^epson connect printer setup$", ["enpapp.exe"], []),
]


def _program_usage(name_lower, usage_index):
    for pattern, pats, excl in PROGRAM_USAGE_RULES:
        if re.search(pattern, name_lower):
            return usage_index.lookup(pats, excl)
    return None


def _fallback_rule(display_name, publisher):
    pub = publisher or ""
    low = pub.lower()
    if "advanced micro devices" in low or pub == "AMD":
        return _prog(
            VERDICT_KEEP_REQUIRED,
            "AMD hardware/driver/OEM stack component. Hardware drivers and vendor utilities are exempt from debloat; kept.",
            "AMD", tags=["amd", "hardware", "driver-stack"],
        )
    if "corsair memory" in low or "corsair" in low:
        return _prog(
            VERDICT_KEEP_REQUIRED,
            "Corsair iCUE driver/companion package for the CORSAIR VOID MAX WIRELESS headset; hardware drivers are exempt; kept.",
            "Corsair iCUE", tags=["corsair", "hardware", "driver-stack"],
        )
    if "realtek" in low:
        return _prog(
            VERDICT_KEEP_REQUIRED,
            "Realtek hardware driver package. Hardware drivers are never treated as bloat; kept.",
            "Realtek", tags=["realtek", "hardware", "driver-stack"],
        )
    if "epic games" in low:
        return _prog(
            VERDICT_KEEP_REQUIRED,
            "Epic Games launcher/service component for installed games; user-installed game platform, kept.",
            "Epic Games", tags=["game-launcher"],
        )
    if "microsoft" in low or display_name.startswith("vs_") or display_name.startswith("Windows ") \
            or display_name.startswith("WinRT ") or display_name.startswith("WinAppDeploy"):
        return _prog(
            VERDICT_KEEP_REQUIRED,
            "Microsoft runtime, SDK, Visual Studio or Windows component. Developer toolchains and platform "
            "components are exempt from debloat; kept.",
            "Microsoft", tags=["microsoft", "runtime-or-sdk"],
        )
    if "mozilla" in low:
        return _prog(
            VERDICT_KEEP_REQUIRED,
            "Mozilla Firefox/service component. User-installed browser, kept (its updater/agent tasks are assessed separately).",
            "Mozilla Firefox", tags=["browser"],
        )
    if "electronic arts" in low or "valve" in low or "ubisoft" in low:
        return _prog(
            VERDICT_KEEP_REQUIRED,
            "Game platform component; user application, kept.",
            "Games", tags=["game-launcher"],
        )
    if "ene tech" in low or "ene technology" in low or "western digital" in low or "verbatim" in low:
        return _prog(
            VERDICT_KEEP_REQUIRED,
            "Storage/enclosure hardware driver or utility (ENE/WD/Verbatim device present); hardware stack, kept.",
            "Storage hardware", tags=["hardware", "driver-stack"],
        )
    return _prog(
        VERDICT_KEEP_REQUIRED,
        "Installed application/toolchain with no bloat evidence. Installed programs are kept by default; not selectable.",
        "User-installed", tags=["user-app"],
    )


def classify_programs(apps_doc, ctx):
    findings = []
    usage_index = ctx["usage"]
    running = ctx["running"]
    for app in apps_doc.get("items") or []:
        raw_name = app.get("DisplayName") or "(unnamed)"
        display = normalize_display(raw_name)
        low = display.lower()
        publisher = app.get("Publisher")
        est_kb = app.get("EstimatedSizeKB")
        size_mb = (float(est_kb) / 1024.0) if isinstance(est_kb, (int, float)) else None
        item_id = "prog:" + short_hash(
            app.get("RegistryHive"), app.get("RegistryView"), app.get("RegistryKey"), n=12
        )
        usage = _program_usage(low, usage_index)
        rule = None
        for pattern, candidate in PROGRAM_RULES:
            if pattern.search(low):
                rule = candidate
                break
        if rule is None:
            rule = _fallback_rule(display, publisher)

        verdict = rule["verdict"]
        reason = rule["reason"]
        if verdict == VERDICT_KEEP_REQUIRED and usage:
            verdict = VERDICT_KEEP_IN_USE
            reason = reason + f" Usage evidence exists ({format_usage(usage)}), so it is kept as in-use."

        evidence = []
        if publisher:
            evidence.append(f"Publisher: {publisher}")
        ver = app.get("DisplayVersion")
        bits = []
        if ver:
            bits.append(f"version {ver}")
        if app.get("InstallDate"):
            bits.append(f"installed {app.get('InstallDate')}")
        bits.append("estimated size " + (f"{est_kb} KB" if est_kb is not None else "unknown"))
        evidence.append("Registry metadata: " + ", ".join(bits))
        if app.get("InstallLocation"):
            evidence.append(f"Install location: {app.get('InstallLocation')}")
        uninstall = app.get("UninstallString") or ""
        quiet = app.get("QuietUninstallString")
        kind = "MSI" if (app.get("WindowsInstaller") or "msiexec" in uninstall.lower()) else ("EXE" if uninstall else "none")
        evidence.append(f"Registered uninstaller: {kind}" + (" (quiet switch available)" if quiet else ""))
        if rule.get("running"):
            ev = running.evidence("running", rule["running"])
            if ev:
                evidence.append(ev)

        action = PROGRAM_REMOVAL_ACTION if rule["verdict"] in (VERDICT_RECOMMENDED, VERDICT_CAUTION) else "No action - keep as is."
        if rule["verdict"] == VERDICT_HOLD:
            action = "No action - on hold pending manual verification (fail-closed)."

        details = {
            "displayName": raw_name,
            "displayVersion": ver,
            "publisher": publisher,
            "installDate": app.get("InstallDate"),
            "installLocation": app.get("InstallLocation"),
            "estimatedSizeKB": est_kb,
            "uninstallString": uninstall,
            "quietUninstallString": quiet,
            "uninstallKind": kind,
            "registryKey": app.get("RegistryKey"),
            "registryHive": app.get("RegistryHive"),
            "registryView": app.get("RegistryView"),
            "windowsInstaller": app.get("WindowsInstaller"),
        }
        findings.append(make_finding(
            category="programs", item_id=item_id, name=display, verdict=verdict, reason=reason,
            action=action, action_type=rule.get("action_type") if rule.get("action_type") else (
                "program_uninstall" if rule["verdict"] in (VERDICT_RECOMMENDED, VERDICT_CAUTION) else "none"
            ),
            risk=rule["risk"], rollback=rule["rollback"], owner=rule["owner"], usage=usage,
            size_mb=size_mb if size_mb is not None else None, evidence=evidence, details=details,
            tags=rule["tags"],
        ))
    return findings
