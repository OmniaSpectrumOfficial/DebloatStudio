# Debloat Studio

Local-first, open-source Windows debloat studio. One-click **read-only scan** → evidence
dashboard → your selections → **Submit** records intent with pre-apply options → **Apply**
makes changes (backups first, UAC only then). **Cancel** stops safely and preserves
everything. System stability comes first: nothing is ever removed, disabled or reconfigured
without your explicit Apply, and no open application is closed or terminated.

- **License:** The Unlicense (public domain). Free to use, modify, redistribute — no
  ownership claims, no warranties. See [LICENSE](LICENSE).
- **Platform:** Windows 10/11, PowerShell 5.1+, Python 3.10+ (only to run from source;
  the built exe is standalone).
- **Network:** the dashboard server binds **127.0.0.1 only**. No firewall rule needed.

## Quick start

Run from source (double-click `DebloatStudio.cmd`, or from a terminal):

```cmd
DebloatStudio.cmd
```

The browser opens at `http://127.0.0.1:8765/` (next free port is used if busy).
Press **Scan now** — the scan is read-only and takes roughly 20–60 seconds.

Build the standalone exe (requires PyInstaller once: `py -3 -m pip install pyinstaller`):

```cmd
scripts\build_exe.cmd
scripts\install.cmd   :: optional: Start Menu + Desktop shortcuts
```

Run the test suite (stdlib only):

```cmd
scripts\run_tests.cmd
```

## The flow

1. **Scan now** — read-only evidence collection (registry, AppX metadata, services,
   drivers, tasks, startup entries, processes, disk footprints, FeatureUsage counters)
   and an evidence-based report (`data/report.json` + text logs in `logs/`).
2. **Review & tick** — only `BLOAT-RECOMMENDED` and `BLOAT-CAUTION` items are selectable.
   Caution items open a trade-off warning and need explicit confirmation. Unknown or
   unverified things fail closed (`UNKNOWN-HOLD`, locked). Your selections persist in the
   browser for this report.
3. **Review & submit** — configure pre-apply options (log level, keep-recent-runs,
   prepare-only, open-logs-after-apply), confirm cautions, submit. This writes
   `submissions/submission-<timestamp>-<token>.json` — an intent record. **Nothing changes.**
4. **Apply** — press Apply when ready. The engine re-validates every item against live
   state, writes backups + `rollback.ps1` under `backups/run-<id>/`, requests UAC only
   then, and applies approved actions. Running apps are never closed; locked/in-use files
   are skipped; MSI uninstalls never request a reboot.
5. **Cancel** — stops cooperatively at the next safe point (between items/files, never
   mid-action). Already-applied items are kept, the rest are marked skipped. Your scan
   report, selections and settings are always preserved.
6. **Runs & rollback** — every run keeps its backup folder, logs and `rollback.ps1`
   (elevated). Uninstalls and cache cleanups are documented as manual/irreversible by
   design; everything reversible is restored automatically.

## Safety model (short version)

- Scan stage is strictly read-only; classification is evidence-based and fail-closed.
- Apply requires an explicit submission **and** an explicit Apply press.
- Backups/rollback artifacts are written **before** any mutation; the elevated worker
  re-verifies report/submission hashes, identity and profile paths, and re-checks each
  item's live state immediately before touching it.
- No process is ever terminated. File removal probes for exclusive access and skips
  locked/in-use/reparse-point files. Cancellation never interrupts an action mid-flight.
- 9 action types are supported end-to-end (AppX removal, MSI uninstall, startup
  disable, RunOnce removal, startup shortcut removal, task disable, user Temp cleanup,
  Windows Update download cache clear, service start-mode → Manual), each with its own
  live check, backup, apply verification and rollback path.

Full details: [docs/SAFETY.md](docs/SAFETY.md) · [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) ·
[docs/USER_GUIDE.md](docs/USER_GUIDE.md) · [docs/API.md](docs/API.md) · [CHANGELOG.md](CHANGELOG.md)

## Folder layout

```
DebloatStudio\
├─ DebloatStudio.cmd          source launcher (double-click)
├─ run_studio.py              entry shim (source + PyInstaller)
├─ engine\tools\              scan/report/apply engine (PowerShell + Python)
├─ src\debloat_studio\        app: config, orchestrator, loopback server
├─ src\tests\                 unittest suite (scripts\run_tests.cmd)
├─ ui\                        dashboard (index.html, app.js, styles.css)
├─ scripts\                   build_exe / install / uninstall / run_tests
├─ docs\                      architecture, user guide, safety, API
├─ config\                    shipped defaults reference
├─ data\                      runtime: report.json, raw\, settings.json, runtime\
├─ logs\                      runtime: scan/apply/server logs
├─ submissions\               runtime: intent records
├─ backups\                   runtime: run-<id>\ backup folders + rollback.ps1
├─ README.md · LICENSE · CHANGELOG.md · VERSION
```

Runtime folders are created on first run. You can keep runtime data somewhere else with
`DEBLOAT_STUDIO_HOME` (env var or `--home`), e.g. when the program folder is read-only.

## Environment overrides

| Variable | Purpose |
|---|---|
| `DEBLOAT_STUDIO_HOME` | Where `data/`, `logs/`, `submissions/`, `backups/` live |
| `DEBLOAT_STUDIO_PROGRAM` | Program root holding `engine/` and `ui/` |
| `DEBLOAT_STUDIO_ENGINE` | Engine tools directory (advanced) |
| `DEBLOAT_WIN11DEBLOAT_REF` | Optional Win11Debloat `Apps.json` reference for methodology context |

## Credits & provenance

Built on the proven read-only scan/classify/apply engine from the author's prior
`H:\debloat` workspace and the public [Win11Debloat](https://github.com/Ratchet911/Win11Debloat)
project's methodology concepts (reference data read-only, never executed). Debloat Studio
claims no ownership of third-party code or trademarks; it is released under the Unlicense.