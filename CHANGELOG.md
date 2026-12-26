# Changelog

All notable changes to this project are documented here. The format follows
Keep a Changelog; this project adheres to semantic versioning.

## [0.1.0] - 2026-12-26

Initial open-source release of Debloat Studio: a complete, local-first Windows
debloat application built on the proven scan/classify/apply engine concepts from the
author's prior private `H:\debloat` workspace (19-item verified apply run, 2026-12-23).

### Added

- **One-click scan** from the dashboard (`Scan now`): read-only PowerShell collector
  (`engine/tools/collect_scan.ps1`), FeatureUsage usage probe (`collect_usage.py`) and
  evidence-based report builder (`build_report.py` + classifiers). Scan job runs with
  phase status (collecting → usage → building), is cancellable, and logs to
  `logs/scan-<timestamp>.log`.
- **Evidence dashboard** (dark, dependency-free HTML/CSS/JS): verdict chips, category
  filters, full-text search, pagination, per-item evidence/reasoning/rollback details,
  caution confirmation modals, fail-closed locking for unknown/in-use/required items.
- **Full 9-action-type apply engine** (previously 6 in the prior workspace):
  - `appx_remove` — AppX package removal for the current user (manifest + AppData backup).
  - `program_uninstall` — MSI uninstall `/qn /norestart REBOOT=ReallySuppress
    MSIRESTARTMANAGERCONTROL=Disable`, MSI log per run, no forced restarts.
  - `startup_disable` — StartupApproved binary write with exact previous-byte recording.
  - `startup_runonce_remove` — **new**: removes a single queued HKCU RunOnce value
    (reg export backup; only that value is touched; no process stopped).
  - `startup_shortcut_remove` — dead Startup `.lnk` removal (SHA-256-verified copy backup).
  - `task_disable` — scheduled task disable (full task XML export backup).
  - `cleanup_temp_user` — user Temp files older than 7 days (exclusive-access probe;
    locked/in-use/reparse-point files skipped; removed/skipped manifests logged).
  - `cleanup_wu_download` — **new**: Windows Update download cache clear (inventory
    pre-state, in-use files skipped, no Windows Update service stopped, payloads are
    re-downloaded on demand).
  - `service_startmode_manual` — **new**: sets a service start mode to Manual without
    stopping the running instance (service registry key export + previous Start/
    DelayedAutoStart values recorded).
- **Explicit two-step apply**: Submit records intent (`submissions/submission-*.json`)
  and pre-apply options; changes begin only on an explicit **Apply** press.
- **Pre-apply options** (per submission + global defaults in `data/settings.json`):
  log level (standard/verbose), keep-recent-runs retention, prepare-only mode
  (write backups, change nothing), open-logs-after-apply.
- **Cooperative cancellation**: `Cancel` writes `data/cancel-apply.flag`; the engine
  checks it only at safe boundaries (between items, every 128 cleanup files) and never
  mid-action. Cancelled runs are recorded (`status: cancelled`, exit code 7); already
  applied items are kept; scan report, selections and settings are always preserved.
- **Runs, logs & rollback UI**: run list from `backups/run-*/backup-manifest.json`,
  prepare/apply log viewers (256 KB tail), elevated rollback launcher per run
  (`rollback.ps1` copied into every run folder, hash-verified).
- **Rollback helper extended** for the 3 new action types (RunOnce value re-creation,
  service start-mode + DelayedAutoStart restore, WU cache manifests).
- **Loopback server** (`src/debloat_studio/server.py`): 127.0.0.1-only binding with
  Host/Origin checks, per-endpoint `X-Debloat-Request` headers, 2 MB body cap, 300-item
  submission cap, JSON validation, CSP/security headers, `data/runtime/server-info.json`.
- **Orchestrator** (`src/debloat_studio/orchestrator.py`): scan/apply job state machine,
  subprocess supervision, run indexing, log tails, retention pruning (terminal runs only,
  never the active run), stale cancel-flag clearing.
- **Test suite** (54 stdlib unittest cases): config/settings validation, path resolution,
  options cleaning, run-id/submission-id validation, retention pruning, submission
  lookup, full HTTP API behaviour including security rejections.
- **Packaging**: `DebloatStudio.cmd` source launcher, `run_studio.py` entry shim,
  `scripts/build_exe.cmd` (PyInstaller onedir, bundles `ui/` + `engine/tools/`),
  `scripts/install.cmd` / `scripts/uninstall.cmd` (shortcuts only; firewall not required
  for loopback), `scripts/run_tests.cmd`.
- **Docs**: README, SAFETY, ARCHITECTURE, USER_GUIDE, API.

### Changed (vs. the prior private workspace)

- All hardcoded `H:\debloat` and host-specific paths removed: roots resolve from
  `DEBLOAT_STUDIO_HOME`/`DEBLOAT_STUDIO_PROGRAM` env vars or the install location;
  the scan context section now enumerates the system drive/Program Files/Documents
  instead of fixed host folders; Win11Debloat reference path is overridable
  (`DEBLOAT_WIN11DEBLOAT_REF`).
- Submission schema unchanged (v1, fully compatible) plus an optional `options` block
  and `client` field; the apply engine treats missing options as defaults.
- Apply exit codes documented and extended: `7 = cancelled by user`.
- MSI log file name generalized (no product-specific names).
- Dashboard selections are preserved after Submit (previously cleared) so users can
  adjust, re-submit or apply; Cancel never touches them.

### Safety notes

- Scan stage is strictly read-only. Apply re-validates report/submission SHA-256 hashes,
  elevated identity and profile paths, and each item's live state immediately before
  acting; drift aborts the run (exit 6) with no further changes.
- No process is ever terminated; no app is closed; reboot is never forced.
- Backups and rollback artifacts are written before any mutation.