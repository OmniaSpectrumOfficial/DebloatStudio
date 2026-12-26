# Architecture

Debloat Studio is a local-first application with three layers and no external services.

```
┌────────────────────────────────────────────────────────────────────┐
│ Browser (ui/index.html + app.js + styles.css)                     │
│  scan controls · evidence dashboard · selections (localStorage)   │
│  submit + pre-apply options · apply/cancel · runs/logs/rollback   │
└──────────────▲─────────────────────────────────────────────────────┘
               │ same-origin fetch, 127.0.0.1 only
┌──────────────┴─────────────────────────────────────────────────────┐
│ src/debloat_studio (Python, stdlib only)                          │
│  server.py        loopback HTTP + JSON API, CSRF-style headers    │
│  orchestrator.py  scan/apply job state machine, runs, retention   │
│  config.py        path resolution (env/frozen/source), settings   │
└──────────────▲─────────────────────────────────────────────────────┘
               │ subprocess (PowerShell) · runpy (Python steps)
┌──────────────┴─────────────────────────────────────────────────────┐
│ engine/tools (proven engine, generalized paths)                   │
│  collect_scan.ps1   read-only evidence collector                  │
│  collect_usage.py   FeatureUsage/UserAssist probe (read-only)     │
│  build_report.py + classify_*.py + report_logs.py + debloat_lib   │
│                   evidence classification → data/report.json      │
│  apply_submission.ps1  validate → backup → UAC → apply worker     │
│  apply_lib.ps1         live checks, backups, 9 action handlers    │
│  rollback_apply.ps1    elevated restore helper (per-run copy)     │
└────────────────────────────────────────────────────────────────────┘
```

## Path resolution

| Root | Resolution order |
|---|---|
| Program root (code: `engine/`, `ui/`) | `DEBLOAT_STUDIO_PROGRAM` → frozen exe dir → source tree root |
| Home root (runtime: `data/`, `logs/`, `submissions/`, `backups/`) | `DEBLOAT_STUDIO_HOME` → program root |
| Engine tools | `DEBLOAT_STUDIO_ENGINE` → `_MEIPASS/engine/tools` (frozen) → `<program>/engine/tools` |

Every engine component (Python and PowerShell) resolves the same way, so the app can be
installed read-only with runtime data elsewhere.

## Scan pipeline (read-only)

1. `POST /api/scan` → orchestrator starts a worker thread.
2. Phase *collecting*: `collect_scan.ps1 -OutDir <home>/data/raw` (no elevation).
   Emits system/hardware/devices/apps/appx/services/drivers/startup/tasks/processes/
   residue/context/updates JSON.
3. Phase *usage*: `collect_usage.py` run in-process (`runpy`), writes `data/raw/usage.json`.
4. Phase *building*: `build_report.py` run in-process; classifiers assign verdicts
   (BLOAT-RECOMMENDED / BLOAT-CAUTION / KEEP-REQUIRED / KEEP-IN-USE / UNKNOWN-HOLD),
   compute selectable/locked/confirmRequired/alreadyDisabled flags and action metadata;
   writes `data/report.json` + human logs in `logs/`.
5. Dashboard polls `/api/state`; when a scan finishes with a new `generatedAt` it
   reloads `/api/report` automatically.

Scans are cancellable (the collector process is terminated; it is read-only, so killing
it is safe). Scans never mutate anything.

## Apply pipeline (two explicit steps)

1. **Submit** (`POST /api/submit`): server re-validates every selected id against the
   current report (selectable, actionable, unlocked, not already disabled, caution
   confirmed), recomputes counts/knownSizeMB, attaches cleaned `options`, and writes
   `submissions/submission-<stamp>-<token>.json` (status `pending-application`).
2. **Apply** (`POST /api/apply`): orchestrator launches `apply_submission.ps1`:
   - *prepare* (non-elevated): strict submission validation (schema, report timestamp
     drift, counts, per-item fields), live-state re-check per item, backups + per-item
     rollback data + `rollback.ps1` (hash-verified copy) + `backup-manifest.json`
     written **before** anything changes; then UAC elevation.
   - *apply* (elevated worker): re-verifies manifest, report/submission SHA-256 hashes,
     identity and profile paths; per item: fresh live check immediately before acting,
     then the action handler with post-conditions verified; results + manifest updated
     (`apply-results.json`).
   - Cancellation: `data/cancel-apply.flag` checked between items and every 128 cleanup
     files; the run finishes with status `cancelled` (exit 7), remaining items marked
     `skipped-cancelled`.

Exit codes: 0 completed · 1 completed-with-failures · 2 precondition · 3 validation ·
4 elevation-cancelled · 5 prepare-failed · 6 aborted-safety · 7 cancelled.

## Concurrency & state

- Single-user, single-instance app. Job state lives in the orchestrator (thread-safe
  via `RLock`); durable state lives in files (report, submissions, manifests, results).
- Scan and apply are mutually exclusive; both refuse to start while the other runs.
- The server is a `ThreadingHTTPServer` bound to 127.0.0.1; ports 8765–8784 are tried
  in order; `data/runtime/server-info.json` records URL/PID while running.
- Retention: after a completed/cancelled apply, terminal runs older than
  `keepRecentRuns` are pruned (run folder + matching logs). Prepared-but-unapplied runs
  and the active run are never pruned.

## Security model

- Loopback-only binding; Host/Origin allow-lists; custom `X-Debloat-Request` header
  required per mutation endpoint; JSON content type enforced; 2 MB body cap; 300-item
  submission cap; CSP + nosniff + same-origin CORP headers; static serving restricted
  to `ui/` with traversal guards and an extension allow-list.
- The engine itself is the real safety boundary: hash-pinned inputs, live re-validation,
  backups before mutation, no process termination, fail-closed classification.

## Packaging

- Source mode: `DebloatStudio.cmd` → `run_studio.py` → `python -m debloat_studio`.
- Frozen mode: PyInstaller onedir (`scripts/build_exe.cmd`) bundles `ui/` and
  `engine/tools/` as data; Python engine steps run in-process via `runpy` (a frozen exe
  cannot spawn "python script" subprocesses with its own interpreter).