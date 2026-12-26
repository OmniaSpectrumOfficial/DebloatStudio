# User guide

## First run

1. Double-click `DebloatStudio.cmd` (or run `dist\DebloatStudio\DebloatStudio.exe` if
   you built it). The dashboard opens at `http://127.0.0.1:8765/`.
2. Press **Scan now**. The scan is read-only and usually takes 20–60 seconds. You can
   watch the phase in the scan bar and cancel it any time (nothing is lost).
3. When the report is ready, review items:
   - **Needs review** shows everything selectable plus unknown-hold items.
   - Use category chips, verdict chips and search to narrow down.
   - Open **Details** on any item to see evidence, reasoning, the exact action and the
     rollback path.

## Selecting items

- Tick items you approve. **BLOAT-RECOMMENDED** items can be ticked directly.
- **BLOAT-CAUTION** items open a warning (trade-off, risk, action, rollback). Confirm to
  add them. Locked items (keep / on-hold / already disabled) cannot be selected.
- **Select all recommended** bulk-adds recommended items.
- Selections are stored in your browser for this report only and survive reloads,
  re-scans of the same report, submissions and cancellations.

## Submit (records intent — changes nothing)

1. Press **Review & submit** in the bottom bar.
2. Review the grouped list, tick the caution acknowledgement if needed.
3. Set the **pre-apply options**:
   - *Log level*: `Standard` or `Verbose` (per-file cleanup lines).
   - *Keep recent runs*: how many backup runs to retain (older **terminal** runs are
     pruned automatically; prepared-but-unapplied runs are never pruned).
   - *Prepare-only*: write backups and stop — changes nothing. Great for dry runs.
   - *Open logs after apply*: opens the `logs/` folder when the run finishes.
4. Press **Submit**. A `submissions/submission-<timestamp>-<token>.json` file is written.
   Your ticks stay exactly as they were.

## Apply (the only step that changes things)

1. The apply bar appears: *"Intent recorded — nothing has been changed yet."*
2. Press **Apply now** (or **Prepare backups only** if the submission is prepare-only).
3. A confirmation summarises the selection. Tick the approval box.
4. The engine validates, re-checks live state, writes backups + `rollback.ps1` under
   `backups/run-<id>/`, then asks for UAC. Approve the UAC prompt.
5. Watch progress in the apply bar; **Cancel** stops at the next safe point. Already
   applied items are kept; everything remaining is marked skipped. Your report,
   selections and settings are preserved in every case.
6. When finished, the result bar shows applied/failed/skipped/cancelled counts and the
   run id.

## Runs, logs & rollback

Open **Runs, logs & rollback** in the info panels (or press *Runs* on the apply bar):

- Each run lists its status, item counts and buttons:
  - **Prepare log** / **Apply log** — view the run's logs (tail).
  - **Rollback…** — launches the run's `rollback.ps1` in an elevated PowerShell window
    (UAC prompt). It restores what it can automatically (startup entries, RunOnce,
    shortcuts, tasks, service start mode, staged AppX packages) and prints
    `[MANUAL]`/`[IRREVERSIBLE]` steps for uninstalls and cleanups. Review the window
    output before closing it.

## Settings

**Settings** (top bar) stores defaults for new submissions in `data/settings.json`:
log level, keep-recent-runs, prepare-only default, open-logs-after-apply.

## Command line options

```
DebloatStudio.cmd [--port N] [--no-browser] [--home PATH] [--program PATH]
```

- `--port` preferred loopback port (8765 default; next free port used automatically).
- `--no-browser` start without opening the browser.
- `--home` put runtime data elsewhere (useful for a read-only program folder).
- `--program` point at a different program root (advanced).

## Troubleshooting

- **"Server offline" pill**: the app window was closed. Re-run `DebloatStudio.cmd`.
- **Scan failed**: open `logs/scan-<timestamp>.log` (shown in the scan bar). Most
  failures are transient WMI/CIM hiccups; press *Scan again*.
- **Apply validation failed (exit 3)**: the report changed since you submitted (e.g. a
  new scan ran). Reload the dashboard, review and re-submit.
- **UAC cancelled (exit 4)**: backups exist, nothing changed. Press Apply again and
  approve the prompt.
- **Items skipped (state changed)**: something moved since the scan (uninstalled
  app, ran task, etc.). Re-scan to refresh the evidence.
- **Port already in use**: the server automatically tries the next ports; the actual
  URL is in `data/runtime/server-info.json` and printed in the console.