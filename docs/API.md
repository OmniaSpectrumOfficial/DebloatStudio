# API reference

Base URL: `http://127.0.0.1:<port>/` (port 8765 by default; see
`data/runtime/server-info.json` while running).

All responses are JSON. Mutating endpoints require:

- `Content-Type: application/json`
- the matching `X-Debloat-Request` header (listed per endpoint)
- a same-origin `Origin` (or none); `Host` must be `127.0.0.1:<port>`/`localhost:<port>`
- body ≤ 2 MB

Error shape: `{"ok": false, "error": "...", "details": [...]?}`.

## Read endpoints

### `GET /api/health`
`{"ok": true, "app": "DebloatStudio", "version": "0.1.0", "pid": 1234}`

### `GET /api/state`
```json
{
  "ok": true,
  "hasReport": true,
  "reportGeneratedAt": "2026-12-26T10:00:00+02:00",
  "scan":  {"state": "idle|running|cancelling|done|error|cancelled", "phase": "collecting|usage|building|...", "startedAt": "...", "finishedAt": "...", "error": null, "logFile": "..."},
  "apply": {"state": "idle|running|done", "startedAt": "...", "finishedAt": "...", "exitCode": 0, "status": "completed|cancelled|...", "runId": "run-...", "summary": {"total":0,"applied":0,"failed":0,"skippedLive":0,"skippedBackup":0,"cancelled":0,"pending":0}, "error": null, "submissionId": "...", "prepareOnly": false, "options": {...}, "cancelRequested": false, "logFile": "..."},
  "latestSubmission": {"submissionId": "...", "fileName": "...", "path": "...", "createdAt": "...", "counts": {...}, "options": {...}, "status": "pending-application", "reportGeneratedAt": "..."},
  "runsCount": 3
}
```

### `GET /api/report`
The current `data/report.json`. `404 {"noReport": true}` when no scan exists yet.

### `GET /api/settings` · `PUT /api/settings` (header: `settings`)
GET returns the validated settings document. PUT accepts partial sections:
```json
{"apply": {"logLevel": "standard|verbose", "prepareOnly": false, "keepRecentRuns": 10, "openLogsAfterApply": false}}
```
Invalid values are ignored (defaults kept); response contains the saved document.

### `GET /api/apply/status`
Snapshot of the apply job plus a ≤64 KB `logTail` of its launcher log.

### `GET /api/runs`
`{"ok": true, "runs": [{"runId": "run-...", "createdAt": "...", "status": "...", "submissionId": "...", "counts": {...}, "applySummary": {...}, "hasRollback": true, "cancelled": false, "path": "..."}]}`

### `GET /api/runs/log?runId=<id>&phase=prepare|apply`
`{"ok": true, "runId": "...", "phase": "...", "path": "...", "truncated": false, "bytes": 123, "text": "..."}`
(last 256 KB when truncated)

## Mutating endpoints

### `POST /api/scan` (header: `scan`)
Starts the read-only scan. `409` if a scan/apply is already running.

### `POST /api/scan/cancel` (header: `scan-cancel`)
Cancels the running scan (terminates the read-only collector; safe). `409` if none.

### `POST /api/submit` (header: `submit`)
```json
{
  "reportGeneratedAt": "<must equal current report generatedAt>",
  "client": "debloat-studio",
  "items": [{"id": "<report item id>", "confirmed": true}],
  "options": {"logLevel": "standard", "prepareOnly": false, "keepRecentRuns": 10, "openLogsAfterApply": false}
}
```
Validates every id against the report (selectable/actionable/unlocked/not-already-
disabled; caution needs `confirmed: true`), recomputes counts/knownSizeMB, writes
`submissions/submission-<stamp>-<token>.json` and returns:
```json
{"ok": true, "submissionId": "sub-...", "fileName": "submission-....json", "path": "...", "createdAt": "...", "counts": {"total":2,"recommended":1,"caution":1,"cautionConfirmed":1,"knownSizeMB":13.5}, "options": {...}, "message": "..."}
```
Errors: `400` invalid selections (details list), `409` report drift
(`details.reloadRequired: true`), `503` no report.

### `POST /api/apply` (header: `apply`)
```json
{"submissionId": "sub-..."}   // optional; defaults to the newest submission
```
Starts `apply_submission.ps1` (prepare → backups → UAC → apply). `404` without a
submission, `409` if a job is running, `503` without a report.

### `POST /api/apply/cancel` (header: `apply-cancel`)
Writes `data/cancel-apply.flag`; the engine stops at the next safe boundary. `409` if no
apply is running.

### `POST /api/rollback` (header: `rollback`)
```json
{"runId": "run-...", "confirm": true}
```
Launches the run's `rollback.ps1` elevated (UAC). `400` without `confirm: true` or with
an invalid run id; `404` if the run has no rollback helper.

## Static

`GET /` serves `ui/index.html`; `app.js`, `styles.css` and other assets from `ui/` only
(extension allow-list, traversal-guarded).