# Safety model

Debloat Studio puts **system stability first**; debloating is secondary. This document
lists the concrete guarantees and where they are enforced.

## Stage guarantees

| Stage | What it can do | What it can never do |
|---|---|---|
| Scan | Read metadata, write `data/` + `logs/` | Change any system setting |
| Submit | Write one intent JSON under `submissions/` | Change any system setting |
| Apply | Change exactly the approved items, after backups | Touch unapproved items; kill apps; force reboot |

## Classification (fail-closed)

- Verdicts: `BLOAT-RECOMMENDED`, `BLOAT-CAUTION` (selectable), `KEEP-REQUIRED`,
  `KEEP-IN-USE` (locked), `UNKNOWN-HOLD` (locked).
- Anything unknown, unverified, in use, required, or already disabled is **locked** —
  no checkbox, no submission path.
- Caution items require an explicit per-item confirmation and a submission-level
  acknowledgement; the server re-validates both.

## Apply-time guarantees

1. **Explicit two-step**: nothing changes until Submit *and* Apply are both pressed.
2. **Input pinning**: the elevated worker re-verifies SHA-256 of `report.json` and the
   submission file against the values recorded at prepare time; drift aborts (exit 6).
3. **Identity pinning**: elevated identity must equal prepare identity; profile paths
   (`LOCALAPPDATA`/`APPDATA` via API and env) must match; mismatch aborts.
4. **Live re-validation twice**: once at prepare (backup decision) and again immediately
   before each item is applied. If an item's target changed/disappeared, it is skipped
   (`skipped-live:*` / `skipped-changed:*`), not forced.
5. **Backups before mutation**: per-item backup folders + `backup-manifest.json` +
   hash-verified `rollback.ps1` are written before any change; a pending item without a
   completed backup is never applied.
6. **No process termination, ever**: no `Stop-Process`, no taskkill, no app closing.
   MSI uninstalls use `/qn /norestart REBOOT=ReallySuppress MSIRESTARTMANAGERCONTROL=Disable`.
7. **File-safety probes**: cleanup deletes only files older than the cutoff that pass an
   exclusive-access probe; locked/in-use/reparse-point files are skipped and logged;
   removed/skipped manifests are written per run.
8. **Scope limits**: each handler touches only its recorded target (one RunOnce value,
   one StartupApproved value, one task, one service start mode, one folder tree);
   paths are re-resolved and compared against canonical expectations before acting.
9. **Cooperative cancellation**: the cancel flag is checked only at safe boundaries
   (between items; every 128 cleanup files). No action is left half-done; applied items
   are kept, the rest are marked `skipped-cancelled`; report/selections/settings are
   untouched. Exit code 7.
10. **Auditability**: every run keeps prepare + apply logs, per-item results, backup
    files and rollback data under `backups/run-<id>/`.

## Action-specific notes

- **AppX removal**: current-user only; manifest + AppData copied first; rollback
  re-registers if still staged, otherwise prints the Store step; `-RestoreAppData`
  optional.
- **MSI uninstall**: product code + registry key must match the report; MSI log kept;
  exit 3010 (reboot required) is accepted and reported, never acted on.
- **Startup disable**: writes only the StartupApproved binary (previous raw bytes
  recorded); the Run command value itself is never modified.
- **RunOnce removal**: removes exactly one value; other RunOnce entries untouched;
  command must match the report byte-for-byte.
- **Task disable**: full task XML exported first; rollback re-registers it.
- **Temp cleanup**: 7-day age gate; newer files untouched; nothing in use is deleted.
- **WU download cache**: files in use skipped; no Windows Update service stopped;
  payloads are re-downloaded on demand (irreversible by design, manifest logged).
- **Service → Manual**: only the start mode changes; the running instance is never
  stopped; previous Start/DelayedAutoStart values recorded and restorable.

## What is intentionally NOT done

- No automatic "select everything" apply; no background applying.
- No driver changes, no Windows Update disabling, no account/privacy setting changes.
- No elevation during scan or submit — UAC appears only for Apply.
- No telemetry, no external network calls of any kind (the server is loopback-only).

## Residual risks (honest list)

- Uninstalling a program you actually use is possible **if you select it** — that is
  why caution items demand confirmation and every uninstall keeps its registry export.
- AppX rollback depends on staged files still existing; otherwise the Store reinstall
  step is printed.
- Temp/WU cleanup is irreversible by design (that is the point of cleanup); manifests
  record exactly what was removed.
- Antivirus/EDR may flag rapid registry/file operations; the app is loopback-only,
  unsigned by default, and does not inject into or terminate anything, which keeps
  false-positive pressure low. If your policy requires signing, sign `DebloatStudio.exe`
  with your own certificate.