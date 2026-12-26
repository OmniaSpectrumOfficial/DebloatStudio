"""Scan and apply job orchestration for DebloatStudio.

Scan (read-only): runs engine/tools/collect_scan.ps1, the collect_usage probe
and build_report.py. Apply: runs engine/tools/apply_submission.ps1, which
validates the submission, writes backups/rollback artifacts, elevates via UAC
and applies only the approved actions.

Cancellation is cooperative: POST cancel writes data/cancel-apply.flag; the
PowerShell engine checks it only at safe boundaries (between items / between
cleanup files), never mid-action. Scan results, dashboard selections and user
settings are never touched by a cancellation.
"""
from __future__ import annotations

import contextlib
import datetime as dt
import glob
import json
import os
import re
import runpy
import shutil
import subprocess
import sys
import threading

CREATE_NO_WINDOW = 0x08000000
RUN_ID_RE = re.compile(r"^run-\d{8}-\d{6}(?:-\d+)?$")
SUBMISSION_ID_RE = re.compile(r"^sub-\d{8}-\d{6}-[0-9a-f]{6}(?:-\d+)?$")
TERMINAL_RUN_STATUSES = {
    "completed", "completed-with-failures", "cancelled", "aborted",
    "nothing-to-apply", "elevation-failed",
}
EXIT_NAMES = {
    0: "completed",
    1: "completed-with-failures",
    2: "precondition-error",
    3: "validation-failed",
    4: "elevation-cancelled",
    5: "prepare-failed",
    6: "aborted-safety",
    7: "cancelled",
}


def _now() -> str:
    return dt.datetime.now().astimezone().isoformat(timespec="seconds")


def _utcnow() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def write_json_atomic(path: str, doc) -> None:
    directory = os.path.dirname(path)
    if directory:
        os.makedirs(directory, exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(doc, fh, ensure_ascii=False, indent=2)
        fh.write("\n")
    os.replace(tmp, path)


class JobError(Exception):
    def __init__(self, status: int, message: str, details=None):
        super().__init__(message)
        self.status = status
        self.details = details


class _NoteWriter:
    """File-like object that forwards written lines to a note callback."""

    def __init__(self, note, prefix: str = "    "):
        self._note = note
        self._prefix = prefix
        self._buf = ""

    def write(self, text):
        if not text:
            return 0
        self._buf += text
        while "\n" in self._buf:
            line, self._buf = self._buf.split("\n", 1)
            self._note(self._prefix + line)
        return len(text)

    def flush(self):
        if self._buf:
            self._note(self._prefix + self._buf)
            self._buf = ""


def clean_apply_options(opts, defaults: dict) -> dict:
    """Merge submission options onto settings defaults; always safe values."""
    defaults = defaults if isinstance(defaults, dict) else {}
    out = {
        "logLevel": defaults.get("logLevel", "standard"),
        "prepareOnly": bool(defaults.get("prepareOnly", False)),
        "keepRecentRuns": int(defaults.get("keepRecentRuns", 10)),
        "openLogsAfterApply": bool(defaults.get("openLogsAfterApply", False)),
    }
    if out["logLevel"] not in ("standard", "verbose"):
        out["logLevel"] = "standard"
    if isinstance(opts, dict):
        lvl = str(opts.get("logLevel", "")).lower()
        if lvl in ("standard", "verbose"):
            out["logLevel"] = lvl
        if isinstance(opts.get("prepareOnly"), bool):
            out["prepareOnly"] = opts["prepareOnly"]
        kr = opts.get("keepRecentRuns")
        if isinstance(kr, int) and not isinstance(kr, bool) and 1 <= kr <= 100:
            out["keepRecentRuns"] = kr
        if isinstance(opts.get("openLogsAfterApply"), bool):
            out["openLogsAfterApply"] = opts["openLogsAfterApply"]
    return out


def powershell_exe() -> str:
    return os.path.join(os.environ.get("SystemRoot", r"C:\Windows"),
                        r"System32\WindowsPowerShell\v1.0\powershell.exe")


class Orchestrator:
    def __init__(self, paths):
        self.paths = paths
        # Child processes (and in-process engine steps) resolve their roots from here.
        os.environ["DEBLOAT_STUDIO_HOME"] = paths.home
        os.environ["DEBLOAT_STUDIO_PROGRAM"] = paths.program
        self._lock = threading.RLock()
        self._scan_proc = None
        self._apply_proc = None
        self._scan_cancel = False
        self._apply_cancel = False
        self.scan = {"state": "idle", "phase": None, "startedAt": None,
                     "finishedAt": None, "error": None, "logFile": None}
        self.apply = {"state": "idle", "startedAt": None, "finishedAt": None,
                      "exitCode": None, "status": None, "runId": None,
                      "summary": None, "error": None, "submissionId": None,
                      "submissionPath": None, "prepareOnly": False,
                      "options": None, "cancelRequested": False, "logFile": None}

    # ------------------------------------------------------------------ state

    def state(self) -> dict:
        with self._lock:
            scan = dict(self.scan)
            apply = dict(self.apply)
        has_report = False
        report_generated = None
        try:
            with open(self.paths.report, "r", encoding="utf-8") as fh:
                doc = json.load(fh)
            has_report = bool(doc.get("generatedAt"))
            report_generated = doc.get("generatedAt")
        except (OSError, ValueError):
            pass
        return {
            "ok": True,
            "hasReport": has_report,
            "reportGeneratedAt": report_generated,
            "scan": scan,
            "apply": apply,
            "latestSubmission": self._latest_submission(),
            "runsCount": len(self._run_dirs()),
        }

    # ------------------------------------------------------------------- scan

    def _set_scan(self, **kw):
        with self._lock:
            self.scan.update(kw)

    def start_scan(self) -> dict:
        with self._lock:
            if self.scan["state"] == "running":
                raise JobError(409, "A scan is already running.")
            if self.apply["state"] == "running":
                raise JobError(409, "An apply is in progress; wait for it to finish before scanning.")
            self._scan_cancel = False
            self.scan = {"state": "running", "phase": "starting", "startedAt": _now(),
                         "finishedAt": None, "error": None, "logFile": None}
            thread = threading.Thread(target=self._run_scan, name="debloat-scan", daemon=True)
        thread.start()
        return {"ok": True, "message": "Scan started (read-only; nothing is changed)."}

    def cancel_scan(self) -> dict:
        with self._lock:
            if self.scan["state"] != "running":
                raise JobError(409, "No scan is running.")
            self._scan_cancel = True
            self.scan["state"] = "cancelling"
            proc = self._scan_proc
        if proc is not None:
            try:
                proc.terminate()
            except OSError:
                pass
        return {"ok": True, "message": "Scan cancellation requested."}

    def _run_python_step(self, script: str, note) -> None:
        note("python " + script)
        old_out, old_err = sys.stdout, sys.stderr
        sys.stdout = _NoteWriter(note)
        sys.stderr = _NoteWriter(note, "    ! ")
        try:
            runpy.run_path(script, run_name="__main__")
        except SystemExit as exc:
            # Engine scripts end with `raise SystemExit(main())`. SystemExit derives
            # from BaseException, so an uncaught one would silently kill the scan
            # thread. Treat a zero exit as success and a non-zero exit as a failure.
            code = exc.code if isinstance(exc.code, int) else (0 if exc.code is None else 1)
            if code != 0:
                raise JobError(1, os.path.basename(script) + " exited with code " + str(code))
        finally:
            sys.stdout, sys.stderr = old_out, old_err

    def _run_scan(self):
        stamp = dt.datetime.now().strftime("%Y%m%d-%H%M%S")
        log_path = os.path.join(self.paths.logs, "scan-" + stamp + ".log")
        try:
            os.makedirs(self.paths.logs, exist_ok=True)
            env = dict(os.environ)
            env["DEBLOAT_STUDIO_HOME"] = self.paths.home
            env["DEBLOAT_STUDIO_PROGRAM"] = self.paths.program
            with open(log_path, "w", encoding="utf-8") as log:
                def note(msg):
                    line = "[" + _now() + "] " + str(msg)
                    log.write(line + "\n")
                    log.flush()

                # Phase 1: PowerShell collector (read-only).
                self._set_scan(phase="collecting")
                cmd = [powershell_exe(), "-NoProfile", "-ExecutionPolicy", "Bypass",
                       "-File", os.path.join(self.paths.engine, "collect_scan.ps1"),
                       "-OutDir", self.paths.raw]
                note("RUN " + " ".join(cmd))
                proc = subprocess.Popen(cmd, stdout=log, stderr=subprocess.STDOUT,
                                        env=env, cwd=self.paths.home,
                                        creationflags=CREATE_NO_WINDOW)
                with self._lock:
                    self._scan_proc = proc
                code = proc.wait()
                with self._lock:
                    self._scan_proc = None
                if self._scan_cancel:
                    note("SCAN_CANCELLED during collect phase.")
                    self._set_scan(state="cancelled", phase=None, finishedAt=_now(),
                                   error=None, logFile=log_path)
                    return
                if code != 0:
                    raise JobError(1, "collect_scan.ps1 exited with code " + str(code) +
                                   "; see " + log_path)

                # Phase 2: usage probe (read-only, in-process).
                if self._scan_cancel:
                    self._set_scan(state="cancelled", phase=None, finishedAt=_now(), logFile=log_path)
                    return
                self._set_scan(phase="usage")
                self._run_python_step(os.path.join(self.paths.engine, "collect_usage.py"), note)

                # Phase 3: report build (writes data/report.json + logs).
                if self._scan_cancel:
                    self._set_scan(state="cancelled", phase=None, finishedAt=_now(), logFile=log_path)
                    return
                self._set_scan(phase="building")
                self._run_python_step(os.path.join(self.paths.engine, "build_report.py"), note)

                # Still inside the `with` so `note` can log the final line while the
                # log file is open.
                report_generated = None
                try:
                    with open(self.paths.report, "r", encoding="utf-8") as fh:
                        report_generated = json.load(fh).get("generatedAt")
                except (OSError, ValueError):
                    pass
                if not report_generated:
                    raise JobError(1, "Scan finished but " + self.paths.report +
                                   " was not produced; see " + log_path)
                self._set_scan(state="done", phase=None, finishedAt=_now(), error=None, logFile=log_path)
                note("SCAN_DONE reportGeneratedAt=" + str(report_generated))
        except JobError as exc:
            self._set_scan(state="error", phase=None, finishedAt=_now(),
                           error=exc.args[0] if exc.args else "scan failed", logFile=log_path)
        except Exception as exc:  # noqa: BLE001 - surfaced to the UI
            self._set_scan(state="error", phase=None, finishedAt=_now(),
                           error=str(exc) or "scan failed", logFile=log_path)

    # ------------------------------------------------------------------- apply

    def start_apply(self, submission_id: str | None = None) -> dict:
        with self._lock:
            if self.apply["state"] == "running":
                raise JobError(409, "An apply is already in progress.")
            if self.scan["state"] == "running":
                raise JobError(409, "A scan is running; wait for it to finish.")
            if not os.path.isfile(self.paths.report):
                raise JobError(503, "No scan report found. Run a scan first.")
            path = self._find_submission(submission_id)
            if not path or not os.path.isfile(path):
                raise JobError(404, "Submission file not found. Record your selection first.")
            try:
                with open(path, "r", encoding="utf-8") as fh:
                    sub = json.load(fh)
            except (OSError, ValueError):
                raise JobError(400, "Submission file could not be read.")
            if not isinstance(sub, dict) or sub.get("kind") != "debloat-selection-submission":
                raise JobError(400, "Submission file has an unexpected shape.")
            options = clean_apply_options(sub.get("options"),
                                          self.paths.load_settings().get("apply", {}))
            prepare_only = bool(options.get("prepareOnly"))
            self._apply_cancel = False
            self.apply = {
                "state": "running", "startedAt": _now(), "finishedAt": None,
                "exitCode": None, "status": None, "runId": None, "summary": None,
                "error": None, "submissionId": sub.get("submissionId"),
                "submissionPath": path, "prepareOnly": prepare_only,
                "options": options, "cancelRequested": False, "logFile": None,
            }
            thread = threading.Thread(target=self._run_apply, args=(path, options),
                                      name="debloat-apply", daemon=True)
        thread.start()
        message = "Apply started."
        if prepare_only:
            message += " Prepare-only mode: backups will be written, nothing will be changed."
        return {"ok": True, "message": message, "prepareOnly": prepare_only,
                "submissionId": self.apply["submissionId"]}

    def cancel_apply(self) -> dict:
        with self._lock:
            if self.apply["state"] != "running":
                raise JobError(409, "No apply is running.")
            self.apply["cancelRequested"] = True
            self._apply_cancel = True
        try:
            os.makedirs(self.paths.data, exist_ok=True)
            with open(self.paths.cancel_flag, "w", encoding="utf-8") as fh:
                fh.write(_utcnow() + "\n")
        except OSError as exc:
            raise JobError(500, "Could not write the cancel flag: " + str(exc))
        return {"ok": True, "message": (
            "Cancellation requested. The engine stops at the next safe point: already-applied "
            "items are kept, everything remaining is marked skipped. Scan results, selections "
            "and settings are preserved.")}

    def _run_apply(self, submission_path: str, options: dict):
        stamp = dt.datetime.now().strftime("%Y%m%d-%H%M%S")
        log_path = os.path.join(self.paths.logs, "apply-launch-" + stamp + ".log")
        try:
            # Clear any stale cancel flag so this apply starts clean.
            try:
                os.remove(self.paths.cancel_flag)
            except OSError:
                pass
            env = dict(os.environ)
            env["DEBLOAT_STUDIO_HOME"] = self.paths.home
            env["DEBLOAT_STUDIO_PROGRAM"] = self.paths.program
            cmd = [powershell_exe(), "-NoProfile", "-ExecutionPolicy", "Bypass",
                   "-File", os.path.join(self.paths.engine, "apply_submission.ps1"),
                   "-SubmissionPath", submission_path]
            if options.get("prepareOnly"):
                cmd.append("-PrepareOnly")
            with open(log_path, "w", encoding="utf-8") as log:
                log.write("[" + _now() + "] RUN " + " ".join(cmd) + "\n")
                log.flush()
                proc = subprocess.Popen(cmd, stdout=log, stderr=subprocess.STDOUT,
                                        env=env, cwd=self.paths.home,
                                        creationflags=CREATE_NO_WINDOW)
                with self._lock:
                    self._apply_proc = proc
                code = proc.wait()
                with self._lock:
                    self._apply_proc = None

            run_id, run_dir = self._latest_run_dir()
            status = EXIT_NAMES.get(code, "exit-" + str(code))
            summary = None
            if run_dir:
                results_file = os.path.join(run_dir, "apply-results.json")
                if os.path.isfile(results_file):
                    try:
                        with open(results_file, "r", encoding="utf-8") as fh:
                            results = json.load(fh)
                        summary = results.get("summary")
                        if results.get("status"):
                            status = str(results["status"])
                    except (OSError, ValueError):
                        pass
            cancel_requested = bool(self._apply_cancel)
            error = None
            if code not in (0, 7):
                error = "apply_submission.ps1 exited with code " + str(code) + \
                        " (" + EXIT_NAMES.get(code, "unknown") + "); see " + log_path
            with self._lock:
                self.apply.update({
                    "state": "done", "finishedAt": _now(), "exitCode": code,
                    "status": status, "runId": run_id, "summary": summary,
                    "error": error, "cancelRequested": cancel_requested,
                    "logFile": log_path,
                })
            if code in (0, 7) and not options.get("prepareOnly"):
                try:
                    self.prune_runs(int(options.get("keepRecentRuns", 10)))
                except Exception:  # noqa: BLE001 - retention must never fail a run
                    pass
            if options.get("openLogsAfterApply"):
                try:
                    os.startfile(self.paths.logs)  # noqa: S606 - local convenience
                except OSError:
                    pass
        except Exception as exc:  # noqa: BLE001 - surfaced to the UI
            with self._lock:
                self.apply.update({"state": "done", "finishedAt": _now(),
                                   "status": "launcher-error", "error": str(exc),
                                   "logFile": log_path})

    # ------------------------------------------------------------- runs/logs

    def _run_dirs(self):
        try:
            names = os.listdir(self.paths.backups)
        except OSError:
            return []
        out = [n for n in names
               if RUN_ID_RE.match(n) and os.path.isdir(os.path.join(self.paths.backups, n))]
        out.sort(reverse=True)
        return out

    def _latest_run_dir(self):
        for name in self._run_dirs():
            d = os.path.join(self.paths.backups, name)
            if os.path.isfile(os.path.join(d, "backup-manifest.json")):
                return name, d
        return None, None

    def list_runs(self) -> list:
        runs = []
        for name in self._run_dirs()[:200]:
            d = os.path.join(self.paths.backups, name)
            entry = {"runId": name, "path": d}
            try:
                with open(os.path.join(d, "backup-manifest.json"), "r", encoding="utf-8") as fh:
                    doc = json.load(fh)
                entry.update({
                    "createdAt": doc.get("createdAt"),
                    "status": doc.get("status"),
                    "submissionId": doc.get("submissionId"),
                    "counts": doc.get("counts") or {},
                    "applySummary": (doc.get("apply") or {}).get("summary"),
                    "hasRollback": os.path.isfile(os.path.join(d, "rollback.ps1")),
                    "cancelled": bool(doc.get("cancelled")),
                })
            except (OSError, ValueError):
                entry["status"] = "unreadable"
            runs.append(entry)
        return runs

    def read_log(self, run_id: str, phase: str) -> dict:
        if not RUN_ID_RE.match(run_id or ""):
            raise JobError(400, "Invalid run id.")
        if phase not in ("prepare", "apply"):
            raise JobError(400, "phase must be 'prepare' or 'apply'.")
        path = os.path.join(self.paths.logs, "apply-" + run_id + "-" + phase + ".txt")
        if not os.path.isfile(path):
            raise JobError(404, "No " + phase + " log for run " + run_id + ".")
        size = os.path.getsize(path)
        limit = 256 * 1024
        with open(path, "rb") as fh:
            if size > limit:
                fh.seek(size - limit)
                data = fh.read()
            else:
                data = fh.read()
        return {"ok": True, "runId": run_id, "phase": phase, "path": path,
                "truncated": size > limit, "bytes": size,
                "text": data.decode("utf-8", errors="replace")}

    def prune_runs(self, keep: int) -> list:
        """Delete oldest TERMINAL runs beyond `keep`. Never touches the active run."""
        keep = max(1, min(100, int(keep)))
        removed = []
        dirs = self._run_dirs()
        with self._lock:
            active = self.apply.get("runId") if self.apply["state"] == "running" else None
        for name in dirs[keep:]:
            if name == active:
                continue
            d = os.path.join(self.paths.backups, name)
            status = None
            try:
                with open(os.path.join(d, "backup-manifest.json"), "r", encoding="utf-8") as fh:
                    status = json.load(fh).get("status")
            except (OSError, ValueError):
                continue
            if status not in TERMINAL_RUN_STATUSES:
                continue  # may still be applied; keep it
            shutil.rmtree(d, ignore_errors=True)
            for pattern in ("apply-" + name + "-*.txt", name + "-*.tsv", name + "-*.log"):
                for f in glob.glob(os.path.join(self.paths.logs, pattern)):
                    try:
                        os.remove(f)
                    except OSError:
                        pass
            removed.append(name)
        return removed

    # ------------------------------------------------------------- submissions

    def _find_submission(self, submission_id: str | None):
        if submission_id:
            if not SUBMISSION_ID_RE.match(submission_id):
                raise JobError(400, "Invalid submission id.")
            # Files are named submission-<stamp>-<token>.json while the id is sub-<stamp>-<token>.
            suffix = submission_id[4:]  # drop the "sub-" prefix
            candidates = (
                os.path.join(self.paths.submissions, "submission-" + suffix + ".json"),
                os.path.join(self.paths.submissions, submission_id + ".json"),
            )
            for p in candidates:
                if os.path.isfile(p):
                    return p
            return None
        try:
            files = [os.path.join(self.paths.submissions, n) for n in os.listdir(self.paths.submissions)
                     if n.startswith("submission-") and n.endswith(".json")]
        except OSError:
            return None
        if not files:
            return None
        files.sort(key=os.path.getmtime, reverse=True)
        return files[0]

    def _latest_submission(self):
        path = self._find_submission(None)
        if not path:
            return None
        try:
            with open(path, "r", encoding="utf-8") as fh:
                doc = json.load(fh)
            return {
                "submissionId": doc.get("submissionId"),
                "fileName": os.path.basename(path),
                "path": path,
                "createdAt": doc.get("createdAt"),
                "counts": doc.get("selection") or {},
                "options": doc.get("options") or {},
                "status": doc.get("status"),
                "reportGeneratedAt": doc.get("reportGeneratedAt"),
            }
        except (OSError, ValueError):
            return None

    # ---------------------------------------------------------------- rollback

    def launch_rollback(self, run_id: str) -> dict:
        if not RUN_ID_RE.match(run_id or ""):
            raise JobError(400, "Invalid run id.")
        d = os.path.join(self.paths.backups, run_id)
        rb = os.path.join(d, "rollback.ps1")
        if not os.path.isfile(rb):
            raise JobError(404, "rollback.ps1 not found for run " + run_id + ".")
        ps = powershell_exe()
        # Elevated: a UAC prompt appears and the rollback window stays open for review.
        cmd = ("Start-Process -FilePath \"" + ps + "\" -Verb RunAs -ArgumentList "
               "'-NoProfile -ExecutionPolicy Bypass -File \"" + rb + "\"'")
        subprocess.Popen([ps, "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", cmd],
                         creationflags=CREATE_NO_WINDOW)
        return {"ok": True, "message": (
            "Rollback launched in an elevated PowerShell window. Approve the UAC prompt to "
            "continue. Check the window output for [RESTORED]/[MANUAL]/[IRREVERSIBLE] lines.")}