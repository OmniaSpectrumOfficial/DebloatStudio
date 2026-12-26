"""Loopback-only HTTP server + JSON API for DebloatStudio.

Security model (same spirit as the original review dashboard):
  * binds 127.0.0.1 only; refuses any other host
  * Host/Origin checks on every request
  * every mutating POST/PUT requires a matching X-Debloat-Request header
    (custom header = simple CSRF/Drive-by protection) and JSON content type
  * request bodies capped at 2 MB; submissions capped at 300 items
  * static files served from the ui/ directory only, with traversal guards

Endpoints:
  GET  /                    dashboard (static UI)
  GET  /api/health          liveness + version
  GET  /api/state           hasReport, scan/apply job state, latest submission
  GET  /api/report          current report.json (404 when no scan yet)
  GET  /api/settings        user settings
  PUT  /api/settings        update user settings        (X-Debloat-Request: settings)
  POST /api/scan            start read-only scan        (X-Debloat-Request: scan)
  POST /api/scan/cancel     stop the running scan       (X-Debloat-Request: scan-cancel)
  POST /api/submit          record selection intent     (X-Debloat-Request: submit)
  POST /api/apply           start apply (UAC later)     (X-Debloat-Request: apply)
  POST /api/apply/cancel    cooperative cancel          (X-Debloat-Request: apply-cancel)
  GET  /api/apply/status    apply job snapshot + log tail
  GET  /api/runs            backup runs list
  GET  /api/runs/log        ?runId=&phase=prepare|apply log tail
  POST /api/rollback        elevated rollback for a run (X-Debloat-Request: rollback)
"""
from __future__ import annotations

import datetime as dt
import json
import os
import re
import secrets
import sys
import traceback
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from . import config
from .orchestrator import JobError, Orchestrator, clean_apply_options, write_json_atomic

MAX_BODY_BYTES = 2 * 1024 * 1024
MAX_ITEMS = 300
ALLOWED_VERDICTS = ("BLOAT-RECOMMENDED", "BLOAT-CAUTION")
ALLOWED_STATIC_EXTS = {".html", ".js", ".css", ".json", ".svg", ".ico", ".txt", ".map", ".woff", ".woff2"}

STATIC_TYPES = {
    ".html": "text/html; charset=utf-8",
    ".js": "text/javascript; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".json": "application/json; charset=utf-8",
    ".svg": "image/svg+xml",
    ".ico": "image/x-icon",
    ".txt": "text/plain; charset=utf-8",
    ".map": "application/json; charset=utf-8",
    ".woff": "font/woff",
    ".woff2": "font/woff2",
}

MUTATION_HEADERS = {
    "/api/scan": "scan",
    "/api/scan/cancel": "scan-cancel",
    "/api/submit": "submit",
    "/api/apply": "apply",
    "/api/apply/cancel": "apply-cancel",
    "/api/rollback": "rollback",
}


class FileLog:
    """Minimal append-only file logger for server-side errors."""

    def __init__(self, path: str):
        self.path = path
        try:
            os.makedirs(os.path.dirname(path), exist_ok=True)
        except OSError:
            pass

    def write(self, message: str) -> None:
        try:
            with open(self.path, "a", encoding="utf-8") as fh:
                fh.write(message.rstrip("\n") + "\n")
        except OSError:
            pass


def _now_iso() -> str:
    return dt.datetime.now().astimezone().isoformat(timespec="seconds")


class StudioHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = False

    def __init__(self, server_address, handler_cls, paths: config.Paths, orch: Orchestrator, port: int):
        self.paths = paths
        self.orch = orch
        self.port = port
        self.server_log = FileLog(os.path.join(paths.logs, "server.log"))
        super().__init__(server_address, handler_cls)


class StudioHandler(BaseHTTPRequestHandler):
    server_version = "DebloatStudio/" + config.VERSION
    protocol_version = "HTTP/1.1"

    # ------------------------------------------------------------------ helpers

    def log_message(self, fmt, *args):  # noqa: D102 - keep stdout quiet
        pass

    @property
    def paths(self) -> config.Paths:
        return self.server.paths

    @property
    def orch(self) -> Orchestrator:
        return self.server.orch

    def _host_allowed(self) -> bool:
        host = (self.headers.get("Host") or "").strip().lower()
        port = self.server.port
        return host in {f"127.0.0.1:{port}", f"localhost:{port}"}

    def _origin_allowed(self) -> bool:
        origin = self.headers.get("Origin")
        if origin is None:
            return True
        port = self.server.port
        return origin.strip().lower() in {f"http://127.0.0.1:{port}", f"http://localhost:{port}"}

    def _security_headers(self):
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy",
                         "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
                         "img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; "
                         "form-action 'none'; frame-ancestors 'none'")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cache-Control", "no-store")

    def _send(self, status: int, body: bytes, content_type: str, *, head_only: bool = False):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self._security_headers()
        self.end_headers()
        if not head_only:
            self.wfile.write(body)

    def _json(self, status: int, obj, *, head_only: bool = False):
        body = (json.dumps(obj, ensure_ascii=False) + "\n").encode("utf-8")
        self._send(status, body, "application/json; charset=utf-8", head_only=head_only)

    def _read_json_body(self):
        length_hdr = self.headers.get("Content-Length")
        try:
            length = int(length_hdr or "0")
        except ValueError:
            raise JobError(400, "Invalid Content-Length.")
        if length < 0:
            raise JobError(400, "Invalid Content-Length.")
        if length > MAX_BODY_BYTES:
            raise JobError(413, "Request body too large (limit 2 MB).")
        raw = self.rfile.read(length) if length else b""
        ctype = (self.headers.get("Content-Type") or "").split(";")[0].strip().lower()
        if ctype and ctype != "application/json":
            raise JobError(415, "Content-Type must be application/json.")
        if not raw:
            raise JobError(400, "Empty request body.")
        try:
            return json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            raise JobError(400, "Body is not valid JSON.")

    def _mutation_allowed(self, path: str) -> bool:
        expected = MUTATION_HEADERS.get(path)
        if expected is None:
            return True
        return (self.headers.get("X-Debloat-Request") or "") == expected

    # --------------------------------------------------------------------- GET

    def do_GET(self):
        self._route(head_only=False)

    def do_HEAD(self):
        self._route(head_only=True)

    def _route(self, head_only: bool):
        try:
            if not self._host_allowed():
                return self._json(403, {"ok": False, "error": "Forbidden host."}, head_only=head_only)
            parsed = urlparse(self.path)
            path = parsed.path
            if path == "/api/health":
                return self._json(200, {"ok": True, "app": config.APP_NAME, "version": config.VERSION,
                                        "pid": os.getpid()}, head_only=head_only)
            if path == "/api/state":
                return self._json(200, self.orch.state(), head_only=head_only)
            if path == "/api/report":
                return self._serve_report(head_only)
            if path == "/api/settings":
                return self._json(200, self.paths.load_settings(), head_only=head_only)
            if path == "/api/apply/status":
                return self._json(200, self._apply_status(), head_only=head_only)
            if path == "/api/runs":
                return self._json(200, {"ok": True, "runs": self.orch.list_runs()}, head_only=head_only)
            if path == "/api/runs/log":
                qs = parse_qs(parsed.query)
                run_id = (qs.get("runId") or [""])[0]
                phase = (qs.get("phase") or ["prepare"])[0]
                return self._json(200, self.orch.read_log(run_id, phase), head_only=head_only)
            if path.startswith("/api/"):
                return self._json(404, {"ok": False, "error": "Unknown API endpoint."}, head_only=head_only)
            return self._serve_static(path, head_only)
        except JobError as exc:
            return self._json(exc.status, {"ok": False, "error": exc.args[0] if exc.args else "Error",
                                           "details": exc.details}, head_only=head_only)
        except Exception as exc:  # noqa: BLE001
            self.server.server_log.write("[" + _now_iso() + "] GET " + self.path + " :: " +
                                         traceback.format_exc(limit=6))
            return self._json(500, {"ok": False, "error": "Internal server error (see logs/server.log)."},
                              head_only=head_only)

    def _serve_report(self, head_only: bool):
        try:
            with open(self.paths.report, "rb") as fh:
                data = fh.read()
        except FileNotFoundError:
            return self._json(404, {"ok": False, "error": "No scan report yet. Press Scan now to run the read-only scan.",
                                    "noReport": True}, head_only=head_only)
        except OSError:
            return self._json(503, {"ok": False, "error": "Report could not be read."}, head_only=head_only)
        self._send(200, data, "application/json; charset=utf-8", head_only=head_only)

    def _serve_static(self, path: str, head_only: bool):
        ui_root = os.path.normpath(self.paths.ui)
        rel = path.lstrip("/") or "index.html"
        if rel in ("", "index.html"):
            rel = "index.html"
        candidate = os.path.normpath(os.path.join(ui_root, rel.replace("/", os.sep)))
        if not (candidate == ui_root or candidate.startswith(ui_root + os.sep)):
            return self._json(403, {"ok": False, "error": "Forbidden path."}, head_only=head_only)
        ext = os.path.splitext(candidate)[1].lower()
        if ext not in ALLOWED_STATIC_EXTS or not os.path.isfile(candidate):
            return self._json(404, {"ok": False, "error": "Not found."}, head_only=head_only)
        try:
            with open(candidate, "rb") as fh:
                data = fh.read()
        except OSError:
            return self._json(500, {"ok": False, "error": "File could not be read."}, head_only=head_only)
        self._send(200, data, STATIC_TYPES.get(ext, "application/octet-stream"), head_only=head_only)

    def _apply_status(self) -> dict:
        with self.orch._lock:  # noqa: SLF001 - snapshot for the UI
            snap = dict(self.orch.apply)
        tail = None
        if snap.get("logFile") and os.path.isfile(snap["logFile"]):
            try:
                size = os.path.getsize(snap["logFile"])
                limit = 64 * 1024
                with open(snap["logFile"], "rb") as fh:
                    if size > limit:
                        fh.seek(size - limit)
                    tail = fh.read().decode("utf-8", errors="replace")
            except OSError:
                tail = None
        snap["logTail"] = tail
        return {"ok": True, "apply": snap}

    # -------------------------------------------------------------------- POST

    def do_POST(self):
        try:
            if not self._host_allowed():
                return self._json(403, {"ok": False, "error": "Forbidden host."})
            if not self._origin_allowed():
                return self._json(403, {"ok": False, "error": "Cross-origin request rejected."})
            parsed = urlparse(self.path)
            path = parsed.path
            if path not in MUTATION_HEADERS:
                return self._json(404, {"ok": False, "error": "Unknown API endpoint."})
            if not self._mutation_allowed(path):
                return self._json(403, {"ok": False, "error": "Missing or wrong X-Debloat-Request header."})
            payload = self._read_json_body()

            if path == "/api/scan":
                return self._json(200, self.orch.start_scan())
            if path == "/api/scan/cancel":
                return self._json(200, self.orch.cancel_scan())
            if path == "/api/submit":
                return self._json(200, self._create_submission(payload))
            if path == "/api/apply":
                submission_id = payload.get("submissionId") if isinstance(payload, dict) else None
                if submission_id is not None and not isinstance(submission_id, str):
                    raise JobError(400, "submissionId must be a string.")
                return self._json(200, self.orch.start_apply(submission_id))
            if path == "/api/apply/cancel":
                return self._json(200, self.orch.cancel_apply())
            if path == "/api/rollback":
                run_id = payload.get("runId") if isinstance(payload, dict) else None
                confirm = payload.get("confirm") if isinstance(payload, dict) else None
                if confirm is not True:
                    raise JobError(400, "Rollback requires confirm: true.")
                if not isinstance(run_id, str) or not run_id:
                    raise JobError(400, "runId is required.")
                return self._json(200, self.orch.launch_rollback(run_id))
            return self._json(404, {"ok": False, "error": "Unknown API endpoint."})
        except JobError as exc:
            return self._json(exc.status, {"ok": False, "error": exc.args[0] if exc.args else "Error",
                                           "details": exc.details})
        except Exception as exc:  # noqa: BLE001
            self.server.server_log.write("[" + _now_iso() + "] POST " + self.path + " :: " +
                                         traceback.format_exc(limit=6))
            return self._json(500, {"ok": False, "error": "Internal server error (see logs/server.log)."})

    # --------------------------------------------------------------------- PUT

    def do_PUT(self):
        try:
            if not self._host_allowed():
                return self._json(403, {"ok": False, "error": "Forbidden host."})
            if not self._origin_allowed():
                return self._json(403, {"ok": False, "error": "Cross-origin request rejected."})
            parsed = urlparse(self.path)
            if parsed.path != "/api/settings":
                return self._json(404, {"ok": False, "error": "Unknown API endpoint."})
            if (self.headers.get("X-Debloat-Request") or "") != "settings":
                return self._json(403, {"ok": False, "error": "Missing or wrong X-Debloat-Request header."})
            payload = self._read_json_body()
            if not isinstance(payload, dict):
                raise JobError(400, "Settings payload must be a JSON object.")
            current = self.paths.load_settings()
            for section in ("apply", "ui"):
                if isinstance(payload.get(section), dict):
                    current[section] = {**current.get(section, {}), **payload[section]}
            saved = self.paths.save_settings(current)
            return self._json(200, {"ok": True, "settings": saved})
        except JobError as exc:
            return self._json(exc.status, {"ok": False, "error": exc.args[0] if exc.args else "Error",
                                           "details": exc.details})
        except Exception as exc:  # noqa: BLE001
            self.server.server_log.write("[" + _now_iso() + "] PUT " + self.path + " :: " +
                                         traceback.format_exc(limit=6))
            return self._json(500, {"ok": False, "error": "Internal server error (see logs/server.log)."})

    # --------------------------------------------------------------- submission

    def _create_submission(self, payload) -> dict:
        """Validate a selection payload against the current report and persist it."""
        if not isinstance(payload, dict):
            raise JobError(400, "Payload must be a JSON object.")
        try:
            with open(self.paths.report, "r", encoding="utf-8") as fh:
                report = json.load(fh)
        except FileNotFoundError:
            raise JobError(503, "Report not found. Run a scan first.")
        except (OSError, ValueError):
            raise JobError(503, "Report could not be read.")
        if not isinstance(report, dict) or not isinstance(report.get("items"), list):
            raise JobError(503, "Report file has an unexpected shape.")

        current_gen = report.get("generatedAt")
        if payload.get("reportGeneratedAt") != current_gen:
            raise JobError(409, "The report has changed since this page was loaded. "
                                "Reload the dashboard and review the current report.",
                           {"reloadRequired": True, "currentReportGeneratedAt": current_gen})

        items = payload.get("items")
        if not isinstance(items, list) or not items:
            raise JobError(400, "No items selected.")
        if len(items) > MAX_ITEMS:
            raise JobError(400, "Too many items in one submission (limit " + str(MAX_ITEMS) + ").")

        report_items = {i["id"]: i for i in report["items"]
                        if isinstance(i, dict) and isinstance(i.get("id"), str)}
        order = {i["id"]: n for n, i in enumerate(report["items"])
                 if isinstance(i, dict) and isinstance(i.get("id"), str)}
        errors = []
        seen = set()
        chosen = []
        for idx, sel in enumerate(items):
            if not isinstance(sel, dict):
                errors.append("items[" + str(idx) + "] must be an object")
                continue
            item_id = sel.get("id")
            confirmed = sel.get("confirmed", False)
            if not isinstance(item_id, str) or not item_id:
                errors.append("items[" + str(idx) + "].id is missing")
                continue
            if item_id in seen:
                errors.append("Duplicate item id: " + item_id)
                continue
            seen.add(item_id)
            item = report_items.get(item_id)
            if item is None:
                errors.append("Unknown item id: " + item_id)
                continue
            if item.get("verdict") not in ALLOWED_VERDICTS or item.get("selectable") is not True:
                errors.append("Item is locked and cannot be submitted: " + item_id +
                              " (" + str(item.get("verdict")) + ")")
                continue
            if item.get("status") != "actionable" or item.get("alreadyDisabled") or \
                    item.get("actionType") in (None, "", "none"):
                errors.append("Item is not actionable: " + item_id)
                continue
            if not isinstance(confirmed, bool):
                errors.append("confirmed must be true or false for " + item_id)
                continue
            if item.get("confirmRequired") and confirmed is not True:
                errors.append("Caution item requires explicit confirmation: " + item_id)
                continue
            chosen.append((item, confirmed))

        if errors:
            raise JobError(400, "Some selections are not valid for this report.", errors)

        chosen.sort(key=lambda pair: order.get(pair[0]["id"], 10 ** 9))
        records = []
        for item, confirmed in chosen:
            records.append({
                "id": item["id"],
                "category": item["category"],
                "name": item["name"],
                "verdict": item["verdict"],
                "verdictLabel": item.get("verdictLabel"),
                "status": item.get("status"),
                "actionType": item.get("actionType"),
                "action": item.get("action"),
                "risk": item.get("risk"),
                "rollback": item.get("rollback"),
                "owner": item.get("owner"),
                "sizeMB": item.get("sizeMB"),
                "sizeLabel": item.get("sizeLabel"),
                "confirmRequired": bool(item.get("confirmRequired")),
                "confirmed": bool(confirmed and item.get("confirmRequired")),
                "reason": item.get("reason"),
                "evidence": item.get("evidence") or [],
                "tags": item.get("tags") or [],
            })

        now = dt.datetime.now().astimezone()
        utcnow = dt.datetime.now(dt.timezone.utc)
        stamp = now.strftime("%Y%m%d-%H%M%S")
        token = secrets.token_hex(3)
        submission_id = "sub-" + stamp + "-" + token
        os.makedirs(self.paths.submissions, exist_ok=True)
        existing = {n.lower() for n in os.listdir(self.paths.submissions)}
        filename = None
        for attempt in range(50):
            suffix = "-" + str(attempt) if attempt else ""
            candidate = "submission-" + stamp + "-" + token + suffix + ".json"
            if candidate.lower() not in existing:
                filename = candidate
                break
        if filename is None:
            raise JobError(500, "Could not allocate a unique submission filename.")
        path = os.path.join(self.paths.submissions, filename)

        rec_count = sum(1 for r in records if r["verdict"] == "BLOAT-RECOMMENDED")
        cau_count = sum(1 for r in records if r["verdict"] == "BLOAT-CAUTION")
        known_mb = round(sum(float(r["sizeMB"]) for r in records
                             if isinstance(r.get("sizeMB"), (int, float))), 1)
        selection = {
            "total": len(records),
            "recommended": rec_count,
            "caution": cau_count,
            "cautionConfirmed": cau_count,
            "knownSizeMB": known_mb,
        }
        options = clean_apply_options(payload.get("options"),
                                      self.paths.load_settings().get("apply", {}))
        doc = {
            "schemaVersion": 1,
            "kind": "debloat-selection-submission",
            "submissionId": submission_id,
            "createdAt": now.isoformat(timespec="seconds"),
            "createdAtUtc": utcnow.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "status": "pending-application",
            "client": "debloat-studio",
            "note": (
                "Selection recorded from the local DebloatStudio dashboard. NO system changes have been "
                "made by this submission. Changes begin only when the user explicitly presses Apply: "
                "items are re-validated against live state, backups/rollback artifacts are written first, "
                "UAC elevation is requested only then, approved actions are applied without closing or "
                "terminating running apps, and Cancel stops cooperatively at safe boundaries while "
                "preserving scan results, selections and settings."
            ),
            "reportGeneratedAt": current_gen,
            "selection": selection,
            "options": options,
            "items": records,
        }
        write_json_atomic(path, doc)
        return {
            "ok": True,
            "submissionId": submission_id,
            "fileName": filename,
            "path": path,
            "createdAt": doc["createdAt"],
            "counts": selection,
            "options": options,
            "message": "Selection recorded as intent. Nothing has been changed - press Apply when you are ready.",
        }


def run_server(paths: config.Paths, orch: Orchestrator, port: int = 8765, browser: bool = True) -> int:
    """Bind loopback (trying up to 20 ports), write server-info.json, serve."""
    httpd = None
    actual = None
    last_error = None
    for candidate in range(port, port + 20):
        try:
            httpd = StudioHTTPServer(("127.0.0.1", candidate), StudioHandler, paths, orch, candidate)
            actual = candidate
            break
        except OSError as exc:
            last_error = exc
    if httpd is None:
        print("Could not bind 127.0.0.1 starting at port " + str(port) + ": " + str(last_error),
              file=sys.stderr)
        return 1

    os.makedirs(paths.runtime, exist_ok=True)
    info = {
        "ok": True,
        "app": config.APP_NAME,
        "version": config.VERSION,
        "pid": os.getpid(),
        "host": "127.0.0.1",
        "port": actual,
        "url": "http://127.0.0.1:" + str(actual) + "/",
        "startedAt": _now_iso(),
        "home": paths.home,
        "program": paths.program,
    }
    try:
        write_json_atomic(paths.server_info, info)
    except OSError:
        pass
    print("DebloatStudio " + config.VERSION + " running at " + info["url"] + " (Ctrl+C to stop)")
    print("Home: " + paths.home)
    if browser:
        import threading
        import webbrowser

        def _open():
            try:
                webbrowser.open(info["url"])
            except Exception:  # noqa: BLE001 - best effort only
                pass

        threading.Timer(0.5, _open).start()
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
        try:
            os.remove(paths.server_info)
        except OSError:
            pass
    return 0