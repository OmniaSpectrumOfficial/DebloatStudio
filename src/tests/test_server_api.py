"""End-to-end HTTP tests for the loopback API (stdlib only)."""
import json
import os
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from unittest import mock

from debloat_studio import config
from debloat_studio.orchestrator import Orchestrator
from debloat_studio.server import StudioHTTPServer, StudioHandler

REPORT_FIXTURE = {
    "schemaVersion": 1,
    "generatedAt": "2026-12-26T10:00:00+02:00",
    "title": "test report",
    "items": [
        {
            "id": "appx:Test.App1", "category": "store-apps", "name": "Test App 1",
            "verdict": "BLOAT-RECOMMENDED", "verdictLabel": "Bloat - recommended",
            "status": "actionable", "selectable": True, "locked": False,
            "confirmRequired": False, "alreadyDisabled": False, "actionType": "appx_remove",
            "sizeMB": 12.5, "sizeLabel": "13 MB", "reason": "test", "action": "test",
            "rollback": "test", "owner": "Test", "risk": "low", "evidence": [], "tags": [],
        },
        {
            "id": "svc:TestService", "category": "services", "name": "TestService",
            "verdict": "BLOAT-CAUTION", "verdictLabel": "Bloat - caution",
            "status": "actionable", "selectable": True, "locked": False,
            "confirmRequired": True, "alreadyDisabled": False,
            "actionType": "service_startmode_manual", "sizeMB": 1.0, "sizeLabel": "1 MB",
            "reason": "test", "action": "test", "rollback": "test", "owner": "Test",
            "risk": "low", "evidence": [], "tags": [],
        },
        {
            "id": "kept:Thing", "category": "services", "name": "Kept Thing",
            "verdict": "KEEP-REQUIRED", "status": "kept", "selectable": False,
            "locked": True, "alreadyDisabled": False, "actionType": "none",
        },
    ],
    "summary": {},
    "categories": [],
}


class ApiTestCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._tmp = tempfile.TemporaryDirectory()
        tmp = cls._tmp.name
        cls.env_patch = mock.patch.dict(os.environ, {
            "DEBLOAT_STUDIO_HOME": tmp,
            "DEBLOAT_STUDIO_PROGRAM": tmp,
        }, clear=False)
        cls.env_patch.start()

        paths = config.Paths(home=tmp, program=tmp)
        os.makedirs(paths.ui, exist_ok=True)
        with open(os.path.join(paths.ui, "index.html"), "w", encoding="utf-8") as fh:
            fh.write("<!doctype html><title>test</title>")
        with open(os.path.join(paths.ui, "app.js"), "w", encoding="utf-8") as fh:
            fh.write("// test")
        paths.ensure()

        cls.paths = paths
        cls.orch = Orchestrator(paths)
        cls.httpd = StudioHTTPServer(("127.0.0.1", 0), StudioHandler, paths, cls.orch, 0)
        cls.port = cls.httpd.server_address[1]
        cls.httpd.port = cls.port
        cls.thread = threading.Thread(target=cls.httpd.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.httpd.server_close()
        cls.thread.join(timeout=5)
        cls.env_patch.stop()
        cls._tmp.cleanup()

    def setUp(self):
        # Clean per-test runtime state (submissions/settings/report) but keep dirs.
        for d in (self.paths.submissions,):
            for n in os.listdir(d):
                os.remove(os.path.join(d, n))
        for f in (self.paths.settings_file, self.paths.report, self.paths.cancel_flag):
            try:
                os.remove(f)
            except OSError:
                pass

    # -- helpers ------------------------------------------------------------
    def url(self, path):
        return "http://127.0.0.1:%d%s" % (self.port, path)

    def get(self, path, headers=None):
        req = urllib.request.Request(self.url(path), headers=headers or {})
        try:
            with urllib.request.urlopen(req, timeout=10) as res:
                return res.status, self._parse(res)
        except urllib.error.HTTPError as exc:
            try:
                return exc.code, self._parse(exc)
            finally:
                exc.close()

    def post(self, path, body, header=None, origin=None):
        return self._mutate("POST", path, body, header, origin)

    def put(self, path, body, header=None, origin=None):
        return self._mutate("PUT", path, body, header, origin)

    def _mutate(self, method, path, body, header, origin):
        headers = {"Content-Type": "application/json"}
        if header:
            headers["X-Debloat-Request"] = header
        if origin:
            headers["Origin"] = origin
        data = json.dumps(body).encode("utf-8")
        req = urllib.request.Request(self.url(path), data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=10) as res:
                return res.status, self._parse(res)
        except urllib.error.HTTPError as exc:
            try:
                return exc.code, self._parse(exc)
            finally:
                exc.close()

    @staticmethod
    def _parse(resp):
        raw = resp.read()
        try:
            return json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            return {"raw": raw.decode("utf-8", errors="replace")}

    def write_report(self, doc=None):
        with open(self.paths.report, "w", encoding="utf-8") as fh:
            json.dump(doc if doc is not None else REPORT_FIXTURE, fh)

    def submit_payload(self, **over):
        payload = {
            "reportGeneratedAt": REPORT_FIXTURE["generatedAt"],
            "client": "test",
            "items": [
                {"id": "appx:Test.App1", "confirmed": False},
                {"id": "svc:TestService", "confirmed": True},
            ],
            "options": {"logLevel": "verbose", "prepareOnly": False, "keepRecentRuns": 7},
        }
        payload.update(over)
        return payload


class ReadOnlyEndpointsTests(ApiTestCase):
    def test_health(self):
        code, data = self.get("/api/health")
        self.assertEqual(code, 200)
        self.assertTrue(data["ok"])
        self.assertEqual(data["app"], "DebloatStudio")

    def test_state_initial(self):
        code, data = self.get("/api/state")
        self.assertEqual(code, 200)
        self.assertFalse(data["hasReport"])
        self.assertEqual(data["scan"]["state"], "idle")
        self.assertEqual(data["apply"]["state"], "idle")

    def test_report_missing(self):
        code, data = self.get("/api/report")
        self.assertEqual(code, 404)
        self.assertTrue(data.get("noReport"))

    def test_report_served(self):
        self.write_report()
        code, data = self.get("/api/report")
        self.assertEqual(code, 200)
        self.assertEqual(data["generatedAt"], REPORT_FIXTURE["generatedAt"])

    def test_runs_empty(self):
        code, data = self.get("/api/runs")
        self.assertEqual(code, 200)
        self.assertEqual(data["runs"], [])

    def test_apply_status_idle(self):
        code, data = self.get("/api/apply/status")
        self.assertEqual(code, 200)
        self.assertEqual(data["apply"]["state"], "idle")

    def test_static_index(self):
        code, data = self.get("/")
        self.assertEqual(code, 200)
        self.assertIn("test", data.get("raw", ""))

    def test_static_traversal_blocked(self):
        code, _ = self.get("/../src/debloat_studio/config.py")
        self.assertIn(code, (403, 404))

    def test_unknown_api_404(self):
        code, data = self.get("/api/nope")
        self.assertEqual(code, 404)


class SecurityTests(ApiTestCase):
    def test_host_check(self):
        req = urllib.request.Request(self.url("/api/health"), headers={"Host": "evil.example"})
        try:
            with urllib.request.urlopen(req, timeout=10) as res:
                self.fail("expected 403, got %d" % res.status)
        except urllib.error.HTTPError as exc:
            try:
                self.assertEqual(exc.code, 403)
            finally:
                exc.close()

    def test_origin_check(self):
        code, _ = self.post("/api/scan", {}, header="scan", origin="http://evil.example")
        self.assertEqual(code, 403)

    def test_mutation_header_required(self):
        code, _ = self.post("/api/scan", {}, header=None)
        self.assertEqual(code, 403)
        code, _ = self.put("/api/settings", {}, header=None)
        self.assertEqual(code, 403)

    def test_wrong_header_rejected(self):
        code, _ = self.post("/api/submit", self.submit_payload(), header="scan")
        self.assertEqual(code, 403)

    def test_non_json_content_type_rejected(self):
        req = urllib.request.Request(
            self.url("/api/scan"), data=b"{}", method="POST",
            headers={"Content-Type": "text/plain", "X-Debloat-Request": "scan"})
        try:
            with urllib.request.urlopen(req, timeout=10) as res:
                self.fail("expected 415, got %d" % res.status)
        except urllib.error.HTTPError as exc:
            try:
                self.assertEqual(exc.code, 415)
            finally:
                exc.close()


class SettingsTests(ApiTestCase):
    def test_settings_roundtrip(self):
        code, data = self.get("/api/settings")
        self.assertEqual(code, 200)
        self.assertEqual(data["apply"]["logLevel"], "standard")

        code, data = self.put("/api/settings", {"apply": {"logLevel": "verbose", "keepRecentRuns": 3}},
                              header="settings")
        self.assertEqual(code, 200)
        self.assertEqual(data["settings"]["apply"]["logLevel"], "verbose")
        self.assertEqual(data["settings"]["apply"]["keepRecentRuns"], 3)

        code, data = self.get("/api/settings")
        self.assertEqual(data["apply"]["keepRecentRuns"], 3)
        # unspecified keys keep defaults
        self.assertFalse(data["apply"]["prepareOnly"])

    def test_settings_invalid_ignored(self):
        code, data = self.put("/api/settings", {"apply": {"logLevel": "loud"}}, header="settings")
        self.assertEqual(code, 200)
        self.assertEqual(data["settings"]["apply"]["logLevel"], "standard")


class SubmitTests(ApiTestCase):
    def test_submit_without_report(self):
        code, data = self.post("/api/submit", self.submit_payload(), header="submit")
        self.assertEqual(code, 503)

    def test_submit_valid(self):
        self.write_report()
        code, data = self.post("/api/submit", self.submit_payload(), header="submit")
        self.assertEqual(code, 200, data)
        self.assertTrue(data["ok"])
        counts = data["counts"]
        self.assertEqual(counts["total"], 2)
        self.assertEqual(counts["recommended"], 1)
        self.assertEqual(counts["caution"], 1)
        self.assertEqual(counts["cautionConfirmed"], 1)
        self.assertEqual(counts["knownSizeMB"], 13.5)
        self.assertEqual(data["options"]["logLevel"], "verbose")
        self.assertEqual(data["options"]["keepRecentRuns"], 7)
        self.assertTrue(os.path.isfile(data["path"]))
        # state exposes the latest submission
        code, st = self.get("/api/state")
        self.assertEqual(st["latestSubmission"]["submissionId"], data["submissionId"])

    def test_submit_report_drift(self):
        self.write_report()
        payload = self.submit_payload(reportGeneratedAt="2020-01-01T00:00:00+02:00")
        code, data = self.post("/api/submit", payload, header="submit")
        self.assertEqual(code, 409)
        self.assertTrue(data["details"]["reloadRequired"])

    def test_submit_locked_item_rejected(self):
        self.write_report()
        payload = self.submit_payload(items=[{"id": "kept:Thing", "confirmed": False}])
        code, data = self.post("/api/submit", payload, header="submit")
        self.assertEqual(code, 400)
        self.assertTrue(any("locked" in d for d in data["details"]))

    def test_submit_unconfirmed_caution_rejected(self):
        self.write_report()
        payload = self.submit_payload(items=[{"id": "svc:TestService", "confirmed": False}])
        code, data = self.post("/api/submit", payload, header="submit")
        self.assertEqual(code, 400)
        self.assertTrue(any("confirmation" in d for d in data["details"]))

    def test_submit_unknown_item_rejected(self):
        self.write_report()
        payload = self.submit_payload(items=[{"id": "nope:Nope", "confirmed": False}])
        code, data = self.post("/api/submit", payload, header="submit")
        self.assertEqual(code, 400)

    def test_submit_empty_rejected(self):
        self.write_report()
        code, _ = self.post("/api/submit", self.submit_payload(items=[]), header="submit")
        self.assertEqual(code, 400)

    def test_submit_missing_options_gets_defaults(self):
        self.write_report()
        payload = self.submit_payload()
        del payload["options"]
        code, data = self.post("/api/submit", payload, header="submit")
        self.assertEqual(code, 200, data)
        self.assertEqual(data["options"]["logLevel"], "standard")
        self.assertEqual(data["options"]["keepRecentRuns"], 10)


class ApplyGateTests(ApiTestCase):
    def test_apply_without_submission(self):
        self.write_report()
        code, data = self.post("/api/apply", {}, header="apply")
        self.assertEqual(code, 404)

    def test_apply_without_report(self):
        code, data = self.post("/api/apply", {}, header="apply")
        self.assertEqual(code, 503)

    def test_cancel_without_running(self):
        code, _ = self.post("/api/apply/cancel", {}, header="apply-cancel")
        self.assertEqual(code, 409)

    def test_scan_cancel_without_running(self):
        code, _ = self.post("/api/scan/cancel", {}, header="scan-cancel")
        self.assertEqual(code, 409)

    def test_rollback_requires_confirm(self):
        code, _ = self.post("/api/rollback", {"runId": "run-20260101-000000"}, header="rollback")
        self.assertEqual(code, 400)

    def test_rollback_invalid_run(self):
        code, _ = self.post("/api/rollback", {"runId": "../etc", "confirm": True}, header="rollback")
        self.assertEqual(code, 400)


if __name__ == "__main__":
    unittest.main()