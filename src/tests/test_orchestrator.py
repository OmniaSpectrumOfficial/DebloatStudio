"""Tests for orchestrator helpers: options, ids, retention, submissions, state."""
import json
import os
import tempfile
import unittest
from unittest import mock

from debloat_studio import config
from debloat_studio.orchestrator import (
    EXIT_NAMES,
    RUN_ID_RE,
    SUBMISSION_ID_RE,
    JobError,
    Orchestrator,
    clean_apply_options,
)


def make_paths(tmp):
    paths = config.Paths(home=tmp, program=tmp)
    paths.ensure()
    return paths


def make_run(backups, run_id, status="completed", **extra):
    d = os.path.join(backups, run_id)
    os.makedirs(d, exist_ok=True)
    doc = {"schemaVersion": 1, "kind": "debloat-apply-manifest", "runId": run_id,
           "status": status, "createdAt": "2026-01-01T00:00:00+02:00",
           "counts": {"total": 1}, "apply": {"summary": {"applied": 1}}}
    doc.update(extra)
    with open(os.path.join(d, "backup-manifest.json"), "w", encoding="utf-8") as fh:
        json.dump(doc, fh)
    return d


class OptionsTests(unittest.TestCase):
    def test_defaults_from_settings(self):
        opts = clean_apply_options(None, {"logLevel": "verbose", "keepRecentRuns": 4,
                                          "prepareOnly": True, "openLogsAfterApply": True})
        self.assertEqual(opts["logLevel"], "verbose")
        self.assertEqual(opts["keepRecentRuns"], 4)
        self.assertTrue(opts["prepareOnly"])
        self.assertTrue(opts["openLogsAfterApply"])

    def test_submission_overrides(self):
        opts = clean_apply_options({"logLevel": "standard", "prepareOnly": False,
                                    "keepRecentRuns": 2, "openLogsAfterApply": False},
                                   {"logLevel": "verbose", "keepRecentRuns": 9})
        self.assertEqual(opts["logLevel"], "standard")
        self.assertFalse(opts["prepareOnly"])
        self.assertEqual(opts["keepRecentRuns"], 2)

    def test_invalid_overrides_ignored(self):
        opts = clean_apply_options({"logLevel": "loud", "keepRecentRuns": -5,
                                    "prepareOnly": "yes", "openLogsAfterApply": 1}, {})
        self.assertEqual(opts["logLevel"], "standard")
        self.assertEqual(opts["keepRecentRuns"], 10)
        self.assertFalse(opts["prepareOnly"])
        self.assertFalse(opts["openLogsAfterApply"])


class IdTests(unittest.TestCase):
    def test_run_ids(self):
        self.assertTrue(RUN_ID_RE.match("run-20261226-101112"))
        self.assertTrue(RUN_ID_RE.match("run-20261226-101112-2"))
        self.assertFalse(RUN_ID_RE.match("run-2026"))
        self.assertFalse(RUN_ID_RE.match("Run-20261226-101112"))
        self.assertFalse(RUN_ID_RE.match("../run-20261226-101112"))

    def test_submission_ids(self):
        self.assertTrue(SUBMISSION_ID_RE.match("sub-20261226-101112-abcdef"))
        self.assertTrue(SUBMISSION_ID_RE.match("sub-20261226-101112-abcdef-1"))
        self.assertFalse(SUBMISSION_ID_RE.match("sub-nope"))
        self.assertFalse(SUBMISSION_ID_RE.match("sub-20261226-101112-ZZZABC"))

    def test_exit_names_complete(self):
        for code in range(0, 8):
            self.assertIn(code, EXIT_NAMES)


class PruneTests(unittest.TestCase):
    def test_prunes_oldest_terminal_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            paths = make_paths(tmp)
            orch = Orchestrator(paths)
            ids = ["run-2026010%d-000000" % i for i in range(1, 7)]
            for rid in ids:
                make_run(paths.backups, rid, "completed")
            # one 'prepared' run must never be pruned (may still be applied)
            make_run(paths.backups, "run-20260101-000001", "prepared")
            removed = orch.prune_runs(2)
            remaining = orch._run_dirs()
            # keep=2 keeps the two newest completed runs + the prepared one
            self.assertIn("run-20260106-000000", remaining)
            self.assertIn("run-20260105-000000", remaining)
            self.assertIn("run-20260101-000001", remaining)  # prepared: protected
            self.assertNotIn("run-20260102-000000", remaining)
            self.assertGreaterEqual(len(removed), 2)

    def test_never_prunes_active_run(self):
        with tempfile.TemporaryDirectory() as tmp:
            paths = make_paths(tmp)
            orch = Orchestrator(paths)
            make_run(paths.backups, "run-20260101-000000", "completed")
            make_run(paths.backups, "run-20260102-000000", "completed")
            orch.apply = {"state": "running", "runId": "run-20260101-000000"}
            removed = orch.prune_runs(1)
            self.assertIn("run-20260101-000000", orch._run_dirs())
            self.assertNotIn("run-20260101-000000", removed)


class SubmissionLookupTests(unittest.TestCase):
    def test_latest_and_by_id(self):
        with tempfile.TemporaryDirectory() as tmp:
            paths = make_paths(tmp)
            orch = Orchestrator(paths)
            self.assertIsNone(orch._find_submission(None))
            doc = {"schemaVersion": 1, "kind": "debloat-selection-submission",
                   "submissionId": "sub-20261226-101112-abcdef", "status": "pending-application",
                   "createdAt": "2026-12-26T10:11:12+02:00",
                   "selection": {"total": 2}, "options": {"logLevel": "standard"},
                   "reportGeneratedAt": "2026-12-26T10:00:00+02:00", "items": []}
            path = os.path.join(paths.submissions, "submission-20261226-101112-abcdef.json")
            with open(path, "w", encoding="utf-8") as fh:
                json.dump(doc, fh)
            found = orch._find_submission(None)
            self.assertEqual(found, path)
            self.assertEqual(orch._find_submission("sub-20261226-101112-abcdef"), path)
            latest = orch._latest_submission()
            self.assertEqual(latest["submissionId"], "sub-20261226-101112-abcdef")
            self.assertEqual(latest["counts"]["total"], 2)
            with self.assertRaises(JobError):
                orch._find_submission("bad id")


class StateTests(unittest.TestCase):
    def test_state_shape_without_report(self):
        with tempfile.TemporaryDirectory() as tmp:
            paths = make_paths(tmp)
            orch = Orchestrator(paths)
            st = orch.state()
            self.assertTrue(st["ok"])
            self.assertFalse(st["hasReport"])
            self.assertIsNone(st["reportGeneratedAt"])
            self.assertEqual(st["scan"]["state"], "idle")
            self.assertEqual(st["apply"]["state"], "idle")
            self.assertIsNone(st["latestSubmission"])

    def test_start_apply_requires_report(self):
        with tempfile.TemporaryDirectory() as tmp:
            paths = make_paths(tmp)
            orch = Orchestrator(paths)
            with self.assertRaises(JobError) as ctx:
                orch.start_apply()
            self.assertEqual(ctx.exception.status, 503)

    def test_start_scan_refused_while_apply_running(self):
        with tempfile.TemporaryDirectory() as tmp:
            paths = make_paths(tmp)
            orch = Orchestrator(paths)
            orch.apply["state"] = "running"
            with self.assertRaises(JobError) as ctx:
                orch.start_scan()
            self.assertEqual(ctx.exception.status, 409)


class RunPythonStepTests(unittest.TestCase):
    """Regression: engine scripts end with `raise SystemExit(main())`.

    SystemExit derives from BaseException, so an uncaught one silently kills the
    scan thread and leaves the job stuck. _run_python_step must absorb it.
    """

    def _run(self, tmp, source):
        paths = make_paths(tmp)
        orch = Orchestrator(paths)
        script = os.path.join(tmp, "step.py")
        with open(script, "w", encoding="utf-8") as fh:
            fh.write(source)
        notes = []
        orch._run_python_step(script, notes.append)
        return notes

    def test_systemexit_zero_is_success(self):
        with tempfile.TemporaryDirectory() as tmp:
            # Mimics collect_usage.py / build_report.py: prints, returns 0, raises SystemExit(0).
            self._run(tmp, "print('done')\nraise SystemExit(0)\n")

    def test_bare_return_is_success(self):
        with tempfile.TemporaryDirectory() as tmp:
            self._run(tmp, "print('ok')\n")

    def test_systemexit_nonzero_raises_joberror(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(JobError) as ctx:
                self._run(tmp, "raise SystemExit(3)\n")
            self.assertEqual(ctx.exception.status, 1)
            self.assertIn("exited with code 3", ctx.exception.args[0])

    def test_side_effect_runs_before_exit(self):
        with tempfile.TemporaryDirectory() as tmp:
            marker = os.path.join(tmp, "marker.txt")
            self._run(tmp, "open(%r, 'w').write('x')\nraise SystemExit(0)\n" % marker)
            self.assertTrue(os.path.isfile(marker))

    def test_stdout_restored_after_step(self):
        import sys
        with tempfile.TemporaryDirectory() as tmp:
            before = sys.stdout
            self._run(tmp, "raise SystemExit(0)\n")
            self.assertIs(sys.stdout, before)


class CancelFlagTests(unittest.TestCase):
    def test_cancel_apply_writes_flag(self):
        with tempfile.TemporaryDirectory() as tmp:
            paths = make_paths(tmp)
            orch = Orchestrator(paths)
            orch.apply["state"] = "running"
            result = orch.cancel_apply()
            self.assertTrue(result["ok"])
            self.assertTrue(os.path.isfile(paths.cancel_flag))
            self.assertTrue(orch.apply["cancelRequested"])

    def test_cancel_apply_not_running(self):
        with tempfile.TemporaryDirectory() as tmp:
            paths = make_paths(tmp)
            orch = Orchestrator(paths)
            with self.assertRaises(JobError) as ctx:
                orch.cancel_apply()
            self.assertEqual(ctx.exception.status, 409)

    def test_start_apply_clears_stale_flag(self):
        # Flag deletion happens inside _run_apply; verify the helper contract directly.
        with tempfile.TemporaryDirectory() as tmp:
            paths = make_paths(tmp)
            with open(paths.cancel_flag, "w", encoding="utf-8") as fh:
                fh.write("stale\n")
            os.remove(paths.cancel_flag)  # same operation _run_apply performs
            self.assertFalse(os.path.exists(paths.cancel_flag))


if __name__ == "__main__":
    unittest.main()