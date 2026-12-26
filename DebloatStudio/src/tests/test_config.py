"""Tests for config path resolution and settings validation."""
import json
import os
import tempfile
import unittest
from unittest import mock

from debloat_studio import config


class CleanSettingsTests(unittest.TestCase):
    def test_garbage_returns_defaults(self):
        for bad in (None, [], "x", 42, True):
            self.assertEqual(config.clean_settings(bad), config.DEFAULT_SETTINGS)

    def test_valid_merge(self):
        out = config.clean_settings({"apply": {"logLevel": "VERBOSE", "keepRecentRuns": 3}})
        self.assertEqual(out["apply"]["logLevel"], "verbose")
        self.assertEqual(out["apply"]["keepRecentRuns"], 3)
        self.assertFalse(out["apply"]["prepareOnly"])

    def test_invalid_values_fall_back(self):
        out = config.clean_settings({"apply": {
            "logLevel": "loud", "keepRecentRuns": 9999, "prepareOnly": "yes"}})
        self.assertEqual(out["apply"]["logLevel"], "standard")
        self.assertEqual(out["apply"]["keepRecentRuns"], 100)  # clamped
        self.assertFalse(out["apply"]["prepareOnly"])

    def test_bool_not_int(self):
        out = config.clean_settings({"apply": {"keepRecentRuns": True}})
        self.assertEqual(out["apply"]["keepRecentRuns"], 10)

    def test_ui_section(self):
        out = config.clean_settings({"ui": {"pageSize": 50, "defaultVerdictFilter": "hold"}})
        self.assertEqual(out["ui"]["pageSize"], 50)
        self.assertEqual(out["ui"]["defaultVerdictFilter"], "hold")
        out2 = config.clean_settings({"ui": {"pageSize": 1, "defaultVerdictFilter": "nope"}})
        self.assertEqual(out2["ui"]["pageSize"], 10)  # clamped low
        self.assertEqual(out2["ui"]["defaultVerdictFilter"], "review")


class PathsTests(unittest.TestCase):
    def test_env_home_override(self):
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.dict(os.environ, {"DEBLOAT_STUDIO_HOME": tmp}, clear=False):
                paths = config.Paths(program=r"C:\does\not\matter")
                self.assertEqual(os.path.abspath(paths.home), os.path.abspath(tmp))

    def test_ensure_creates_dirs(self):
        with tempfile.TemporaryDirectory() as tmp:
            paths = config.Paths(home=tmp, program=tmp)
            paths.ensure()
            for d in (paths.data, paths.raw, paths.runtime, paths.logs,
                      paths.submissions, paths.backups):
                self.assertTrue(os.path.isdir(d), d)

    def test_settings_roundtrip(self):
        with tempfile.TemporaryDirectory() as tmp:
            paths = config.Paths(home=tmp, program=tmp)
            paths.ensure()
            self.assertEqual(paths.load_settings(), config.DEFAULT_SETTINGS)
            saved = paths.save_settings({"apply": {"logLevel": "verbose", "keepRecentRuns": 5}})
            self.assertEqual(saved["apply"]["logLevel"], "verbose")
            reloaded = paths.load_settings()
            self.assertEqual(reloaded["apply"]["keepRecentRuns"], 5)
            with open(paths.settings_file, "r", encoding="utf-8") as fh:
                self.assertEqual(json.load(fh)["schemaVersion"], 1)

    def test_corrupt_settings_falls_back(self):
        with tempfile.TemporaryDirectory() as tmp:
            paths = config.Paths(home=tmp, program=tmp)
            paths.ensure()
            with open(paths.settings_file, "w", encoding="utf-8") as fh:
                fh.write("{not json")
            self.assertEqual(paths.load_settings(), config.DEFAULT_SETTINGS)


if __name__ == "__main__":
    unittest.main()