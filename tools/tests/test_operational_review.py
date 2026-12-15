"""Successful operations cannot stand in for recovery or cleanup."""

import copy
from contextlib import redirect_stderr
import io
import subprocess
from unittest.mock import patch
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from tools import operational_review as review


class OperationalReviewTests(unittest.TestCase):
    def setUp(self):
        observations = {}
        for label, (_, name) in review.CHECKS.items():
            output = (f"running 1 test\ntest {name} ... ok\n\n"
                      "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 1 filtered out; finished in 0.02s")
            observations[label] = {"exit": 0, "stdout": output}
        self.report = {"revision": "local", "observations": observations}
        review.verify(self.report, "local")

    def test_missing_cleanup_or_recovery_invalidates_the_review(self):
        for label in ("cleanup", "recovery"):
            report = copy.deepcopy(self.report)
            del report["observations"][label]
            with self.assertRaisesRegex(ValueError, "operational observations"):
                review.verify(report, "local")

    def test_substituted_or_failed_observation_cannot_pass(self):
        with self.assertRaisesRegex(ValueError, "different source"):
            review.verify(self.report, "different")
        records = self.report["observations"]
        records["cleanup"] = records["approval"]
        with self.assertRaisesRegex(ValueError, "Wrong or missing"):
            review.verify(self.report, "local")
        records["approval"]["exit"] = 1
        with self.assertRaisesRegex(ValueError, "Cargo failed"):
            review.verify(self.report, "local")

    def test_inventory(self):
        self.assertEqual(set(review.CHECKS), {
            "approval", "cleanup", "recovery", "receipt", "resource", "interrupt",
            "registration", "downstream", "identity", "secondary", "workbench", "outage",
        })

    def test_collection_retains_local_diagnostics_and_cleans_the_directory(self):
        for result in (subprocess.CompletedProcess([], 101, "failed assertion"),
                       subprocess.TimeoutExpired("cargo", 600, output=b"failed assertion")):
            errors = io.StringIO()
            with patch.object(review, "run_process", side_effect=[result]) as run, redirect_stderr(errors):
                with self.assertRaises((ValueError, subprocess.TimeoutExpired)):
                    review.collect("local")
            self.assertIn("failed assertion", errors.getvalue())
            env = run.call_args.kwargs["env"]
            self.assertEqual(env["CARGO_TARGET_DIR"], env["TMPDIR"])
            self.assertFalse(Path(env["TMPDIR"]).exists())

    def test_verification_does_not_repeat_input_diagnostics(self):
        self.report["observations"]["cleanup"]["stdout"] = "private diagnostic"
        errors = io.StringIO()
        with redirect_stderr(errors), self.assertRaises(ValueError):
            review.verify(self.report, "local")
        self.assertEqual(errors.getvalue(), "")
