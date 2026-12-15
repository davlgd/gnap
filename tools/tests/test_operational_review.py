"""Successful operations cannot stand in for recovery or cleanup."""

import copy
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
