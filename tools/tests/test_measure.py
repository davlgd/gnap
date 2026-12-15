"""Negative controls for workload collection and interpretation."""

from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from tools import measure


class MeasurementTests(unittest.TestCase):
    def test_empty_and_over_budget_samples_cannot_pass(self):
        with self.assertRaisesRegex(ValueError, "empty"):
            measure.distribution([])
        with self.assertRaisesRegex(ValueError, "exceeds"):
            measure.distribution([100] * 18 + [101, 102], limit_ns=100)
        result = measure.distribution(list(range(100, 0, -1)), limit_ns=95)
        self.assertEqual(result, dict(count=100, min=1, max=100, p50=50, p95=95, p99=99))

    def test_exact_test_and_each_observation_are_required(self):
        valid = (
            "test sample_downstream ... ok\nsample derivation 706 10\nsample downstream 713 20\n"
            "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 1 filtered out"
        )
        self.assertEqual(measure.parse("derivation", valid)["downstream"]["ns"], 20)
        for invalid in (
            valid.replace("1 passed", "11 passed"),
            valid.replace("test sample_downstream", "test another"),
            valid.replace("sample downstream 713 20", ""),
            valid.replace("713 20", "713 0"),
            valid + "\nsample downstream 713 20",
        ):
            with self.assertRaises(ValueError):
                measure.parse("derivation", invalid)

    def test_timeout_and_test_failure_are_distinct(self):
        for failure, message in (
            (subprocess.TimeoutExpired("test", 15), "process timeout"),
            (subprocess.CalledProcessError(101, "test"), "test failure"),
        ):
            with patch.object(measure.subprocess, "run", side_effect=failure):
                self.assertEqual(measure.observe("file_profile", "test"), {"error": message})

    def test_one_failed_warmup_invalidates_the_batch(self):
        with patch.object(measure, "observe", side_effect=[
            {"error": "process timeout"}, *[{"proof": {"ns": 5, "bytes": 600}}] * (measure.WARMUP + measure.SAMPLES - 1),
        ]):
            result = measure.batch("verify_request", "test", 1)
        self.assertEqual(result["failures"], ["process timeout"])
        self.assertNotIn("latency_ns", result)

    def test_missing_and_contradictory_observations(self):
        for case, valid, extra in [
            ("storage", "cleanup 8 64 0 64 65 2", "cleanup 8 64 1 64 65 2"),
            ("file_profile", "token 2 1080", "token 3 1080"),
        ]:
            base = f"test {measure.CASES[case][0]} ... ok\ntest result: ok. 1 passed; 0 failed; 0 ignored;\n"
            if case == "file_profile":
                base += "sample biscuit 1966 10\n"
            self.assertTrue(measure.parse(case, base + valid))
            for suffix in ("", extra, valid + "\n" + extra):
                with self.assertRaises(ValueError):
                    measure.parse(case, base + suffix)
