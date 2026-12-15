"""Negative controls for workload collection and interpretation."""

from contextlib import redirect_stdout
import copy
import io
import json
import os
from pathlib import Path
import tempfile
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
        for failure, expected in (
            (subprocess.TimeoutExpired("test", 15), {"error": "process timeout"}),
            (subprocess.CalledProcessError(101, "test"), {"error": "test failure", "exit": 101}),
            (OSError(2, "absent"), {"error": "launch failure", "errno": 2}),
        ):
            with patch.object(measure.subprocess, "run", side_effect=failure):
                self.assertEqual(measure.observe("file_profile", "test"), expected)

    def test_one_failed_warmup_invalidates_the_batch(self):
        with patch.object(measure, "observe", side_effect=[
            {"error": "process timeout"}, *[{"proof": {"ns": 5, "bytes": 600}}] * (measure.WARMUP + measure.SAMPLES - 1),
        ]) as observe:
            result = measure.batch("verify_request", "test", 1)
        observe.assert_called_once()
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

    def test_build_checks_sources_profiles_and_execution_directory(self):
        def artifact(name, directory):
            role = {"authorize": "rs", "file_profile": "biscuit", "verify_request": "crypto"}.get(name, "as")
            source = measure.ROOT / "crates" / f"gnap-{role}" / "tests" / f"{name}.rs"
            return {"reason": "compiler-artifact", "executable": str(directory / name),
                    "target": {"name": name, "kind": ["test"], "src_path": str(source)},
                    "profile": {"test": True, "opt_level": "3"}}

        with tempfile.TemporaryDirectory() as root:
            directory = Path(root)
            artifacts = [artifact(name, directory) for name in measure.CASES]

            def build(rows):
                lines = "\n".join(map(json.dumps, rows))
                with patch.object(measure, "command", return_value=lines) as command:
                    result = measure.build(root)
                for key in ("CARGO_BUILD_BUILD_DIR", "CARGO_TARGET_DIR"):
                    self.assertEqual(command.call_args.kwargs["env"][key], root)
                return result

            self.assertEqual(set(build(artifacts)), set(measure.CASES))
            for group, key, value in [
                ("profile", "opt_level", "0"), ("profile", "test", False),
                ("target", "src_path", str(directory / "foreign.rs")),
                (None, "executable", str(directory.parent / "other")),
            ]:
                bad = copy.deepcopy(artifacts)
                (bad[0][group] if group else bad[0])[key] = value
                with self.assertRaisesRegex(ValueError, "unexpected test artifact"):
                    build(bad)
            with self.assertRaisesRegex(ValueError, "duplicate"):
                build(artifacts + [artifacts[0]])
            with self.assertRaisesRegex(ValueError, "incomplete"):
                build(artifacts[1:])

    def test_invalid_output_preserves_only_a_fixed_reason(self):
        job = subprocess.CompletedProcess([], 0, "private text")
        with patch.object(measure.subprocess, "run", return_value=job):
            self.assertEqual(measure.observe("file_profile", "test"), {
                "error": "invalid output", "reason": "test was not executed exactly once",
            })

    def test_sample_failures_stop_the_batch_and_discard_the_distribution(self):
        valid = {"biscuit": {"ns": 1500, "bytes": 2000, "decoded_bytes": 1100}}
        for bad, reason in [
            ({"error": "test failure"}, "test failure"),
            ({"biscuit": dict(valid["biscuit"], bytes=2001)}, "biscuit: inconsistent input sizes"),
            ({"biscuit": dict(valid["biscuit"], decoded_bytes=1101)}, "biscuit: inconsistent input sizes"),
        ]:
            with patch.object(measure, "observe", side_effect=[valid] * measure.WARMUP + [bad] * measure.SAMPLES):
                result = measure.batch("file_profile", "fixture", 1)
            self.assertEqual(len(result["samples"]), 1)
            self.assertEqual(result["failures"], [reason])
            self.assertNotIn("latency_ns", result)

    def test_collector_applies_optional_budget_and_attributes_the_run(self):
        def collect(args, revisions):
            out = io.StringIO()
            sample = {"biscuit": {"ns": 2000, "bytes": 1966, "decoded_bytes": 1080}}
            with (patch.object(measure, "checkout", side_effect=revisions),
                  patch.object(measure, "command", return_value="version"),
                  patch.object(measure, "build", return_value={"file_profile": "test"}),
                  patch.object(measure, "observe", return_value=sample),
                  patch.object(measure.sys, "platform", "linux"),
                  patch.object(measure.platform, "processor", return_value=""),
                  patch.object(measure.platform, "machine", return_value="fixture"),
                  patch.dict(os.environ, {"RUSTFLAGS": "private text"}),
                  redirect_stdout(out)):
                code = measure.main(args)
            self.assertNotIn("private text", out.getvalue())
            return code, json.loads(out.getvalue())

        for limit, expected in [(1, 1), (2, 0)]:
            code, report = collect(["--biscuit-p95-us", str(limit)], ["same", "same"])
            self.assertEqual(code, expected)
            self.assertEqual(report["ok"], expected == 0)
            self.assertEqual(report["biscuit_p95_ns"], limit * 1000)
            self.assertEqual(report["cpu"], "fixture")
            self.assertIn("RUSTFLAGS", report["build_environment_names"])
            for name in ("file_profile", "repeat", "parallel"):
                run = report["runs"][name]
                self.assertEqual(run["failures"], ["p95 exceeds limit"] if expected else [])
                self.assertEqual(len(run["samples"]), measure.SAMPLES * run["workers"])
        with self.assertRaisesRegex(ValueError, "sources changed"):
            collect([], ["first", "second"])
