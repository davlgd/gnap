"""Negative controls for workload collection and interpretation."""

from contextlib import redirect_stderr, redirect_stdout
import copy
import io
import json
import os
from pathlib import Path
import signal
import tempfile
from threading import Lock
import subprocess
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from tools import measure


class MeasurementTests(unittest.TestCase):
    def test_distribution_requires_samples_and_uses_nearest_rank(self):
        for values in ([], [0], [-1], [1.5], [True]):
            with self.assertRaisesRegex(ValueError, "empty or invalid sample"):
                measure.distribution(values)
        result = measure.distribution(list(range(100, 0, -1)))
        self.assertEqual(result, dict(count=100, min=1, max=100, p50=50, p95=95, p99=99))

    def test_exact_test_and_each_observation_are_required(self):
        valid = (
            "test sample_downstream ... ok\nsample derivation 706 10\nsample downstream 713 20\n"
            "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 1 filtered out"
        )
        self.assertEqual(measure.parse("derivation", valid)["downstream"]["ns"], 20)
        execution = "test was not executed exactly once"
        rows = "missing, duplicate or unexpected sample"
        numbers = "invalid input size or duration"
        for invalid, reason in (
            (valid.replace("1 passed", "11 passed"), execution),
            (valid.replace("test sample_downstream", "test another"), execution),
            (valid.replace("sample downstream 713 20", ""), rows),
            (valid.replace("713 20", "713"), rows),
            (valid.replace("derivation 706 10\nsample downstream 713 20",
                           "downstream 713 20\nsample derivation 706 10"), rows),
            (valid.replace("713 20", "713 0"), numbers),
            (valid.replace("713 20", "0 20"), numbers),
            (valid.replace("713 20", "0713 20"), numbers),
            (valid + "\nsample downstream 713 20", rows),
        ):
            with self.assertRaisesRegex(ValueError, reason):
                measure.parse("derivation", invalid)

    def test_invalid_measurement_invalidates_the_distribution(self):
        with patch.object(measure, "observe", return_value={"proof": {"bytes": 600, "ns": 0}}):
            run = measure.batch("verify_request", "test", 1)
        self.assertEqual(run["failures"], ["empty or invalid sample"])
        self.assertNotIn("latency_ns", run)

    def test_timeout_and_test_failure_are_distinct(self):
        for failure, expected in (
            (subprocess.TimeoutExpired("test", 15), {"error": "process timeout"}),
            (subprocess.CalledProcessError(101, "test"), {"error": "test failure", "exit": 101}),
            (UnicodeError("fixture"), {"error": "invalid output", "reason": "invalid text"}),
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
                reason = "unexpected cleanup" if case == "storage" else (
                    "invalid token size" if suffix == extra else "unexpected token count")
                with self.assertRaisesRegex(ValueError, reason):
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
                job = subprocess.CompletedProcess([], 0, lines)
                with (patch.dict(os.environ, {"RUSTFLAGS": "fixture"}, clear=True),
                      patch.object(measure, "run_process", return_value=job) as run):
                    result = measure.build(root)
                args = ["cargo", "test", "--release", "--locked", "--no-run",
                        "--message-format=json-render-diagnostics"]
                for package in ("gnap-rs", "gnap-as", "gnap-biscuit", "gnap-crypto"):
                    args.extend(["-p", package])
                for name in measure.CASES:
                    args.extend(["--test", name])
                env = {"RUSTFLAGS": "fixture", "CARGO_TARGET_DIR": root, "CARGO_BUILD_BUILD_DIR": root}
                run.assert_called_once_with(tuple(args), cwd=measure.ROOT, env=env, encoding="utf-8", timeout=None)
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

    def test_failed_build_propagates_the_compiler_exit(self):
        failed = subprocess.CompletedProcess(["cargo", "test"], 101, "")
        with patch.object(measure, "run_process", return_value=failed):
            with self.assertRaises(subprocess.CalledProcessError) as raised:
                measure.command("cargo", "test", env={})
        self.assertEqual(raised.exception.returncode, 101)

    def test_invalid_output_preserves_only_a_fixed_reason(self):
        job = subprocess.CompletedProcess([], 0, "private text")
        with patch.object(measure.subprocess, "run", return_value=job) as run:
            self.assertEqual(measure.observe("file_profile", "test"), {
                "error": "invalid output", "reason": "test was not executed exactly once",
            })
        self.assertEqual(measure.TIMEOUT, 15)
        run.assert_called_once_with(
            ["test", "--exact", "sample_biscuit", "--show-output", "--test-threads=1"],
            cwd=measure.ROOT, text=True, capture_output=True, timeout=15, check=True,
        )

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

    def test_failed_parallel_wave_records_both_workers_and_stops(self):
        lock = Lock()
        calls = 0

        def observe(*_):
            nonlocal calls
            with lock:
                calls += 1
                if calls == 2 * measure.WARMUP + 1:
                    return {"error": "process timeout"}
            return {"proof": {"ns": 5000, "bytes": 600}}

        with patch.object(measure, "observe", side_effect=observe):
            report = measure.batch("verify_request", "test", 2)
        self.assertEqual(calls, 2 * measure.WARMUP + 2)
        self.assertCountEqual(report["samples"], [
            {"error": "process timeout"}, {"proof": {"ns": 5000, "bytes": 600}},
        ])
        self.assertEqual(report["failures"], ["process timeout"])
        self.assertNotIn("latency_ns", report)

    def collect(self, args, revisions=("same", "same"), host="linux", failure=None, changes=None):
        def command(*args):
            if args[0] == "sysctl":
                raise failure
            return "version"

        lock = Lock()
        warmups = 0

        def observe(case, _):
            nonlocal warmups
            with lock:
                warm = warmups > 0
                warmups -= int(warm)
            if case == "verify_request":
                return {"proof": {"ns": 9000 if warm else 5000, "bytes": 600}}
            sample = {"biscuit": {"ns": 9000 if warm else 2000, "bytes": 1966, "decoded_bytes": 1080}}
            change = (changes or {}).get(len(batches))
            if change == "timeout":
                return {"error": "process timeout"}
            if change:
                sample["biscuit"][change] += 1
            return sample

        cases = {name: measure.CASES[name] for name in ("verify_request", "file_profile")}
        batches = []
        batch = measure.batch

        def record(*args):
            nonlocal warmups
            warmups = measure.WARMUP * args[2]
            batches.append((args[0], args[2]))
            return batch(*args)

        out = io.StringIO()
        with (patch.object(measure, "peer_checkout", side_effect=revisions),
              patch.object(measure, "CASES", cases),
              patch.object(measure, "batch", side_effect=record),
              patch.object(measure, "command", side_effect=command) as commands,
              patch.object(measure, "build", return_value={"file_profile": "test", "verify_request": "proof"}),
              patch.object(measure, "observe", side_effect=observe),
              patch.object(measure.sys, "platform", host),
              patch.object(measure.platform, "processor", return_value="arm" if host == "darwin" else ""),
              patch.object(measure.platform, "machine", return_value="fixture"),
              patch.dict(os.environ, {"RUSTFLAGS": "private text"}),
              redirect_stdout(out)):
            code = measure.main(args)
        self.assertEqual(batches, [("verify_request", 1), ("file_profile", 1),
                                   ("file_profile", 1), ("file_profile", 2)])
        if host == "darwin":
            commands.assert_any_call("sysctl", "-n", "machdep.cpu.brand_string")
        self.assertNotIn("private text", out.getvalue())
        return code, json.loads(out.getvalue())

    def test_collector_applies_optional_budget_and_attributes_the_run(self):
        for limit, expected in [(None, 0), (1, 1), (2, 0)]:
            code, report = self.collect(["--biscuit-p95-us", str(limit)] if limit else [])
            self.assertEqual(code, expected)
            self.assertEqual(report["ok"], expected == 0)
            self.assertEqual(report["biscuit_p95_ns"], limit * 1000 if limit else None)
            self.assertEqual(report["cpu"], "fixture")
            self.assertIn("RUSTFLAGS", report["build_environment_names"])
            proof = report["runs"]["verify_request"]
            self.assertEqual(proof["failures"], [])
            self.assertEqual(proof["latency_ns"]["proof"]["p95"], 5000)
            for name, run in report["runs"].items():
                key = "proof" if name == "verify_request" else "biscuit"
                self.assertEqual(len(run["warmup"]), measure.WARMUP * run["workers"])
                self.assertTrue(all(row[key]["ns"] == 9000 for row in run["warmup"]))
                self.assertEqual(run["latency_ns"][key]["count"], measure.SAMPLES * run["workers"])
                self.assertEqual(run["latency_ns"][key]["max"], 5000 if key == "proof" else 2000)
            for name in ("file_profile", "repeat", "parallel"):
                run = report["runs"][name]
                self.assertEqual(run["failures"], ["p95 exceeds limit"] if expected else [])
                self.assertEqual(run["latency_ns"]["biscuit"]["p95"], 2000)
                self.assertEqual(len(run["samples"]), measure.SAMPLES * run["workers"])
        with self.assertRaisesRegex(ValueError, "sources changed"):
            self.collect([], ["first", "second"])
        with self.assertRaisesRegex(ValueError, "sources changed during the run"):
            self.collect([], ["first", measure.EvidenceError("dirty")])
        errors = io.StringIO()
        with redirect_stderr(errors), self.assertRaises(SystemExit) as invalid:
            self.collect(["--biscuit-p95-us", "0"])
        self.assertEqual(invalid.exception.code, 2)
        self.assertIn("must be positive", errors.getvalue())

    def test_biscuit_batches_must_use_matching_input_and_decoded_sizes(self):
        # The proof batch precedes the three Biscuit batches in this fixture.
        for index, name in [(3, "repeat"), (4, "parallel")]:
            for field in ("bytes", "decoded_bytes"):
                with self.subTest(batch=name, field=field):
                    code, report = self.collect([], changes={index: field})
                    self.assertEqual(code, 1)
                    self.assertFalse(report["ok"])
                    failed = {k: v["failures"] for k, v in report["runs"].items() if v["failures"]}
                    self.assertEqual(failed, {name: ["biscuit: input sizes differ across batches"]})
        code, report = self.collect(["--biscuit-p95-us", "1"], changes={2: "timeout", 4: "bytes"})
        self.assertEqual(code, 1)
        self.assertEqual(report["runs"]["file_profile"]["failures"], ["process timeout"])
        self.assertEqual(report["runs"]["repeat"]["failures"], ["p95 exceeds limit"])
        self.assertEqual(report["runs"]["parallel"]["failures"],
                         ["p95 exceeds limit", "biscuit: input sizes differ across batches"])

    def test_restricted_cpu_metadata_uses_machine_architecture(self):
        for error in (OSError("missing"), subprocess.CalledProcessError(1, "sysctl")):
            code, report = self.collect([], host="darwin", failure=error)
            self.assertEqual(code, 0)
            self.assertEqual(report["cpu"], "fixture")

    def test_workload_report_preserves_the_host_and_run_metadata(self):
        with (patch.object(measure.platform, "system", return_value="Linux"),
              patch.object(measure.platform, "release", return_value="6.8"),
              patch.object(os, "cpu_count", return_value=16), patch.dict(os.environ, clear=True)):
            code, report = self.collect(["--biscuit-p95-us", "5"])
        self.assertEqual(code, 0)
        self.assertEqual(set(report.pop("runs")), {"verify_request", "file_profile", "repeat", "parallel"})
        self.assertEqual(report, {
            "commit": "same", "rustc": "version", "cargo": "version", "profile": "release",
            "platform": ["Linux", "6.8", "fixture"], "cpu": "fixture", "logical_cpus": 16,
            "build_environment_names": ["RUSTFLAGS"], "biscuit_p95_ns": 5000,
            "timeout_seconds": 15, "ok": True,
        })

    def test_macos_uses_the_processor_brand(self):
        with (patch.object(measure.sys, "platform", "darwin"),
              patch.object(measure.platform, "processor", return_value="arm"),
              patch.object(measure, "command", return_value="Fixture CPU") as command):
            self.assertEqual(measure.host_metadata()["cpu"], "Fixture CPU")
        command.assert_called_once_with("sysctl", "-n", "machdep.cpu.brand_string")

    def test_unavailable_processor_and_count(self):
        with (patch.object(measure.sys, "platform", "linux"),
              patch.object(measure.platform, "processor", return_value=""),
              patch.object(measure.platform, "machine", return_value=""),
              patch.object(os, "cpu_count", return_value=None)):
            metadata = measure.host_metadata()
        self.assertEqual(metadata["cpu"], "unknown")
        self.assertIsNone(metadata["logical_cpus"])

    def test_inherited_settings_exclude_overridden_paths(self):
        with patch.dict(os.environ, {"CARGO_TARGET_DIR": "target", "CARGO_BUILD_BUILD_DIR": "build",
                                     "CARGO_INCREMENTAL": "1", "CARGO_PROFILE_RELEASE_LTO": "true"}, clear=True):
            self.assertEqual(measure.build_settings(), ["CARGO_INCREMENTAL", "CARGO_PROFILE_RELEASE_LTO"])

    def test_dirty_inputs_name_the_measurement(self):
        with patch.object(measure, "peer_checkout", side_effect=measure.EvidenceError("peer input")):
            with self.assertRaisesRegex(ValueError, "commit the sources.*before measuring"):
                measure.checkout()

    @unittest.skipUnless(os.name == "posix", "requires POSIX exit signals")
    def test_interrupt_stops_the_build_wait_or_the_first_sampling_wave(self):
        program = """
import os, signal, sys, threading
from tools import measure
phase = sys.argv.pop()
signum = int(sys.argv.pop())
signal.signal(signum, signal.SIG_DFL)
handled = threading.Event()
stop = measure.exits.stop
def acknowledge(number, frame):
    try:
        stop(number, frame)
    finally:
        handled.set()
measure.exits.stop = acknowledge
def interrupt(directory):
    print(directory, flush=True)
    if phase == "build":
        with measure.exits.defer(False):
            signal.raise_signal(signum)
            print("continued building", flush=True)
    return {"file_profile": "fixture"}
def observe(*_):
    print("sample", flush=True)
    os.kill(os.getpid(), signum)
    assert handled.wait(timeout=5)
    return {"biscuit": {"ns": 1, "bytes": 2}}
measure.checkout = lambda: "fixture"
measure.command = lambda *args: "fixture"
measure.CASES = {"file_profile": measure.CASES["file_profile"]}
measure.build = interrupt
measure.observe = observe
sys.exit(measure.cli())
"""
        for signum in (signal.SIGTERM, signal.SIGHUP):
            for phase in ("build", "sampling"):
                with self.subTest(signal=signum, phase=phase), tempfile.TemporaryDirectory() as root:
                    result = subprocess.run(
                        [sys.executable, "-B", "-c", program, str(int(signum)), phase],
                        cwd=measure.ROOT, capture_output=True, text=True, timeout=15,
                        env={**os.environ, "TMPDIR": root},
                    )
                    self.assertEqual(result.returncode, 128 + signum, result.stderr)
                    directory, *events = result.stdout.splitlines()
                    self.assertEqual(events, [] if phase == "build" else ["sample"])
                    path = Path(directory)
                    self.assertEqual(path.parent.resolve(), Path(root).resolve())
                    self.assertTrue(path.name.startswith("gnap-workload-"))
                    self.assertFalse(path.exists())
