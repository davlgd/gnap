import contextlib
from copy import deepcopy
import io
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from tools import check_biscuit as check


COMMIT = "a" * 40
FIRST = b"first-request Ok(()) allowed 8\n"
LAST = b"after-revocation Err(Denied) revoked 5\n"


def invocation(output, status=0):
    return subprocess.CompletedProcess([], status, stdout=output, stderr=b"private-marker")


class BiscuitReplayTests(unittest.TestCase):
    def setUp(self):
        self.checkout = self.enterContext(patch.object(check.measure, "peer_checkout", return_value=COMMIT))

    def test_retains_phase_and_time_even_when_later_runs_pass(self):
        for result, step in [
            (b"first-request Err(Denied) unreached 9\n", "first-request"),
            (b"first-request Err(Denied) allowed 9\n", "first-request"),
            (FIRST + b"after-revocation Ok(()) allowed 9\n", "after-revocation"),
            (FIRST + b"after-revocation Err(Denied) unreached 9\n", "after-revocation"),
        ]:
            with self.subTest(result=result), patch.object(check, "build", return_value="example"), \
                    patch.object(check.subprocess, "run", side_effect=[
                        invocation(result, 101), *[invocation(FIRST + LAST) for _ in range(3)]
                    ]), patch.object(check.measure, "observe", return_value={"biscuit": {"ns": 1}}):
                stream = io.StringIO()
                with contextlib.redirect_stdout(stream):
                    self.assertFalse(check.repeat("work", 2, COMMIT))
                self.assertNotIn("private-marker", stream.getvalue())
                rows = [json.loads(line) for line in stream.getvalue().splitlines()]
                self.assertEqual(len(rows), 6)
                self.assertEqual(rows[0]["error"], "unexpected phase or result")
                self.assertEqual(rows[0]["phases"][-1]["phase"], step)
                self.assertEqual(rows[0]["phases"][-1]["ns"], 9)
                self.assertEqual(rows[0]["phases"][-1]["live"], result.split()[-2].decode())
                self.assertEqual(rows[0]["phases"][-1]["result"], result.split()[-3].decode())
                self.assertEqual(rows[0]["exit"], 101)
                self.assertFalse(any("error" in row for row in rows[1:]))

    def test_incomplete_contradictory_or_unrecognized_observations(self):
        for output, status, reason in [
            (FIRST, 0, "incomplete example"),
            (LAST + FIRST, 0, "unexpected phase or result"),
            (FIRST + LAST, 1, "example failed"),
            (FIRST + b"private-marker", 0, "unexpected output"),
            (FIRST + LAST + b"private-marker", 0, "unexpected output"),
            (FIRST + LAST + LAST, 0, "unexpected output"),
            (FIRST + b"after-revocation Err(Denied) duplicate 17\n", 0, "unexpected phase or result"),
        ]:
            with self.subTest(output=output, status=status), \
                    patch.object(check.subprocess, "run", return_value=invocation(output, status)):
                report = check.example("example")
                self.assertEqual(report["error"], reason)
                self.assertNotIn("private-marker", json.dumps(report))

    def test_launch_failure_omits_system_diagnostics(self):
        with patch.object(check.subprocess, "run", side_effect=OSError("private-marker")):
            self.assertEqual(check.example("example"), {"error": "launch failure"})

    def test_timeout_keeps_completed_phase(self):
        timeout = subprocess.TimeoutExpired("example", 15, output=FIRST, stderr=b"private-marker")
        with patch.object(check.subprocess, "run", side_effect=timeout):
            result = check.example("example")
            self.assertEqual(result["exit"], "timeout")
            self.assertEqual(result["phases"][0]["phase"], "first-request")
            self.assertEqual(result["error"], "incomplete example")
            self.assertNotIn("private-marker", json.dumps(result))

    def test_artifacts_match_the_profile_source_and_private_target(self):
        directory = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        for profile, sample in (("dev", False), ("release", False), ("release", True)):
            kind, name = ("test", "file_profile") if sample else ("example", "file_access")
            source = check.measure.ROOT / "crates/gnap-biscuit" / (kind + "s") / (name + ".rs")
            binary = directory / name
            artifact = {
                "reason": "compiler-artifact", "executable": str(binary),
                "target": {"kind": [kind], "name": name, "src_path": str(source)},
                "profile": {"opt_level": "0" if profile == "dev" else "3", "test": sample},
            }

            def build(*items):
                output = "\n".join(map(json.dumps, items))
                with patch.object(check.measure, "command", return_value=output):
                    return check.build(directory, profile, sample)

            other = {"reason": "build-finished", "success": True}
            self.assertEqual(build(artifact, other), binary)
            for items in [(other,), (artifact, artifact)]:
                with self.assertRaisesRegex(ValueError, "expected one artifact"):
                    build(*items)
            for section, field, bad in [
                ("profile", "opt_level", "3" if profile == "dev" else "0"),
                ("profile", "test", not sample),
                ("profile", "test", int(sample)),
                ("target", "src_path", str(source.with_name("another.rs"))),
                ("target", "kind", ["bin"]),
                ("target", "name", "another"),
                (None, "executable", str(directory.parent / name)),
            ]:
                altered = deepcopy(artifact)
                (altered[section] if section else altered)[field] = bad
                reason = "expected one artifact" if field in ("kind", "name") else "unexpected artifact"
                with self.subTest(profile=profile, sample=sample, field=field, bad=bad):
                    with self.assertRaisesRegex(ValueError, reason):
                        build(altered)

    def test_failed_build_produces_a_failed_row_without_running_a_trial(self):
        stream = io.StringIO()
        with (contextlib.redirect_stdout(stream), patch.object(check, "example") as example,
              patch.object(check.measure, "observe") as observe,
              patch.object(check.measure, "command", side_effect=[
                  "", subprocess.CalledProcessError(101, "cargo"), OSError("private-marker")])):
            self.assertFalse(check.repeat("work", 1, COMMIT))
        example.assert_not_called()
        observe.assert_not_called()
        self.assertEqual([json.loads(line) for line in stream.getvalue().splitlines()], [
            {"case": "file_access", "profile": "dev", "error": "build failed"},
            {"case": "file_access", "profile": "release", "error": "build failed"},
            {"case": "sample_biscuit", "profile": "release", "error": "build failed"},
        ])

    def run_main(self, repeat):
        with (patch.object(check.measure, "install_exit_handlers") as install,
              patch.object(check.measure, "command", return_value="version"),
              patch.object(check, "repeat", side_effect=repeat)):
            self.output = io.StringIO()
            with contextlib.redirect_stdout(self.output):
                status = check.main(["--count", "2"])
            install.assert_called_once_with()
            return status

    def test_revision_and_build_names_without_values(self):
        with patch.dict(os.environ, {"RUSTFLAGS": "private-marker", "CARGO_TARGET_DIR": "ignored"}, clear=True):
            self.assertEqual(self.run_main(lambda *_: True), 0)
        header = json.loads(self.output.getvalue())
        self.assertEqual(header["commit"], COMMIT)
        self.assertEqual(header["build_environment_names"], ["RUSTFLAGS"])
        self.assertEqual(header["count"], 2)
        self.assertNotIn("private-marker", self.output.getvalue())

    def test_header_identifies_the_measurement_host(self):
        with (patch.object(check.measure.sys, "platform", "linux"),
              patch.object(check.measure.platform, "system", return_value="Linux"),
              patch.object(check.measure.platform, "release", return_value="6.8"),
              patch.object(check.measure.platform, "machine", return_value="x86_64"),
              patch.object(check.measure.platform, "processor", return_value="Fixture CPU"),
              patch.object(os, "cpu_count", return_value=12)):
            self.assertEqual(self.run_main(lambda *_: True), 0)
        header = json.loads(self.output.getvalue())
        self.assertEqual(header.get("platform"), ["Linux", "6.8", "x86_64"])
        self.assertEqual(header.get("cpu"), "Fixture CPU")
        self.assertEqual(header.get("logical_cpus"), 12)

    def test_changed_checkout_invalidates_the_result_even_after_success(self):
        self.checkout.side_effect = [COMMIT, "b" * 40]
        with self.assertRaisesRegex(ValueError, "sources changed"):
            self.run_main(lambda *_: True)

    def test_source_change_during_a_build_prevents_running_that_artifact(self):
        self.checkout.side_effect = [COMMIT, "b" * 40]
        with (patch.object(check, "build", return_value="example") as build,
              patch.object(check, "example") as example, self.assertRaisesRegex(ValueError, "sources changed")):
            check.repeat("work", 1, COMMIT)
        build.assert_called_once_with("work", "dev", False)
        example.assert_not_called()

    def test_interruption_unwinds_the_private_build_directory(self):
        signals = type(check.measure.exits)()
        paths = []

        def interrupt(work, count, commit):
            paths.append(Path(work))
            self.assertTrue(paths[0].is_dir())
            signals.stop(15, None)
            self.fail("interruption ignored")

        with patch.object(check.measure, "exits", signals), self.assertRaises(SystemExit) as caught:
            self.run_main(interrupt)
        self.assertEqual(caught.exception.code, 143)
        self.assertFalse(paths[0].exists())
