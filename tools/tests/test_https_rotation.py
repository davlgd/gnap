"""Verify the published dependencies, reused source files and supervisor."""

from contextlib import redirect_stdout
from io import StringIO
import json
from pathlib import Path
import signal
import subprocess
import tempfile
import tomllib
import unittest
from unittest.mock import Mock, call, patch

from tools import check_https_rotation as check


class Rotation(unittest.TestCase):
    def setUp(self):
        self.stop = self.enterContext(patch("os.killpg", create=True))

    def test_published_sdk_and_actual_adapters(self):
        project = check.recipe()
        deps = tomllib.loads(project.manifest)["dependencies"]
        self.assertEqual(deps["gnap"]["version"], "=" + check.PUBLISHED[-1])
        for name in ("gnap-as", "gnap-core", "gnap-types"):
            self.assertEqual(deps[name], "=" + check.PUBLISHED[-1])
        originals = {
            "checkpoint.rs": "compatibility/restart/store.rs",
            "sqlite.rs": "compatibility/reservations/sqlite.rs",
        }
        for name in ("https.rs", "worker.rs", "transport.rs", "messages.rs"):
            originals[name] = "starters/https/src/" + name
        for copy, source in originals.items():
            self.assertEqual(project.sources[copy].encode(), (check.ROOT / source).read_bytes())

    def test_exercise_each_path_once_on_the_fresh_executable(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            package = root / check.CONSUMER
            binary = root / "target/debug" / check.CONSUMER
            (package / "src").mkdir(parents=True)
            (package / "Cargo.lock").write_text("sample")
            for name, text in check.recipe().sources.items():
                (package / "src" / name).write_text(text)
            builder = Mock(work=root)
            builder.start.return_value = package, 9
            artifact = json.dumps({
                "reason": "compiler-artifact", "fresh": False, "executable": str(binary),
                "manifest_path": str(package / "Cargo.toml"), "target": {"name": check.CONSUMER},
            })
            cases = check.TESTS["https"] - {"signed_requests_revocation_and_lost_grant"}
            self.assertEqual(len(cases), 6)
            logs = "".join(f"test {test} ... ok\n" for test in sorted(cases))
            logs += "test result: ok. 6 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out;"
            builder.run.side_effect = ["", logs, artifact, "", logs.replace("signed_content", "different")]
            with patch.object(check, "run_case") as launch, redirect_stdout(StringIO()):
                check.check(builder)
                expected = ("disabled", "refused", "allowed", "reopen-before", "reopen-after",
                            "restart-before", "restart-after")
                self.assertEqual(launch.call_args_list, [call(binary, root, case) for case in expected])
                with self.assertRaisesRegex(ValueError, "incomplete exercise"):
                    check.check(builder)
                (package / "src/https.rs").write_text("different")
                with self.assertRaisesRegex(ValueError, "Unexpected staged source https.rs"):
                    check.check(builder)
                self.assertEqual(launch.call_count, len(expected))

    def test_wrong_output_diagnostics_and_crashes_stay_private(self):
        success = (check.CASES["allowed"] + "\n").encode()
        for code, output, error in ((0, success.replace(b"rows=4", b"rows=2"), b""),
                                    (0, b"private", b""), (0, success, b"private"),
                                    (1, success, b""), (0, (check.CASES["refused"] + "\n").encode(), b"")):
            with tempfile.TemporaryDirectory() as directory, patch.object(subprocess, "Popen") as start:
                child = start.return_value.__enter__.return_value
                child.returncode = code
                child.communicate.return_value = output, error
                with self.assertRaisesRegex(ValueError, "^allowed: missing successful HTTPS exercise$"):
                    check.run_case("binary", Path(directory), "allowed")

    def test_each_outcome_has_a_distinct_transcript(self):
        self.assertEqual(len(set(check.CASES.values())), 7)
        with tempfile.TemporaryDirectory() as directory, patch.object(subprocess, "Popen") as start:
            child = start.return_value.__enter__.return_value
            child.returncode = 0
            child.communicate.return_value = b"advertised=true rows=4 lost=false revision=1 restarted=false\n", b""
            with redirect_stdout(StringIO()) as log:
                check.run_case("binary", Path(directory), "allowed")
            self.assertEqual(log.getvalue(), "allowed passed\n")

    def test_interrupt_stops_the_group_and_reaps_the_driver_before_cleanup(self):
        for error in (KeyboardInterrupt(), OSError("pipe failed"), SystemExit(130)):
            with (self.subTest(error=type(error)), tempfile.TemporaryDirectory() as directory,
                  patch.object(subprocess, "Popen") as start):
                child = start.return_value.__enter__.return_value
                child.communicate.side_effect = error
                order = Mock()
                order.attach_mock(self.stop, "stop")
                order.attach_mock(child.wait, "wait")
                with self.assertRaises(type(error)) as raised:
                    check.run_case("binary", Path(directory), "allowed")
                self.assertIs(raised.exception, error)
                self.assertTrue(start.call_args.kwargs["start_new_session"])
                self.assertEqual(order.mock_calls, [call.stop(child.pid, signal.SIGKILL), call.wait()])

    def test_timeout_stops_the_whole_private_group(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(subprocess, "Popen") as start:
            path = Path(directory)
            child = start.return_value.__enter__.return_value
            child.communicate.side_effect = subprocess.TimeoutExpired("private", 1)
            with self.assertRaisesRegex(ValueError, "^allowed: exceeded local deadline$"):
                check.run_case("binary", path, "allowed")
            self.assertTrue(start.call_args.kwargs["start_new_session"])
            self.assertEqual(start.call_args.kwargs["cwd"], path / "allowed")
            self.assertEqual(start.call_args.kwargs["stdin"], subprocess.PIPE)
            child.communicate.assert_called_once_with(input=b"", timeout=check.CASE_SECONDS)
            self.stop.assert_called_once_with(child.pid, signal.SIGKILL)
            child.wait.assert_called_once_with()


if __name__ == "__main__":
    unittest.main()
