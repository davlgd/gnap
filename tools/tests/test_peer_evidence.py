"""Check attribution and exact output before accepting a peer result."""

import contextlib
import io
import json
import os
import signal
import time
import tempfile
import subprocess
import shutil
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from tools.tests.git_fixture import GitTestCase
from tools import peer_evidence as peers


class PeerEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.env = {"os": "test", "node": "v26", "rust": "rustc", "cargo": "cargo"}
        self.name = "c1-rust-client"
        self.sha = "a" * 40
        self.report = peers.record(self.name, self.sha, "passed", self.env)
        self.assertTrue(peers.verify(self.report, self.name, self.sha, self.env))
        self.assertEqual(len(self.report["observed"]), 7)

    def rejected(self):
        with self.assertRaisesRegex(ValueError, "differs"):
            peers.verify(self.report, self.name, self.sha, self.env)

    def test_role_swap(self):
        roles = self.report["peers"]
        roles["client"], roles["as"] = roles["as"], roles["client"]
        self.rejected()

    def test_missing_revision(self):
        del self.report["peers"]["as"]["revision"]
        self.rejected()

    def test_wrong_revision(self):
        self.report["peers"]["client"]["revision"] = "b" * 40
        with self.assertRaisesRegex(peers.EvidenceError, "differs.*revision"):
            peers.verify(self.report, self.name, self.sha, self.env)

    def test_other_environment(self):
        self.report["environment"] = {"os": "other"}
        self.rejected()

    def test_unknown_outcome(self):
        report = peers.record(self.name, self.sha, "success", self.env)
        with self.assertRaisesRegex(peers.EvidenceError, "unknown outcome"):
            peers.verify(report, self.name, self.sha, self.env)

    def test_no_extra_fields(self):
        self.report["trace"] = "synthetic"
        self.rejected()

    def test_no_duplicate_fields(self):
        with self.assertRaisesRegex(ValueError, "duplicate"):
            json.loads('{"outcome":"failed","outcome":"passed"}', object_pairs_hook=peers.unique_fields)

    def test_omitted_case(self):
        self.report["observed"].pop()
        self.rejected()

    def test_non_success_is_not_evidence(self):
        for status in ("unsupported", "unavailable", "failed", "mismatch"):
            record = peers.record(self.name, self.sha, status, self.env)
            self.assertEqual(record["outcome"], status)
            self.assertFalse(peers.verify(record, self.name, self.sha, self.env))
            self.assertEqual(record["observed"], [])

    def test_each_shared_tool_is_required(self):
        complete = dict(self.env, openssl="OpenSSL 3.0.0")
        for name in ("c1-rust-client", "files-node-rs"):
            self.assertTrue(peers.available(name, complete))
            for tool in ("node", "rust", "cargo"):
                with self.subTest(name=name, tool=tool):
                    self.assertFalse(peers.available(name, dict(complete, **{tool: None})))

    def test_only_files_needs_openssl(self):
        for version, supported in ((None, False), ("LibreSSL 3.3.6", False),
                                   ("OpenSSL 1.1.1", False), ("OpenSSL 3.0.0", True)):
            env = dict(self.env, openssl=version)
            for name in ("files-node-rs", "c1-rust-client"):
                usable = name != "files-node-rs" or supported
                output = io.StringIO()
                with (self.subTest(name=name, version=version),
                      patch.object(peers, "checkout", return_value=self.sha),
                      patch.object(peers, "environment", return_value=env),
                      patch.object(peers, "replay", return_value="passed") as replay,
                      patch.object(sys, "argv", ["peer_evidence.py", name]),
                      contextlib.redirect_stdout(output)):
                    self.assertEqual(peers.available(name, env), usable)
                    self.assertEqual(peers.main(), 0 if usable else 1)
                    report = json.loads(output.getvalue())
                    self.assertEqual(report["environment"]["openssl"], version)
                    self.assertEqual(report["outcome"], "passed" if usable else "unavailable")
                    self.assertEqual(peers.verify(report, name, self.sha, env), usable)
                    if usable:
                        replay.assert_called_once_with(name)
                    else:
                        replay.assert_not_called()
                        claimed = peers.record(name, self.sha, "passed", env)
                        with self.assertRaisesRegex(peers.EvidenceError, "required tool"):
                            peers.verify(claimed, name, self.sha, env)

    def test_missing_tool_reports_unavailable(self):
        output = io.StringIO()
        with (tempfile.TemporaryDirectory() as empty,
              patch.dict("os.environ", {"PATH": empty}),
              patch.object(peers, "checkout", return_value=self.sha),
              patch.object(peers, "replay", side_effect=AssertionError("unexpected replay")),
              patch.object(sys, "argv", ["peer_evidence.py", self.name]),
              contextlib.redirect_stdout(output)):
            self.assertEqual(peers.main(), 1)
        report = json.loads(output.getvalue())
        self.assertEqual(report["outcome"], "unavailable")
        self.assertIsNone(report["environment"]["node"])
        self.assertEqual(report["observed"], [])
        with self.assertRaisesRegex(ValueError, "required tool"):
            peers.verify(self.report, self.name, self.sha, report["environment"])

    @patch.object(peers, "run_comparison")
    def test_transcript_and_exit_status(self, run):
        for name in peers.SUITES:
            lines = peers.expected_lines(name)
            proc = run.return_value
            proc.returncode = 0
            proc.stdout = b"".join(lines)
            self.assertEqual(peers.replay(name), "passed")
            for i in range(len(lines)):
                proc.stdout = b"".join(lines[:i] + lines[i+1:])
                self.assertEqual(peers.replay(name), "mismatch")
            proc.stdout = b"".join(reversed(lines))
            self.assertEqual(peers.replay(name), "mismatch")
            proc.stdout = b"".join(lines) + b"unexpected\n"
            self.assertEqual(peers.replay(name), "mismatch")
            proc.stdout = b"".join(lines)
            proc.returncode = 1
            self.assertEqual(peers.replay(name), "failed")
        run.side_effect = FileNotFoundError
        self.assertEqual(peers.replay(self.name), "unavailable")

    @patch.object(peers, "run_comparison")
    @patch.dict("os.environ", {"CARGO_TARGET_DIR": "shared", "CARGO_BUILD_BUILD_DIR": "shared"})
    def test_each_replay_builds_in_an_empty_directory(self, run):
        targets = []

        def observe(*args, **kwargs):
            target = Path(kwargs["env"]["CARGO_TARGET_DIR"]).resolve()
            self.assertEqual(Path(kwargs["env"]["CARGO_BUILD_BUILD_DIR"]).resolve(), target)
            for variable in ("TMPDIR", "TEMP", "TMP"):
                self.assertEqual(Path(kwargs["env"][variable]).resolve(), target)
            self.assertTrue(target.is_dir())
            self.assertFalse(target.is_relative_to(peers.ROOT))
            self.assertEqual(list(target.iterdir()), [])
            self.assertNotIn(target, targets)
            targets.append(target)
            return run.return_value

        run.side_effect = observe
        run.return_value.returncode = 1
        for _ in range(2):
            self.assertEqual(peers.replay(self.name), "failed")
        self.assertEqual(len(targets), 2)
        self.assertTrue(all(not path.exists() for path in targets))

    def test_build_directory_creation_error(self):
        errors = io.StringIO()
        with (patch.object(peers.tempfile, "TemporaryDirectory", side_effect=OSError("private path")),
              patch.object(peers, "run_comparison") as run, contextlib.redirect_stderr(errors)):
            self.assertEqual(peers.replay(self.name), "unavailable")
        run.assert_not_called()
        self.assertEqual(errors.getvalue(), "Unable to create a temporary build directory\n")

    def test_cleanup_error_preserves_result(self):
        with (patch.object(peers.tempfile, "TemporaryDirectory") as directory,
              patch.object(peers, "run_comparison") as run):
            directory.return_value.cleanup.side_effect = OSError("private path")
            run.return_value.stdout = b"".join(peers.expected_lines(self.name))
            for status, expected in ((0, "passed"), (1, "failed")):
                run.return_value.returncode = status
                with contextlib.redirect_stderr(io.StringIO()) as errors:
                    self.assertEqual(peers.replay(self.name), expected)
                self.assertEqual(errors.getvalue(), "Unable to remove the temporary build directory\n")

    def test_environment_changes_before_output(self):
        output = io.StringIO()
        with (patch.object(peers, "checkout", return_value=self.sha),
              patch.object(peers, "environment", side_effect=[self.env, dict(self.env, node="other")]),
              patch.object(peers, "replay", return_value="passed"),
              patch.object(sys, "argv", ["peer_evidence.py", self.name]),
              contextlib.redirect_stdout(output),
              self.assertRaisesRegex(peers.EvidenceError, "environment changed")):
            peers.main()
        self.assertEqual(output.getvalue(), "")

    def test_revision_changes_before_output(self):
        output = io.StringIO()
        with (patch.object(peers, "checkout", side_effect=[self.sha, "b" * 40]),
              patch.object(peers, "environment", return_value=self.env),
              patch.object(peers, "replay", return_value="passed"),
              patch.object(sys, "argv", ["peer_evidence.py", self.name]),
              contextlib.redirect_stdout(output),
              self.assertRaisesRegex(peers.EvidenceError, "checkout changed")):
            peers.main()
        self.assertEqual(output.getvalue(), "")

    def test_cli_verification(self):
        for status in ("passed", "failed", "unavailable", "mismatch", "unsupported"):
            record = peers.record(self.name, self.sha, status, self.env)
            message = json.dumps(record)
            for duplicate in (False, True):
                source = message if not duplicate else '{"outcome":"passed",' + message[1:]
                errors = io.StringIO()
                with (patch.object(peers, "checkout", return_value=self.sha),
                      patch.object(peers, "environment", return_value=self.env),
                      patch.object(sys, "argv", ["peer_evidence.py", self.name, "--verify"]),
                      patch.object(sys, "stdin", io.StringIO(source)),
                      contextlib.redirect_stderr(errors)):
                    if duplicate:
                        with self.assertRaisesRegex(peers.EvidenceError, "duplicate report field"):
                            peers.main()
                    else:
                        self.assertEqual(peers.main(), 0 if status == "passed" else 1)
                        self.assertIn(f"Outcome {status}.", errors.getvalue())

    @patch.object(peers.subprocess, "Popen")
    def test_keep_diagnostics_off_the_report_channel(self, run):
        child = run.return_value.__enter__.return_value
        child.returncode = 1
        child.communicate.return_value = (b"", None)
        with patch.object(peers.os, "killpg", create=True):
            self.assertEqual(peers.replay(self.name), "failed")
        self.assertEqual(run.call_args.kwargs.get("stdout"), subprocess.PIPE)
        self.assertFalse(run.call_args.kwargs.get("capture_output"))
        self.assertIsNone(run.call_args.kwargs.get("stderr"))
        self.assertEqual(run.call_args.kwargs["start_new_session"], peers.os.name == "posix")
        self.assertIsNone(run.call_args.kwargs.get("stdin"))
        child.communicate.assert_called_once_with(input=None, timeout=peers.COMPARISON_TIMEOUT_SECONDS)

    @patch.object(peers.subprocess, "Popen")
    def test_an_empty_fixture_still_closes_the_input_pipe(self, run):
        child = run.return_value.__enter__.return_value
        child.returncode = 0
        child.communicate.return_value = (b"", None)
        with patch.object(peers.os, "killpg", create=True):
            peers.run_process(["peer"], cwd=peers.ROOT, timeout=5, data=b"")
        self.assertEqual(run.call_args.kwargs.get("stdin"), subprocess.PIPE)
        child.communicate.assert_called_once_with(input=b"", timeout=5)

    def test_fixture_bytes_and_diagnostics_use_separate_pipes(self):
        echo = ("import sys; sys.stdout.buffer.write(sys.stdin.buffer.read()); "
                "sys.stderr.buffer.write(b'diagnostic')")
        fixture = bytes([0, 10, 255])
        result = peers.run_process([sys.executable, "-I", "-c", echo], cwd=peers.ROOT,
                                   timeout=10, data=fixture, stderr=subprocess.PIPE)
        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.stdout, fixture)
        self.assertEqual(result.stderr, b"diagnostic")

    @unittest.skipUnless(peers.os.name == "posix", "requires a process group")
    def test_interrupt_stops_group_before_cleaning_fixtures(self):
        for error in (None, ProcessLookupError, PermissionError):
            with (self.subTest(error=error),
                  patch.object(peers.subprocess, "Popen") as start,
                  patch.object(peers.os, "killpg") as stop):
                child = start.return_value.__enter__.return_value
                stop.side_effect = error

                def interrupt(**kwargs):
                    directory = Path(start.call_args.kwargs["env"]["TMPDIR"])
                    (directory / "synthetic").write_text("fixture")
                    raise KeyboardInterrupt

                def reap():
                    stop.assert_called_once_with(child.pid, peers.signal.SIGKILL)
                    directory = Path(start.call_args.kwargs["env"]["TMPDIR"])
                    self.assertTrue((directory / "synthetic").is_file())

                child.communicate.side_effect = interrupt
                child.wait.side_effect = reap
                child.poll.return_value = None
                with self.assertRaises(KeyboardInterrupt):
                    peers.replay(self.name)
                if error is PermissionError:
                    child.kill.assert_called_once_with()
                else:
                    child.kill.assert_not_called()
                child.wait.assert_called_once_with()
                self.assertFalse(Path(start.call_args.kwargs["env"]["TMPDIR"]).exists())


class CheckoutTests(GitTestCase):
    def setUp(self):
        super().setUp()
        self.source = self.root / "tools/peer_evidence.py"
        self.source.parent.mkdir()
        shutil.copyfile(peers.__file__, self.source)
        self.matrix = self.source.with_name("peer_matrix.py")
        shutil.copyfile(Path(peers.__file__).with_name("peer_matrix.py"), self.matrix)
        self.commands = ([self.source, "c1-rust-client"], [self.matrix])
        self.git("add", "tools")
        self.git("commit", "-qm", "test fixture")
        root = patch.object(peers, "ROOT", self.root)
        root.start()
        self.addCleanup(root.stop)
        self.assertTrue(peers.checkout())

    def test_malformed_report_cli(self):
        invalid = b"Invalid JSON or encoding in peer evidence\n"
        for command in self.commands:
            wrong_type = b"expected a matrix\n" if command[0] == self.matrix else b"expected a peer report\n"
            for data, error in ((b"", invalid), (b"{", invalid), (b"\xff", invalid),
                                (b"[" * 2000, invalid), (b"[]", wrong_type)):
                with self.subTest(command=command, data=data[:4]):
                    result = subprocess.run([sys.executable, "-B", *command, "--verify"],
                                            cwd=self.root, capture_output=True, input=data, check=False)
                    self.assertEqual(result.returncode, 1)
                    self.assertEqual(result.stdout, b"")
                    self.assertEqual(result.stderr, error)

    def test_missing_git_cli(self):
        for command in self.commands:
            with self.subTest(command=command):
                result = subprocess.run([sys.executable, "-B", *command], cwd=self.root,
                                        env={**os.environ, "PATH": str(self.root)}, capture_output=True)
                self.assertEqual(result.returncode, 1)
                self.assertEqual(result.stdout, b"")
                self.assertEqual(result.stderr, b"Unable to read the checkout or start a required tool\n")

    def test_dirty_checkout_cli(self):
        with self.source.open("a") as source:
            source.write("\n# local edit\n")
        for command in self.commands:
            with self.subTest(command=command):
                result = subprocess.run([sys.executable, "-B", *command], cwd=self.root,
                                        capture_output=True, text=True, check=False)
                self.assertEqual(result.returncode, 1)
                self.assertEqual(result.stdout, "")
                self.assertEqual(result.stderr.strip(), "commit the peer inputs before recording evidence")

    def test_untracked_inputs(self):
        for path in ("tools/untracked", "crates/gnap-client/examples/c1_peer.mjs",
                     "crates/gnap-client/examples/c1_peer.rs", "apps/new-example.rs",
                     "Cargo.toml", "Cargo.lock", ".cargo/config.toml", "rust-toolchain",
                     "rust-toolchain.toml", "mise.toml", "vectors/local", "registries/local"):
            with self.subTest(path=path):
                file = self.root / path
                file.parent.mkdir(parents=True, exist_ok=True)
                file.write_text("# local override\n")
                with self.assertRaisesRegex(peers.EvidenceError, "commit the peer inputs"):
                    peers.checkout()
                file.unlink()

    def test_ignored_build_configuration(self):
        (self.root / ".git/info/exclude").write_text(".cargo/\nrust-toolchain.toml\nbuild.rs\n")
        for path in (".cargo/config.toml", "rust-toolchain.toml",
                     "crates/gnap-client/build.rs", "apps/delegation-demo/build.rs"):
            with self.subTest(path=path):
                file = self.root / path
                file.parent.mkdir(parents=True, exist_ok=True)
                file.write_text("# local override\n")
                self.git("check-ignore", path)
                with self.assertRaisesRegex(peers.EvidenceError, "commit the peer inputs"):
                    peers.checkout()
                file.unlink()

    def test_hidden_edit(self):
        self.git("update-index", "--assume-unchanged", "tools/peer_evidence.py")
        self.source.write_text("# local edit\n")
        with self.assertRaisesRegex(peers.EvidenceError, "peer input differs"):
            peers.checkout()

    def test_shared_adapter_inputs(self):
        for path in ("starters/https/src/messages.rs", "starters/https/src/transport.rs",
                     "compatibility/reservations/observer.rs", "compatibility/reservations/sqlite.rs"):
            with self.subTest(path=path):
                source = self.root / path
                source.parent.mkdir(parents=True, exist_ok=True)
                source.write_text("// shared adapter\n")
                self.git("add", path)
                self.git("commit", "-qm", "shared fixture")
                revision = peers.checkout()
                source.write_text("// changed adapter\n")
                try:
                    with self.assertRaises(peers.DirtyInputs) as dirty:
                        peers.checkout()
                    self.assertEqual(dirty.exception.path, path)
                    self.git("update-index", "--assume-unchanged", path)
                    with self.assertRaisesRegex(peers.EvidenceError, "peer input differs"):
                        peers.checkout()
                finally:
                    source.write_text("// shared adapter\n")
                    self.git("update-index", "--no-assume-unchanged", path)
                self.assertEqual(peers.checkout(), revision)

    def test_committed_link(self):
        (self.source.parent / "link").symlink_to(self.source.name)
        self.git("add", "tools/link")
        self.git("commit", "-qm", "link fixture")
        with self.assertRaisesRegex(peers.EvidenceError, "expected a regular source"):
            peers.checkout()

    @unittest.skipUnless(os.name == "posix", "requires Unix signal handling")
    def test_signal_cleanup_in_both_commands(self):
        adapter = self.source.parent / "interop" / "biscuit.py"
        adapter.parent.mkdir()
        adapter.write_text("import os, runpy\nrunpy.run_path(os.environ['TEST_DRIVER'])\n")
        self.git("add", "tools")
        self.git("commit", "-qm", "matrix fixture")
        # Only the temporary command directory supplies the peer programs.
        programs = self.root / "programs"
        programs.mkdir()
        for name in ("cargo", "rustc", "node"):
            program = programs / name
            program.write_text(
                '#!/bin/sh\nif [ "$1" = "--version" ]; then echo fixture; exit 0; fi\n'
                'exec "$TEST_PYTHON" "$TEST_DRIVER"\n'
            )
            program.chmod(0o700)
        driver = programs / "driver.py"
        driver.write_text(
            "from pathlib import Path\nimport os, time\n"
            "path = Path(os.environ['TMPDIR'])\n"
            "(path / 'fixture').touch()\n"
            "Path('starting').write_text(str(path))\n"
            "Path('starting').rename('ready')\n"
            "time.sleep(12)\n"
        )
        env = {**os.environ, "PATH": str(programs) + os.pathsep + os.environ["PATH"],
               "TEST_PYTHON": sys.executable, "TEST_DRIVER": str(driver)}
        hangup = signal.SIGTERM if signal.getsignal(signal.SIGHUP) == signal.SIG_IGN else signal.SIGHUP
        for command, signum in (([self.source, "c1-rust-client"], signal.SIGTERM), ([self.matrix], hangup)):
            ready = self.root / "ready"
            with (self.subTest(command=command),
                  subprocess.Popen([sys.executable, "-B", *command], cwd=self.root, env=env,
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE) as runner):
                deadline = time.monotonic() + 8
                while not (ready.exists() and ready.stat().st_size):
                    if runner.poll() is not None or time.monotonic() > deadline:
                        runner.terminate()
                        self.fail("comparison did not start")
                    time.sleep(0.02)
                directory = Path(ready.read_text())
                ready.unlink()
                self.assertTrue((directory / "fixture").is_file())
                runner.send_signal(signum)
                # The driver inherits stderr. A survivor would hold this pipe open.
                output, _ = runner.communicate(timeout=4)
                self.assertEqual(runner.returncode, 128 + signum)
                self.assertEqual(output, b"")
                self.assertFalse(directory.exists())

    @unittest.skipUnless(os.name == "posix", "requires Unix signal handling")
    def test_ignored_hangup_stays_ignored(self):
        with (patch.object(signal, "getsignal", return_value=signal.SIG_IGN),
              patch.object(signal, "signal") as install):
            peers.install_exit_handlers()
        self.assertEqual([call.args[0] for call in install.call_args_list], [signal.SIGTERM])

    @unittest.skipUnless(os.name == "posix", "requires a process group")
    def test_driver_exit_stops_worker_without_stdout(self):
        # The worker holds a separate pipe. Its EOF confirms that the group stopped.
        driver = self.root / "driver.py"
        driver.write_text(
            "import subprocess, sys\n"
            "subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(12)'], "
            "stdout=subprocess.DEVNULL)\n"
            "sys.exit(int(sys.argv[1]))\n"
        )
        for status in (0, 1):
            with self.subTest(status=status):
                code = ("from tools import peer_evidence as peers; import os, sys; "
                        "result = peers.run_comparison(sys.argv[1:], env=os.environ); "
                        "sys.exit(result.returncode)")
                run = subprocess.run([sys.executable, "-B", "-c", code, sys.executable, driver, str(status)],
                                     cwd=Path(peers.__file__).resolve().parents[1],
                                     capture_output=True, timeout=5, check=False)
                self.assertEqual(run.returncode, status)
                self.assertEqual(run.stderr, b"")

    @unittest.skipUnless(os.name == "posix", "requires Unix signal handling")
    def test_repeated_signals_during_cleanup(self):
        code = """
import signal, sys, tempfile
from pathlib import Path
from tools import peer_evidence as peers
peers.install_exit_handlers()
with tempfile.TemporaryDirectory(dir=sys.argv[1]) as folder:
    path = Path(folder) / "fixture"
    path.touch()
    try:
        signal.raise_signal(signal.SIGTERM)
    finally:
        for signum in (signal.SIGHUP, signal.SIGINT, signal.SIGTERM):
            signal.raise_signal(signum)
        print("cleanup continued", flush=True)
"""
        root = self.root / "control"
        root.mkdir()
        result = subprocess.run([sys.executable, "-B", "-c", code, root],
                                cwd=Path(peers.__file__).resolve().parents[1], capture_output=True)
        self.assertEqual(result.returncode, 128 + signal.SIGTERM)
        self.assertEqual(result.stdout, b"cleanup continued\n")
        self.assertEqual(result.stderr, b"")
        self.assertEqual(list(root.iterdir()), [])

    @unittest.skipUnless(os.name == "posix", "requires Unix process groups")
    def test_finished_group_permission_error_preserves_outcome(self):
        name = "c1-rust-client"
        for code, expected in ((0, "passed"), (1, "failed")):
            with (self.subTest(code=code), patch.object(subprocess, "Popen") as start,
                  patch.object(os, "killpg", side_effect=PermissionError)):
                child = start.return_value.__enter__.return_value
                child.communicate.return_value = (b"".join(peers.expected_lines(name)), None)
                child.returncode = child.poll.return_value = code
                self.assertEqual(peers.replay(name), expected)
                child.kill.assert_not_called()
                child.wait.assert_called_once_with()

    @unittest.skipUnless(os.name == "posix", "requires Unix signal handling")
    def test_first_signal_during_startup_or_cleanup(self):
        code = """
import os, signal, subprocess, sys, tempfile
from pathlib import Path
from unittest import TestCase
from unittest.mock import patch
from tools import peer_evidence as peers
phase, root = sys.argv[1:]
peers.install_exit_handlers()
directory = tempfile.TemporaryDirectory(dir=root)
fixture = Path(directory.name) / "fixture"
fixture.touch()
remove = directory.cleanup

def interrupt(stage):
    if phase == stage:
        signal.raise_signal(signal.SIGTERM)
        signal.raise_signal(signal.SIGINT)
        print(stage, flush=True)

def cleanup():
    interrupt("cleanup")
    remove()

with patch.object(tempfile, "TemporaryDirectory", return_value=directory), \
     patch.object(directory, "cleanup", cleanup), \
     patch.object(subprocess, "Popen") as start, patch.object(os, "killpg") as stop:
    child = start.return_value.__enter__.return_value
    def launch():
        interrupt("startup")
        return child
    start.return_value.__enter__.side_effect = launch
    child.communicate.return_value = (b"", None)
    stop.side_effect = lambda *args: interrupt("stop")
    try:
        peers.replay("biscuit")
    finally:
        stop.assert_called_once_with(child.pid, signal.SIGKILL)
        child.wait.assert_called_once_with()
        TestCase().assertEqual(child.communicate.call_count, int(phase != "startup"))
        TestCase().assertFalse(fixture.parent.exists())
"""
        for phase in ("startup", "stop", "cleanup"):
            with self.subTest(phase=phase):
                root = self.root / phase
                root.mkdir()
                result = subprocess.run([sys.executable, "-B", "-c", code, phase, root],
                                        cwd=Path(peers.__file__).resolve().parents[1],
                                        capture_output=True, timeout=5)
                self.assertEqual(result.stderr, b"")
                self.assertEqual(result.returncode, 128 + signal.SIGTERM)
                self.assertEqual(result.stdout, phase.encode() + b"\n")
                self.assertEqual(list(root.iterdir()), [])
