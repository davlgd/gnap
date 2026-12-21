"""Independent checks for the reservation supervisor's observations."""

from contextlib import closing, contextmanager, redirect_stdout
from io import StringIO
import json
import os
from pathlib import Path
import signal
import sqlite3
from subprocess import CompletedProcess, TimeoutExpired
import sys
import tempfile
from traceback import format_exception
import unittest
from unittest.mock import MagicMock, Mock, call, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from tools import check_reservations as check


class Reservations(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.folder = Path(temporary.name) / "case"

        def initialize(args, *, cwd, **_):
            self.assertEqual(args, ["worker", "init"])
            with closing(sqlite3.connect(cwd / "reservations.db")) as db:
                db.execute("CREATE TABLE reservations(nonce TEXT, first_seen INTEGER)")
            return CompletedProcess(args, 0, stdout="skew=300 window=600 rows=4 bytes=64\n")

        with patch.object(check.subprocess, "run", side_effect=initialize):
            self.probe = check.Probe("worker", self.folder)

    def test_require_a_new_binary_in_a_private_target(self):
        manifest = self.folder / "Cargo.toml"
        for case in ("valid", "missing", "duplicate", "cached", "other", "outside", "unrelated"):
            target = self.folder / case
            target.mkdir()
            binary = target / "downstream"
            artifact = {"reason": "compiler-artifact",
                        "target": {"name": "demo" if case == "unrelated" else "downstream"},
                        "manifest_path": str(self.folder / "other" if case == "other" else manifest),
                        "executable": str(self.folder / "old" if case == "outside" else binary),
                        "fresh": case == "cached"}
            count = {"missing": 0, "duplicate": 2}.get(case, 1)
            output = (json.dumps(artifact) + "\n") * count
            process = patch.object(check.subprocess, "check_output", return_value=output)
            with self.subTest(case=case), process as cargo:
                if case == "valid":
                    self.assertEqual(check.compile_consumer(self.folder, target), binary.resolve())
                else:
                    with self.assertRaisesRegex(RuntimeError, "one newly built consumer"):
                        check.compile_consumer(self.folder, target)
                command = cargo.call_args.args[0]
                self.assertIn("--locked", command)
                self.assertIn("--target-dir", command)
                self.assertEqual(command[command.index("--target-dir") + 1], target)

    def test_existing_build_directory_is_never_reused(self):
        for name in ("target", "intermediates"):
            work = self.folder / name
            (work / name).mkdir(parents=True)
            with self.subTest(name=name), patch.object(check, "project") as project:
                with self.assertRaises(FileExistsError):
                    check.build(work)
                project.assert_not_called()

    def test_inherited_paths_stay_untouched_from_resolution_through_compilation(self):
        private = {"CARGO_TARGET_DIR": "target", "CARGO_BUILD_BUILD_DIR": "intermediates"}
        external = {key: str(self.folder / key) for key in private}
        for directory in external.values():
            Path(directory).mkdir()
        stages = []

        def observe(stage):
            stages.append(stage)
            for key, name in private.items():
                directory = Path(os.environ[key])
                self.assertEqual(directory, (self.folder / name).resolve())
                (directory / stage).touch()

        def prepare(path, *_):
            observe("project")
            (path / "src").mkdir(parents=True)
            (path / "Cargo.lock").touch()

        def compile_project(path, target):
            observe("compile")
            self.assertEqual(target, self.folder / "target")

        with patch.dict(os.environ, external):
            with (patch.object(check, "project", prepare),
                  patch.object(check, "resolved", lambda *_: observe("resolve")),
                  patch.object(check, "compile_consumer", compile_project), redirect_stdout(StringIO())):
                check.build(self.folder)
            self.assertEqual(stages, ["project", "resolve", "compile"])
            for key, value in external.items():
                self.assertEqual(os.environ[key], value)
                self.assertEqual(list(Path(value).iterdir()), [])

    def test_unset_paths_are_restored_even_on_failure(self):
        keys = ("CARGO_TARGET_DIR", "CARGO_BUILD_BUILD_DIR")
        with patch.dict(os.environ):
            for key in keys:
                os.environ.pop(key, None)
            with self.assertRaisesRegex(RuntimeError, "interrupted"):
                with check.private_cargo(self.folder):
                    self.assertTrue(all(key in os.environ for key in keys))
                    raise RuntimeError("interrupted")
            self.assertFalse(any(key in os.environ for key in keys))

    def test_require_the_named_decision_once_and_a_successful_exit(self):
        for code, text in [(0, ""), (0, "Replay\nReplay\n"), (0, "Unavailable\n"),
                           (0, "Expired\n"), (0, "Replay\nReserved\n"), (1, "Replay\n")]:
            with self.subTest(code=code, output=text):
                with patch.object(check.subprocess, "run", return_value=CompletedProcess([], code, text)):
                    with self.assertRaisesRegex(RuntimeError, "expected exactly Replay"):
                        self.probe.call("Replay", "initial", "single", now=1600)

    def test_suppress_private_worker_arguments_and_diagnostics(self):
        for result in (CompletedProcess([], 1, "", ""), CompletedProcess([], 0, "Reserved\n", "sql detail")):
            with patch.object(check.subprocess, "run", return_value=result):
                with self.assertRaises(RuntimeError) as failed:
                    self.probe.call("Reserved", "single", "synthetic input")
                self.assertNotIn("synthetic input", str(failed.exception))
                self.assertNotIn("sql detail", str(failed.exception))

    @contextmanager
    def worker_timeout(self):
        private = "synthetic timeout argument"
        expired = TimeoutExpired(["worker", private], check.TIMEOUT, output=b"partial output",
                                 stderr=b"worker diagnostic")
        try:
            yield expired
        except Exception as error:
            trace = "".join(format_exception(error))
            for value in (private, expired.output.decode(), expired.stderr.decode()):
                self.assertNotIn(value, trace)
            self.assertIsInstance(error, RuntimeError)
            self.assertEqual(str(error), "Reservation worker timed out")
        else:
            self.fail("worker timeout was ignored")

    def test_run_timeout_hides_the_command(self):
        with self.worker_timeout() as expired, patch.object(check.subprocess, "run", side_effect=expired):
            self.probe.call("Reserved", "single", expired.cmd[-1])

    def test_resume_and_cleanup_timeouts_hide_the_command_and_reap_the_writer(self):
        for resume in (True, False):
            with self.subTest(resume=resume), patch.object(check.subprocess, "Popen") as start:
                worker = start.return_value.__enter__.return_value
                worker.poll.return_value = None
                with self.worker_timeout() as expired, patch.object(Path, "exists", side_effect=[False, True]):
                    worker.communicate.side_effect = [expired, ("", "")]
                    with self.probe.paused("hold", "locked", "single", expired.cmd[-1]):
                        if resume:
                            check.resume(worker, "writer", "Reserved")
                worker.kill.assert_called_once_with()
                self.assertEqual(worker.communicate.call_count, 2 if resume else 1)

    def test_interruption_timeout_hides_the_command(self):
        probe = MagicMock(spec=check.Probe)
        writer = probe.paused.return_value.__enter__.return_value
        with self.worker_timeout() as expired:
            writer.communicate.side_effect = expired
            check.interruption(probe)
        writer.kill.assert_called_once_with()

    def test_same_count_cannot_hide_a_different_nonce_or_a_renewed_clock(self):
        with self.probe.connect("rw") as db:
            db.execute("INSERT INTO reservations VALUES ('old', 1000)")
        self.probe.rows({"old": 1000})
        for wrong in ({"new": 1000}, {"old": 1001}, {"old": 1000, "new": 1000}, {}):
            with self.subTest(rows=wrong):
                with self.assertRaisesRegex(RuntimeError, "unexpected persisted"):
                    self.probe.rows(wrong)

    def test_reader_never_replaces_missing_state(self):
        database = self.folder / "reservations.db"
        database.rename(self.folder / "old.db")
        with self.assertRaises(sqlite3.OperationalError):
            self.probe.rows({})
        self.assertFalse(database.exists())

    def test_an_exited_writer_is_not_contention(self):
        with patch.object(check.subprocess, "Popen") as start:
            start.return_value.__enter__.return_value.poll.return_value = 0
            with self.assertRaisesRegex(RuntimeError, "did not reach blocked"):
                with self.probe.paused("wait", "blocked", "initial", "linked"):
                    self.fail("writer never reached the busy handler")

    def test_a_stale_marker_does_not_count_as_a_lock(self):
        (self.folder / "locked").touch()
        with patch.object(check.subprocess, "Popen") as start:
            with self.assertRaisesRegex(RuntimeError, "Stale locked"):
                with self.probe.paused("hold", "locked", "initial", "single"):
                    self.fail("stale marker admitted")
            start.assert_not_called()

    def test_missing_case_or_contender_cannot_pass_as_a_complete_run(self):
        names = ("retention", "limits", "atomic", "outage", "interruption")
        cases = {name: Mock(__name__=name) for name in names}
        with patch.multiple(check, **cases), patch.object(check, "Probe") as probe:
            with patch.object(check, "race") as race, redirect_stdout(StringIO()):
                check.exercise("worker", self.folder)
        for case in cases.values():
            case.assert_called_once()
        self.assertEqual([args.args[1].name for args in probe.call_args_list],
                         [*names, "repeat", "mixed", "reverse", "shared", "last-slot"])
        self.assertEqual([args.args[1:3] for args in race.call_args_list], [
            (("initial", "single"), ("initial", "single")),
            (("initial", "linked"), ("single", "new")),
            (("single", "new"), ("initial", "linked")),
            (("pair", "a", "common"), ("pair", "b", "common")),
            (("single", "d"), ("single", "e")),
        ])

    def test_interruption_requires_a_killed_writer_and_no_earlier_outcome(self):
        probe = MagicMock(spec=check.Probe)
        writer = probe.paused.return_value.__enter__.return_value
        killed = -signal.SIGKILL
        for code, result in ((0, ("", "")), (killed, ("Reserved\n", "")), (killed, ("", "error"))):
            writer.returncode = code
            writer.communicate.return_value = result
            with self.assertRaisesRegex(RuntimeError, "interrupted writer"):
                check.interruption(probe)

    def test_both_proofs_reach_the_inclusive_boundary_before_cleanup(self):
        probe = Mock(spec=check.Probe)
        check.retention(probe)
        probe.call.assert_has_calls([
            call("Replay", "initial", "single", now=1600),
            call("Replay", "initial", "linked", now=1600),
            call("Reserved", "single", "later", now=1600),
            call("Replay", "fresh", "single", now=1600),
            call("Replay", "fresh", "linked", now=1600),
            call("removed=0", "cleanup", now=1600),
            call("Expired", "initial", "single", now=1601),
            call("RejectedBeforeStore", "initial", "linked", now=1601),
            call("removed=3", "cleanup", now=1601),
        ])
        probe.rows.assert_any_call({"later": 1600})
        probe.rows.assert_called_with({"later": 1600, "solo": 1601, "old": 1601, "new": 1601})


if __name__ == "__main__":
    unittest.main()
