"""Verify the migration driver with real files and synthetic process results."""

from contextlib import redirect_stdout
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import tomllib
import unittest
from unittest.mock import call, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from tools import check_cli as cli, check_migration as migration
from tools.tests.test_normative_profiles import fixture


class MigrationDriver(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.stage = self.root / "stage"
        self.stage.mkdir()
        self.revision = "a" * 40
        self.enterContext(patch.object(migration, "CANDIDATE", "0.99.0"))
        self.enterContext(patch.object(subprocess, "Popen", side_effect=AssertionError("unexpected process")))
        self.enterContext(redirect_stdout(io.StringIO()))

    def test_run_passes_the_complete_history_to_each_reader(self):
        output = self.root / "saved"
        output.mkdir()
        versions = [*migration.RELEASES, migration.CANDIDATE]
        binaries = [self.root / version / "downstream" for version in versions]
        with (patch.object(cli.idx, "build"), patch.object(migration, "metadata"),
              patch.object(migration, "expect_error"), patch.object(migration, "inspect"),
              patch.object(migration, "capture") as capture,
              patch.object(migration, "build", side_effect=binaries),
              patch.object(migration, "check_transition") as transition,
              patch.object(migration, "replay", return_value="") as replay,
              patch.object(migration, "check_exports") as exports,
              patch.object(cli, "check_reader", return_value=84) as reader):
            migration.run(self.root, output, self.stage, self.revision, b"package=[]")

        transition.assert_called_once_with(self.root, self.root / "application", self.stage, self.revision)
        expected = [call(binary, output, versions[:i]) for i, binary in enumerate(binaries, 1)]
        self.assertEqual(replay.call_args_list, expected, "incomplete replay history")
        self.assertEqual(exports.call_args_list, expected, "incomplete export history")
        self.assertEqual([c.args[3:5] for c in capture.call_args_list], [(output / v, v) for v in versions])
        self.assertEqual(reader.call_args_list, [
            call(binary, output / v, v) for binary, v in zip(binaries, versions, strict=True)
        ])

    def test_capture_validates_each_report_before_saving_it(self):
        source = self.root / "cli"
        source.mkdir()
        index = cli.idx.build()

        def execute(binary, cwd, command, flag):
            report = fixture(command)
            if command == invalid:
                report["extra"] = True
            return {"exit": 0, "stdout": json.dumps(report), "stderr": ""}

        with (patch.object(migration, "build"), patch.object(cli, "usage"),
              patch.object(cli.time, "time", return_value=123), patch.object(cli, "execute", side_effect=execute)):
            for invalid, saved in ((None, ["c1", "c2"]), ("c1", []), ("c2", ["c1"])):
                with self.subTest(invalid=invalid):
                    folder = self.root / (invalid or "valid")
                    folder.mkdir()
                    args = (source, folder / "target", {}, folder, "test-version", index)
                    if invalid is None:
                        migration.capture(*args)
                    else:
                        with self.assertRaisesRegex(cli.LedgerError, "Unexpected or missing fields"):
                            migration.capture(*args)
                    self.assertEqual({p.name: p.read_bytes() for p in folder.glob("*.json")},
                                     {f"{c}.json": json.dumps(fixture(c)).encode() for c in saved})

    def test_transition_rechecks_the_repaired_application_in_the_same_offline_build(self):
        previous = next(reversed(migration.RELEASES))
        current = migration.CANDIDATE
        source = self.root / "application"
        dependencies = f'gnap = {{ version = "={previous}" }}\ngnap-types = "={previous}"\n'
        migration.project(source, dependencies, "", seed_lock=b"package=[]")
        (self.stage / "inventory.json").write_bytes(b"[]")
        (self.stage / "vendor").mkdir()
        (self.stage / "build/package").mkdir(parents=True)
        for name in migration.SDK:
            (self.stage / "build/package" / f"{name}-{current}.crate").touch()
        earlier = {"gnap-types": "b" * 64, "gnap-registry": "c" * 64}
        root = self.root / "transition"
        app = root / "transition"
        lock = app / "Cargo.lock"
        mixed = b"# mixed graph\npackage=[]"
        events = []

        def observe(action, path, env):
            self.assertEqual(path, app)
            deps = tomllib.loads((path / "Cargo.toml").read_text())["dependencies"]
            self.assertEqual(deps["gnap"]["version"], "=" + current)
            self.assertEqual(env["CARGO_NET_OFFLINE"], "true")
            self.assertEqual(env["CARGO_HOME"], str(root / "home"))
            self.assertEqual(env["CARGO_BUILD_BUILD_DIR"], str(root / "home/build"))
            events.append((action, deps["gnap-types"], env.copy()))

        def inspect(path, version, revision, stage, env, **kwargs):
            observe("inspect", path, env)
            self.assertEqual((version, revision, stage), (current, self.revision, root / "stage"))
            if len(events) == 1:
                self.assertEqual(kwargs, {"earlier": earlier})
                lock.write_bytes(mixed)
            else:
                self.assertEqual(kwargs, {})
                self.assertEqual(lock.read_bytes(), mixed)

        def check(argv, cwd, env, **kwargs):
            observe("check", cwd, env)
            expected = [*migration.CARGO, "check", "--locked", "--target-dir", str(root / "target")]
            if "--message-format=json" in argv:
                self.assertEqual(argv, [*expected, "--message-format=json"])
                span = {"file_name": "src/main.rs", "is_primary": True,
                        "text": [{"text": "let current: GrantRequest = direct;"}]}
                message = {"level": "error", "code": {"code": "E0308"}, "rendered": "gnap_types GrantRequest",
                           "spans": [span]}
                event = {"reason": "compiler-message", "target": {"name": "downstream"}, "message": message}
                return subprocess.CompletedProcess(argv, 101, json.dumps(event), "")
            self.assertEqual(argv, expected)
            self.assertIs(kwargs.get("check"), True)
            return subprocess.CompletedProcess(argv, 0)

        with (patch.dict(os.environ, clear=True), patch.object(migration, "add_previous", return_value=earlier),
              patch.object(migration, "inspect", side_effect=inspect),
              patch.object(migration, "expect_error", wraps=migration.expect_error) as reject,
              patch.object(subprocess, "run", side_effect=check)):
            migration.check_transition(self.root, source, self.stage, self.revision)

        reject.assert_called_once_with(app, "E0308", ("GrantRequest", "gnap_types"), ("let current:",),
                                       env=events[0][2], single=True)
        self.assertEqual([(action, direct) for action, direct, _ in events],
                         [(action, "=" + version) for version in (previous, current) for action in ("inspect", "check")])
        self.assertTrue(all(env == events[0][2] for _, _, env in events))
        self.assertEqual((source / "Cargo.lock").read_bytes(), b"package=[]")
        self.assertIn(dependencies, (source / "Cargo.toml").read_text())
