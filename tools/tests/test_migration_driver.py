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


LOCK = b'[[package]]\nname="other"\nversion="1.0.0"\nsource="registry+fixture"\nchecksum="original"\n'
CHANGED = LOCK.replace(b'"original"', b'"changed"')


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
        for stage in (None, self.stage):
            with self.subTest(stage=stage):
                self.drive(stage)

    def test_run_rejects_a_changed_lock_or_older_sample(self):
        for stage in (None, self.stage):
            with self.subTest(stage=stage, change="sample"), self.assertRaisesRegex(
                    ValueError, "^0[.]18[.]0 changed data saved by 0[.]9[.]0$"):
                self.drive(stage, change_sample=True)
            with self.subTest(stage=stage, change="checksum"), self.assertRaisesRegex(
                    ValueError, "Third-party lock changed: removed .*original.*added .*changed"):
                self.drive(stage, change_lock=True)

    def drive(self, stage, *, change_sample=False, change_lock=False):
        work = Path(self.enterContext(tempfile.TemporaryDirectory(dir=self.root)))
        output = work / "saved"
        output.mkdir()
        versions = list(migration.RELEASES)
        if stage:
            versions.append(migration.CANDIDATE)
        binaries = [work / version / "downstream" for version in versions]

        def generate(argv, cwd, check):
            self.assertEqual(argv, [*migration.CARGO, "generate-lockfile"])
            self.assertIs(check, True)
            (cwd / "Cargo.lock").write_bytes(LOCK)

        def inspect(path, version, revision, candidate, env):
            self.assertEqual(candidate, stage if version == migration.CANDIDATE else None)
            if change_lock and version == versions[-1]:
                (path / "Cargo.lock").write_bytes(CHANGED)

        def read(binary, folder, history):
            if change_sample and history[-1] == "0.18.0":
                with (folder / "0.9.0/Cargo.toml").open("ab") as manifest:
                    manifest.write(b" ")
            return ""

        with (patch.object(subprocess, "run", side_effect=generate) as create_lock,
              patch.object(cli.idx, "build"), patch.object(migration, "metadata"),
              patch.object(migration, "expect_error") as mixed,
              patch.object(migration, "inspect", side_effect=inspect) as inspect_graph,
              patch.object(migration, "capture") as capture,
              patch.object(migration, "build", side_effect=binaries) as build,
              patch.object(migration, "check_transition") as transition,
              patch.object(migration, "replay", side_effect=read) as replay,
              patch.object(migration, "check_exports") as exports,
              patch.object(cli, "check_reader", return_value=84) as reader):
            if stage:
                migration.run(work, output, stage, self.revision, LOCK)
            else:
                migration.run(work, output)

        if stage:
            create_lock.assert_not_called()
            transition.assert_called_once_with(work, work / "application", stage, self.revision)
        else:
            create_lock.assert_called_once()
            transition.assert_not_called()
        mixed.assert_called_once_with(work / "mixed", "E0308", ("GrantRequest", "gnap_types"), ("let current:",))
        self.assertEqual([c.args[1] for c in inspect_graph.call_args_list], versions)
        self.assertEqual([c.args[4:] for c in build.call_args_list],
                         [()] + [("--features", "checkpoint")] * (len(versions) - 1))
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

        def report_bytes(command):
            report = fixture(command)
            if command == invalid:
                report["extra"] = True
            if invalid == f"stale-{command}":
                report["started"] = 122
            return (json.dumps(report, indent=2) + "\n").encode()

        def execute(binary, cwd, command, flag):
            self.assertEqual(flag, "--json")
            return {"exit": 0, "stdout": report_bytes(command).decode(), "stderr": ""}

        with (patch.object(migration, "build", return_value="binary"), patch.object(cli, "usage") as usage,
              patch.object(cli.time, "time", return_value=123), patch.object(cli, "execute", side_effect=execute)):
            for invalid, saved in ((None, ["c1", "c2"]), ("c1", []), ("c2", ["c1"]),
                                   ("stale-c1", []), ("stale-c2", ["c1"])):
                with self.subTest(invalid=invalid):
                    folder = self.root / (invalid or "valid")
                    folder.mkdir()
                    usage.reset_mock()
                    args = (source, folder / "target", {}, folder, "test-version", index)
                    if invalid is None:
                        migration.capture(*args)
                    else:
                        error = ("start time outside invocation" if invalid.startswith("stale-")
                                 else "Unexpected or missing fields")
                        with self.assertRaisesRegex(cli.LedgerError, error):
                            migration.capture(*args)
                    usage.assert_called_once_with("binary", folder, "test-version")
                    self.assertEqual({p.name: p.read_bytes() for p in folder.glob("*.json")},
                                     {f"{c}.json": report_bytes(c) for c in saved})

    def test_transition_rechecks_the_repaired_application_in_the_same_offline_build(self):
        self.transition()

    def test_transition_preserves_non_sdk_checksums_at_both_steps(self):
        for step in ("mixed", "aligned"):
            with self.subTest(step=step), self.assertRaisesRegex(
                    ValueError, "Third-party lock changed: removed .*original.*added .*changed"):
                self.transition(change_lock=step)

    def transition(self, change_lock=None):
        previous = next(reversed(migration.RELEASES))
        current = migration.CANDIDATE
        work = Path(self.enterContext(tempfile.TemporaryDirectory(dir=self.root)))
        source = work / "application"
        dependencies = f'gnap = {{ version = "={previous}" }}\ngnap-types = "={previous}"\n'
        migration.project(source, dependencies, "", seed_lock=LOCK)
        program = (migration.ROOT / "compatibility/migration.rs").read_bytes()
        (source / "src/main.rs").write_bytes(program)
        stage = work / "stage"
        (stage / "vendor").mkdir(parents=True)
        (stage / "inventory.json").write_bytes(b"[]")
        (stage / "build/package").mkdir(parents=True)
        for name in migration.SDK:
            (stage / "build/package" / f"{name}-{current}.crate").touch()
        earlier = {"gnap-types": "b" * 64, "gnap-registry": "c" * 64}
        root = work / "transition"
        app = root / "transition"
        lock = app / "Cargo.lock"
        mixed = b"# mixed graph\n" + LOCK
        events = []

        def observe(action, path, env):
            self.assertEqual(path, app)
            deps = tomllib.loads((path / "Cargo.toml").read_text())["dependencies"]
            self.assertEqual(deps["gnap"]["version"], "=" + current)
            self.assertEqual(env["CARGO_NET_OFFLINE"], "true")
            self.assertEqual(env["CARGO_HOME"], str(root / "home"))
            self.assertEqual(env["CARGO_BUILD_BUILD_DIR"], str(root / "home/build"))
            config = tomllib.loads((root / "home/config.toml").read_text())["source"]
            self.assertEqual(config["crates-io"]["replace-with"], "prepared")
            self.assertEqual(config["prepared"]["directory"], str(root / "stage/vendor"))
            self.assertEqual((path / "src/main.rs").read_bytes(), program)
            events.append((action, deps["gnap-types"], env.copy()))

        def inspect(path, version, revision, stage, env, **kwargs):
            observe("inspect", path, env)
            self.assertEqual((version, revision, stage), (current, self.revision, root / "stage"))
            if len(events) == 1:
                self.assertEqual(kwargs, {"earlier": earlier})
                lock.write_bytes(CHANGED if change_lock == "mixed" else mixed)
            else:
                self.assertEqual(kwargs, {})
                self.assertEqual(lock.read_bytes(), mixed)
                if change_lock == "aligned":
                    lock.write_bytes(CHANGED)

        def check(argv, cwd, env, **kwargs):
            observe("check", cwd, env)
            expected = [*migration.CARGO, "check", "--locked", "--target-dir", str(root / "target")]
            if len(events) == 2:
                self.assertEqual(argv, [*expected, "--message-format=json"])
                self.assertEqual(kwargs, {"text": True, "capture_output": True})
                span = {"file_name": "src/main.rs", "is_primary": True,
                        "text": [{"text": "let current: GrantRequest = direct;"}]}
                message = {"level": "error", "code": {"code": "E0308"}, "rendered": "gnap_types GrantRequest",
                           "spans": [span]}
                event = {"reason": "compiler-message", "target": {"name": "downstream"}, "message": message}
                return subprocess.CompletedProcess(argv, 101, json.dumps(event), "")
            self.assertEqual(argv, expected)
            self.assertIs(kwargs.get("check"), True)
            return subprocess.CompletedProcess(argv, 0)

        with (patch.dict(os.environ, clear=True), patch.object(migration, "add_previous", return_value=earlier) as add,
              patch.object(migration, "inspect", side_effect=inspect),
              patch.object(migration, "expect_error", wraps=migration.expect_error) as reject,
              patch.object(subprocess, "run", side_effect=check)):
            migration.check_transition(work, source, stage, self.revision)

        add.assert_called_once_with(app, root / "stage", previous)
        reject.assert_called_once_with(app, "E0308", ("GrantRequest", "gnap_types"), ("let current:",),
                                       env=events[0][2], single=True)
        expected = [(action, "=" + version) for version in (previous, current) for action in ("inspect", "check")]
        self.assertEqual([(action, direct) for action, direct, _ in events], expected)
        self.assertTrue(all(env == events[0][2] for _, _, env in events))
        self.assertEqual((source / "Cargo.lock").read_bytes(), LOCK)
        self.assertEqual((source / "src/main.rs").read_bytes(), program)
        self.assertIn(dependencies, (source / "Cargo.toml").read_text())
