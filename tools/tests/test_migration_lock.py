"""Preserve the downstream lock across SDK steps, including parallel dependency versions."""

from contextlib import redirect_stderr
import io
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from tools import check_migration as migration
from tools.check_consumers import PUBLISHED
from tools.check_migration import check_lock, third_party


class MigrationLock(unittest.TestCase):
    def test_published_steps_precede_any_configured_candidate(self):
        # A duplicate candidate would replace a published step in run().
        steps = tuple(migration.RELEASES)
        self.assertEqual(steps, PUBLISHED[PUBLISHED.index("0.9.0"):])
        if migration.CANDIDATE is not None:
            steps += (migration.CANDIDATE,)
        versions = [tuple(map(int, v.split("."))) for v in steps]
        self.assertEqual(versions, sorted(set(versions)))

    @patch.object(migration, "CANDIDATE", None)
    def test_stage_requires_an_explicit_candidate(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work).resolve()
            stage, seed, output = root / "stage", root / "seed", root / "out"
            stage.mkdir()
            seed.write_bytes(b"seed")
            args = ["check_migration", "--stage", str(stage), "--revision", "a" * 40,
                    "--seed-lock", str(seed), "--output", str(output)]
            errors = io.StringIO()
            with (patch.object(sys, "argv", args), redirect_stderr(errors),
                  patch.object(subprocess, "check_output", side_effect=AssertionError("unconfigured CLI started Cargo")),
                  self.assertRaises(SystemExit) as stop):
                migration.main()
            self.assertEqual(stop.exception.code, 2)
            self.assertIn("No private candidate is configured", errors.getvalue())
            self.assertFalse(output.exists())
            with (patch.object(migration.check_cli.idx, "build", side_effect=AssertionError("unconfigured run began")),
                  self.assertRaisesRegex(ValueError, "No private candidate is configured")):
                migration.run(root, output, stage, "a" * 40, seed.read_bytes())
            self.assertEqual(set(root.iterdir()), {stage, seed})
            self.assertEqual(list(stage.iterdir()), [])
            self.assertEqual(seed.read_bytes(), b"seed")

    def test_compare_every_non_sdk_release(self):
        with tempfile.TemporaryDirectory() as work:
            folder = Path(work)

            def inventory(*versions, sdk="0.10.0", digest="a", source="registry+example"):
                lock = '[[package]]\nname="downstream"\nversion="0.1.0"\n'
                for name, version in [("gnap", sdk), ("gnap-types", sdk),
                                      *(("lib", v) for v in versions)]:
                    lock += (f'[[package]]\nname="{name}"\nversion="{version}"\n'
                             f'source="{source}"\nchecksum="{digest * 64}"\n')
                (folder / "Cargo.lock").write_text(lock, encoding="utf-8")
                return third_party(folder)

            old = inventory("1.2.10", "2.0.0")
            self.assertEqual(len(old), 2)
            check_lock(old, inventory("2.0.0", "1.2.10", sdk="0.11.0"))
            for new in (inventory("1.2.9", "2.0.0"), inventory("1.2.11", "2.0.0"),
                        inventory("2.0.0"), inventory("1.2.10", "2.0.0", "3.0.0"),
                        inventory("1.2.10", "2.0.0", digest="b"),
                        inventory("1.2.10", "2.0.0", source="registry+other")):
                with self.subTest(new=new):
                    with self.assertRaisesRegex(ValueError, "Third-party lock changed") as error:
                        check_lock(old, new)
                    for changed in old ^ new:
                        self.assertIn(str(changed), str(error.exception))

    @patch.object(migration, "CANDIDATE", "0.99.0")
    def test_candidate_starts_from_exact_seed_without_generating_a_lock(self):
        seed = b'[[package]]\nname="gnap-conformance"\nversion="0.9.0"\n' \
            b'source="registry+https://github.com/rust-lang/crates.io-index"\nchecksum="fixture"\n'
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            lock = root / "application/Cargo.lock"

            def initial(args, **kwargs):
                self.assertEqual(args, [*migration.CARGO, "metadata", "--format-version", "1",
                                        "--all-features", "--locked"])
                self.assertEqual(kwargs["cwd"], lock.parent)
                self.assertEqual(lock.read_bytes(), seed)
                lock.write_bytes(seed + b"# altered\n")
                return b'{"packages": []}'

            with patch.object(migration.check_cli.idx, "build"), \
                    patch.object(subprocess, "run", side_effect=AssertionError("unexpected lock generation")), \
                    patch.object(subprocess, "check_output", side_effect=initial), \
                    patch.object(migration, "verify_package"), \
                    patch.object(migration, "resolved", return_value=[{
                        "name": "gnap-conformance", "version": "0.9.0", "source": migration.REGISTRY,
                        "manifest_path": root / "fixture/Cargo.toml"}]), \
                    patch.object(migration, "REQUIRED", {"gnap-conformance"}), \
                    patch.object(migration, "capture", side_effect=AssertionError("changed seed accepted")):
                with self.assertRaisesRegex(ValueError, "initial 0.9.0 lock changed"):
                    migration.run(root, root, root / "stage", "a" * 40, seed)

    def test_stage_revision_and_seed_are_required_together(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            options = [["--stage", str(root)], ["--revision", "a" * 40], ["--seed-lock", str(root / "lock")]]
            for subset in range(1, 7):
                args = [arg for i, option in enumerate(options) if subset & (1 << i) for arg in option]
                run = subprocess.run([sys.executable, "-B", migration.__file__, "--output", root / "out", *args],
                                     text=True, capture_output=True, timeout=30)
                with self.subTest(subset=subset):
                    self.assertEqual(run.returncode, 2)
                    self.assertIn("Pass --stage, the full --revision and --seed-lock together", run.stderr)
                    self.assertFalse((root / "out").exists())

    @patch.object(migration, "CANDIDATE", "0.99.0")
    def test_command_passes_seed_bytes_and_does_not_change_the_original(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work).resolve()
            stage = root / "stage"
            stage.mkdir()
            seed = root / "Cargo.lock"
            seed.write_bytes(b"# saved lock\n")
            output = root / "output"
            args = ["check_migration", "--stage", str(stage), "--revision", "a" * 40,
                    "--seed-lock", str(seed), "--output", str(output)]
            with patch.object(sys, "argv", args), patch.object(migration, "run") as run, \
                    patch.object(subprocess, "check_output", return_value="cargo"):
                migration.main()
            run.assert_called_once()
            self.assertEqual(run.call_args.args[1:], (output, stage, "a" * 40, b"# saved lock\n"))
            self.assertEqual(seed.read_bytes(), b"# saved lock\n")
