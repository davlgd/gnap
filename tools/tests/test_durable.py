"""Check the workspace source selection and the SQLite supervisor's observations."""

from contextlib import closing, redirect_stdout
from io import StringIO
import filecmp
import json
import os
from pathlib import Path
import sqlite3
import sys
import tempfile
import tomllib
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from tools import check_durable as durable
from tools.check_consumers import project


class Consumer(unittest.TestCase):
    def test_workspace_project_preserves_restart_inputs(self):
        path = Path(self.enterContext(tempfile.TemporaryDirectory())) / "consumer"
        # Inspect the generated manifest without requiring Rust in the Python unit suite.
        with patch.object(durable, "project", side_effect=lambda *args: project(*args, seed_lock=b"")), \
                patch.object(durable, "resolved") as resolved:
            durable.prepare(path)
        resolved.assert_called_once_with(path, None, durable.restart.PACKAGES)
        dependencies = tomllib.loads((path / "Cargo.toml").read_text())["dependencies"]
        expected = {*durable.restart.DIRECT, "gnap-registry"}
        self.assertEqual({name for name in dependencies if name.startswith("gnap-")}, expected)
        for name in expected:
            self.assertEqual(dependencies[name], {"path": str(durable.ROOT / "crates" / name)})
        self.assertEqual(dependencies["rusqlite"], {"version": "=0.44.0", "default-features": False, "features": ["bundled", "fallible_uint"]})
        for name in ("main.rs", "store.rs"):
            self.assertTrue(filecmp.cmp(path / "src" / name,
                                        durable.ROOT / "compatibility/restart" / name, shallow=False))

    def test_build_only_the_requested_binaries_inside_the_private_project(self):
        for include_original in (True, False):
            work = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
            inherited = {key: str(work / key) for key in ("CARGO_TARGET_DIR", "CARGO_BUILD_BUILD_DIR")}
            commands = []

            def prepare(path):
                self.assertEqual(path, work / "consumer")
                self.assertEqual(Path(os.environ["CARGO_BUILD_BUILD_DIR"]), work / "intermediates")
                path.mkdir()
                (path / "Cargo.lock").write_text("fixture")

            def compile_project(path, target, name="downstream"):
                self.assertEqual(path, work / "consumer")
                self.assertEqual(Path(os.environ["CARGO_TARGET_DIR"]), target)
                self.assertEqual(target, work / "target")
                commands.append(name)
                return name

            with (patch.dict(os.environ, inherited), patch.object(durable, "prepare", prepare),
                  patch.object(durable, "compile_consumer", compile_project), redirect_stdout(StringIO())):
                result = durable.build(work, include_original=include_original)
                self.assertEqual(result, ("downstream" if include_original else None, "durable"))
                self.assertEqual(commands, ["downstream", "durable"] if include_original else ["durable"])
                for key, value in inherited.items():
                    self.assertEqual(os.environ[key], value)

    def test_each_outcome_requires_its_own_receipt(self):
        with patch.object(durable.restart, "run") as run:
            for action in ("approve", "rotate", "deny", "approved", "denied", "unavailable"):
                marker = f"verified {action}\n"
                timing = "commit_ns 11\n"
                writes = action in ("approve", "rotate")
                run.return_value = (timing if writes else "") + marker
                durable.observe(None, None, action)
                wrong = ["", "verified other\n", marker + marker, timing + timing + marker,
                         "commit_ns unknown\n" + marker, marker if writes else timing + marker]
                for value in wrong:
                    run.return_value = value
                    with self.subTest(stage=action, output=value), self.assertRaises(RuntimeError):
                        durable.observe(None, None, action)


class Database(unittest.TestCase):
    def setUp(self):
        self.folder = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.db = self.enterContext(closing(sqlite3.connect(self.folder / "grant.db")))
        self.data = json.dumps({"checkpoint": [1], "continuation": None,
                                "token": ["handle", {"value": "access"}, "secret", 1005]}).encode()
        with self.db:
            self.db.execute("CREATE TABLE grants(id, revision, data)")
            self.db.execute("CREATE TABLE names(owner, kind, value)")
            self.db.execute("INSERT INTO grants VALUES(1,2,?)", [self.data])
        self.restore_names()
        self.assertEqual(durable.snapshot(self.folder, 2)[0], self.data)

    def test_revision_and_identity_must_match(self):
        with self.assertRaisesRegex(RuntimeError, "identity or revision"):
            durable.snapshot(self.folder, 3)
        with self.db:
            self.db.execute("UPDATE grants SET id=2")
        with self.assertRaisesRegex(RuntimeError, "identity or revision"):
            durable.snapshot(self.folder, 2)

    def test_snapshot_rejects_an_empty_table(self):
        with self.db:
            self.db.execute("DELETE FROM grants")
        with self.assertRaisesRegex(RuntimeError, "identity or revision"):
            durable.snapshot(self.folder, 2)

    def test_snapshot_rejects_two_identical_valid_rows(self):
        with self.db:
            self.db.execute("INSERT INTO grants SELECT * FROM grants")
        with self.assertRaisesRegex(RuntimeError, "identity or revision"):
            durable.snapshot(self.folder, 2)

    def test_missing_stale_and_extra_credentials_are_detected(self):
        for sql in ("DELETE FROM names WHERE kind='access'",
                    "UPDATE names SET owner=2 WHERE kind='management'",
                    "UPDATE names SET value='stale' WHERE kind='secret'",
                    "INSERT INTO names VALUES(1,'continuation','spent')"):
            with self.db:
                self.db.execute(sql)
            with self.subTest(change=sql), self.assertRaisesRegex(RuntimeError, "credential indexes"):
                durable.snapshot(self.folder, 2)
            self.restore_names()

    def restore_names(self):
        with self.db:
            self.db.execute("DELETE FROM names")
            self.db.executemany("INSERT INTO names VALUES(1,?,?)",
                                [("access", "access"), ("management", "handle"), ("secret", "secret")])

    def test_only_the_expected_issued_record_can_be_replaced(self):
        with self.assertRaisesRegex(RuntimeError, "Unexpected stored bytes"):
            durable.replace(self.folder, b"other", b"changed")
        with self.db:
            self.db.execute("UPDATE grants SET revision=3")
        with self.assertRaisesRegex(RuntimeError, "Unexpected stored bytes"):
            durable.replace(self.folder, self.data, b"changed")
        self.assertEqual(durable.snapshot(self.folder, 3)[0], self.data)

    def test_replacement_checks_identity(self):
        with self.db:
            self.db.execute("UPDATE grants SET id=2")
        with self.assertRaisesRegex(RuntimeError, "Unexpected stored bytes"):
            durable.replace(self.folder, self.data, b"changed")
        self.assertEqual(self.db.execute("SELECT id, data FROM grants").fetchall(), [(2, self.data)])

    def test_replacement_rolls_back_duplicate_writes(self):
        with self.db:
            self.db.execute("INSERT INTO grants SELECT * FROM grants")
        with self.assertRaisesRegex(RuntimeError, "Unexpected stored bytes"):
            durable.replace(self.folder, self.data, b"changed")
        self.assertEqual(self.db.execute("SELECT id, data FROM grants").fetchall(), [(1, self.data)] * 2)

    def test_malformed_examples_isolate_one_representation_change(self):
        original = json.loads(self.data)
        cases = durable.malformed(self.data)
        self.assertEqual(set(cases), {"unknown", "checkpoint", "truncated", "oversized"})
        with self.assertRaises(json.JSONDecodeError):
            json.loads(cases["truncated"])
        self.assertEqual(json.loads(cases["unknown"]), original | {"unexpected": True})
        self.assertEqual(json.loads(cases["checkpoint"]), original | {"checkpoint": []})
        self.assertEqual(cases["oversized"], self.data.ljust(65_537))
        for case in cases.values():
            durable.replace(self.folder, self.data, case)
            self.assertEqual(self.db.execute("SELECT data FROM grants").fetchall(), [(case,)])
            durable.replace(self.folder, case, self.data)
            self.assertEqual(durable.snapshot(self.folder, 2)[0], self.data)
