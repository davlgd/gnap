"""Check the migration controls independently of the Rust reader's verdict."""

import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from tools import check_cli as cli
from tools.tests.test_normative_profiles import fixture

VERSION = "test-version"
SUCCESS = {"exit": 0, "stdout": f"{VERSION} read {VERSION}\n", "stderr": ""}


def refused(reason):
    return {"exit": 1, "stdout": "", "stderr": f"CLI report: {reason}\n"}


class ReaderTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.index = cli.idx.build()

    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.folder = Path(work.name)
        self.binary = self.folder / "downstream"
        self.binary.touch()
        self.originals = {}
        for command in ("c1", "c2"):
            data = json.dumps(fixture(command), indent=2).encode()
            (self.folder / f"{command}.json").write_bytes(data)
            self.originals[command] = data

    def check(self):
        return cli.check_reader(self.binary, self.folder, VERSION)

    def test_producer_gate_rejects_repeated_members_before_saving_reports(self):
        for command, data in self.originals.items():
            raw = data.decode()
            cli.local(self.index, command, VERSION, dict(SUCCESS, stdout=raw))
            for name in ("schema", "findings", "id", "outcome", "failed"):
                key = json.dumps(name) + ":"
                changed = raw.replace(key, key + " null, " + key, 1)
                self.assertNotEqual(raw, changed)
                # The ordinary JSON parser keeps the last value in each pair.
                self.assertEqual(json.loads(raw), json.loads(changed))
                with self.subTest(command=command, name=name), self.assertRaisesRegex(
                        ValueError, "Duplicate JSON field"):
                    cli.local(self.index, command, VERSION, dict(SUCCESS, stdout=changed))
            cli.local(self.index, command, VERSION, dict(SUCCESS, stdout=raw))

    def test_only_the_downstream_reader_accepts_unreviewed_fields(self):
        for command in self.originals:
            report = fixture(command)
            cli.local(self.index, command, VERSION, dict(SUCCESS, stdout=json.dumps(report)))
            accepted = {label: row for label, row, reason in cli.reader_cases(report) if reason is None}
            self.assertEqual(set(accepted), {"extra report field", "extra finding field", "extra summary field",
                                             "reordered findings"})
            for label, changed in accepted.items():
                with self.subTest(command=command, label=label):
                    capture = dict(SUCCESS, stdout=json.dumps(changed))
                    if label == "reordered findings":
                        cli.local(self.index, command, VERSION, capture)
                        self.assertEqual(changed["findings"], report["findings"][::-1])
                    else:
                        expected = fixture(command)
                        locations = {"extra report field": expected, "extra finding field": expected["findings"][0],
                                     "extra summary field": expected["summary"]}
                        locations[label]["extra"] = True
                        self.assertEqual(changed, expected)
                        error = ("passes and no other results" if label == "extra summary field"
                                 else "Unexpected or missing fields")
                        with self.assertRaisesRegex(cli.LedgerError, error):
                            cli.local(self.index, command, VERSION, capture)
            self.assertEqual(report, fixture(command))

    def test_one_change_does_not_mask_another(self):
        for command in self.originals:
            report = fixture(command)
            rows = report["findings"]
            controls = {label: (changed, reason) for label, changed, reason in cli.reader_cases(report)}
            self.assertEqual(len(controls), 39)
            missing = report.copy()
            del missing["started"]
            self.assertEqual(controls["missing started"], (missing, "invalid start time"))
            self.assertEqual(controls["schema"], (dict(report, schema="gnap-conformance/2"), "unsupported schema"))
            for label, delta, reason in (
                ("renamed ID", {"id": "renamed"}, "unknown finding ID"),
                ("outcome failed", {"outcome": "failed"}, "expected passed"),
                ("outcome inconclusive", {"outcome": "inconclusive"}, "expected passed"),
                ("detail type", {"detail": 1}, "invalid finding detail"),
            ):
                with self.subTest(command=command, label=label):
                    changed = dict(report, findings=[rows[0] | delta, *rows[1:]])
                    self.assertEqual(controls[label], (changed, reason))
            duplicate = dict(report, findings=[rows[1], *rows[1:]])
            self.assertEqual(controls["duplicate row"], (duplicate, "duplicate finding"))
            swapped, reason = controls["exchanged IDs"]
            self.assertEqual(reason, "changed finding meaning")
            self.assertCountEqual([row["id"] for row in rows], [row["id"] for row in swapped["findings"]])
            pairs = [(old, new) for old, new in zip(rows, swapped["findings"]) if old != new]
            self.assertEqual(len(pairs), 2)
            for old, new in pairs:
                self.assertEqual(old, dict(new, id=old["id"]))
            for label, kind in (("failed False", bool), ("failed 0.0", float)):
                changed, reason = controls[label]
                self.assertIs(type(changed["summary"]["failed"]), kind)
                self.assertEqual(reason, "wrong summary")

    def test_replay_isolated_pairs_and_restore_original_bytes(self):
        expected = {}
        for command in self.originals:
            expected[command, None] = refused("missing report")
            expected[command, b"{"] = refused("invalid JSON")
            for _, changed, reason in cli.reader_cases(fixture(command)):
                expected[command, json.dumps(changed).encode()] = refused(reason) if reason else SUCCESS
        self.assertEqual(len(expected), 82)
        observed = []

        def execute(binary, cwd, version):
            self.assertEqual((binary, version), (self.binary.resolve(), VERSION))
            folder = Path(cwd) / version
            self.assertNotEqual(folder, self.folder)
            self.assertEqual(list(Path(cwd).iterdir()), [folder])
            self.assertLessEqual({file.name for file in folder.iterdir()}, {"c1.json", "c2.json"})
            changed = []
            for name, original in self.originals.items():
                path = folder / f"{name}.json"
                data = path.read_bytes() if path.exists() else None
                if data != original:
                    changed.append((name, data))
            self.assertLessEqual(len(changed), 1)
            key = changed[0] if changed else None
            observed.append(key)
            return expected[key] if key else SUCCESS

        with patch.object(cli, "execute", side_effect=execute):
            self.assertEqual(self.check(), 84)
        self.assertEqual([observed[0], observed[-1]], [None, None])
        self.assertCountEqual(observed[1:-1], expected)
        for name, data in self.originals.items():
            self.assertEqual((self.folder / f"{name}.json").read_bytes(), data)

    def test_both_streams_and_status_are_exact(self):
        def reject(reason, *results):
            replies = iter(results)

            def execute(*args):
                result = next(replies, None)
                self.assertIsNotNone(result, "replay continued after an invalid process result")
                return result

            with patch.object(cli, "execute", side_effect=execute), self.assertRaisesRegex(cli.LedgerError, reason):
                self.check()
            self.assertIsNone(next(replies, None))

        for response in (dict(SUCCESS, exit=False), dict(SUCCESS, exit=2), dict(SUCCESS, stdout=""),
                         dict(SUCCESS, stderr="warning\n")):
            with self.subTest(response=response):
                reject("original: expected successful replay", response)
        absent = refused("missing report")
        for response in (SUCCESS, refused("invalid JSON"), dict(absent, exit=True), dict(absent, exit=101),
                         dict(absent, stdout="partial\n"), dict(absent, stderr=absent["stderr"] + "extra\n")):
            with self.subTest(response=response):
                reject("c1 absent: expected missing report", SUCCESS, response)

    def test_replay_catches_reader_writes(self):
        def execute(binary, cwd, version):
            (Path(cwd) / version / "c2.json").write_bytes(b"{}")
            return SUCCESS

        with patch.object(cli, "execute", side_effect=execute), \
                self.assertRaisesRegex(cli.LedgerError, "original: reader changed a report"):
            self.check()
