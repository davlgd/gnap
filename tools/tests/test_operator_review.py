"""Exercise the documented review layout. Every private directory belongs to a single test."""

from copy import deepcopy
import hashlib
from pathlib import Path
import stat
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from tools import check_operator_review as rehearsal, operator_bundle as bundle, operator_review as driver
from tools.operator_records import decode, encode
from tools.operator_scope import CASES


class Rehearsal(unittest.TestCase):
    def test_command_distinguishes_exit_status_from_diagnostics(self):
        for code, stderr, expected, reason in (
                (1, b"", b"", "exit status"), (0, b"private", b"", "stderr"),
                (0, b"private", b"expected", "stderr"), (0, b"", b"expected", "stderr")):
            with self.subTest(code=code, stderr=stderr, expected=expected):
                proc = SimpleNamespace(returncode=code, stdout=b"{}", stderr=stderr)
                with patch.object(rehearsal.subprocess, "run", return_value=proc):
                    with self.assertRaises(SystemExit) as error:
                        rehearsal.command("operator_review", "inventory", diagnostic=expected)
                self.assertEqual(str(error.exception), f"Unexpected {reason} from operator_review inventory")
        for code, stderr in ((0, b""), (1, b"expected")):
            proc = SimpleNamespace(returncode=code, stdout=b"{}", stderr=stderr)
            with patch.object(rehearsal.subprocess, "run", return_value=proc):
                self.assertEqual(rehearsal.command("operator_review", "assess", code=code, diagnostic=stderr), {})


class Review(unittest.TestCase):
    def setUp(self):
        self.home = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.folder = self.home / "review"
        self.config = self.home / "snapshot"
        self.config.write_bytes(b"private-snapshot")
        self.ctx = {"source": "synthetic", "revision": "a" * 40,
                    "configuration_sha256": hashlib.sha256(self.config.read_bytes()).hexdigest()}
        self.scope = {"revision": self.ctx["revision"], "criteria": [
            {"key": group, "criterion": "acceptance", "group": group,
             "owner": "integrator", "extent": "partial", "cases": list(cases)}
            for group, cases in CASES.items()]}
        self.current = self.enterContext(patch.object(driver, "current", return_value=(self.scope, "b" * 64)))
        self.options = SimpleNamespace(directory=self.folder, configuration=self.config, source="synthetic", sha256=None)

    def invoke(self, command, **changes):
        args = deepcopy(self.options)
        for key, value in changes.items():
            setattr(args, key, value)
        args.command = command
        report, code = driver.run(args)
        self.assertNotIn(b"private-", encode(report))
        self.assertNotIn(str(self.home).encode(), encode(report))
        return report, code

    def example(self):
        report, code = self.invoke("rehearse")
        self.assertEqual(code, 0)
        self.options.sha256 = report["manifest_sha256"]
        self.assertEqual(self.options.sha256, hashlib.sha256((self.folder / "manifest.json").read_bytes()).hexdigest())
        self.assertEqual({key: report[key] for key in self.ctx}, self.ctx)

    def test_consumes_the_exact_bytes_once_and_keeps_each_case(self):
        self.example()
        self.assertEqual(stat.S_IMODE(self.folder.stat().st_mode) & 0o077, 0)
        self.assertEqual(len(list(self.folder.glob("*/*.json"))), 31)
        self.assertTrue(all(not path.stat().st_mode & 0o077 for path in self.folder.rglob("*")))
        first, code = self.invoke("assess")
        self.assertEqual((code, first["status"]), (0, "consistent"))
        self.assertIn("Synthetic", first["review"])
        self.assertIn("No deployment verified", first["decision"])
        for group, results in first["results"].items():
            self.assertCountEqual(results, CASES[group])
            self.assertTrue(all(row["status"] == "consistent" for row in results.values()))
        with self.assertRaisesRegex(bundle.Invalid, "new review directory"):
            self.invoke("rehearse")
        self.assertEqual(self.invoke("assess"), (first, code))

    def test_arguments_reject_relabeling_repetition_and_absent_pins(self):
        args = ["--source", "operator", "--directory", "private-dir", "--configuration", "private-config"]
        for seq in (["rehearse", *args], ["template", *args, "--source", "synthetic"], ["inventory", *args],
                    ["assess", *args], ["assess", *args, "--sha256", "private-sha"], ["seal", "--sha256", "b" * 64, *args]):
            with self.subTest(command=seq[0]), patch.object(sys, "argv", ["tool", *seq]), patch("sys.stderr") as output:
                with self.assertRaises(SystemExit) as caught:
                    driver.arguments()
                self.assertEqual(caught.exception.code, 2)
                self.assertNotIn("private-", str(output.mock_calls))

    def test_scope_and_pin_cannot_be_substituted(self):
        self.example()
        with self.assertRaisesRegex(bundle.Invalid, "manifest digest changed"):
            self.invoke("assess", sha256="d" * 64)
        with self.assertRaisesRegex(bundle.Invalid, "scope, revision"):
            self.invoke("assess", source="operator")
        with self.assertRaisesRegex(bundle.Invalid, "scope, revision"):
            self.current.return_value = (dict(self.scope, revision="b" * 40), "c" * 64)
            self.invoke("assess")
        self.current.return_value = (self.scope, "b" * 64)
        self.config.write_bytes(b"private-Snapshot")
        with self.assertRaisesRegex(bundle.Invalid, "scope, revision"):
            self.invoke("assess")

    def test_even_a_new_pin_cannot_hide_a_misassigned_or_omitted_entry(self):
        self.example()
        path = self.folder / "manifest.json"
        original = decode(path.read_bytes())
        for name, reason in (("schema", "context"), ("extra", "fields"), ("group", "groups"),
                             ("omission", "cases"), ("duplicate", "invalid manifest"), ("swap", "record changed")):
            item = deepcopy(original)
            cases = item["records"]["delivery"]
            if name == "schema":
                item["schema"] = "gnap-operator-manifest/2"
            elif name == "extra":
                item["private-key"] = 1
            elif name == "group":
                item["records"]["other"] = item["records"].pop("devices")
            elif name == "omission":
                del cases["outage"]
            elif name == "swap":
                cases["before"], cases["after"] = cases["after"], cases["before"]
            data = encode(item)
            if name == "duplicate":
                data = b'{"revision":"private-data",' + data[1:]
            path.write_bytes(data)
            with self.subTest(name=name), self.assertRaisesRegex(bundle.Invalid, reason):
                self.invoke("assess", sha256=hashlib.sha256(data).hexdigest())

    def test_missing_and_changed_record_are_different(self):
        self.example()
        case = self.folder / "reservations" / "reopen.json"
        original = case.read_bytes()
        case.write_bytes(original + b" ")
        with self.assertRaisesRegex(bundle.Invalid, "record changed in reservations/reopen"):
            self.invoke("assess")
        case.unlink()
        with self.assertRaisesRegex(bundle.Invalid, "missing record in reservations/reopen"):
            self.invoke("assess")
        (self.folder / "manifest.json").unlink()
        seal, status = self.invoke("seal", sha256=None)
        self.assertEqual(status, 0)
        result, status = self.invoke("assess", sha256=seal["manifest_sha256"])
        self.assertEqual((status, result["status"]), (1, "incomplete"))
        self.assertEqual(result["results"]["reservations"]["reopen"],
                         {"status": "incomplete", "reason": "missing-record"})

    def test_unknown_paths_symlinks_nonregular_and_repeated_bytes_are_refused(self):
        self.example()
        extra = self.folder / "delivery" / "private-path"
        extra.mkdir()
        with self.assertRaisesRegex(bundle.Invalid, "^unexpected file or group$"):
            self.invoke("assess")
        extra.rmdir()
        path = self.folder / "delivery" / "before.json"
        after = self.folder / "delivery" / "after.json"
        path.write_bytes(after.read_bytes())
        with self.assertRaisesRegex(bundle.Invalid, "^repeated record$"):
            self.invoke("assess")
        path.unlink()
        path.symlink_to(after)
        with self.assertRaisesRegex(bundle.Invalid, "regular file"):
            self.invoke("assess")
        path.unlink()
        path.mkdir()
        with self.assertRaisesRegex(bundle.Invalid, "regular file"):
            self.invoke("assess")
        link = self.home / "link"
        link.symlink_to(self.folder, target_is_directory=True)
        for target in (link, driver.ROOT / "private-path"):
            with self.assertRaisesRegex(bundle.Invalid, "outside the checkout"):
                self.invoke("assess", directory=target)

    def test_absolute_limit_applies_to_configuration_and_records(self):
        self.example()
        target = self.folder / "devices" / "traces.json"
        for path in (target, self.config):
            saved = path.read_bytes()
            path.write_bytes(b"a" * 262_144)
            self.assertEqual(len(bundle.read(path)), 262_144)
            path.write_bytes(b"a" * 262_145)
            with self.assertRaisesRegex(bundle.Invalid, "too large"):
                self.invoke("assess")
            path.write_bytes(b"  ")
            with self.assertRaisesRegex(bundle.Invalid, "empty input"):
                self.invoke("assess")
            path.write_bytes(saved)

    def test_contradiction_dominates_an_incomplete_case(self):
        self.example()
        (self.folder / "manifest.json").unlink()
        (self.folder / "devices" / "user_code-approve-late.json").unlink()
        path = self.folder / "delivery" / "after.json"
        sample = decode(path.read_bytes())
        sample["store"]["posts"].append(60)
        path.write_bytes(encode(sample))
        summary, _ = self.invoke("seal", sha256=None)
        answer, code = self.invoke("assess", sha256=summary["manifest_sha256"])
        self.assertEqual((code, answer["status"]), (1, "failed"))
        self.assertEqual([row["status"] for row in answer["criteria"]], ["incomplete", "failed", "consistent"])
        self.assertEqual(answer["results"]["delivery"]["after"], {"status": "failed", "reason": "silent-repeat"})

    def test_unexpected_provider_results_cannot_appear_in_output(self):
        self.example()
        provider = driver.PROVIDERS["delivery"]
        rows = {key: ("consistent", "delivery-reconciled") for key in provider.CASES}
        for change, reason in (({}, "incomplete"), ({"before": ("consistent", "private-input")}, "unexpected review"),
                               ({"before": ("inactive", "delivery-reconciled")}, "unexpected inactive")):
            with patch.object(provider, "assess", return_value={**rows, **change} if change else {}), \
                    self.assertRaisesRegex(bundle.Invalid, reason):
                self.invoke("assess")
