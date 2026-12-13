"""Check the local SDK evidence adapter with synthetic harness output."""

import copy
from pathlib import Path
import sys
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from tools import sdk_evidence as sdk


def result(names):
    cases = "".join(f"test {name} ... ok\n" for name in sorted(names))
    return {"exit": 0, "stdout": f"running {len(names)} test{'s' if len(names) != 1 else ''}\n{cases}\n"
            f"test result: ok. {len(names)} passed; 0 failed; 0 ignored; 0 measured; "
            "20 filtered out; finished in 0.02s\n"}


class SdkEvidenceTests(unittest.TestCase):
    def test_empty_verify_path_never_starts_a_run(self):
        with mock.patch.object(sys, "argv", ["sdk_evidence.py", "--verify", ""]), \
                mock.patch.object(sdk, "run") as run, mock.patch.object(sys, "stderr") as errors:
            code = sdk.main()
        run.assert_not_called()
        self.assertEqual(code, 1)
        self.assertIn("Paths must be nonempty", str(errors.write.call_args_list))

    def test_only_the_expected_tests_count(self):
        names = ["first", "second"]
        good = result(names)
        sdk.check_output(names, good)
        for bad in [
            {**good, "stdout": good["stdout"].replace("running 2", "running 0")},
            {**good, "stdout": good["stdout"].split("filtered out")[0]},
            {**good, "stdout": good["stdout"] + "FAILED"},
            result([]), result(["first"]), result(["first", "first"]),
            result(["first", "different"]), result([*names, "third"]),
            {**good, "exit": 1}, {**good, "exit": False},
            {**good, "stdout": good["stdout"].replace("0 ignored", "1 ignored")},
            {**good, "stdout": good["stdout"].replace("second ... ok", "second ... ignored")},
            {**good, "stdout": good["stdout"] + good["stdout"]},
        ]:
            with self.subTest(bad=bad), self.assertRaises(sdk.ledger.LedgerError):
                sdk.check_output(names, bad)

    def test_mapping_requires_a_source_marker_and_an_assertion(self):
        groups = sdk.groups(ROOT, sdk.CASES)
        self.assertEqual(sum(map(len, groups.values())), 6)
        for key, value in [("keyword", "OPTIONAL"), ("occurrence", "missing"),
                           ("sentence", "GNAP-9635-§2.1.1-MN07")]:
            case = copy.deepcopy(sdk.CASES[0])
            case["requirements"][0][key] = value
            with self.subTest(key=key), self.assertRaises(sdk.ledger.LedgerError):
                sdk.groups(ROOT, [case])
        for bad in [[], sdk.CASES * 2, [{**sdk.CASES[0], "role": "rs"}], [{**sdk.CASES[0], "assertion": " "}]]:
            with self.assertRaises(sdk.ledger.LedgerError):
                sdk.groups(ROOT, bad)

    def test_links_need_the_pinned_inventory_even_when_the_mapping_agrees(self):
        with mock.patch.object(sdk.ledger, "generate_inventory", return_value={"documents": []}):
            with self.assertRaisesRegex(sdk.ledger.LedgerError, "Wrong or unknown marker"):
                sdk.groups(ROOT, sdk.CASES)

    def test_reject_stale_unrelated_or_incomplete_receipts(self):
        snapshot = {"revision": "a" * 40, "sources": {"Cargo.lock": "0" * 64}, "cases": sdk.CASES}
        receipt = {"runner": "sdk-local-v1", "started": 1, "finished": 2, "inputs": snapshot,
                   "environment": dict.fromkeys(("system", "machine", "cargo", "rustc"), "fixture"),
                   "results": {f"{p}/{t}": result(names) for (p, t), names in sdk.groups(ROOT, sdk.CASES).items()}}
        with mock.patch.object(sdk, "inputs", return_value=snapshot):
            sdk.verify(ROOT, receipt)
            with self.assertRaisesRegex(sdk.ledger.LedgerError, "Wrong SDK test targets"):
                sdk.verify(ROOT, {**receipt, "results": {**receipt["results"], "extra": result(["other"])}})
            for key, value in [
                ("inputs", {**snapshot, "revision": "b" * 40}),
                ("inputs", {**snapshot, "cases": sdk.CASES[1:]}),
                ("inputs", {**snapshot, "sources": {"Cargo.lock": "1" * 64}}),
                ("runner", "python-unittest-v1"), ("started", True), ("finished", float("inf")), ("finished", 0), ("results", {}),
                ("results", {**receipt["results"], "gnap-client/lib": result(["other"])}),
            ]:
                with self.subTest(field=key), self.assertRaises(sdk.ledger.LedgerError):
                    sdk.verify(ROOT, {**receipt, key: value})

    def test_source_drift_cannot_leave_a_reusable_receipt(self):
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            (root / "conformance").mkdir()
            (root / "Cargo.lock").write_bytes(b"fixture")
            initial = {"sources": {"Cargo.lock": sdk.ledger.digest(b"fixture")}, "revision": "a" * 40}
            changed = {**initial, "revision": "b" * 40}
            with mock.patch.object(sdk, "groups", return_value={("gnap-client", "lib"): ["test"]}), \
                    mock.patch.object(sdk, "inputs", side_effect=[initial, changed]), \
                    mock.patch.object(sdk.subprocess, "check_output", return_value="fixture"), \
                    mock.patch.object(sdk.subprocess, "run", return_value=mock.Mock(returncode=0, stdout="fixture")) as cargo, \
                    self.assertRaisesRegex(sdk.ledger.LedgerError, "changed during execution"):
                sdk.run(root)
            cargo.assert_called_once()
            self.assertNotEqual(cargo.call_args.kwargs["cwd"], root)
            self.assertEqual(list((root / "conformance/runs").iterdir()), [])
