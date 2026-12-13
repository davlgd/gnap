"""Check the local SDK evidence adapter with synthetic harness output."""

import copy
import hashlib
import io
import os
from pathlib import Path
import subprocess
import sys
import tempfile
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
                mock.patch.object(sdk, "run") as run, mock.patch.object(sys, "stderr", new_callable=io.StringIO) as errors:
            code = sdk.main()
        run.assert_not_called()
        self.assertEqual(code, 1)
        self.assertIn("Paths must be nonempty", errors.getvalue())

    def test_inputs_bind_clean_sources_to_the_actual_commit(self):
        # Keep Git away from the calling worktree, global hooks and signing settings.
        env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        env.update(GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1")
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(os.environ, env, clear=True):
            root = Path(tmp).resolve()

            def git(*args):
                return subprocess.check_output(
                    ["git", "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid", *args],
                    cwd=root, text=True,
                ).strip()

            git("init", "--quiet", "--template=")
            files = {"Cargo.lock": b"locked", "tools/sdk_evidence.py": b"runner",
                     "crates/example/src/lib.rs": b"pub fn first() {}"}
            for name, content in files.items():
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(content)
            git("add", "--", *files)
            git("commit", "-qm", "initial")
            before = sdk.inputs(root)
            self.assertEqual(before["revision"], git("rev-parse", "HEAD"))
            self.assertEqual(before["sources"], {
                name: hashlib.sha256(content).hexdigest() for name, content in files.items()
            })

            name = "crates/example/src/lib.rs"
            changed = b"pub fn second() {}"
            (root / name).write_bytes(changed)
            with self.assertRaisesRegex(sdk.ledger.LedgerError, "Commit SDK"):
                sdk.inputs(root)
            git("add", "--", name)
            with self.assertRaisesRegex(sdk.ledger.LedgerError, "Commit SDK"):
                sdk.inputs(root)
            git("commit", "-qm", "change")
            after = sdk.inputs(root)
            self.assertEqual(after["revision"], git("rev-parse", "HEAD"))
            self.assertNotEqual(before["revision"], after["revision"])
            self.assertEqual(after["sources"][name], hashlib.sha256(changed).hexdigest())
            for flag in ["skip-worktree", "assume-unchanged"]:
                with self.subTest(flag=flag):
                    git("update-index", f"--{flag}", name)
                    (root / name).write_bytes(b"hidden edit")
                    self.assertEqual(git("status", "--porcelain"), "")
                    with self.assertRaisesRegex(sdk.ledger.LedgerError, "Source differs from commit"):
                        sdk.inputs(root)
                    (root / name).write_bytes(changed)
                    git("update-index", f"--no-{flag}", name)
                    self.assertEqual(sdk.inputs(root), after)

            # Ordinary Git reads see replacement bytes. The SDK adapter must
            # compare against the original blob even if status hides the edit.
            git("update-index", "--skip-worktree", name)
            (root / name).write_bytes(b"replacement")
            original = git("rev-parse", f"HEAD:{name}")
            git("replace", original, git("hash-object", "-w", name))
            self.assertEqual(git("cat-file", "blob", f"HEAD:{name}"), "replacement")
            self.assertEqual(git("status", "--porcelain"), "")
            with self.assertRaisesRegex(sdk.ledger.LedgerError, "Source differs from commit"):
                sdk.inputs(root)
            git("replace", "-d", original)
            (root / name).write_bytes(changed)
            git("update-index", "--no-skip-worktree", name)
            self.assertEqual(sdk.inputs(root), after)

            (root / "crates/new.rs").write_text("untracked", encoding="utf-8")
            with self.assertRaisesRegex(sdk.ledger.LedgerError, "Commit SDK"):
                sdk.inputs(root)

            # Replacing HEAD can hide a staged addition from ordinary status.
            git("add", "--", "crates/new.rs")
            head = git("rev-parse", "HEAD")
            git("replace", head, git("commit-tree", git("write-tree"), "-m", "replacement"))
            self.assertEqual(git("status", "--porcelain"), "")
            with self.assertRaisesRegex(sdk.ledger.LedgerError, "Commit SDK"):
                sdk.inputs(root)

    def test_verify_rejects_files_outside_the_run_directory_before_reading(self):
        with mock.patch.object(sys, "argv", ["sdk_evidence.py", "--verify", "conformance/README.md"]), \
                mock.patch.object(sdk.ledger, "read_json") as read, \
                mock.patch.object(sys, "stderr", new_callable=io.StringIO) as errors:
            self.assertEqual(sdk.main(), 1)
        read.assert_not_called()
        self.assertIn("Expected a local receipt", errors.getvalue())

    def test_copy_rechecks_the_bytes_before_building(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            (root / "conformance").mkdir()
            (root / "Cargo.lock").write_bytes(b"changed")
            snapshot = {"sources": {"Cargo.lock": sdk.ledger.digest(b"original")}}
            with mock.patch.object(sdk, "groups", return_value={("gnap-client", "lib"): ["test"]}), \
                    mock.patch.object(sdk, "inputs", return_value=snapshot), \
                    mock.patch.object(sdk.subprocess, "check_output", side_effect=AssertionError("built changed sources")), \
                    self.assertRaisesRegex(sdk.ledger.LedgerError, "Source changed while copying Cargo.lock"):
                sdk.run(root)
            self.assertEqual(list((root / "conformance/runs").iterdir()), [])

    def test_case_names_still_point_to_rust_tests(self):
        # A quick source check for these direct declarations. The receipt
        # separately requires the exact harness names to run successfully.
        for item in sdk.CASES:
            package, target, name = item["case_id"].split("/")
            crate = ROOT / "crates" / package
            *modules, function = name.split("::")
            path = (crate / "src").joinpath(*modules).with_suffix(".rs") if target == "lib" else (
                crate / "tests" / f"{target}.rs"
            )
            with self.subTest(case=item["case_id"]):
                self.assertTrue(f"#[test]\nfn {function}()" in path.read_text(encoding="utf-8"),
                                f"Missing Rust test {function} in {path.relative_to(ROOT)}")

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
                ("environment", {**receipt["environment"], "rustc": " "}),
                ("environment", {"system": "fixture"}),
                ("runner", "python-unittest-v1"), ("started", True), ("finished", float("inf")), ("finished", 0), ("results", {}),
                ("results", {**receipt["results"], "gnap-client/lib": result(["other"])}),
            ]:
                with self.subTest(field=key), self.assertRaises(sdk.ledger.LedgerError):
                    sdk.verify(ROOT, {**receipt, key: value})

    def test_command_preserves_failed_runs_and_verifies_a_successful_receipt(self):
        def command(*args):
            with mock.patch.object(sys, "argv", ["sdk_evidence.py", *args]), \
                    mock.patch.object(sys, "stdout", new_callable=io.StringIO) as stdout, \
                    mock.patch.object(sys, "stderr", new_callable=io.StringIO) as stderr:
                code = sdk.main()
            return code, stdout.getvalue(), stderr.getvalue()

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            (root / "conformance").mkdir()
            (root / "Cargo.lock").write_bytes(b"fixture")
            snapshot = {"sources": {"Cargo.lock": sdk.ledger.digest(b"fixture")}, "revision": "a" * 40}
            with mock.patch.object(sdk, "ROOT", root), \
                    mock.patch.object(sdk, "groups", return_value={("gnap-client", "lib"): ["example"]}), \
                    mock.patch.object(sdk, "inputs", return_value=snapshot), \
                    mock.patch.object(sdk.subprocess, "check_output", return_value="fixture"), \
                    mock.patch.object(sdk.subprocess, "run") as cargo:
                cargo.return_value = mock.Mock(returncode=101, stdout="failed")
                code, output, error = command()
                self.assertEqual(code, 1)
                self.assertIn("Cargo failed", error)
                self.assertNotIn("Verified", output)
                failed = root / output.strip()
                preserved = failed.read_bytes()
                self.assertEqual(sdk.ledger.read_json(failed)["results"]["gnap-client/lib"]["exit"], 101)
                self.assertEqual(command("--verify", output.strip())[0], 1)

                cargo.return_value = mock.Mock(returncode=0, stdout=result(["example"])["stdout"])
                code, output, error = command()
                self.assertEqual(code, 0, error)
                self.assertIn("Verified", output)
                path = output.splitlines()[0]
                self.assertNotEqual(root / path, failed)
                self.assertEqual(command("--verify", path)[0], 0)
                self.assertEqual(cargo.call_count, 2)
                self.assertEqual(failed.read_bytes(), preserved)

    def test_source_drift_cannot_leave_a_reusable_receipt(self):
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
