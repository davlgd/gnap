"""Exercise the SDK export CLI with synthetic Cargo output and private metadata."""

import io
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from tools import sdk_evidence as sdk


def cargo(command, **kwargs):
    names = command[command.index("--test-threads=1") + 1:]
    count = len(names)
    output = f"running {count} test{'s' if count != 1 else ''}\n"
    output += "".join(f"test {name} ... ok\n" for name in names)
    output += f"\ntest result: ok. {count} passed; 0 failed; 0 ignored; 0 measured; 1 filtered out; finished in 0.1s\n"
    return mock.Mock(returncode=0, stdout=output)


class SdkExportTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        root = Path(directory.name).resolve()
        (root / "conformance").mkdir()
        (root / "private-path").write_bytes(b"fixture")
        self.sources = {"private-path": sdk.ledger.digest(b"fixture")}
        self.snapshot = {"sources": self.sources, "revision": "a" * 40, "cases": sdk.CASES}
        inventory = sdk.ledger.generate_inventory(sdk.ROOT)
        self.enterContext(mock.patch.object(sdk, "ROOT", root))
        self.enterContext(mock.patch.object(sdk, "inputs", return_value=self.snapshot))
        self.enterContext(mock.patch.object(sdk.ledger, "generate_inventory", return_value=inventory))
        self.enterContext(mock.patch.object(sdk.subprocess, "check_output", return_value="private-version"))
        self.cargo = self.enterContext(mock.patch.object(sdk.subprocess, "run", side_effect=cargo))
        self.enterContext(mock.patch.dict(os.environ, {}, clear=True))

    def command(self, *args, data="", failure=None):
        with mock.patch.object(sys, "argv", ["sdk_evidence.py", *args]), \
                mock.patch.object(sys, "stdin", io.StringIO(data)), \
                mock.patch.object(sys, "stdout", new_callable=io.StringIO) as stdout, \
                mock.patch.object(sys, "stderr", new_callable=io.StringIO) as stderr:
            code = sdk.main()
        if failure is not None:
            self.assertEqual(stdout.getvalue(), "")
            self.assertEqual(code, 1)
            self.assertIn(failure, stderr.getvalue())
        else:
            self.assertEqual(code, 0, stderr.getvalue())
        return stdout.getvalue()

    def test_only_the_six_reviewed_cases_leave_the_private_receipt(self):
        data = self.command("--export")
        self.assertEqual(self.cargo.call_count, 5)
        self.assertEqual(json.loads(data), {
            "format": "sdk-observations-v1", "origin": {"kind": "local"},
            "revision": "a" * 40,
            "sources_sha256": sdk.ledger.digest(sdk.ledger.canonical(self.sources).encode()),
            "cases": [{**item, "result": "passed"} for item in sdk.CASES],
        })
        private, = (sdk.ROOT / "conformance/runs").glob("sdk-*.json")
        for value in ("private-path", "private-version", "filtered out"):
            self.assertIn(value, private.read_text(encoding="utf-8"))
            self.assertNotIn(value, data)
        self.command("--verify-export", data=data)
        self.assertEqual(self.cargo.call_count, 5)
        self.command("--export")
        self.assertEqual(self.cargo.call_count, 10)

    def test_failed_or_incomplete_runs_never_emit_json(self):
        for code, output, error in [(101, "failed", "Cargo failed"), (0, "running 0 tests", "Unexpected SDK test count")]:
            with self.subTest(code=code):
                self.cargo.side_effect = None
                self.cargo.return_value = mock.Mock(returncode=code, stdout=output)
                self.command("--export", failure=error)

    def test_rejects_stale_incomplete_or_altered_data(self):
        data = self.command("--export")
        doc = json.loads(data)
        first, *rest = doc["cases"]
        for changed in [
            {**doc, "cases": rest},
            {**doc, "cases": [{**first, "role": "rs"}, *rest]},
            {**doc, "cases": [{**first, "result": "skipped"}, *rest]},
            {**doc, "environment": "untrusted"},
        ]:
            self.command("--verify-export", data=sdk.ledger.canonical(changed), failure="export differs")
        self.command("--verify-export", data=data + " ", failure="export differs")
        self.command("--verify-export", data=data.replace("{", '{"cases": [],', 1), failure="export differs")
        with mock.patch.dict(self.snapshot, revision="b" * 40):
            self.command("--verify-export", data=data, failure="export differs")
        with mock.patch.dict(self.sources, {"private-path": "0" * 64}):
            self.command("--verify-export", data=data, failure="export differs")
        with mock.patch.object(sdk.ledger, "generate_inventory", return_value={"documents": []}):
            self.command("--verify-export", data=data, failure="Wrong or unknown marker")

    def test_ci_requires_the_matching_checkout_run_and_attempt(self):
        local = self.command("--export")
        os.environ.update(GITHUB_ACTIONS="true", GITHUB_SHA=self.snapshot["revision"],
                          GITHUB_RUN_ID="125", GITHUB_RUN_ATTEMPT="2")
        data = self.command("--export")
        self.assertEqual(json.loads(data)["origin"], {"kind": "github-actions", "run_id": "125", "attempt": "2"})
        self.command("--verify-export", "--github-run", "125/2", data=data)
        self.command("--verify-export", data=data, failure="export differs")
        self.command("--verify-export", "--github-run", "125/2", data=local, failure="export differs")
        for wrong in ("125/1", "126/2"):
            self.command("--verify-export", "--github-run", wrong, data=data, failure="export differs")
        self.command("--export", "--github-run", "125/2", failure="requires --verify-export")
        for field, value in [("GITHUB_RUN_ID", "untrusted"), ("GITHUB_RUN_ATTEMPT", "0")]:
            with mock.patch.dict(os.environ, {field: value}):
                self.command("--export", failure="Expected a GitHub run ID and attempt")
        os.environ["GITHUB_SHA"] = "b" * 40
        self.command("--export", failure="Expected the GitHub Actions checkout revision")
