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
        self.versions = self.enterContext(mock.patch.object(sdk.subprocess, "check_output", return_value="private-version"))
        self.cargo = self.enterContext(mock.patch.object(sdk.subprocess, "run", side_effect=cargo))
        self.enterContext(mock.patch.dict(os.environ, {}, clear=True))

    def command(self, *args, data="", failure=None, diagnostics=io.StringIO):
        stdin = io.TextIOWrapper(io.BytesIO(data.encode("utf-8")), encoding="latin-1")
        stdout = io.TextIOWrapper(io.BytesIO(), encoding="latin-1", write_through=True)
        with mock.patch.object(sys, "argv", ["sdk_evidence.py", *args]), \
                mock.patch.object(sys, "stdin", stdin), mock.patch.object(sys, "stdout", stdout), \
                mock.patch.object(sys, "stderr", new_callable=diagnostics) as stderr:
            code = sdk.main()
        output = stdout.buffer.getvalue().decode("utf-8", errors="replace")
        self.diagnostic = stderr.getvalue()
        if failure is not None:
            if args:
                self.assertEqual(output, "")
            self.assertEqual(code, 1)
            self.assertIn(failure, self.diagnostic)
        else:
            self.assertEqual(code, 0, self.diagnostic)
        return output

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

    def test_local_failure_points_to_the_receipt_and_verifying_it_runs_no_tests(self):
        self.cargo.side_effect = None
        self.cargo.return_value = mock.Mock(returncode=0, stdout="running 0 tests\nprivate output\n")
        message = ("Unexpected SDK test count or output format "
                   "(inspect the receipt, or rerun locally if CI discarded it)")
        output = self.command(failure=message)
        receipt, = (sdk.ROOT / "conformance/runs").glob("sdk-*.json")
        path = str(receipt.relative_to(sdk.ROOT))
        self.assertEqual(output, path + "\n")
        self.assertIn("private output", receipt.read_text(encoding="utf-8"))
        self.assertNotIn("private output", self.diagnostic)
        self.assertEqual(self.cargo.call_count, 5)
        self.assertEqual(self.versions.call_count, 2)
        for call in self.cargo.call_args_list + self.versions.call_args_list:
            self.assertIsNone(call.kwargs["stderr"])
        self.command("--verify", path, failure=message)
        self.assertNotIn("private output", self.diagnostic)
        self.assertEqual(self.cargo.call_count, 5)

    def test_export_flushes_each_target_before_cargo_starts(self):
        progress = []

        class Progress(io.StringIO):
            def flush(self):
                progress.append(self.getvalue().splitlines()[-1])
                super().flush()

        def check(command, **kwargs):
            package = command[command.index("-p") + 1]
            target = "lib" if "--lib" in command else command[command.index("--test") + 1]
            self.assertEqual(progress, [f"Running {package}/{target}"])
            progress.clear()
            return cargo(command)

        self.cargo.side_effect = check
        self.command("--export", diagnostics=Progress)
        self.assertEqual(self.cargo.call_count, 5)

    def test_failed_cargo_without_harness_output_points_to_build_or_downloads(self):
        self.cargo.side_effect = None
        self.cargo.return_value = mock.Mock(returncode=101, stdout="")
        self.command("--export", failure="gnap-client/lib: Cargo failed (no test output, check the build and downloads)")
        self.assertEqual(self.diagnostic.count("no test output"), 5)
        self.assertNotIn("FAILED", self.diagnostic)

    def test_export_reports_only_known_failures_and_the_private_receipt_path(self):
        def fail(command, **kwargs):
            result = cargo(command)
            if "--test" in command and command[command.index("--test") + 1] in ("key_types", "interop"):
                result.returncode = 101
                result.stdout = result.stdout.replace(" ... ok", " ... FAILED", 1)
                result.stdout += "\nprivate panic\n"
                if "key_types" in command:
                    # The other selected test passed. Panic text can imitate its status.
                    result.stdout += "test explicit_httpsig_parameters_survive_key_rotation ... FAILED\n"
            elif "--lib" in command:
                result.returncode = 101
                result.stdout = "running 1 test\ntest private-name ... FAILED\n"
            return result

        self.cargo.side_effect = fail
        self.command("--export", failure="Cargo failed")
        receipt, = (sdk.ROOT / "conformance/runs").glob("sdk-*.json")
        self.assertIn(str(receipt.relative_to(sdk.ROOT)), self.diagnostic)
        raw = json.loads(receipt.read_text(encoding="utf-8"))["results"]["gnap-as/key_types"]["stdout"]
        self.assertIn("test explicit_httpsig_parameters_survive_key_rotation ... ok\n", raw)
        self.assertIn("private panic\ntest explicit_httpsig_parameters_survive_key_rotation ... FAILED\n", raw)
        self.assertNotIn(str(sdk.ROOT), self.diagnostic)
        self.assertNotIn("private", self.diagnostic)
        self.assertIn("gnap-as/interop: Cargo failed (FAILED repeated_flags_are_distinct_from_malformed_requests)",
                      self.diagnostic)
        self.assertIn("gnap-as/key_types: Cargo failed (FAILED httpsig_parameters_are_checked_by_both_peers)",
                      self.diagnostic)
        self.assertIn("gnap-client/lib: Cargo failed (inspect the receipt, or rerun locally if CI discarded it)",
                      self.diagnostic)
        self.assertNotIn("explicit_httpsig_parameters_survive_key_rotation", self.diagnostic)
        for call in self.cargo.call_args_list + self.versions.call_args_list:
            self.assertEqual(call.kwargs["stderr"], sdk.subprocess.DEVNULL)

    def test_utf8_export_is_byte_exact_even_with_latin1_streams(self):
        data = self.command("--export")
        self.assertIn("GNAP-9635-§", data)
        self.command("--verify-export", data=data)
        self.command("--verify-export", data=data.replace("\n", "\r\n"), failure="export differs")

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
        self.command("--verify-export", data=data.removesuffix("\n"), failure="export differs")
        self.assertEqual(self.diagnostic, "SDK evidence failed: SDK export differs from the expected result. "
                         "Check the revision, --github-run and the final newline\n")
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

    def test_invalid_ci_origin_stops_before_even_querying_cargo(self):
        os.environ.update(GITHUB_ACTIONS="true", GITHUB_SHA=self.snapshot["revision"],
                          GITHUB_RUN_ID="125", GITHUB_RUN_ATTEMPT="2")
        for field, value, reason in [
            ("GITHUB_RUN_ID", "untrusted", "Expected a GitHub run ID and attempt"),
            ("GITHUB_RUN_ATTEMPT", "0", "Expected a GitHub run ID and attempt"),
            ("GITHUB_SHA", "b" * 40, "Expected the GitHub Actions checkout revision"),
            ("GITHUB_ACTIONS", "false", "Expected the GitHub Actions checkout revision"),
        ]:
            with self.subTest(field=field), mock.patch.dict(os.environ, {field: value}):
                self.command("--export", failure=reason)
                self.cargo.assert_not_called()
                self.versions.assert_not_called()

    def test_origin_is_checked_again_after_execution(self):
        os.environ.update(GITHUB_ACTIONS="true", GITHUB_SHA=self.snapshot["revision"],
                          GITHUB_RUN_ID="125", GITHUB_RUN_ATTEMPT="2")

        def change_attempt(command, **kwargs):
            os.environ["GITHUB_RUN_ATTEMPT"] = "3"
            return cargo(command)

        self.cargo.side_effect = change_attempt
        self.command("--export", failure="SDK run origin changed during execution")
        self.assertEqual(self.cargo.call_count, 5)
