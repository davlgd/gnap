"""Keep the expected directions independent of the evidence provided."""

import contextlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from tools import peer_evidence as peers, peer_matrix as coverage
from tools.interop import biscuit


class MatrixTests(unittest.TestCase):
    def setUp(self):
        self.rev = "a" * 40
        self.env = {"os": "test", "node": "v26", "rust": "rustc", "cargo": "cargo", "openssl": "OpenSSL 3.1.0"}
        self.records = {name: peers.record(name, self.rev, "passed", self.env) for name in peers.SUITES}
        self.document = coverage.matrix(self.records, self.rev, self.env)
        self.assertTrue(coverage.verify(self.document, self.rev, self.env))

    def test_counts_by_direction(self):
        rows = self.document["directions"]
        self.assertEqual([len(r["checks"]) for r in rows.values()], [7, 2, 4, 8, 6, 6, 2])
        self.assertIn("Third-party peer", self.document["unverified"])

    def test_exact_direction(self):
        rows = self.document["directions"]
        for label, direction in [("Node signer to Rust verifier", "node-to-rust"),
                                 ("Rust signer to Node verifier", "rust-to-node")]:
            self.assertEqual(rows["JOSE " + label]["checks"], [
                f"{method} {alg} {direction}" for method in ("jws", "jwsd")
                for alg in ("RS256", "ES256", "EdDSA")
            ])
        self.assertEqual(rows["C.1 Node client to Rust AS"]["checks"], ["c1-allow", "c1-deny"])
        self.assertEqual(rows["C.2 Node receiver with Rust AS"]["checks"], [
            "c2-user_code-allow", "c2-user_code-deny", "c2-user_code_uri-allow", "c2-user_code_uri-deny"
        ])

    def test_each_case_has_one_direction(self):
        # Empty matches every case. The absent marker matches none.
        for fault, marker in (("overlapping", ""), ("unassigned", "absent")):
            with (self.subTest(fault=fault),
                  patch.dict(coverage.DIRECTIONS, {"JOSE Rust signer to Node verifier": ("jose", marker)}),
                  self.assertRaisesRegex(peers.EvidenceError, "^unassigned or overlapping case$")):
                coverage.matrix(self.records, self.rev, self.env)

    def test_biscuit_needs_neither_node_nor_openssl(self):
        env = dict(self.env, node=None, openssl=None)
        self.assertTrue(peers.available("biscuit", env))
        self.assertFalse(peers.available("jose", env))
        self.assertFalse(peers.available("biscuit", dict(env, cargo=None)))

    def test_biscuit_uses_recorded_python_and_both_clients(self):
        with (patch.object(sys, "executable", "/local/python"),
              patch.object(peers, "run_comparison") as run):
            run.return_value.returncode = 0
            run.return_value.stdout = b"".join(peers.expected_lines("biscuit"))
            self.assertEqual(peers.replay("biscuit"), "passed")
            self.assertEqual(run.call_args.args[0], ("/local/python", "-B", "tools/interop/biscuit.py"))
            report = peers.record("biscuit", self.rev, "passed", self.env)
        self.assertEqual(report["command"], ["python3", "-B", "tools/interop/biscuit.py"])
        roles = report["peers"]
        self.assertEqual(roles["client"]["implementation"], "gnap-client")
        self.assertIn("client-application", roles)
        self.assertEqual(roles["client-application"]["implementation"], "biscuit-files/client")
        del roles["client-application"]
        with self.assertRaisesRegex(peers.EvidenceError, "report differs"):
            peers.verify(report, "biscuit", self.rev, self.env)

    def test_biscuit_transcript(self):
        lines = ["running 2 tests", *(f"test {name} ... ok" for name in biscuit.TESTS), "",
                 "test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 2 filtered out; finished in 9.40s"]
        text = "\n".join(lines)
        self.assertTrue(biscuit.complete(text))
        self.assertFalse(biscuit.complete(text.replace("9.40s", "...s")))
        self.assertFalse(biscuit.complete(text.replace(lines[1], "")))
        lines[1], lines[2] = lines[2], lines[1]
        self.assertFalse(biscuit.complete("\n".join(lines)))

    def test_no_reverse_inference(self):
        self.records.pop("c1-rust-client")
        document = coverage.matrix(self.records, self.rev, self.env)
        rows = document["directions"]
        self.assertEqual(rows["C.1 Rust client to Node AS"], {"status": "missing", "checks": []})
        self.assertEqual(rows["C.1 Node client to Rust AS"]["status"], "passed")
        self.assertFalse(coverage.verify(document, self.rev, self.env))

    def test_missing_direction(self):
        for direction in coverage.DIRECTIONS:
            with self.subTest(direction=direction):
                rows = self.document["directions"].copy()
                del rows[direction]
                with self.assertRaisesRegex(peers.EvidenceError, "missing or inconsistent direction") as error:
                    coverage.verify(dict(self.document, directions=rows), self.rev, self.env)
                self.assertIn(direction, str(error.exception))

    def test_discrepancy_keeps_both_jose_directions_open(self):
        self.records["jose"] = peers.record("jose", self.rev, "mismatch", self.env)
        document = coverage.matrix(self.records, self.rev, self.env)
        self.assertFalse(coverage.verify(document, self.rev, self.env))
        for name, row in document["directions"].items():
            if name.startswith("JOSE"):
                self.assertEqual(row, {"status": "mismatch", "checks": []})

    def test_mixed_revisions(self):
        self.records["jose"] = peers.record("jose", "b" * 40, "passed", self.env)
        with self.assertRaisesRegex(ValueError, "differs"):
            coverage.matrix(self.records, self.rev, self.env)

    def test_matrix_cli(self):
        output = io.StringIO()
        with (patch.object(peers, "checkout", return_value=self.rev),
              patch.object(peers, "environment", return_value=self.env),
              patch.object(peers, "replay", return_value="passed") as replay,
              patch.object(sys, "argv", ["peer_matrix.py"]),
              contextlib.redirect_stderr(io.StringIO()), contextlib.redirect_stdout(output)):
            self.assertEqual(coverage.main(), 0)
        self.assertEqual(json.loads(output.getvalue()), self.document)
        self.assertEqual([call.args[0] for call in replay.call_args_list], list(peers.SUITES))
        errors = io.StringIO()
        with (patch.object(peers, "checkout", return_value=self.rev),
              patch.object(peers, "environment", return_value=self.env),
              patch.object(peers, "replay", side_effect=AssertionError("unexpected execution")),
              patch.object(sys, "argv", ["peer_matrix.py", "--verify"]),
              patch.object(sys, "stdin", io.StringIO(output.getvalue())),
              contextlib.redirect_stderr(errors)):
            self.assertEqual(coverage.main(), 0)
        for label in coverage.DIRECTIONS:
            self.assertIn(f"{label} passed", errors.getvalue())
        self.assertIn("Execution was not authenticated", errors.getvalue())

    def test_duplicate_field_on_stdin(self):
        message = json.dumps(self.document)
        inputs = ['{"schema":"other",' + message[1:],
                  message.replace('"reports": {', '"reports": {"jose": {},', 1)]
        for source in inputs:
            with (self.subTest(top_level=source.startswith('{"schema":"other"')),
                  patch.object(peers, "checkout", return_value=self.rev),
                  patch.object(peers, "environment", return_value=self.env),
                  patch.object(sys, "argv", ["peer_matrix.py", "--verify"]),
                  patch.object(sys, "stdin", io.StringIO(source)),
                  self.assertRaisesRegex(peers.EvidenceError, "^duplicate report field$")):
                coverage.main()

    def test_run_changes_before_output(self):
        for label, revisions, versions in [
            ("checkout", [self.rev, "b" * 40], [self.env, self.env]),
            ("environment", [self.rev, self.rev], [self.env, dict(self.env, node="other")]),
        ]:
            output = io.StringIO()
            with (self.subTest(label=label),
                  patch.object(peers, "checkout", side_effect=revisions),
                  patch.object(peers, "environment", side_effect=versions),
                  patch.object(peers, "replay", return_value="passed"),
                  patch.object(sys, "argv", ["peer_matrix.py"]),
                  contextlib.redirect_stderr(io.StringIO()), contextlib.redirect_stdout(output),
                  self.assertRaisesRegex(peers.EvidenceError, label + " changed")):
                coverage.main()
            self.assertEqual(output.getvalue(), "")

    def test_directory_error_preserves_earlier_and_later_reports(self):
        output, errors = io.StringIO(), io.StringIO()
        create = tempfile.TemporaryDirectory
        names = iter(peers.SUITES)

        def directory(**kwargs):
            if next(names) == "c1-rust-client":
                raise OSError("private path")
            return create(**kwargs)

        def execute(command, *, env):
            name = next(key for key, suite in peers.SUITES.items() if suite.invocation() == command)
            return subprocess.CompletedProcess(command, 0, b"".join(peers.expected_lines(name)))

        with (patch.object(peers, "checkout", return_value=self.rev),
              patch.object(peers, "environment", return_value=self.env),
              patch.object(tempfile, "TemporaryDirectory", side_effect=directory),
              patch.object(peers, "run_comparison", side_effect=execute) as run,
              patch.object(sys, "argv", ["peer_matrix.py"]),
              contextlib.redirect_stderr(errors), contextlib.redirect_stdout(output)):
            self.assertEqual(coverage.main(), 1)
        self.assertIn("Unable to create a temporary build directory", errors.getvalue())
        self.assertNotIn("private path", errors.getvalue())
        self.assertEqual(run.call_count, len(peers.SUITES) - 1)
        document = json.loads(output.getvalue())
        self.assertFalse(coverage.verify(document, self.rev, self.env))
        self.records["c1-rust-client"] = peers.record("c1-rust-client", self.rev, "unavailable", self.env)
        self.assertEqual(document, coverage.matrix(self.records, self.rev, self.env))

    def test_partial_run_keeps_available_comparisons(self):
        for tool, usable in [
            ("node", {"biscuit"}),
            ("openssl", set(peers.SUITES) - {"files-node-rs"}),
            ("rust", set()),
            ("cargo", set()),
        ]:
            env = dict(self.env, **{tool: None})
            output = io.StringIO()
            with (self.subTest(tool=tool),
                  patch.object(peers, "checkout", return_value=self.rev),
                  patch.object(peers, "environment", return_value=env),
                  patch.object(peers, "replay", return_value="passed") as replay,
                  patch.object(sys, "argv", ["peer_matrix.py"]),
                  contextlib.redirect_stderr(io.StringIO()), contextlib.redirect_stdout(output)):
                self.assertEqual(coverage.main(), 1)
                self.assertCountEqual([call.args[0] for call in replay.call_args_list], usable)
                document = json.loads(output.getvalue())
                self.assertFalse(coverage.verify(document, self.rev, env))
                for label, (name, _) in coverage.DIRECTIONS.items():
                    row = document["directions"][label]
                    self.assertEqual(row["status"], "passed" if name in usable else "unavailable")
                    self.assertEqual(bool(row["checks"]), name in usable)

    def test_altered_matrix(self):
        rows = self.document["directions"]
        label = next(iter(rows))
        mismatch = dict(self.records, jose=peers.record("jose", self.rev, "mismatch", self.env))
        general = "matrix differs from its reports, coverage, revision or schema"
        specific = "missing or inconsistent direction: "
        for name, changes, message in [
            ("row", {"directions": {**rows, label: {"status": "passed", "checks": []}}}, specific + label),
            ("extra", {"directions": dict(rows, extra=rows[label])}, general),
            ("gaps", {"unverified": []}, general),
            ("contradiction", {"reports": mismatch}, specific + "JOSE Node signer to Rust verifier"),
            ("revision", {"revision": "b" * 40}, general),
            ("schema", {"schema": "unknown"}, general),
        ]:
            with self.subTest(name=name):
                with self.assertRaises(peers.EvidenceError) as error:
                    coverage.verify(dict(self.document, **changes), self.rev, self.env)
                self.assertEqual(str(error.exception), message)

    def test_unknown_report(self):
        for reports in (None, dict(self.records, other={})):
            with self.assertRaisesRegex(peers.EvidenceError, "^unrecognized report$"):
                coverage.matrix(reports, self.rev, self.env)
        with self.assertRaisesRegex(peers.EvidenceError, "^expected a matrix$"):
            coverage.verify([], self.rev, self.env)

    def test_unmapped_comparison(self):
        with (patch.dict(peers.SUITES, {"other": peers.SUITES["jose"]}),
              self.assertRaisesRegex(peers.EvidenceError, "^comparison coverage changed$")):
            coverage.matrix(self.records, self.rev, self.env)

    def test_empty_direction(self):
        with (patch.dict(coverage.DIRECTIONS, {"other": ("jose", "other")}),
              self.assertRaisesRegex(peers.EvidenceError, "^no observations for expected direction$")):
            coverage.matrix(self.records, self.rev, self.env)

    @unittest.skipUnless(os.name == "posix", "the application comparison runs on Unix")
    def test_biscuit_command_diagnostics(self):
        failed = f"test {biscuit.TESTS[0]} ... FAILED"
        location = "tests/processes/file_profile.rs:41:9"
        with tempfile.TemporaryDirectory() as directory:
            cargo = Path(directory) / "cargo"
            for status, output, diagnostic in [
                (101, f"{failed}\nthread 'case' (42) panicked at {location}:\nprivate value",
                 f"{failed}\nBiscuit assertion at {location}\nBiscuit process tests exited with status 101"),
                (1, "local process did not become ready",
                 "local process did not become ready\nBiscuit process tests exited with status 1"),
                (0, "running 0 tests", "Unexpected Biscuit test transcript after a successful exit"),
            ]:
                cargo.write_text(f"#!/bin/sh\ncat <<'END'\n{output}\nEND\nexit {status}\n")
                cargo.chmod(0o700)
                with self.subTest(status=status):
                    run = subprocess.run([sys.executable, "-B", biscuit.__file__],
                                         env={**os.environ, "PATH": directory + os.pathsep + os.defpath},
                                         capture_output=True, text=True, check=False)
                    self.assertEqual(run.returncode, 1)
                    self.assertEqual(run.stdout, "")
                    self.assertEqual(run.stderr, diagnostic + "\n")

    @unittest.skipUnless(os.name == "posix", "requires a process group")
    def test_deadline_preserves_other_comparisons(self):
        output = io.StringIO()
        errors = io.StringIO()
        original = peers.run_comparison
        with tempfile.TemporaryDirectory() as directory:
            marker = Path(directory) / "group"
            # The driver exits, but a second process keeps the output pipe open.
            slow = ("import os,subprocess,sys; from pathlib import Path; "
                    "subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(8)']); "
                    "Path(sys.argv[1]).write_text(str(os.getpgrp()))")

            def execute(command, *, env):
                name = next(key for key, suite in peers.SUITES.items() if suite.invocation() == command)
                self.assertIn(f"Checking {name}\n", errors.getvalue())
                if name == "jose":
                    return original((sys.executable, "-c", slow, str(marker)), env=env)
                return subprocess.CompletedProcess(command, 0, b"".join(peers.expected_lines(name)))

            with (patch.object(peers, "checkout", return_value=self.rev),
                  patch.object(peers, "environment", return_value=self.env),
                  patch.object(peers, "COMPARISON_TIMEOUT_SECONDS", 2),
                  patch.object(peers, "run_comparison", side_effect=execute),
                  patch.object(os, "killpg", wraps=os.killpg) as stop,
                  patch.object(sys, "argv", ["peer_matrix.py"]),
                  contextlib.redirect_stderr(errors), contextlib.redirect_stdout(output)):
                self.assertEqual(coverage.main(), 1)
            group = int(marker.read_text())
            self.assertNotEqual(group, os.getpgrp())
            stop.assert_called_once_with(group, peers.signal.SIGKILL)
        self.assertIn("jose exceeded 2 seconds", errors.getvalue())
        document = json.loads(output.getvalue())
        self.assertFalse(coverage.verify(document, self.rev, self.env))
        self.assertEqual(set(document["reports"]), set(peers.SUITES))
        for name, report in document["reports"].items():
            self.assertEqual(report["outcome"], "failed" if name == "jose" else "passed")
