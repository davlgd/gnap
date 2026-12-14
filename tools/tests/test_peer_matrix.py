"""Keep the expected directions independent of the evidence provided."""

import contextlib
import io
import json
from pathlib import Path
import sys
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

    def test_overlapping_directions(self):
        with patch.dict(coverage.DIRECTIONS, {"JOSE Rust signer to Node verifier": ("jose", "node-to-rust")}):
            with self.assertRaisesRegex(ValueError, "overlapping"):
                coverage.matrix(self.records, self.rev, self.env)

    def test_biscuit_needs_neither_node_nor_openssl(self):
        env = dict(self.env, node=None, openssl=None)
        self.assertTrue(peers.available("biscuit", env))
        self.assertFalse(peers.available("jose", env))
        self.assertFalse(peers.available("biscuit", dict(env, cargo=None)))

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
