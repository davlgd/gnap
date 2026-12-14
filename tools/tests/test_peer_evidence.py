"""Check attribution and exact output before accepting a peer result."""

import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from tools import peer_evidence as peers


class PeerEvidenceTests(unittest.TestCase):
    def setUp(self):
        env = patch.object(peers, "environment", return_value={"os": "test"})
        env.start()
        self.addCleanup(env.stop)
        self.name = "c1-rust-client"
        self.sha = "a" * 40
        self.report = peers.record(self.name, self.sha, "passed")
        self.assertTrue(peers.verify(self.report, self.name, self.sha))
        self.assertEqual(len(self.report["observed"]), 7)

    def rejected(self):
        with self.assertRaisesRegex(ValueError, "differs"):
            peers.verify(self.report, self.name, self.sha)

    def test_role_swap(self):
        roles = self.report["peers"]
        roles["client"], roles["as"] = roles["as"], roles["client"]
        self.rejected()

    def test_missing_revision(self):
        del self.report["peers"]["as"]["revision"]
        self.rejected()

    def test_wrong_revision(self):
        self.report["peers"]["client"]["revision"] = "b" * 40
        self.rejected()

    def test_no_extra_fields(self):
        self.report["trace"] = "synthetic"
        self.rejected()

    def test_no_duplicate_fields(self):
        with self.assertRaisesRegex(ValueError, "duplicate"):
            json.loads('{"outcome":"failed","outcome":"passed"}', object_pairs_hook=peers.unique_fields)

    def test_omitted_case(self):
        self.report["observed"].pop()
        self.rejected()

    def test_non_success_is_not_evidence(self):
        for status in ("unsupported", "unavailable", "failed", "mismatch"):
            record = peers.record(self.name, self.sha, status)
            self.assertEqual(record["outcome"], status)
            self.assertFalse(peers.verify(record, self.name, self.sha))
            self.assertEqual(record["observed"], [])

    @patch.object(peers.subprocess, "run")
    def test_transcript_and_exit_status(self, run):
        for name in peers.SUITES:
            lines = peers.expected_lines(name)
            proc = run.return_value
            proc.returncode = 0
            proc.stdout = b"".join(lines)
            self.assertEqual(peers.replay(name), "passed")
            for i in range(len(lines)):
                proc.stdout = b"".join(lines[:i] + lines[i+1:])
                self.assertEqual(peers.replay(name), "mismatch")
            proc.stdout = b"".join(lines) + b"unexpected\n"
            self.assertEqual(peers.replay(name), "mismatch")
            proc.stdout = b"".join(lines)
            proc.returncode = 1
            self.assertEqual(peers.replay(name), "failed")
        run.side_effect = FileNotFoundError
        self.assertEqual(peers.replay(self.name), "unavailable")
