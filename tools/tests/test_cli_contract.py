"""Refuse superficially successful or contradictory CLI captures."""

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from tools import check_cli as cli


class CliContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.index = cli.idx.build()
        cls.saved = cli.parse((cli.ROOT / "compatibility/c1-0.8.0.json").read_text())

    def check(self, capture):
        cli.local(self.index, "c1", "0.8.0", capture)

    def test_published_example(self):
        self.check(self.saved)

    def test_only_live_json_must_match_the_invocation_window(self):
        for started in (99, 100, 101, 102, 103, 100.0):
            capture = {"stdout": json.dumps({"started": started})}
            with self.subTest(started=started), patch.object(cli, "execute", return_value=capture), \
                    patch.object(cli.time, "time", side_effect=[100.9, 102.1]):
                if type(started) is int and started in (100, 101, 102):
                    self.assertIs(cli.live("cli", ".", "c1"), capture)
                else:
                    with self.assertRaisesRegex(cli.LedgerError, "c1: start time outside invocation"):
                        cli.live("cli", ".", "c1")

    def test_verify_names_the_failure_without_printing_the_capture(self):
        report = json.loads(self.saved["stdout"])
        report["schema"] = cli.MARKER
        with tempfile.TemporaryDirectory() as work:
            path = Path(work) / "capture.json"
            path.write_text(json.dumps(dict(self.saved, stdout=json.dumps(report))))
            result = subprocess.run([sys.executable, "-B", cli.__file__, "--verify", path],
                                    cwd=work, text=True, capture_output=True)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout, "")
        self.assertEqual(result.stderr, "CLI check failed: c1: wrong schema\n")

    def test_reports_require_the_right_schema_producer_and_findings(self):
        for field, value, reason in [
            ("schema", "gnap-conformance/2", "wrong schema"),
            ("version", "0.3.0", "wrong version"),
            ("findings", [], "missing findings"),
            ("scope", "all commands", "wrong scope"),
        ]:
            with self.subTest(field=field), self.assertRaisesRegex(cli.LedgerError, reason):
                report = json.loads(self.saved["stdout"])
                report[field] = value
                self.check(dict(self.saved, stdout=json.dumps(report)))

    def test_green_summary_with_a_failed_check_is_not_success(self):
        report = json.loads(self.saved["stdout"])
        report["findings"][0]["outcome"] = "failed"
        self.assertEqual(report["summary"]["passed"], 36)
        with self.assertRaisesRegex(cli.LedgerError, "c1-allow-client-start: expected passed"):
            self.check(dict(self.saved, stdout=json.dumps(report)))

    def test_capture_requires_matching_status_and_streams(self):
        for change in ({"exit": 1}, {"exit": False}, {"stderr": "warning"},
                       {"stdout": ""}, {"stdout": self.saved["stdout"] + "{}"}):
            with self.subTest(change=list(change)), self.assertRaises(cli.LedgerError):
                self.check(dict(self.saved, **change))

    def network_report(self, command="discover"):
        report = json.loads(self.saved["stdout"])
        report.update(command=command, target="http://127.0.0.1:1234/tx", scope=(
            "Selected checks only, each scoped by its detail. Passing them is not GNAP conformance "
            "or certification, and a failure is a deviation from the stated expectation, "
            "which its reference qualifies."
        ))
        results = {
            "discover": {"inconclusive": ["discovery-exchange"]},
            "probe": {"failed": ["malformed-request-gnap-error-only", "malformed-request-http-4xx",
                                 "error-response-json", "error-response-no-store"],
                      "skipped": ["known-error-code", "authenticated-flow"]},
            "lifecycle": {"inconclusive": ["key-rotation", "grant-request"],
                          "skipped": ["token-issued", "resource-access", "token-rotation",
                                      "resource-access-before-revocation", "token-revocation",
                                      "revoked-token-refused"]},
        }[command]
        if command == "lifecycle":
            report["profile"] = {"proof": "httpsig", "alg": "ES256", "access": 1,
                                 "resource": True, "rotate_key": True, "wait": 0}
        report["findings"] = [
            {"id": name, "outcome": outcome, "reference": "fixture", "detail": "fixture"}
            for outcome, names in results.items() for name in names
        ]
        report["summary"] = {key: len(results.get(key, [])) for key in cli.OUTCOMES}
        return report

    def network(self, report, status=2):
        capture = dict(self.saved, exit=status, stdout=json.dumps(report))
        cli.network(capture, "0.8.0", report["command"], report["target"], status)

    def test_network_checks_recompute_status_and_summary(self):
        report = self.network_report()
        self.network(report)
        with self.assertRaisesRegex(cli.LedgerError, "inconsistent status"):
            self.network(report, 0)
        for value in (True, 0):
            report["summary"]["inconclusive"] = value
            with self.assertRaisesRegex(cli.LedgerError, "contradictory"):
                self.network(report)

    def test_network_header_and_profile(self):
        for change in ({"started": -1}, {"started": True}, {"started": 2**64},
                       {"scope": cli.profiles.SCOPE}, {"profile": None}):
            with self.subTest(change=change), self.assertRaises(cli.LedgerError):
                self.network(dict(self.network_report(), **change))
        for field in ("started", "scope", "profile"):
            report = self.network_report("lifecycle")
            del report[field]
            with self.subTest(field=field), self.assertRaises(cli.LedgerError):
                self.network(report)

    def test_lifecycle_plan_checks_each_value_and_type(self):
        for key, value in (("proof", "jws"), ("alg", "RS256"), ("access", 2), ("access", True),
                           ("resource", 1), ("rotate_key", False), ("rotate_key", 1), ("wait", 0.0)):
            report = self.network_report("lifecycle")
            report["profile"][key] = value
            with self.subTest(key=key, value=value), self.assertRaisesRegex(cli.LedgerError, "lifecycle plan"):
                self.network(report)

    def test_consistent_counts_cannot_hide_missing_scenario_steps(self):
        for command, status in [("probe", 1), ("lifecycle", 2)]:
            report = self.network_report(command)
            self.network(report, status)
            removed = report["findings"].pop()
            report["summary"][removed["outcome"]] -= 1
            with self.subTest(command=command), self.assertRaisesRegex(cli.LedgerError, "observations"):
                self.network(report, status)


if __name__ == "__main__":
    unittest.main()
