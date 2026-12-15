"""Refuse superficially successful or contradictory CLI captures."""

import json
import unittest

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

    def test_network_checks_recompute_status_and_summary(self):
        report = json.loads(self.saved["stdout"])
        report.update(command="discover", target="http://127.0.0.1:1234/tx")
        finding = report["findings"][0]
        finding.update(id="discovery-exchange", outcome="inconclusive")
        report["findings"] = [finding]
        report["summary"].update(inconclusive=1, passed=0)
        def check(status):
            capture = dict(self.saved, exit=status, stdout=json.dumps(report))
            cli.network(capture, "0.8.0", "discover", report["target"], status)
        check(2)
        with self.assertRaisesRegex(cli.LedgerError, "inconsistent status"):
            check(0)
        for value in (True, 0):
            report["summary"]["inconclusive"] = value
            with self.assertRaisesRegex(cli.LedgerError, "contradictory"):
                check(2)
