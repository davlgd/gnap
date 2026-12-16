"""Role decisions and the two lab discovery profiles must agree."""

from collections import Counter
import copy
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from tools import scope_review as scope
from tools.tests import test_smoke_ecosystem as smoke

Error = scope.ledger.LedgerError
APP = "rfc9635:section-3.3-2.4.1:bcp14-1@AS"
FORMAT = "rfc9767:section-3.1-3.6.1:bcp14-1@AS"
UPDATED = "rfc9635:section-3.4-3.6.1:bcp14-2@AS"


class ScopeReview(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = scope.build()
        cls.rows = cls.report["decisions"]
        cls.exclusions = {k: v for k, v in cls.rows.items() if v["applicability"] == "excluded"}

    def setUp(self):
        fixture = smoke.DiscoveryProfileTests
        self.pair = copy.deepcopy({"client": fixture.client, "resource": fixture.resource})

    def test_baseline_and_recommendations(self):
        self.assertEqual(Counter(r["applicability"] for r in self.rows.values()),
                         {"selected": 468, "contract": 76, "excluded": 51, "design": 16, "divergence": 9})
        reasons = self.report["recommendations"]
        self.assertEqual(Counter(self.rows[k]["applicability"] for k in reasons),
                         {"selected": 28, "contract": 19, "excluded": 1, "design": 4, "divergence": 5})
        self.assertEqual(reasons[UPDATED], self.rows[UPDATED]["rationale"])
        self.assertEqual(Counter(r["role"] for r in self.report["guidance"].values()),
                         {"registrant": 2, "designer": 2, "AS": 2, "client": 1})
        self.assertTrue(self.rows.keys().isdisjoint(self.report["guidance"]))
        self.assertIsNone(self.report["discovery_pair_sha256"])

    def test_registered_app_is_not_a_lab_start(self):
        scope.discovery(self.exclusions, self.pair)
        self.assertEqual(self.rows[APP]["registry"], "interaction-start-modes/app")
        self.assertIn("No native", self.rows[APP]["runtime"])
        self.pair["client"]["interaction_start_modes_supported"][0] = "app"
        with self.assertRaisesRegex(Error, "Unexpected interaction start profile for " + APP):
            scope.discovery(self.exclusions, self.pair)

    def test_optional_lists_stay_absent_from_both_views(self):
        self.assertEqual(self.rows[FORMAT]["resource_view"], "No format list")
        for field, mode, key in [
            ("token_formats_supported", "jwt-signed", FORMAT),
            ("interaction_finish_methods_supported", "redirect", "rfc9635:section-9-3.6.1:bcp14-1@AS"),
            ("sub_id_formats_supported", "opaque", "rfc9635:section-9-3.10.1:bcp14-1@AS"),
            ("assertion_formats_supported", "id_token", "rfc9635:section-9-3.12.1:bcp14-1@AS"),
        ]:
            for view in self.pair:
                pair = copy.deepcopy(self.pair)
                pair[view][field] = [mode]
                with self.subTest(field=field, view=view), self.assertRaisesRegex(
                        Error, f"Unexpected {field} for " + re.escape(key)):
                    scope.discovery(self.exclusions, pair)

    def test_discovery_needs_both_views(self):
        for view in self.pair:
            with self.subTest(view=view), self.assertRaisesRegex(Error, "Expected two discovery objects"):
                scope.discovery(self.exclusions, self.pair | {view: []})
        del self.pair["resource"]
        with self.assertRaisesRegex(Error, "lab discovery pair"):
            scope.discovery(self.exclusions, self.pair)

    def test_matching_grant_endpoints_still_need_the_expected_path(self):
        for grant in (None, smoke.DiscoveryProfileTests.base + "/other"):
            for view in self.pair.values():
                view["grant_request_endpoint"] = grant
            with self.subTest(grant=grant), self.assertRaisesRegex(Error, "Mismatched lab grant endpoints"):
                scope.discovery(self.exclusions, self.pair)

    def test_discovery_command_requires_a_pair_and_records_its_digest(self):
        with tempfile.TemporaryDirectory() as work:
            path = Path(work) / "pair.json"
            command = [sys.executable, "-B", scope.__file__, "report"]
            path.write_text("null", encoding="utf-8")
            for args, status, reason in [
                (["--development"], 2, "--development requires --discovery"),
                (["--discovery", path], 1, "Expected object in pair.json"),
            ]:
                with self.subTest(args=args):
                    result = subprocess.run([*command, *args], capture_output=True, text=True, timeout=30)
                    self.assertEqual(result.returncode, status)
                    self.assertIn(reason, result.stderr)
                    self.assertEqual(result.stdout, "")

            path.write_text(json.dumps(self.pair), encoding="utf-8")
            result = subprocess.run([*command, "--discovery", path], capture_output=True, text=True, timeout=60)
            self.assertEqual(result.returncode, 0, result.stderr)
            report = json.loads(result.stdout)
            self.assertEqual(report["discovery_pair_sha256"], scope.idx.fingerprint(self.pair))
            self.assertIs(report["allow_development_http"], False)

    def test_lab_discovery_mismatches(self):
        scope.discovery(self.exclusions, self.pair)
        other = "https://other.example"
        for view, field, value, reason in [
            ("resource", "grant_request_endpoint", other + "/gnap", "Mismatched lab grant endpoints"),
            ("resource", "introspection_endpoint", other + "/introspect", "Mismatched lab RS endpoints"),
            ("resource", "resource_registration_endpoint", other + "/register-resources",
             "Mismatched lab RS endpoints"),
            ("client", "key_proofs_supported", ["httpsig", "jwsd", "jws"], "Unexpected lab proof profile"),
            ("resource", "key_proofs_supported", ["jws"], "Unexpected lab proof profile"),
            ("client", "key_rotation_supported", True, "Unexpected lab client rotation setting"),
            ("resource", "interaction_start_modes_supported", [], "Unexpected interaction start profile"),
            ("client", "extra", True, "Unexpected or missing fields in lab client discovery"),
            ("resource", "extra", True, "Unexpected or missing fields in lab RS discovery"),
        ]:
            pair = copy.deepcopy(self.pair)
            pair[view][field] = value
            with self.subTest(view=view, field=field), self.assertRaisesRegex(Error, reason):
                scope.discovery(self.exclusions, pair)

    def test_lab_origin_and_development_exception(self):
        def pair(origin):
            data = copy.deepcopy(self.pair)
            for view in data.values():
                for key in view:
                    if key.endswith("_endpoint"):
                        view[key] = view[key].replace(smoke.DiscoveryProfileTests.base, origin)
            return data

        for base, development, default in [
            ("https://demo.example", False, 443),
            ("http://127.0.0.1", True, 80),
            ("http://localhost", True, 80),
            ("http://[::1]", True, 80),
        ]:
            for suffix in ("", ":1", ":65535"):
                with self.subTest(origin=base + suffix):
                    scope.discovery(self.exclusions, pair(base + suffix), development=development)
            for suffix in (":0", ":65536", ":-1", ":01", f":{default}"):
                with self.subTest(origin=base + suffix), self.assertRaisesRegex(Error, "Invalid lab origin"):
                    scope.discovery(self.exclusions, pair(base + suffix), development=development)

        for origin in ("nonsense", "http://demo.example", "https://demo.example/path",
                       "https://-demo.example", "https://DEMO.example", "https://demo.example/",
                       "https://demo.example?next=x", "https://demo.example#fragment",
                       "https://user@demo.example", "https://demo.example:bad", "https://[fe80::1%25eth0]"):
            with self.subTest(origin=origin), self.assertRaisesRegex(Error, "Invalid lab origin"):
                scope.discovery(self.exclusions, pair(origin))
        with self.assertRaisesRegex(Error, "development requires loopback HTTP"):
            scope.discovery(self.exclusions, self.pair, development=True)
        for host in ("demo.example", "127.0.0.2", "[::2]"):
            with self.subTest(host=host), self.assertRaisesRegex(Error, "Invalid lab origin"):
                scope.discovery(self.exclusions, pair("http://" + host), development=True)
        for host in ("127.0.0.1", "localhost", "[::1]"):
            local = pair("http://" + host + ":8080")
            with self.assertRaisesRegex(Error, "development only"):
                scope.discovery(self.exclusions, local)
            scope.discovery(self.exclusions, local, development=True)

    def test_every_exclusion_has_a_reviewed_view(self):
        rows = list(scope.table("excluded"))
        self.assertEqual(len(rows), 51)
        for i, row in enumerate(rows):
            key = scope.integration.identity(row)
            changed = rows.copy()
            changed[i] = dict(row, discovery="starts" if row["discovery"] == "neither" else "neither")
            with self.subTest(key=key), self.assertRaisesRegex(Error, "Missing discovery review for " + re.escape(key)):
                scope.reconcile("excluded", self.exclusions, changed)

    def test_exact_divergence_requires_reason(self):
        rows = {k: v for k, v in self.rows.items() if v["applicability"] == "divergence"}
        data = list(scope.table("divergence"))
        row = next(r for r in data if scope.integration.identity(r) == UPDATED)
        row["rationale"] = " "
        with self.assertRaisesRegex(Error, "Missing rationale for " + UPDATED):
            scope.reconcile("divergence", rows, data)

    def test_only_the_four_https_obligations_have_development_exceptions(self):
        rows = {k: v for k, v in self.rows.items() if v["applicability"] == "divergence"}
        https = {
            "rfc9635:section-9-3.2.1:bcp14-2@AS",
            "rfc9767:section-3.1-3.2.1:bcp14-3@AS",
            "rfc9767:section-3.1-3.4.1:bcp14-2@AS",
            "rfc9767:section-3.1-3.8.1:bcp14-2@AS",
        }
        self.assertEqual({k for k, row in rows.items() if row["configuration"] == "Development only"}, https)
        data = list(scope.table("divergence"))
        for i, row in enumerate(data):
            key = scope.integration.identity(row)
            with self.subTest(key=key):
                self.assertEqual(rows[key]["strength"], "obligation" if key in https else "recommendation")
                changed = data.copy()
                changed[i] = dict(row, configuration="Production" if key in https else "Development only")
                with self.assertRaisesRegex(Error, "^Wrong development scope for " + re.escape(key) + "$"):
                    scope.reconcile("divergence", rows, changed)

    def test_wrong_role_registry_or_view(self):
        for field, value, reason in [
            ("role", "RS", "Unexpected or duplicate excluded assignment"),
            ("registry", "interaction-start-modes/app2", "Unknown registry spelling"),
            ("registry", "no-such-registry/app", "Unknown registry for"),
            ("discovery", "neither", "Missing discovery review"),
        ]:
            data = list(scope.table("excluded"))
            row = next(r for r in data if scope.integration.identity(r) == APP)
            row[field] = value
            with self.subTest(field=field), self.assertRaisesRegex(Error, reason):
                scope.reconcile("excluded", self.exclusions, data)

    def test_invalid_guidance_tables(self):
        with tempfile.TemporaryDirectory() as work, patch.object(scope.idx, "ROOT", Path(work)):
            table = Path(work) / scope.integration.DIRECTORY / "guidance.tsv"
            table.parent.mkdir(parents=True)
            table.write_text("anchor\trole\nexample\tclient\n", encoding="utf-8")
            with self.assertRaisesRegex(Error, "wrong header in guidance.tsv"):
                list(scope.table("guidance"))
            table.write_text("anchor\trole\tdecision\nexample\tclient\n", encoding="utf-8")
            with self.assertRaisesRegex(Error, "Wrong column count for example@client"):
                list(scope.table("guidance"))

    def test_duplicate_guidance_preserves_count_but_not_coverage(self):
        data = list(scope.table("guidance"))
        with self.assertRaisesRegex(Error, "Missing guidance assignments"):
            scope.reconcile("guidance", self.report["guidance"], data[1:])
        data[0] = data[1]
        with self.assertRaisesRegex(Error, "duplicate guidance assignment"):
            scope.reconcile("guidance", self.report["guidance"], data)


if __name__ == "__main__":
    unittest.main()
