"""Role decisions and the two lab discovery profiles must agree."""

from collections import Counter
import copy
from pathlib import Path
import re
import sys
import unittest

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
        self.assertEqual(sum(r.get("configuration") == "Development only" for r in self.rows.values()), 4)
        self.assertIsNone(self.report["discovery_pair_sha256"])

    def test_registered_app_is_not_a_lab_start(self):
        scope.discovery(self.exclusions, self.pair)
        self.assertEqual(self.rows[APP]["registry"], "interaction-start-modes/app")
        self.assertIn("No native", self.rows[APP]["runtime"])
        self.pair["client"]["interaction_start_modes_supported"][0] = "app"
        with self.assertRaisesRegex(Error, "Unexpected interaction start profile for " + APP):
            scope.discovery(self.exclusions, self.pair)

    def test_resource_format_is_not_advertised(self):
        self.assertEqual(self.rows[FORMAT]["resource_view"], "No format list")
        self.pair["resource"]["token_formats_supported"] = ["jwt-signed"]
        with self.assertRaisesRegex(Error, "Unexpected token_formats_supported for " + FORMAT):
            scope.discovery(self.exclusions, self.pair)

    def test_discovery_needs_both_views(self):
        del self.pair["resource"]
        with self.assertRaisesRegex(Error, "lab discovery pair"):
            scope.discovery(self.exclusions, self.pair)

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

        for origin in ("nonsense", "http://demo.example", "https://demo.example/path",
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

    def test_exact_divergence_requires_reason_and_matching_scope(self):
        rows = {k: v for k, v in self.rows.items() if v["applicability"] == "divergence"}
        data = list(scope.table("divergence"))
        row = next(r for r in data if scope.integration.identity(r) == UPDATED)
        row["rationale"] = " "
        with self.assertRaisesRegex(Error, "Missing rationale for " + UPDATED):
            scope.reconcile("divergence", rows, data)
        row["rationale"] = rows[UPDATED]["rationale"]
        row["configuration"] = "Development only"
        with self.assertRaisesRegex(Error, "Wrong development scope for " + UPDATED):
            scope.reconcile("divergence", rows, data)

    def test_wrong_role_registry_or_view(self):
        for field, value, reason in [
            ("role", "RS", "Unexpected or duplicate excluded assignment"),
            ("registry", "interaction-start-modes/app2", "Unknown registry spelling"),
            ("discovery", "neither", "Missing discovery review"),
        ]:
            data = list(scope.table("excluded"))
            row = next(r for r in data if scope.integration.identity(r) == APP)
            row[field] = value
            with self.subTest(field=field), self.assertRaisesRegex(Error, reason):
                scope.reconcile("excluded", self.exclusions, data)

    def test_duplicate_guidance_preserves_count_but_not_coverage(self):
        data = list(scope.table("guidance"))
        data[0] = data[1]
        with self.assertRaisesRegex(Error, "duplicate guidance assignment"):
            scope.reconcile("guidance", self.report["guidance"], data)


if __name__ == "__main__":
    unittest.main()
