"""The guide must match each original occurrence, even if the totals still agree."""

from pathlib import Path
import re
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from tools import check_profile_decisions as profiles

scope = profiles.scope
Error = scope.ledger.LedgerError
OPTIONS = "rfc9635:section-9-3.2.1:bcp14-2@AS"
ACCOUNT = "rfc9635:section-3.4-3.6.1:bcp14-2@AS"


class ProfileDecisions(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.guide = profiles.GUIDE.read_text(encoding="utf-8")
        cls.rows = {k: v for k, v in scope.build()["decisions"].items() if v["applicability"] == "divergence"}

    def entry(self, key):
        occurrence = self.rows[key]["occurrence"]
        parts = re.split(r"(?=^#{2,3} )", self.guide, flags=re.MULTILINE)
        entry, = [part for part in parts if occurrence in part]
        return entry

    def reject(self, text, reason):
        self.assertNotEqual(text, self.guide)
        with self.assertRaisesRegex(Error, "^" + re.escape(reason) + "$"):
            profiles.check(text, self.rows)

    def test_existing_scope_and_guide_agree(self):
        self.assertEqual(profiles.check(self.guide, self.rows), {"obligation": 4, "recommendation": 5})

    def test_missing_decision_identifies_the_exact_pair(self):
        for key in self.rows:
            with self.subTest(key=key):
                self.reject(self.guide.replace(self.entry(key), ""), f"Missing profile decisions {[key]}")

    def test_swapping_two_as_entries_preserves_the_totals(self):
        first, second = self.entry(OPTIONS), self.entry(ACCOUNT)
        before, between = self.guide.split(first)
        middle, after = between.split(second)
        changed = before + second + middle + first + after
        self.reject(changed, f"Wrong profile classification for {ACCOUNT}")

    def test_duplicate_is_reported_at_its_key(self):
        changed = self.guide.replace(self.entry(OPTIONS), self.entry(OPTIONS) * 2)
        self.reject(changed, f"Unexpected or duplicate profile decision {OPTIONS}")

    def test_malformed_and_misplaced_citations(self):
        heading, citation, _ = self.entry(ACCOUNT).split("\n\n", 2)
        self.reject(self.guide.replace(citation, citation[1:]), f"Missing profile citation under {heading[4:]}")
        self.reject(self.guide + citation, "Unexpected profile citation outside a decision")

    def test_unexpected_number_of_divergences(self):
        rows = self.rows.copy()
        del rows[ACCOUNT]
        with self.assertRaisesRegex(Error, "^Revisit the profile decision scope$"):
            profiles.check(self.guide.replace(self.entry(ACCOUNT), ""), rows)

    def test_the_configuration_and_the_owner_must_match(self):
        self.reject(self.guide.replace("AS · Identity lab", "AS · Management DELETE"),
                    f"Wrong profile configuration for {ACCOUNT}")
        self.reject(self.guide.replace("AS · Identity lab", "RS · Identity lab"),
                    f"Unexpected or duplicate profile decision {ACCOUNT.removesuffix('AS')}RS")

    def test_citations_belong_to_the_decision(self):
        self.reject(self.guide.replace("144.tsv", "148.tsv"), f"Wrong role review for {ACCOUNT}")
        for path in ("crates/gnap-as/src/server.rs", "crates/gnap-as/tests/interop.rs"):
            with self.subTest(path=path):
                changed = self.guide.replace(path, "crates/gnap-as/tests/rs.rs", 1)
                self.reject(changed, f"Missing reference to {path} for {OPTIONS}")

    def test_missing_source_row_and_swapped_development_exception(self):
        records = {scope.integration.identity(row): row for row in scope.table("divergence")}
        self.assertEqual(records.keys(), self.rows.keys())
        account = records.pop(ACCOUNT)
        with self.assertRaisesRegex(Error, "^" + re.escape(f"Missing divergence assignments {[ACCOUNT]}") + "$"):
            scope.reconcile("divergence", self.rows, records.values())
        records[ACCOUNT] = account
        options = records[OPTIONS]
        account["configuration"], options["configuration"] = options["configuration"], account["configuration"]
        with self.assertRaisesRegex(Error, "^Wrong development scope for " + re.escape(OPTIONS) + "$"):
            scope.reconcile("divergence", self.rows, records.values())


if __name__ == "__main__":
    unittest.main()
