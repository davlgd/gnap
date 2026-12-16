"""Integration observations must survive neither changed inputs nor missing records."""

import copy
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from tools import integration_review as review

Error = review.ledger.LedgerError
CLIENT = "rfc9635:section-2.5.2-2.6.1:bcp14-1@client"
WIRE = "rfc9635:section-2.5.2-2.6.1:bcp14-2@client"


class IntegrationReview(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        root = review.idx.ROOT
        cls.qualified = review.qualify.build(root, review.idx.checked())
        cls.table = list(review.idx.table(root / review.DIRECTORY / "contracts.tsv", review.FIELDS))
        cls.rows = review.contracts(cls.qualified, cls.table)

    def setUp(self):
        self.input = {"schema": "gnap-integrator/1", "revision": "a" * 40, "review_sha256": "b" * 64,
                      "configuration_sha256": "c" * 64, "records": {
                          k: {"outcome": "observed", "record_sha256": review.ledger.digest(k.encode())}
                          for k, row in self.rows.items() if row["strength"] == "obligation"}}

    def assess(self, rows=None):
        return review.assess(rows or self.rows, "a" * 40, "b" * 64, "c" * 64, self.input)

    def test_contract_counts_and_inherited_procedures(self):
        result = self.assess()
        self.assertEqual(len(result["contracts"]), 76)
        self.assertEqual(sum(r["deployment"] == "unanswered" for r in result["contracts"].values()), 29)
        self.assertEqual({r["role"] for r in self.rows.values()}, {"client", "AS", "RS"})
        self.assertEqual(sum(r["acceptance"]["limit"] != "No criterion review recorded."
                             for r in self.rows.values()), 5)
        self.assertIn("fresh_nonce", self.rows[CLIENT]["acceptance"]["procedure"])
        self.assertIn("fixed fixture", self.rows[CLIENT]["control"]["procedure"])
        self.assertEqual(result["hold"], [])

    def test_sdk_pass_cannot_replace_the_operator_record(self):
        replay = copy.deepcopy(self.qualified)
        nonce = next(r for r in replay["decisions"] if review.identity(r) == WIRE)
        nonce["acceptance"]["execution"] = "SDK test passed"
        rows = review.contracts(replay, self.table)
        self.assertEqual(self.assess(rows)["contracts"][CLIENT]["deployment"], "observed")
        del self.input["records"][CLIENT]
        result = self.assess(rows)
        self.assertEqual(result["hold"], [CLIENT])
        missing = result["contracts"][CLIENT]
        self.assertEqual(missing["selected"][WIRE]["acceptance"]["execution"], "SDK test passed")
        self.assertEqual(missing["deployment"], "unanswered")
        self.assertIsNone(missing["record_sha256"])

    def test_inactive_requires_a_record_and_never_credits_execution(self):
        self.input["records"][CLIENT]["outcome"] = "inactive"
        row = self.assess()["contracts"][CLIENT]
        self.assertEqual(row["deployment"], "inactive")
        self.assertEqual(row["selected"][WIRE]["acceptance"]["execution"], "unobserved")
        self.input["records"][CLIENT]["record_sha256"] = "-"
        with self.assertRaisesRegex(Error, "private record digest"):
            self.assess()

    def test_failures_hold_even_for_options(self):
        option = next(k for k, row in self.rows.items() if row["strength"] == "option")
        self.input["records"][option] = {"outcome": "failed", "record_sha256": "e" * 64}
        self.assertEqual(self.assess()["hold"], [option])

    def test_wrong_role_or_missing_dependency(self):
        with self.assertRaisesRegex(Error, "Missing contracts"):
            review.contracts(self.qualified, self.table[1:])
        for field, value, reason in [
            ("role", "RS", "Unexpected or duplicate"),
            ("selected", CLIENT, "Expected a selected assertion"),
            ("selected", WIRE + "," + WIRE, "Duplicate dependency"),
            ("retain", "-", "Incomplete contract"),
        ]:
            table = [dict(self.table[0], **{field: value}), *self.table[1:]]
            with self.subTest(field=field), self.assertRaisesRegex(Error, reason):
                review.contracts(self.qualified, table)

    def test_foreign_records_never_supply_credit(self):
        for field in ("revision", "review_sha256", "configuration_sha256"):
            original = self.input[field]
            self.input[field] = "d" * len(original)
            with self.subTest(field=field), self.assertRaisesRegex(Error, "Wrong integration"):
                self.assess()
            self.input[field] = original
        self.input["records"][WIRE] = self.input["records"].pop(CLIENT)
        with self.assertRaisesRegex(Error, "Unknown integration contract"):
            self.assess()
