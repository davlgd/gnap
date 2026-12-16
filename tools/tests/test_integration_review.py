"""Integration observations must survive neither changed inputs nor missing records."""

import copy
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from tools import integration_review as review
from tools.tests.git_fixture import GitTestCase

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

    def test_unknown_observation_cannot_answer_a_contract(self):
        self.assertEqual(self.assess()["hold"], [])
        for outcome in ("passed", "Observed", "unanswered"):
            self.input["records"][CLIENT]["outcome"] = outcome
            with self.subTest(outcome=outcome), self.assertRaisesRegex(Error, "Unknown observation for " + CLIENT):
                self.assess()

    def test_new_schema_cannot_reuse_a_matching_record(self):
        self.assertEqual(self.assess()["hold"], [])
        self.input["schema"] = "gnap-integrator/2"
        with self.assertRaisesRegex(Error, "^Wrong integration review or revision$"):
            self.assess()

    def test_record_shape_and_private_digest(self):
        records = self.input["records"]
        original = records[CLIENT]
        for digest in (None, "0" * 63, "A" * 64, "z" * 64, "0" * 65):
            records[CLIENT] = dict(original, record_sha256=digest)
            with self.subTest(digest=digest), self.assertRaisesRegex(
                    Error, "Missing private record digest for " + CLIENT):
                self.assess()

        for entry in ({"outcome": "observed"}, dict(original, extra=True)):
            records[CLIENT] = entry
            with self.subTest(entry=entry), self.assertRaisesRegex(Error, "Unexpected or missing fields in " + CLIENT):
                self.assess()
        self.input["records"] = []
        with self.assertRaisesRegex(Error, "Unknown integration contract"):
            self.assess()
        records[CLIENT] = original
        self.input["records"] = records
        self.input["extra"] = True
        with self.assertRaisesRegex(Error, "Unexpected or missing fields in integration record"):
            self.assess()

    def test_failures_hold_even_for_options(self):
        option = next(k for k, row in self.rows.items() if row["strength"] == "option")
        self.input["records"][option] = {"outcome": "failed", "record_sha256": "e" * 64}
        self.assertEqual(self.assess()["hold"], [option])

    def test_wrong_role_or_missing_dependency(self):
        with self.assertRaisesRegex(Error, "Missing contracts"):
            review.contracts(self.qualified, self.table[1:])
        with self.assertRaisesRegex(Error, "Unexpected or duplicate contract"):
            review.contracts(self.qualified, [*self.table, self.table[0]])
        for field, value, reason in [
            ("role", "RS", "Unexpected or duplicate"),
            ("selected", CLIENT, "Expected a selected assertion"),
            ("selected", "missing@client", "Expected a selected assertion"),
            ("selected", WIRE + "," + WIRE, "Duplicate dependency"),
            ("retain", "-", "Incomplete contract"),
        ]:
            table = [dict(self.table[0], **{field: value}), *self.table[1:]]
            with self.subTest(field=field), self.assertRaisesRegex(Error, reason):
                review.contracts(self.qualified, table)

    def test_command_requires_the_right_inputs(self):
        for args, reason in [
            (["assess", "--configuration", "config"], "assess requires --records"),
            (["check", "--records", "records"], "assess requires --records"),
            (["template", "--sdk", "report", "--configuration", "config"], "alone accepts --sdk"),
            (["template"], "template and assess require --configuration"),
            (["check", "--configuration", "config"], "template and assess require --configuration"),
        ]:
            with self.subTest(args=args):
                result = subprocess.run([sys.executable, "-B", review.__file__, *args],
                                        capture_output=True, text=True, timeout=30)
                self.assertEqual(result.returncode, 2)
                self.assertIn(reason, result.stderr)
                self.assertEqual(result.stdout, "")

    def test_contract_counts_cannot_hide_a_changed_obligation(self):
        changed = copy.deepcopy(self.qualified)
        row = next(r for r in changed["decisions"] if review.identity(r) == CLIENT)
        row["strength"] = "option"
        with self.assertRaisesRegex(Error, "Unexpected integration scope"):
            review.contracts(changed, self.table)

    def test_foreign_records_never_supply_credit(self):
        for field in ("revision", "review_sha256", "configuration_sha256"):
            original = self.input[field]
            self.input[field] = "d" * len(original)
            reason = ("Wrong integration configuration" if field == "configuration_sha256"
                      else "Wrong integration review or revision")
            with self.subTest(field=field), self.assertRaisesRegex(Error, reason):
                self.assess()
            self.input[field] = original
        self.input["records"][WIRE] = self.input["records"].pop(CLIENT)
        with self.assertRaisesRegex(Error, "Unknown integration contract"):
            self.assess()


class IntegrationCommand(GitTestCase):
    def invoke(self, command, *args):
        return subprocess.run(
            [sys.executable, "-B", "tools/integration_review.py", command,
             "--configuration", self.root / "configuration", *args],
            cwd=self.root, capture_output=True, text=True, timeout=60,
        )

    def setUp(self):
        super().setUp()
        # Fetch the full ledger history even on a detached CI checkout.
        self.git("fetch", "--quiet", "--no-tags", str(review.idx.ROOT), "HEAD")
        self.git("checkout", "--quiet", "--detach", "FETCH_HEAD")
        self.table = self.root / review.DIRECTORY / "contracts.tsv"
        self.original = self.table.read_bytes()
        # Change only a precondition, keeping the table structurally valid.
        lines = self.original.decode("utf-8").splitlines()
        fields = lines[1].split("\t")
        fields[lines[0].split("\t").index("preconditions")] += " (edited)"
        lines[1] = "\t".join(fields)
        self.edited = ("\n".join(lines) + "\n").encode()

    def test_checked_bytes_supply_both_the_digest_and_the_contract(self):
        qualified = review.qualify.report(self.root, None)
        first = next(review.idx.table(self.table, review.FIELDS))
        expected = review.idx.fingerprint([qualified["index_sha256"], hashlib.sha256(self.original).hexdigest()])
        checked_files = review.qualify.peers.checked_files

        def switch_table(*args, **kwargs):
            # Only the Git verifier observes the committed bytes.
            self.table.write_bytes(self.original)
            yield from checked_files(*args, **kwargs)
            self.table.write_bytes(self.edited)

        self.table.write_bytes(self.edited)
        with patch.object(review.qualify.peers, "checked_files", switch_table):
            rows, digest = review.committed_contracts(self.root, qualified)
        self.assertEqual(self.table.read_bytes(), self.edited)
        self.assertEqual(digest, expected)
        self.assertEqual(rows[review.identity(first)]["preconditions"], first["preconditions"])

    def test_committed_template_and_empty_assessment(self):
        config = self.root / "configuration"
        config.write_bytes(b"  \n")
        empty = self.invoke("template")
        self.assertNotEqual(empty.returncode, 0)
        self.assertEqual(empty.stderr.strip(), "Empty configuration")
        self.assertEqual(empty.stdout, "")

        config.write_bytes(b"Synthetic deployment A\n")
        template = self.invoke("template")
        self.assertEqual(template.returncode, 0, template.stderr)
        index = review.idx.fingerprint(review.idx.checked(self.root))
        digest = review.idx.fingerprint([index, hashlib.sha256(self.original).hexdigest()])
        data = json.loads(template.stdout)
        self.assertEqual(data, {"schema": "gnap-integrator/1", "revision": self.git("rev-parse", "HEAD"),
                                "configuration_sha256": hashlib.sha256(config.read_bytes()).hexdigest(),
                                "review_sha256": digest, "records": {}})

        records = self.root / "records.json"
        records.write_text(template.stdout, encoding="utf-8")
        held = self.invoke("assess", "--records", records)
        self.assertNotEqual(held.returncode, 0)
        self.assertEqual(held.stderr.strip(), "Hold deployment review pending integration evidence")
        report = json.loads(held.stdout)
        for key in ("revision", "configuration_sha256", "review_sha256"):
            self.assertEqual(report[key], data[key])
        self.assertIsNone(report["sdk_sha256"])
        self.assertEqual(len(report["contracts"]), 76)
        self.assertEqual(len(report["hold"]), 47)
        self.assertEqual(report["hold"], sorted(key for key, row in report["contracts"].items()
                                                if row["strength"] == "obligation"))

        records.write_text(json.dumps({**data, "review_sha256": "0" * 64}), encoding="utf-8")
        stale = self.invoke("assess", "--records", records)
        self.assertNotEqual(stale.returncode, 0)
        self.assertEqual(stale.stderr.strip(), "Wrong integration review or revision")
        self.assertEqual(stale.stdout, "")

        self.table.write_bytes(self.edited)
        changed = self.invoke("template")
        self.assertNotEqual(changed.returncode, 0)
        self.assertIn("contracts.tsv': integration input differs from revision", changed.stderr)
        self.assertEqual(changed.stdout, "")

        # Keep the exact table and tool on disk. A matching table digest alone
        # must not authorize an untracked copy of the reviewer.
        self.table.write_bytes(self.original)
        self.git("update-index", "--force-remove", "tools/integration_review.py")
        self.git("commit", "-qm", "omit the integration review tool")
        missing = self.invoke("template")
        self.assertNotEqual(missing.returncode, 0)
        self.assertEqual(missing.stderr.strip(), "Uncommitted integration input")
        self.assertEqual(missing.stdout, "")
