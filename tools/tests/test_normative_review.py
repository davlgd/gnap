"""Mutation checks for reviewed decisions and local observation matching."""

from collections import Counter
import copy
import json
from pathlib import Path
import shutil
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from tools import normative_index as idx, normative_review as review

from tools.tests.test_normative_profiles import fixture, harness

ledger = idx.ledger
SHARED = "rfc9635:section-appendix.c.1-1:bcp14-1"
RS = "rfc9767:section-3.3-7.6.1:bcp14-1"


class ReviewIndex(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.index = idx.checked()

    def test_partition(self):
        rows = self.index["occurrences"]
        self.assertEqual(len({r["sentence"] for r in rows.values()}), 553)
        self.assertEqual(Counter(row["issue"] for row in rows.values()),
                         dict(zip(range(142, 150), (82, 94, 97, 71, 76, 93, 94, 4))))
        self.assertEqual(sum(r["historical_assessment"] == "Review" for r in rows.values()), 23)
        self.assertEqual(sum(len(r["roles"]) for r in rows.values()), 620)
        self.assertEqual(len(self.index["guidance"]), 7)
        self.assertEqual(sum(map(len, review.targets(self.index).values())), 165)
        self.assertEqual(len(self.index["cases"]), 184)
        self.assertEqual(sum(k.startswith("rfc9767:") for k in rows), 69)
        for key, row in rows.items():
            for role, record in row["roles"].items():
                self.assertEqual((record["occurrence"], record["role"]), (key, role))
                self.assertIn(record["disposition"], idx.DECISIONS)
        self.assertIn("rs-authenticated", rows[RS]["roles"]["RS"]["cases"])

    def test_published_case_links_and_historical_decisions(self):
        rows = list(self.index["occurrences"].values())
        report = (idx.ROOT / idx.REVIEW / "README.md").read_text(encoding="utf-8")
        selected = [record for row in rows for record in row["roles"].values()
                    if record["disposition"] == "selected"]
        missing = sum(not record["cases"] for record in selected)
        self.assertIn(f"Of the {len(selected)} selected decisions, {missing} have no Rust case link.", report)
        former = [row for row in rows if row["historical_assessment"] == "Review"]
        counts = Counter(record["disposition"] for row in former for record in row["roles"].values())
        self.assertEqual(counts, {"selected": 8, "excluded": 10, "contract": 2, "design": 1, "divergence": 2})
        self.assertIn(f"The {len(former)} former Review entries now have eight selected decisions, "
                      "ten exclusions, two contracts, one design duty and two divergences.", report)
        gaps = Counter((row["issue"], record["disposition"]) for row in rows
                       if row["historical_assessment"] == "Gap" for record in row["roles"].values())
        self.assertEqual(gaps, {(142, "excluded"): 6, (143, "excluded"): 2,
                                (145, "selected"): 2, (148, "excluded"): 2})
        self.assertIn("The twelve original Gap entries include six for dynamic client identifiers, "
                      "two for native launch and two for RS credential issuance.", report)

    def test_published_topic_and_role_tables(self):
        rows = list(self.index["occurrences"].values())
        report = (idx.ROOT / idx.REVIEW / "README.md").read_text(encoding="utf-8").splitlines()

        def counts(records):
            totals = Counter(record["disposition"] for record in records)
            return " | ".join(str(totals[key]) for key in idx.DECISIONS)

        for topic in idx.SLICES:
            subset = [row for row in rows if row["issue"] == topic]
            roles = [record for row in subset for record in row["roles"].values()]
            labels = {key for record in roles for key in record["cases"]}
            suffix = (f"]({topic}.tsv) | {len(subset)} | {counts(roles)} | "
                      f"[{len(labels)}]({topic}-cases.tsv) |")
            self.assertEqual(sum(line.endswith(suffix) for line in report), 1, topic)

        records = [record for row in rows for record in row["roles"].values()]
        for role in {r["role"] for r in records}:
            selected = counts(r for r in records if r["role"] == role)
            self.assertEqual(report.count(f"| {role} | {selected} |"), 1, role)
        total = f"| Total | {len(rows)} | {counts(records)} | {len(self.index['cases'])} |"
        self.assertIn(total, report)

    def altered_table(self, name, change, reason):
        with tempfile.TemporaryDirectory() as work:
            folder = Path(work) / "review"
            shutil.copytree(idx.ROOT / idx.REVIEW, folder)
            path = folder / name
            before = path.read_text(encoding="utf-8")
            after = change(before)
            self.assertNotEqual(before, after)
            path.write_text(after, encoding="utf-8")
            with patch.object(idx, "REVIEW", str(folder)):
                with self.assertRaisesRegex(ledger.LedgerError, reason):
                    idx.checked()

    def test_a_raw_string_cannot_silently_end_the_reviewed_test(self):
        case = {"id": "sample", "test": "sample", "path": "crates/gnap-as/tests/example.rs",
                "literal": "assert!(first);"}
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            path = root / case["path"]
            path.parent.mkdir(parents=True)
            start = "#[test]\nfn sample() {\n    assert!(first);\n"
            end = "    assert!(last);\n}\n\n#[test]\nfn next() {}\n"
            path.write_text(start + end, encoding="utf-8")
            before = idx.locate(root, case)
            path.write_text(start + end.replace("last", "changed"), encoding="utf-8")
            self.assertNotEqual(before["test_sha256"], idx.locate(root, case)["test_sha256"])
            path.write_text(start + '    let data = r#"{\n}\n\n"#;\n' + end, encoding="utf-8")
            with self.assertRaisesRegex(ledger.LedgerError, "Ambiguous end of test for sample"):
                idx.locate(root, case)

    def test_missing_and_duplicate_roles(self):
        def without_as(text):
            return "".join(line for line in text.splitlines(True) if not line.startswith(SHARED + "\tAS\t"))

        self.altered_table("143.tsv", without_as, "Missing role for " + SHARED)
        self.altered_table("143.tsv", lambda text: text + text.splitlines(True)[1], "duplicate role")
        self.altered_table("143.tsv", lambda text: text.replace(SHARED, SHARED + "0"), "Wrong review slice")

    def test_unowned_or_misattributed_cases(self):
        self.altered_table("143.tsv", lambda text: text.replace(",web-mode-required", ""), "Unassigned cases")
        self.altered_table("143.tsv", lambda text: text.replace(",web-mode-required", ",wait-clock"),
                           "Wrong case links")
        self.altered_table("143.tsv", lambda text: text.replace("web-mode,web-mode-required",
                                                               "web-mode-required,web-mode"), "Review 143 changed")
        self.altered_table("143-cases.tsv", lambda text: text.replace("mode.method()", "wrong.method()"),
                           "Stale assertion for web-mode")
        self.altered_table("143-cases.tsv", lambda text: text + text.splitlines(True)[1], "duplicate case")

    def test_recommendations_and_guidance_need_review(self):
        self.altered_table("144.tsv", lambda text: text.replace("\tdivergence\t", "\tselected\t", 1),
                           "Review 144 changed")
        self.altered_table("guidance.tsv", lambda text: text.replace("appendix.d-4", "appendix.d-99"),
                           "Expected unmarked text")
        self.altered_table("guidance.tsv", lambda text: "".join(text.splitlines(True)[:-1]),
                           "Review guidance changed")

    def test_edited_marker_or_deleted_child_requires_review(self):
        for field in ("polarity", "condition", "keyword", "list_context"):
            changed = copy.deepcopy(self.index)
            row = changed["occurrences"][SHARED]
            if field == "list_context":
                changed["blocks"][row["block"]][field][0]["items"].pop()
            else:
                row[field] = "changed"
            with self.subTest(field=field), patch.object(idx, "build", return_value=changed):
                with self.assertRaisesRegex(ledger.LedgerError, "Review 143 changed"):
                    idx.checked()


class LocalObservation(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.index = idx.checked()
        cls.inputs = {"revision": "fixture", "sources": {"example": "digest"}}
        cls.host = {"system": "fixture"}
        reports = {}
        for command in review.COMMANDS:
            report = fixture(command)
            report["version"] = review.tool_version(idx.ROOT)
            reports[command] = {"exit": 0, "stdout": json.dumps(report)}
        execution = {
            "harnesses": {key: {"exit": 0, "stdout": harness(names)}
                          for key, _, _, names in review.batches(cls.index)},
            "reports": reports, "rs": {"resource_server_seen_by_policy": "files", "active": True},
        }
        cls.sample = review.evidence(cls.index, cls.inputs, cls.host, execution)

    def verify(self, raw):
        review.verify(self.index, self.inputs, self.host, raw)

    def reject(self, sample):
        with self.assertRaisesRegex(ledger.LedgerError, "inconsistent local observation"):
            self.verify(ledger.canonical(sample).encode())

    def test_canonical_and_complete_only(self):
        raw = ledger.canonical(self.sample).encode()
        self.verify(raw)
        for altered in (b"", b"{}", raw + raw, raw.replace(b'{', b'{"revision":"fixture",', 1)):
            with self.assertRaisesRegex(ledger.LedgerError, "inconsistent local observation"):
                self.verify(altered)
        for key in ("sources_sha256", "index_sha256", "revision", "environment"):
            self.reject({**self.sample, key: "stale"})

    def test_active_response_requires_authenticated_identity(self):
        sample = copy.deepcopy(self.sample)
        observed = sample["execution"]["rs"]
        self.assertEqual(observed.pop("resource_server_seen_by_policy"), "files")
        self.assertIs(observed["active"], True)
        self.reject_even_with_fresh_digest(sample, "RS observation")
        observed["resource_server_seen_by_policy"] = "reports"
        self.reject_even_with_fresh_digest(sample, "Wrong RS identity")
        observed.update(resource_server_seen_by_policy="files", active=1)
        self.reject_even_with_fresh_digest(sample, "inactive response")

    def reject_even_with_fresh_digest(self, sample, reason):
        sample["execution_sha256"] = idx.fingerprint(sample["execution"])
        with self.assertRaisesRegex(ledger.LedgerError, reason):
            self.verify(ledger.canonical(sample).encode())

    def test_the_index_alone_is_insufficient(self):
        with self.assertRaisesRegex(ledger.LedgerError, "execution"):
            review.evidence(self.index, self.inputs, self.host, review.targets(self.index))
        index = copy.deepcopy(self.index)
        del index["cases"]["rs-authenticated"]
        with self.assertRaisesRegex(ledger.LedgerError, "misattributed rs-authenticated"):
            review.evidence(index, self.inputs, self.host, self.sample["execution"])

    def test_verify_rechecks_actual_results(self):
        sample = copy.deepcopy(self.sample)
        item = next(iter(sample["execution"]["harnesses"].values()))
        item["stdout"] = item["stdout"].replace(" ... ok", " ... FAILED", 1)
        self.reject_even_with_fresh_digest(sample, "FAILED")
        sample = copy.deepcopy(self.sample)
        item = sample["execution"]["reports"]["c2"]
        report = json.loads(item["stdout"])
        report["findings"].pop()
        item["stdout"] = json.dumps(report)
        self.reject_even_with_fresh_digest(sample, "c2: missing findings")
        sample = copy.deepcopy(self.sample)
        sample["execution"]["reports"]["c1"]["exit"] = 1
        self.reject_even_with_fresh_digest(sample, "nonzero exit")

    def test_passing_cases_cannot_cover_a_missing_role_or_receiver(self):
        sample = copy.deepcopy(self.sample)
        del sample["links"][SHARED]["AS"]
        self.reject(sample)
        sample = copy.deepcopy(self.sample)
        del sample["profiles"]["c1"]["roles"]["AS"]["redirect"]["allow"]["features"]["jwk"]
        self.reject(sample)
        sample = copy.deepcopy(self.sample)
        del sample["profiles"]["c2"]["roles"]["client"]["user_code"]["deny"]["receiver"]
        self.reject(sample)

    def test_omissions_and_crossed_results(self):
        sample = copy.deepcopy(self.sample)
        sample["cases"]["wait-clock"] = sample["cases"]["wait-order"]
        self.reject(sample)
        sample = copy.deepcopy(self.sample)
        sample["links"][RS]["RS"].remove("rs-authenticated")
        self.reject(sample)
        for key, reason in (("harnesses", "SDK observations"), ("reports", "profile observations")):
            sample = copy.deepcopy(self.sample)
            sample["execution"][key].popitem()
            self.reject_even_with_fresh_digest(sample, reason)
