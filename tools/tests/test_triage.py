"""Cross-check the tracked criteria against two revisions and exercise the release hold."""

from collections import Counter
import copy
import json
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from tools import check_migration, triage as t
from tools.tests.git_fixture import GitTestCase

Error = t.idx.ledger.LedgerError
CLIENT = "rfc9635:section-2.1-1:bcp14-1@client"


class Criteria(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.review = t.qualify.build(t.idx.ROOT, t.idx.checked())
        cls.table = list(t.idx.table(t.idx.ROOT / t.TABLE, t.COLUMNS))
        cls.selected = {f"{r['occurrence']}@{r['role']}": r for r in cls.review["decisions"]
                        if r["applicability"] == "selected"}

    def released_extents(self, revision):
        before = {}
        for topic in sorted({r["topic"] for r in self.selected.values()}):
            table = subprocess.check_output(
                ["git", "--no-replace-objects", "show", f"{revision}:{t.qualify.DIRECTORY}/{topic}.tsv"],
                cwd=t.idx.ROOT, text=True,
            )
            for row in t.idx.table_rows(str(topic), t.qualify.COLUMNS, table):
                key = f"{row['occurrence']}@{row['role']}"
                if key in self.selected:
                    pair = key, row["criterion"]
                    self.assertNotIn(pair, before)
                    before[pair] = row["extent"]
        self.assertEqual(before.keys(), {(key, c) for key in self.selected for c in t.qualify.CRITERIA})
        self.assertEqual(len(before), 2 * 468)
        return before

    def test_preserve_each_criterion_since_the_latest_publication(self):
        revision = next(reversed(check_migration.RELEASES.values()))
        order = ["missing", "partial", "full"]
        for (key, criterion), previous in self.released_extents(revision).items():
            current = self.selected[key][criterion]["extent"]
            self.assertGreaterEqual(order.index(current), order.index(previous),
                                    f"{key} {criterion} fell from {previous} to {current} since {revision}")

    def test_baseline_against_released_tables_and_current_assertions(self):
        current = self.selected
        before = self.released_extents(t.BASE)
        result = t.build(self.review, self.table)
        self.assertEqual(result["groups"], {"obligation": 123, "gap": 17, "other": 37})
        self.assertEqual(result["roles"], {"selected": 468, "contract": 76, "excluded": 51,
                                           "design": 16, "divergence": 9})
        self.assertEqual(result["guidance"], 7)
        rows = {r["key"]: r for r in result["decisions"]}
        self.assertEqual(len(rows), len(result["decisions"]))
        self.assertEqual(rows.keys(), {k for (k, _), v in before.items() if v != "full"})
        groups = Counter()
        for key, row in rows.items():
            expected = current[key]
            for field in ("topic", "strength", "condition", "source", "limit"):
                self.assertEqual(row[field], expected[field])
            missing = any(before[key, c] == "missing" for c in t.qualify.CRITERIA)
            group = "gap" if missing else "obligation" if row["strength"] == "obligation" else "other"
            self.assertEqual(row["group"], group)
            extents = [expected[c]["extent"] for c in t.qualify.CRITERIA]
            self.assertEqual(row["current"], max(extents, key=["full", "partial", "missing"].index))
            for c in t.qualify.CRITERIA:
                entry = row[c]
                self.assertEqual(entry["baseline"], before[key, c])
                self.assertNotIn("execution", entry)
                for field, value in expected[c].items():
                    if field != "execution":
                        self.assertEqual(entry[field], value)
                if entry["baseline"] != "full":
                    groups[group] += 1
                if entry["extent"] == "full":
                    self.assertEqual(entry["disposition"], "closed")
                    self.assertNotIn("priority", entry)
                else:
                    self.assertNotEqual(entry["observation"], "-")
                    self.assertIn(entry["owner"], t.OWNERS[entry["disposition"]])
        self.assertEqual(groups, {"obligation": 155, "gap": 23, "other": 43})
        self.assertEqual(len({r["key"].split("@")[0] for r in rows.values() if r["group"] == "obligation"}), 122)

    def test_frozen_inventory_and_guidance(self):
        for field in ("occurrence", "role", "condition", "strength", "topic", "applicability", "guidance"):
            review = copy.deepcopy(self.review)
            if field == "guidance":
                review["guidance"].popitem()
            else:
                review["decisions"][0][field] = "changed"
            with self.subTest(field=field), self.assertRaisesRegex(Error, "Role inventory or guidance"):
                t.build(review, self.table)

    def test_required_records_cannot_be_substituted(self):
        first = next(row for row in self.table if row["key"] == CLIENT and row["criterion"] == "acceptance")
        second, *rest = (row for row in self.table if row is not first)
        stale = "partial" if first["current"] == "full" else "full"
        for records, error in (
            ([second, *rest], "Incomplete criteria"),
            ([second, second, *rest], "Repeated criterion"),
            ([dict(first, key=CLIENT.replace("@client", "@AS")), second, *rest], "Incomplete criteria"),
            ([dict(first, criterion="control"), second, *rest], "Incomplete criteria"),
            ([dict(first, strength="option"), second, *rest], "Incomplete criteria"),
            ([dict(first, baseline="missing"), second, *rest], "Incomplete criteria"),
            ([dict(first, current=stale), second, *rest], "Stale extent"),
        ):
            with self.subTest(first=records[0]), self.assertRaisesRegex(Error, error):
                t.build(self.review, records)

    def test_full_counterpart_and_previously_complete_pair_stay_visible(self):
        for key in (CLIENT, "rfc9635:section-2-2.2.1:bcp14-1@client"):
            review = copy.deepcopy(self.review)
            decision = next(r for r in review["decisions"] if f"{r['occurrence']}@{r['role']}" == key)
            self.assertEqual(decision["control"]["extent"], "full")
            decision["control"]["extent"] = "partial"
            with self.subTest(key=key), self.assertRaisesRegex(Error, "Previously full criterion changed"):
                t.build(review, self.table)

    def test_priority_and_evidence_limits(self):
        row = dict(key=CLIENT, criterion="acceptance", strength="obligation", current="partial",
                   owner="sdk", disposition="evidence", observation="Inspect the raw request.")
        for strength, priority in (("obligation", "high"), ("recommendation", "normal"), ("option", "optional")):
            self.assertEqual(t.followup(dict(row, strength=strength))["priority"], priority)
        for disposition, owner in (("evidence", "application"), ("comparison", "reviewer"),
                                   ("deployment", "integrator"), ("defect", "sdk")):
            changed = dict(row, disposition=disposition, owner=owner)
            action = t.followup(changed)
            self.assertEqual(action["priority"], "hold" if disposition == "defect" else "high")
            self.assertEqual(action["owner"], owner)
            with self.assertRaisesRegex(Error, "Invalid disposition or owner"):
                t.followup(dict(changed, owner="other"))
        for changes, error in (
            ({"owner": "reviewer"}, "Invalid disposition"),
            ({"disposition": "closed"}, "Invalid disposition"),
            ({"observation": "-"}, "Missing observation"),
            ({"current": "full"}, "Expected closure"),
        ):
            with self.subTest(change=changes), self.assertRaisesRegex(Error, error):
                t.followup(dict(row, **changes))

    def test_missing_control_takes_precedence_over_partial_acceptance(self):
        key = "rfc9635:section-3.3.3-1:bcp14-2@AS"
        review = copy.deepcopy(self.review)
        decision = next(r for r in review["decisions"] if f"{r['occurrence']}@{r['role']}" == key)
        records = copy.deepcopy(self.table)
        for row in records:
            if row["key"] == key:
                decision[row["criterion"]]["extent"] = row["baseline"]
                row.update(current=row["baseline"], owner="sdk", disposition="evidence",
                           observation="Compare standalone code lookups.")
        result = t.build(review, records)
        pair = next(r for r in result["decisions"] if r["key"] == key)
        self.assertEqual(pair["acceptance"]["extent"], "partial")
        self.assertEqual(pair["control"]["extent"], "missing")
        self.assertEqual(pair["current"], "missing")
        self.assertIn(key + " control", result["holds"])

    def test_missing_control_and_confirmed_defect_hold_independently(self):
        for extent, disposition in (("missing", "evidence"), ("partial", "defect"), ("partial", "evidence")):
            review = copy.deepcopy(self.review)
            control = next(row for row in self.table if row["strength"] == "obligation"
                           and row["criterion"] == "control" and row["baseline"] == "missing")
            key = control["key"]
            updated = dict(control, current=extent, owner="sdk", disposition=disposition,
                           observation="Compare the two fixture outcomes.")
            decision = next(r for r in review["decisions"] if f"{r['occurrence']}@{r['role']}" == key)
            decision["control"]["extent"] = extent
            result = t.build(review, [updated if r is control else r for r in self.table])
            entry = next(r for r in result["decisions"] if r["key"] == key)
            self.assertEqual(entry["group"], "gap")
            self.assertEqual(entry["control"]["baseline"], "missing")
            self.assertEqual(entry["control"]["extent"], extent)
            self.assertEqual(entry["current"], extent)
            self.assertEqual(key + " control" in result["holds"], extent == "missing" or disposition == "defect")


class Command(GitTestCase):
    def setUp(self):
        super().setUp()
        self.git("fetch", "--quiet", "--no-tags", str(t.idx.ROOT), "HEAD")
        self.git("checkout", "--quiet", "--detach", "FETCH_HEAD")
        self.table = self.root / t.TABLE
        self.original = self.table.read_bytes()
        self.changed = self.original + b"\n"

    def invoke(self, command, data=b""):
        return subprocess.run([sys.executable, "-B", "tools/triage.py", command],
                              cwd=self.root, input=data, capture_output=True, timeout=60)

    def test_integrated_report_replays_without_mandatory_holds(self):
        output = self.invoke("report")
        self.assertEqual(output.returncode, 0, output.stderr)
        result = json.loads(output.stdout)
        self.assertEqual(result["revision"], self.git("rev-parse", "HEAD"))
        self.assertEqual(len(result["decisions"]), 177)
        self.assertEqual(result["holds"], [])
        for command in ("check", "verify"):
            checked = self.invoke(command, output.stdout)
            self.assertEqual(checked.returncode, 0, checked.stderr)
            self.assertIn(result["revision"].encode(), checked.stdout)

    def test_cli_preserves_gaps_and_rejects_altered_reports(self):
        rows = list(t.idx.table(self.table, t.COLUMNS))
        affected = next(row for row in rows if row["strength"] == "obligation" and row["current"] == "partial")
        affected.update(owner="sdk", disposition="defect", observation="Reproduce the synthetic discrepancy.")
        hold = affected["key"] + " " + affected["criterion"]
        lines = [t.COLUMNS.split(), *[row.values() for row in rows]]
        self.table.write_text("".join("\t".join(line) + "\n" for line in lines), encoding="utf-8")
        self.git("commit", "--quiet", "-am", "Record a synthetic defect")
        output = self.invoke("report")
        self.assertEqual(output.returncode, 0, output.stderr)
        result = json.loads(output.stdout)
        self.assertEqual(result["revision"], self.git("rev-parse", "HEAD"))
        self.assertEqual(result["baseline"], t.BASE)
        self.assertEqual(result["holds"], [hold])
        for command in ("check", "verify"):
            held = self.invoke(command, output.stdout)
            self.assertNotEqual(held.returncode, 0)
            self.assertIn(b"0.11.0 group | Pairs | Full now | Partial now | Missing now", held.stdout)
            for group in ("obligation", "gap", "other"):
                statuses = [r["current"] for r in result["decisions"] if r["group"] == group]
                counts = [statuses.count(s) for s in ("full", "partial", "missing")]
                summary = " | ".join([group, str(len(statuses)), *map(str, counts)])
                self.assertIn(summary.encode(), held.stdout)
            self.assertIn(b"Hold for mandatory criteria", held.stderr)
            self.assertIn(hold.encode(), held.stderr)
        for group in ("gap", "obligation"):
            altered = copy.deepcopy(result)
            del next(row for row in altered["decisions"] if row["group"] == group)["control"]
            rejected = self.invoke("verify", t.canonical(altered).encode())
            self.assertNotEqual(rejected.returncode, 0)
            self.assertEqual(rejected.stderr.strip(), b"Triage differs from the reviewed inputs")

    def test_both_inputs_must_match_the_commit(self):
        self.table.write_bytes(self.changed)
        altered = self.invoke("report")
        self.assertNotEqual(altered.returncode, 0)
        self.assertIn(b"triage input differs from revision", altered.stderr)
        self.assertFalse(altered.stdout)
        self.git("rm", "--cached", t.TABLE)
        self.git("commit", "--quiet", "-m", "Untrack the table")
        self.table.write_bytes(self.original)
        absent = self.invoke("report")
        self.assertNotEqual(absent.returncode, 0)
        self.assertEqual(absent.stderr.strip(), b"Uncommitted triage input")

    def test_revision_change_aborts_the_report(self):
        old = t.qualify.report(self.root, None)
        self.git("commit", "--allow-empty", "--quiet", "-m", "New revision")
        with patch.object(t.qualify, "report", return_value=old), self.assertRaisesRegex(
                Error, "Revision changed during triage"):
            t.report(self.root)

    def test_only_checked_bytes_supply_the_review(self):
        checked = t.peers.checked_files

        def switch(root, tree, *, label):
            yield from checked(root, tree, label=label)
            if label == "triage input":
                self.table.write_bytes(self.changed)

        with patch.object(t.peers, "checked_files", switch):
            result = t.report(self.root)
        self.assertEqual(self.table.read_bytes(), self.changed)
        self.assertEqual(result["holds"], [])


if __name__ == "__main__":
    unittest.main()
