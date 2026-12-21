"""Mutation checks for the SDK compatibility decisions."""

from pathlib import Path
import re
import shutil
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from tools import check_contract_decisions as decisions


class ContractDecisions(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        guide = "docs/contract-decisions.md"
        self.path = self.root / guide
        self.text = (decisions.ROOT / guide).read_text(encoding="utf-8")
        links = set(re.findall(r"\]\(\.\./((?:[\w-]+/)+[\w-]+\.(?:rs|py))\)", self.text))
        for file in [guide, "compatibility/0.3.0.txt", *links]:
            target = self.root / file
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(decisions.ROOT / file, target)
        self.assertEqual(decisions.check(self.root), 12)

    def row(self, name):
        line, = [line for line in self.text.splitlines() if line.startswith(f"| [`{name}`]")]
        return line

    def refuse(self, changed, reason):
        self.assertNotEqual(changed, self.text)
        self.path.write_text(changed, encoding="utf-8")
        with self.assertRaisesRegex(ValueError, reason):
            decisions.check(self.root)

    def test_requires_one_complete_table(self):
        heading = decisions.HEADER
        self.refuse(self.text + heading + "\n", "Expected one crate decision table")
        self.refuse(self.text.replace(heading, heading + "\n"), "table separator")
        self.refuse(self.text.replace(self.row("gnap"), self.row("gnap")[:-1]), "Incomplete decision")

    def test_missing_and_duplicate_crates(self):
        client, server = self.row("gnap-client"), self.row("gnap-as")
        self.refuse(self.text.replace(client + "\n", ""), "Missing crates.*gnap-client")
        changed = self.text.replace(client, server)
        self.assertEqual(len(list(decisions.rows(changed))), 12)
        self.refuse(changed, "Missing crates.*gnap-client.*extra rows.*gnap-as")

    def test_swapping_entire_rows_is_valid_but_swapping_their_owners_is_not(self):
        client, server = self.row("gnap-client"), self.row("gnap-as")

        def swap(left, right):
            return self.text.replace(left, "PLACEHOLDER").replace(right, left).replace("PLACEHOLDER", right)

        self.path.write_text(swap(client, server), encoding="utf-8")
        self.assertEqual(decisions.check(self.root), 12)
        changed = swap(client.split("|")[1], server.split("|")[1])
        self.assertCountEqual([row[0] for row in decisions.rows(changed)],
                              [row[0] for row in decisions.rows(self.text)])
        self.refuse(changed, "(gnap-as|gnap-client): decision must cover")

    def test_switching_decisions_without_moving_crates(self):
        client, server = self.row("gnap-client"), self.row("gnap-as")
        changed = client.replace(client.split("|")[2], server.split("|")[2])
        self.refuse(self.text.replace(client, changed), "gnap-client: decision must cover ClientError")

    def test_wrong_directory_empty_exclusion_and_wrong_check(self):
        row = self.row("gnap-client")
        self.refuse(self.text.replace(row, row.replace("../crates/gnap-client)", "../crates/gnap-as)")),
                    "Crate name and directory")
        self.refuse(self.text.replace(row, row.replace(row.split("|")[3], "")), "Incomplete decision")
        changed = row.replace(row.split("|")[5], self.row("gnap-as").split("|")[5])
        self.refuse(self.text.replace(row, changed), "gnap-client: misassigned check")

    def test_facade_uses_the_import_matrix_and_component_links_need_tests(self):
        row = self.row("gnap")
        changed = row.replace(row.split("|")[5], self.row("gnap-as").split("|")[5])
        self.refuse(self.text.replace(row, changed), "gnap: misassigned check")
        self.path.write_text(self.text, encoding="utf-8")
        test = self.root / "crates/gnap-as/tests/storage.rs"
        test.write_text(test.read_text(encoding="utf-8").replace("#[test]", ""), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "gnap-as: misassigned check"):
            decisions.check(self.root)

    def test_wrong_caller_or_missing_symbol(self):
        row = self.row("gnap-net")
        self.refuse(self.text.replace(row, row.replace("probe.rs", "missing.rs")), "Missing source link")
        self.path.write_text(self.text, encoding="utf-8")
        caller = self.root / "apps/conformance-web/src/probe.rs"
        caller.write_text("use another_crate::public_ip;\n", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "gnap-net: caller must reference this crate"):
            decisions.check(self.root)
        caller.write_text("use gnap_net::another_item;\n", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "gnap-net: caller must reference public_ip"):
            decisions.check(self.root)

    def test_internal_names_are_not_reviewed_callers(self):
        examples = {"gnap-core": "state.rs", "gnap-net": "lib.rs",
                    "gnap-rs": "token.rs", "gnap-as": "storage/memory.rs"}
        for name, file in examples.items():
            path = Path("crates", name, "src", file)
            (self.root / path).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(decisions.ROOT / path, self.root / path)
            row = self.row(name)
            replacement = row.replace(row.split("|")[4], f" [Internal](../{path.as_posix()}) ")
            with self.subTest(name=name):
                self.refuse(self.text.replace(row, replacement), f"{name}: misassigned caller")

    def test_unqualified_modules_are_not_references_to_the_sdk(self):
        caller = self.root / "apps/conformance-web/src/probe.rs"
        for snippet in ("use std::net::IpAddr;\nfn public_ip() {}", "use net::public_ip;",
                        "use another::gnap_net::public_ip;", "use other::gnap::net::public_ip;"):
            caller.write_text(snippet, encoding="utf-8")
            with self.subTest(source=snippet), self.assertRaisesRegex(
                    ValueError, "gnap-net: caller must reference this crate"):
                decisions.check(self.root)

    def test_misassigned_import_owner_and_changed_baseline(self):
        owners = (decisions.CRATES - {"gnap_as"}) | {"gnap_server"}
        with patch.object(decisions, "CRATES", owners), self.assertRaisesRegex(ValueError, "owners differ"):
            decisions.check(self.root)
        baseline = self.root / "compatibility/0.3.0.txt"
        text = baseline.read_text(encoding="utf-8")
        baseline.write_bytes(text.replace("\n", "\r\n").encode("utf-8"))
        self.assertEqual(decisions.check(self.root), 12)
        baseline.write_text(text.replace("gnap_as", "gnap_rs", 1), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "0.3.0 declaration baseline"):
            decisions.check(self.root)


if __name__ == "__main__":
    unittest.main()
