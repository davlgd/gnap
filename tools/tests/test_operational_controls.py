"""Check the operating guide against section headings, including unmarked prose."""

from collections import Counter
from pathlib import Path
import re
import unittest
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[2]
GUIDE = ROOT / "docs/operational-controls.md"
CONTROLS = (
    "Client and owner",
    "Interaction and callback",
    "Subject and identity",
    "Authorization server and storage",
    "Proofs and keys",
    "Resource server and discovery",
    "Downstream services",
    "Biscuit files",
    "Diagnostics and reports",
    "Transport and operations",
)
FIELDS = ("Sections", "Owner", "Data", "Retention", "Check", "Follow-up")


class OperationalControls(unittest.TestCase):
    def check_guide(self, text):
        parts = re.split(r"^## (.+)$", text, flags=re.MULTILINE)
        self.assertEqual(parts[1::2], [*CONTROLS, "Scope of the review"])
        assigned = {9635: Counter(), 9767: Counter()}
        for title, body in zip(CONTROLS, parts[2:-1:2], strict=True):
            fields = re.findall(r"^\*\*(.+?)\*\* — (.+)$", body, re.MULTILINE)
            self.assertEqual(tuple(name for name, _ in fields), FIELDS, title)
            for name, description in fields:
                self.assertTrue(description.strip(), (title, name))
            for group in fields[0][1].split(" and "):
                prefix, rfc, numbers = group.split(" ", 2)
                self.assertEqual(prefix, "RFC", title)
                self.assertIn(rfc, ("9635", "9767"), title)
                assigned[int(rfc)].update(numbers.split(", "))

        for rfc, roots in [(9635, {"11", "12"}), (9767, {"6", "7"})]:
            xml = ET.parse(ROOT / f"conformance/sources/rfc{rfc}.xml")
            sections = [node.get("pn").removeprefix("section-") for node in xml.iter("section")]
            expected = {section for section in sections if section.split(".")[0] in roots}
            self.assertEqual(assigned[rfc], dict.fromkeys(expected, 1), rfc)

    def test_missing_or_repeated_section_in_the_guide(self):
        text = GUIDE.read_text(encoding="utf-8")
        for rfc, fragment in [("9635", "11.19, "), ("9767", ", 6.11")]:
            self.assertEqual(text.count(fragment), 1)
            for copies in (0, 2):
                with self.subTest(rfc=rfc, copies=copies):
                    with self.assertRaisesRegex(AssertionError, rfc):
                        self.check_guide(text.replace(fragment, fragment * copies))

    def test_each_control_has_an_owner_and_a_check(self):
        self.check_guide(GUIDE.read_text(encoding="utf-8"))

    def test_missing_check_cannot_be_covered_by_a_neighbor(self):
        text = GUIDE.read_text(encoding="utf-8")
        with self.assertRaisesRegex(AssertionError, "Client and owner"):
            self.check_guide(re.sub(r"^\*\*Check\*\* — .*", "", text, count=1, flags=re.MULTILINE))
