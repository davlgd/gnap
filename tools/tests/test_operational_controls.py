"""Check the operating guide against section headings, including unmarked prose."""

from collections import Counter
from pathlib import Path
import re
import unittest
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[2]
GUIDE = ROOT / "docs/operational-controls.md"
# Primary owner for each section of the two RFCs. Cross-cutting duties can recur.
SECTIONS = {
    "Client and owner": ("11.11 11.13 11.14 11.15 11.16 12.1.1 12.3", ""),
    "Interaction and callback": ("11.12 11.17 11.18 11.19 11.20 11.23 11.24 11.25 11.29 11.36", ""),
    "Subject and identity": ("11.30 12.4.1", ""),
    "Authorization server and storage": ("11.6 11.8 11.26 11.27 11.28 11.33 12.1.2 12.2 12.4.3", ""),
    "Proofs and keys": ("11.2 11.5 11.7 11.9 11.10 11.21 11.22 11.31 11.35 11.38", "6.4 6.11"),
    "Resource server and discovery": ("12.4.2 12.5", "6.2 6.3 6.5 6.8 6.9 6.12 7.2 7.3"),
    "Downstream services": ("11.37", "6.6 6.10"),
    "Biscuit files": ("11.32", "6.7 7.1"),
    "Diagnostics and reports": ("11.34", ""),
    "Transport and operations": ("11 11.1 11.3 11.4 12 12.1 12.4", "6 6.1 7"),
}
FIELDS = ("Owner", "Data", "Retention", "Check", "Follow-up")


class OperationalControls(unittest.TestCase):
    def test_security_and_privacy_sections(self):
        for column, (rfc, roots) in enumerate([(9635, {"11", "12"}), (9767, {"6", "7"})]):
            xml = ET.parse(ROOT / f"conformance/sources/rfc{rfc}.xml")
            sections = [node.get("pn").removeprefix("section-") for node in xml.iter("section")]
            expected = {section for section in sections if section.split(".")[0] in roots}
            assigned = Counter(number for pair in SECTIONS.values() for number in pair[column].split())
            self.assertEqual(assigned, dict.fromkeys(expected, 1), rfc)

    def check_guide(self, text):
        parts = re.split(r"^## (.+)$", text, flags=re.MULTILINE)
        self.assertEqual(parts[1::2], [*SECTIONS, "Scope of the review"])
        for title, body in zip(SECTIONS, parts[2::2], strict=False):
            fields = re.findall(r"^\*\*(.+?)\*\* — (.+)$", body, re.MULTILINE)
            self.assertEqual(tuple(name for name, _ in fields), FIELDS, title)
            for name, description in fields:
                self.assertTrue(description.strip(), (title, name))

    def test_each_control_has_an_owner_and_a_check(self):
        self.check_guide(GUIDE.read_text(encoding="utf-8"))

    def test_missing_check_cannot_be_covered_by_a_neighbor(self):
        text = GUIDE.read_text(encoding="utf-8")
        with self.assertRaisesRegex(AssertionError, "Client and owner"):
            self.check_guide(re.sub(r"^\*\*Check\*\* — .*", "", text, count=1, flags=re.MULTILINE))
