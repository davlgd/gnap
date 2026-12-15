"""A reviewed local profile cannot supply a missing browser observation."""

import json
from pathlib import Path
import tempfile
import unittest

from tools import qualify
from tools.tests.test_normative_profiles import fixture


class JourneyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.index = qualify.idx.checked()

    def check_journey(self, number, command, observation):
        profile = fixture(command)
        valid = qualify.profiles.validate(self.index, command, "test-version",
                                          json.dumps(profile).encode())
        self.assertEqual(len(qualify.profiles.references(valid)), qualify.profiles.COUNTS[command])
        rows, _ = qualify.qualification(qualify.idx.ROOT, self.index, number)
        selected = [row for pair in rows.values() for row in pair.values()
                    if row["kind"] == "browser" and observation in row["excerpt"]]
        self.assertTrue(selected)
        row = selected[0]
        self.assertEqual(row["role"], "client")
        self.assertEqual(row["extent"], "partial")
        original = (qualify.idx.ROOT / row["path"]).read_text()
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            path = root / row["path"]
            path.parent.mkdir(parents=True)
            path.write_text(original)
            qualify.file_source(root, row.copy())
            path.write_text(original.replace(row["excerpt"], ""))
            with self.assertRaisesRegex(ValueError, "Missing or ambiguous excerpt"):
                qualify.file_source(root, row.copy())

    def test_in_memory_redirect_cannot_replace_the_browser_return(self):
        self.check_journey(143, "c1", "await session.finish()")
