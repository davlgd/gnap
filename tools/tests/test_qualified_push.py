"""Detect a change to the cited receiver excerpt in the browser source."""

from pathlib import Path
import tempfile
import unittest

from tools import qualify


class PushTests(unittest.TestCase):
    def test_removing_the_receipt_check_invalidates_the_cited_excerpt(self):
        index = qualify.idx.checked()
        rows, _ = qualify.qualification(qualify.idx.ROOT, index, 144)
        receipts = [row for pair in rows.values() for row in pair.values()
                    if row["kind"] == "browser" and "ready.push_finish.received" in row["excerpt"]]
        self.assertTrue(receipts)
        row = receipts[0]
        self.assertEqual(row["role"], "client")
        original = (qualify.idx.ROOT / row["path"]).read_text()
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            path = root / row["path"]
            path.parent.mkdir(parents=True)
            path.write_text(original)
            qualify.file_source(root, row.copy())
            # Retain readiness and successful signed continuation, drop the receipt check.
            changed = original.replace("ready.push_finish.received && ", "")
            self.assertIn("await state(page, 'ready')", changed)
            self.assertIn("await signedContinuation(client, allowed, origin)", changed)
            path.write_text(changed)
            with self.assertRaisesRegex(ValueError, "Missing or ambiguous excerpt"):
                qualify.file_source(root, row.copy())
