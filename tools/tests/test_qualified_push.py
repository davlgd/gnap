"""Neither polling nor a complete in-memory report establishes browser receipt."""

import json
from pathlib import Path
import tempfile
import unittest

from tools import qualify
from tools.tests.test_normative_profiles import fixture


class PushTests(unittest.TestCase):
    def test_device_receiver_must_be_observed_before_signed_collection(self):
        index = qualify.idx.checked()
        report = fixture("c2")
        valid = qualify.profiles.validate(index, "c2", "test-version", json.dumps(report).encode())
        self.assertEqual(len(qualify.profiles.references(valid)), 72)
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
