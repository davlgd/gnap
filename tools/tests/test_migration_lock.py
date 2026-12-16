"""Preserve the downstream lock across SDK steps, including parallel dependency versions."""

from pathlib import Path
import tempfile
import unittest

from tools.check_migration import check_lock, third_party


class MigrationLock(unittest.TestCase):
    def test_compare_every_non_sdk_release(self):
        with tempfile.TemporaryDirectory() as work:
            folder = Path(work)

            def inventory(*versions, sdk="0.10.0", digest="a", source="registry+example"):
                lock = '[[package]]\nname="downstream"\nversion="0.1.0"\n'
                for name, version in [("gnap", sdk), ("gnap-types", sdk),
                                      *(("lib", v) for v in versions)]:
                    lock += (f'[[package]]\nname="{name}"\nversion="{version}"\n'
                             f'source="{source}"\nchecksum="{digest * 64}"\n')
                (folder / "Cargo.lock").write_text(lock, encoding="utf-8")
                return third_party(folder)

            old = inventory("1.2.10", "2.0.0")
            self.assertEqual(len(old), 2)
            check_lock(old, inventory("2.0.0", "1.2.10", sdk="0.11.0"))
            for new in (inventory("1.2.9", "2.0.0"), inventory("1.2.11", "2.0.0"),
                        inventory("2.0.0"), inventory("1.2.10", "2.0.0", "3.0.0"),
                        inventory("1.2.10", "2.0.0", digest="b"),
                        inventory("1.2.10", "2.0.0", source="registry+other")):
                with self.subTest(new=new):
                    with self.assertRaisesRegex(ValueError, "Third-party lock changed") as error:
                        check_lock(old, new)
                    for changed in old ^ new:
                        self.assertIn(str(changed), str(error.exception))
