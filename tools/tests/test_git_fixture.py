"""Check the local configuration of the disposable Git fixture."""

import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from tools.tests.git_fixture import GitTestCase, git_checkout


class DisposableCheckout(GitTestCase):
    def test_checkout_disables_automatic_maintenance_locally(self):
        enabled = self.git("config", "--local", "--bool", "--default=true",
                           "--get", "maintenance.auto")
        self.assertEqual(enabled, "false")


class ExternalFiles(unittest.TestCase):
    def test_checkout_skips_system_attributes_only_inside_the_fixture(self):
        with patch.dict(os.environ, GIT_ATTR_NOSYSTEM="0"):
            with git_checkout():
                self.assertEqual(os.environ.get("GIT_ATTR_NOSYSTEM"), "1")
            self.assertEqual(os.environ.get("GIT_ATTR_NOSYSTEM"), "0")

    def test_checkout_ignores_personal_excludes_and_attributes(self):
        home = self.enterContext(tempfile.TemporaryDirectory())
        config = Path(home).resolve() / "git"
        config.mkdir()
        (config / "ignore").write_text("example.txt\n", encoding="utf-8")
        (config / "attributes").write_text("example.txt fixture\n", encoding="utf-8")

        self.enterContext(patch.dict(os.environ, XDG_CONFIG_HOME=str(config.parent)))
        root, git = self.enterContext(git_checkout())
        (root / "example.txt").write_bytes(b"fixture\n")
        with self.subTest(file="ignore"):
            self.assertEqual(git("ls-files", "--others", "--exclude-standard"), "example.txt")
        with self.subTest(file="attributes"):
            self.assertEqual(git("check-attr", "fixture", "--", "example.txt"),
                             "example.txt: fixture: unspecified")
