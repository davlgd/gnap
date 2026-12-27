"""Disposable Git checkouts for command-line tests."""

import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch


class GitTestCase(unittest.TestCase):
    def git(self, *args):
        return subprocess.check_output(
            ["git", "-c", "user.name=Test", "-c", "user.email=test@example.invalid", *args],
            cwd=self.root, text=True).strip()

    def setUp(self):
        super().setUp()
        # Git commands in the tested code must use the same isolated environment.
        env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        env.update(GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1")
        self.enterContext(patch.dict(os.environ, env, clear=True))
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.git("init", "--quiet", "--template=")
        # Background maintenance can write pack files during temporary directory cleanup.
        self.git("config", "--local", "maintenance.auto", "false")
        (self.root / ".git/info").mkdir(exist_ok=True)
