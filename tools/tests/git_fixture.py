"""Disposable Git checkouts for command-line tests."""

from contextlib import contextmanager
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch


@contextmanager
def git_checkout():
    """Give the test and the code it calls the same isolated Git environment."""
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env.update(GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1", GIT_ATTR_NOSYSTEM="1")
    with patch.dict(os.environ, env, clear=True), tempfile.TemporaryDirectory() as work:
        root = Path(work).resolve()

        def git(*args):
            return subprocess.check_output(
                ["git", "-c", "user.name=Test", "-c", "user.email=test@example.invalid", *args],
                cwd=root, text=True).strip()

        git("init", "--quiet", "--template=")
        # Background maintenance can write pack files during temporary directory cleanup.
        git("config", "--local", "maintenance.auto", "false")
        # Git also looks for these files under XDG_CONFIG_HOME without a global config.
        git("config", "--local", "core.excludesFile", os.devnull)
        git("config", "--local", "core.attributesFile", os.devnull)
        (root / ".git/info").mkdir(exist_ok=True)
        yield root, git


class GitTestCase(unittest.TestCase):
    def setUp(self):
        super().setUp()
        self.root, self.git = self.enterContext(git_checkout())
