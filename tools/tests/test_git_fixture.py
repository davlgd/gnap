"""Check the local configuration of the disposable Git fixture."""

from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from tools.tests.git_fixture import GitTestCase


class DisposableCheckout(GitTestCase):
    def test_checkout_disables_automatic_maintenance_locally(self):
        enabled = self.git("config", "--local", "--bool", "--default=true",
                           "--get", "maintenance.auto")
        self.assertEqual(enabled, "false")
