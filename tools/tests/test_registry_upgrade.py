"""Check which compiler failures count as evidence for a new enum variant."""

import copy
import json
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from tools import check_registry_upgrade as upgrade


class Promotion(unittest.TestCase):
    def test_unexpected_output_displays_both_values(self):
        result = subprocess.CompletedProcess([], 0, stdout="registered=true\n")
        with patch.object(upgrade, "build", return_value=result), self.assertRaisesRegex(
                ValueError, "Expected 'registered=false', got 'registered=true'"):
            upgrade.expect(Path("downstream"), "registered=false")

    def test_unexpected_diagnostics_show_rendered_errors_or_the_message(self):
        for errors, status, expected in [
            ([], 0, "cargo exited with 0\nNo compiler errors"),
            ([{"rendered": "first error"}, {"rendered": None}], 101, "first error\nfallback"),
            ([{"rendered": "wrong variant"}], 101, "wrong variant"),
        ]:
            output = "\n".join(json.dumps({
                "reason": "compiler-message", "target": {"name": "downstream"},
                "message": {"level": "error", "message": "fallback", **error},
            }) for error in errors)
            result = subprocess.CompletedProcess([], status, stdout=output)
            with self.subTest(expected=expected), patch.object(upgrade, "build", return_value=result):
                with self.assertRaises(ValueError) as caught:
                    upgrade.promotion_error(Path("downstream"))
                self.assertIn(expected, str(caught.exception))

    def test_only_the_expected_match_error_counts(self):
        message = {
            "reason": "compiler-message",
            "target": {"name": "downstream"},
            "message": {"level": "error", "code": {"code": "E0004"},
                        "message": "AccessTokenFlag::ExampleFuture not covered",
                        "spans": [{"file_name": "src/main.rs", "is_primary": True}]},
        }

        def check(records, status=101):
            output = "\n".join(map(json.dumps, records))
            result = subprocess.CompletedProcess([], status, stdout=output)
            with patch.object(upgrade, "build", return_value=result):
                upgrade.promotion_error(Path("downstream"))

        check([message])
        for rows, status in [([], 101), ([message, message], 101), ([message], 0), ([message], 1)]:
            with self.subTest(rows=len(rows), status=status), self.assertRaisesRegex(ValueError, "one failed"):
                check(rows, status)
        for path, replacement in [
            (("target", "name"), "dependency"),
            (("message", "code", "code"), "E0308"),
            (("message", "message"), "AccessTokenFlag::ExampleFutureOther not covered"),
            (("message", "spans", 0, "file_name"), "src/lib.rs"),
            (("message", "spans", 0, "is_primary"), False),
        ]:
            changed = copy.deepcopy(message)
            parent = changed
            for key in path[:-1]:
                parent = parent[key]
            parent[path[-1]] = replacement
            with self.subTest(path=path), self.assertRaisesRegex(ValueError, "miss the promoted flag"):
                check([changed])
