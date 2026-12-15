import contextlib
import io
import json
import subprocess
import unittest
from unittest.mock import patch

from tools import check_biscuit as check


FIRST = b"first-request Ok(()) allowed 8\n"
LAST = b"after-revocation Err(Denied) revoked 5\n"


def invocation(output, status=0):
    return subprocess.CompletedProcess([], status, stdout=output, stderr=b"private-marker")


class BiscuitReplayTests(unittest.TestCase):
    def test_retains_phase_and_time_even_when_later_runs_pass(self):
        for result, step in [
            (b"first-request Err(Denied) unreached 9\n", "first-request"),
            (FIRST + b"after-revocation Ok(()) allowed 9\n", "after-revocation"),
            (FIRST + b"after-revocation Err(Denied) unreached 9\n", "after-revocation"),
        ]:
            with self.subTest(step=step), patch.object(check, "build", return_value="example"), \
                    patch.object(check.subprocess, "run", side_effect=[
                        invocation(result, 101), *[invocation(FIRST + LAST) for _ in range(3)]
                    ]), patch.object(check.measure, "observe", return_value={"biscuit": {"ns": 1}}):
                stream = io.StringIO()
                with contextlib.redirect_stdout(stream):
                    self.assertFalse(check.repeat("work", 2))
                self.assertNotIn("private-marker", stream.getvalue())
                rows = [json.loads(line) for line in stream.getvalue().splitlines()]
                self.assertEqual(len(rows), 6)
                self.assertEqual(rows[0]["error"], "unexpected phase or result")
                self.assertEqual(rows[0]["phases"][-1]["phase"], step)
                self.assertEqual(rows[0]["phases"][-1]["ns"], 9)
                self.assertEqual(rows[0]["exit"], 101)
                self.assertFalse(any("error" in row for row in rows[1:]))

    def test_incomplete_contradictory_or_unrecognized_observations(self):
        for output, status in [(FIRST, 0), (LAST + FIRST, 0), (FIRST + LAST, 1),
                               (FIRST + LAST + b"private-marker", 0), (FIRST + LAST + LAST, 0),
                               (FIRST + b"after-revocation Err(Denied) duplicate 17\n", 0)]:
            with patch.object(check.subprocess, "run", return_value=invocation(output, status)):
                report = check.example("example")
                self.assertIn("error", report)
                self.assertNotIn("private-marker", json.dumps(report))

    def test_timeout_keeps_completed_phase(self):
        timeout = subprocess.TimeoutExpired("example", 15, output=FIRST, stderr=b"private-marker")
        with patch.object(check.subprocess, "run", side_effect=timeout):
            result = check.example("example")
            self.assertEqual(result["exit"], "timeout")
            self.assertEqual(result["phases"][0]["phase"], "first-request")
            self.assertIn("error", result)
            self.assertNotIn("private-marker", json.dumps(result))
