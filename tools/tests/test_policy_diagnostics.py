"""Synthetic Biscuit sender and receiver failures. Never relay child output."""
from contextlib import redirect_stderr, redirect_stdout
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from tools import check_peer_inputs as inputs, compare_upstream as driver, peer_evidence as peers
from tools.tests.test_compare_upstream import REVISION, TOOLS, prepared

DATA = driver.fixture(driver.BISCUIT)
LINES = tuple(f"PASS {case}\n".encode() for case in driver.controls.EXPECTED["biscuit"])
SENDER = DATA + b"".join(LINES)
GO_MODULE = json.dumps({"Path": driver.GO_MODULE, "Version": driver.GO_VERSION, "Sum": driver.GO_SUM})
GO_DECISIONS = dict.fromkeys(driver.FILES, "allow")
GO_DECISIONS.update({"restricted-photo": "resource", "at-cutoff": "time"})
PRIVATE = b"PRIVATE\xff\x1b[31m"


class PolicyDiagnostics(unittest.TestCase):
    def test_local_controls_capture_the_senders_real_stderr(self):
        # A Python redirect alone does not capture an inherited file descriptor.
        for output, diagnostic, status, expected in [
            (b"", PRIVATE, 1, "Rust decisions (0/8 matched), expected original-notes: nonzero exit"),
            (LINES[0], PRIVATE, 1, "Rust decisions (1/8 matched), expected original-photo: nonzero exit"),
            (b"", b'Error: "policy mismatch original notes denied no-live"\n', 1,
             "Rust decisions (0/8 matched), original-notes denied no-live: nonzero exit"),
            (b"".join(LINES), PRIVATE, 0, ""),
        ]:
            program = (f"import sys; sys.stdout.buffer.write({output!r}); "
                       f"sys.stderr.buffer.write({diagnostic!r}); sys.exit({status})")
            run = f"""
import sys
from tools import peer_controls as controls
controls.peers.checkout = lambda: "revision"
controls.peers.environment = lambda: {{}}
controls.COMMANDS = {{"biscuit": [sys.executable, "-IB", "-c", {program!r}]}}
controls.EXPECTED = {{"biscuit": controls.EXPECTED["biscuit"]}}
try:
    report = controls.run()
except controls.peers.EvidenceError as error:
    sys.exit(str(error))
assert len(report["controls"]["biscuit"]["observed"]) == 8
"""
            with self.subTest(status=status, expected=expected):
                result = subprocess.run([sys.executable, "-B", "-c", run], cwd=peers.ROOT,
                                        capture_output=True, timeout=30)
                self.assertNotIn(PRIVATE, result.stderr)
                self.assertEqual(result.returncode, status)
                self.assertEqual(result.stdout, b"")
                self.assertEqual(result.stderr.decode().splitlines(),
                                 ["Checking biscuit"] + ([expected] if expected else []))

    def local(self, output, diagnostic, status):
        # Exercise the actual subprocess boundary with fixed synthetic bytes.
        program = (f"import sys; sys.stdout.buffer.write({output!r}); "
                   f"sys.stderr.buffer.write({diagnostic!r}); sys.exit({status})")
        command = [sys.executable, "-IB", "-c", program]
        stdout, stderr = io.StringIO(), io.StringIO()
        with patch.object(driver, "POLICY_SENDER", command), patch.object(inputs, "check_grant_sender") as grant, \
                redirect_stdout(stdout), redirect_stderr(stderr):
            if status:
                with self.assertRaises(subprocess.CalledProcessError):
                    inputs.check()
                self.assertNotIn("eight local decisions", stdout.getvalue())
            else:
                inputs.check()
                self.assertIn("eight local decisions", stdout.getvalue())
        grant.assert_called_once()
        self.assertNotIn("PRIVATE", stdout.getvalue())
        return stderr.getvalue()

    def test_sender_failure_before_a_recipe_and_a_clean_local_run(self):
        self.assertEqual(self.local(b"", PRIVATE, 1), "Biscuit sender: nonzero exit\n")
        self.assertEqual(self.local(PRIVATE, PRIVATE, 1), "Rust policy recipe: nonzero exit\n")
        self.assertEqual(self.local(SENDER, PRIVATE, 0), "")
        # A complete transcript never overrides an unsuccessful exit.
        self.assertEqual(self.local(SENDER, PRIVATE, 1), "Rust decisions (8/8 matched): nonzero exit\n")

    def test_only_the_expected_case_and_closed_outcomes_can_explain_a_mismatch(self):
        marker = b'Error: "policy mismatch original notes denied no-live"\n'
        self.assertEqual(self.local(DATA, marker, 1),
                         "Rust decisions (0/8 matched), original-notes denied no-live: nonzero exit\n")
        for changed in (marker + PRIVATE, marker.replace(b"denied", PRIVATE),
                        marker.replace(b"no-live", PRIVATE), marker.replace(b"notes", b"photo")):
            with self.subTest(diagnostic=changed):
                self.assertEqual(self.local(DATA, changed, 1),
                                 "Rust decisions (0/8 matched), expected original-notes: nonzero exit\n")
        self.assertEqual(self.local(DATA + LINES[0] + PRIVATE, marker, 1),
                         "Rust decisions (1/8 matched), expected original-photo: nonzero exit\n")

    def test_only_a_complete_recipe_and_eight_exact_decisions_reach_go(self):
        self.assertEqual(len(LINES), 8)
        self.assertEqual(len(driver.POLICY), 7)
        self.assertEqual(set(driver.controls.BISCUIT_CASES) - set(driver.POLICY), {"retired-notes"})
        for output, reason in [
            (PRIVATE + b"\n" + SENDER, "Invalid JSON or encoding in Rust policy recipe"),
            (DATA + LINES[0] + LINES[2], "expected original-photo"),
            (SENDER.removesuffix(LINES[-1]), "expected retired-notes"),
            (SENDER[:-1], "expected retired-notes"),
            (SENDER + PRIVATE, "extra output"),
        ]:
            with self.subTest(reason=reason), patch.object(driver, "child", return_value=output) as child:
                with self.assertRaisesRegex(peers.EvidenceError, reason) as caught:
                    driver.policy(DATA, {})
                child.assert_called_once()
                self.assertNotIn("PRIVATE", str(caught.exception))

    def test_timeout_keeps_the_transcript_prefix_and_the_process_limit(self):
        run = peers.run_process
        command = [sys.executable, "-IB", "-c", "import time; time.sleep(30)"]

        def short_timeout(argv, **kwargs):
            self.assertEqual(kwargs["timeout"], peers.COMPARISON_TIMEOUT_SECONDS)
            kwargs["timeout"] = 0.1
            return run(argv, **kwargs)

        with patch.object(driver, "POLICY_SENDER", command), patch.object(peers, "run_process", short_timeout), \
                redirect_stderr(io.StringIO()) as stderr, self.assertRaises(subprocess.TimeoutExpired):
            driver.check_policy_sender(DATA, {})
        self.assertEqual(stderr.getvalue(), "Biscuit sender: process timeout\n")

        interrupted = subprocess.TimeoutExpired(["PRIVATE"], 1, output=DATA + LINES[0], stderr=PRIVATE)
        with patch.object(driver, "child", side_effect=interrupted), redirect_stderr(io.StringIO()) as stderr, \
                self.assertRaises(subprocess.TimeoutExpired):
            driver.policy(DATA, {})
        self.assertEqual(stderr.getvalue(), "Rust decisions (1/8 matched), expected original-photo: process timeout\n")

    def test_process_failures_keep_all_seven_shared_cases_unavailable(self):
        fixture, raw, plan, pin = prepared(driver.BISCUIT)
        with tempfile.TemporaryDirectory() as work, patch.object(peers, "checkout", return_value=REVISION), \
                patch.object(driver, "runtime", return_value=TOOLS):
            folder = Path(work)
            (folder / "plan.json").write_bytes(raw)
            (folder / "fixture.json").write_bytes(fixture)
            argv = ["compare", "run", driver.BISCUIT, work, "--sha256", pin]
            steps = [SENDER, GO_MODULE, b"all modules verified", json.dumps(GO_DECISIONS)]
            for index, stage in enumerate(("Biscuit sender", "Go module lookup", "Go module verification",
                                            "Go receiver", None)):
                error = subprocess.CalledProcessError(1, ["PRIVATE"], output=b"", stderr=PRIVATE)
                script = steps if stage is None else [*steps[:index], error]
                with self.subTest(stage=stage), patch.object(sys, "argv", argv), \
                        patch.object(driver, "child", side_effect=script) as child, \
                        redirect_stdout(io.StringIO()) as stdout, redirect_stderr(io.StringIO()) as stderr:
                    self.assertEqual(driver.main(), int(stage is not None))
                    self.assertEqual(child.call_count, len(script))
                    self.assertEqual(stderr.getvalue(), "" if stage is None else f"{stage}: nonzero exit\n")
                    expected = (driver.response(plan, pin, driver.POLICY) if stage is None
                                else driver.response(plan, pin, {}, "CalledProcessError"))
                    report = json.loads(stdout.getvalue())
                    self.assertEqual(report, expected)
                    self.assertEqual(len(report["outcomes"]), 7)
                    self.assertNotIn("retired-notes", report["outcomes"])
                    self.assertNotIn("PRIVATE", stdout.getvalue())
