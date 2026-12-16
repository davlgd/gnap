"""Profile-level controls, with a fictional external implementation."""

from contextlib import redirect_stderr
from copy import deepcopy
import hashlib
import io
import json
import subprocess
import unittest
from unittest.mock import patch

from tools import independent_peers as independent, peer_controls, peer_evidence as peers, peer_matrix
from tools.peer_profiles import PROFILES, fixture
from tools.tests.test_independent_peers import ENV, REVISION, example_plan, example_report


class Profiles(unittest.TestCase):
    def setUp(self):
        reports = {key: peers.record(key, REVISION, "passed", ENV) for key in peers.SUITES}
        self.matrix = peer_matrix.matrix(reports, REVISION, ENV)

    def prepare(self, name):
        profile = PROFILES[name]
        self.name = name
        self.fixture = fixture(name)
        self.plan = example_plan()
        run = self.plan["run"]
        run["profile"] = name
        run["direction"] = [profile.sender, profile.receiver]
        sender, receiver = run["roles"].values()
        sender["implementation"] = profile.implementation
        run["roles"] = {profile.sender: sender, profile.receiver: receiver}
        self.plan["expected"] = deepcopy(profile.expected)
        self.pin()
        self.assertEqual(self.check(), (True, {"observed": len(profile.expected)}))

    def pin(self):
        self.plan["run"]["fixture"]["sha256"] = hashlib.sha256(self.fixture).hexdigest()
        self.raw = json.dumps(self.plan).encode()
        self.digest = hashlib.sha256(self.raw).hexdigest()
        self.report = example_report(self.plan, self.digest)
        self.report["outcomes"] = {
            k: {"status": "observed", "actual": v, "difference": None}
            for k, v in self.plan["expected"].items()
        }

    def check(self, required=None):
        return independent.verify(self.raw, self.digest, self.fixture, self.report,
                                  self.matrix, REVISION, ENV, required or self.name)

    def test_exact_profiles(self):
        self.assertEqual({name: len(profile.expected) for name, profile in PROFILES.items()}, {
            "gnap-c2/1": 4, "gnap-files/1": 7, "gnap-files-derived/1": 9, "gnap-jose/1": 18,
            "gnap-biscuit-policy/1": 7, "gnap-biscuit/1": 11,
        })
        for name in PROFILES:
            with self.subTest(name=name):
                self.prepare(name)
                self.fixture += b" "
                self.pin()
                with self.assertRaisesRegex(peers.EvidenceError, "different profile recipe"):
                    self.check()

    def test_existing_matrix_directions_cannot_supply_a_missing_observation(self):
        for name, suite in (("gnap-c2/1", "identity-node-client"), ("gnap-files/1", "files-node-rs"),
                            ("gnap-biscuit/1", "biscuit"), ("gnap-jose/1", "jose")):
            with self.subTest(name=name):
                self.prepare(name)
                self.report = self.matrix["reports"][suite]
                with self.assertRaisesRegex(peers.EvidenceError, "fields in comparison"):
                    self.check()
                self.pin()
                self.report["outcomes"] = {}
                self.assertEqual(self.check(), (True, {"missing": len(self.plan["expected"])}))

    def test_wrong_direction_and_project_sender(self):
        self.prepare("gnap-files/1")
        self.plan["run"]["direction"].reverse()
        self.pin()
        with self.assertRaisesRegex(peers.EvidenceError, "wrong profile direction"):
            self.check()
        self.prepare("gnap-c2/1")
        self.plan["run"]["roles"]["client"]["implementation"] = "identity/client.mjs"
        self.pin()
        with self.assertRaisesRegex(peers.EvidenceError, "wrong project sender"):
            self.check()

    def test_files_recovery_is_a_distinct_observation(self):
        for name, others in (("gnap-files/1", 6), ("gnap-files-derived/1", 8)):
            with self.subTest(name=name):
                self.prepare(name)
                cases = self.report["outcomes"]
                del cases["recover"]
                self.assertEqual(self.check(), (True, {"observed": others, "missing": 1}))
                cases["recover"] = deepcopy(cases["read"])
                with self.assertRaisesRegex(peers.EvidenceError, "outcome disagrees"):
                    self.check()
                cases["recover"].update(status="mismatched", actual="Files GET 503 offline",
                                        difference="still offline after recovery")
                self.assertEqual(self.check(), (True, {"observed": others, "mismatched": 1}))
                del self.plan["expected"]["recover"]
                self.pin()
                with self.assertRaisesRegex(peers.EvidenceError, "profile cases or criteria changed"):
                    self.check()

    def test_files_control_cannot_skip_or_repeat_the_first_read_for_recovery(self):
        for name in ("files", "derived"):
            output = b"".join(f"PASS {case}\n".encode() for case in peer_controls.EXPECTED[name])
            for substitute in (b"", b"PASS files read 200 active\n"):
                changed = output.replace(b"PASS files recover 200 active\n", substitute)
                with self.subTest(name=name, substitute=substitute), self.assertRaisesRegex(peers.EvidenceError, "control"):
                    peer_controls.transcript(name, changed)

    def test_derivation_is_separate(self):
        self.prepare("gnap-files-derived/1")
        del self.report["outcomes"]["derive"]
        self.assertEqual(self.check(), (True, {"observed": 8, "missing": 1}))
        del self.plan["expected"]["derive"]
        self.pin()
        with self.assertRaisesRegex(peers.EvidenceError, "profile cases or criteria changed"):
            self.check()
        self.prepare("gnap-files/1")
        with self.assertRaisesRegex(peers.EvidenceError, "wrong required profile"):
            self.check("gnap-files-derived/1")

    def test_ordinary_does_not_replace_linked_rotation(self):
        self.prepare("gnap-jose/1")
        cases = self.report["outcomes"]
        cases["jwsd-ES256-linked"] = deepcopy(cases["jwsd-ES256-ordinary"])
        with self.assertRaisesRegex(peers.EvidenceError, "outcome disagrees"):
            self.check()
        cases["jwsd-ES256-linked"].update(status="mismatched", difference="ordinary only")
        self.assertEqual(self.check(), (True, {"observed": 17, "mismatched": 1}))

    def test_biscuit_deadline_requires_both_sides_and_the_positive_control(self):
        for name, others in (("gnap-biscuit-policy/1", 6), ("gnap-biscuit/1", 10)):
            for case in ("before-cutoff", "at-cutoff", "no-shorter-deadline"):
                with self.subTest(name=name, case=case):
                    self.prepare(name)
                    cases = self.report["outcomes"]
                    del cases[case]
                    self.assertEqual(self.check(), (True, {"observed": others, "missing": 1}))
                    cases[case] = deepcopy(cases["restricted-notes"])
                    with self.assertRaisesRegex(peers.EvidenceError, "outcome disagrees"):
                        self.check()
                    del self.plan["expected"][case]
                    self.pin()
                    with self.assertRaisesRegex(peers.EvidenceError, "profile cases or criteria changed"):
                        self.check()

    def test_biscuit_deadline_cannot_substitute_a_stale_proof_or_live_refusal(self):
        self.prepare("gnap-biscuit/1")
        for case in ("proof", "live-skipped"):
            with self.subTest(case=case):
                self.pin()
                del self.report["outcomes"][case]
                self.assertEqual(self.check(), (True, {"observed": 10, "missing": 1}))
        output = b"".join(f"PASS {case}\n".encode() for case in peer_controls.EXPECTED["biscuit"])
        for wrong in (b"1700000119 at cutoff expired before proof no-live",
                      b"1700000120 at cutoff proof allow retired"):
            changed = output.replace(b"1700000120 at cutoff expired before proof no-live", wrong)
            with self.subTest(wrong=wrong), self.assertRaisesRegex(peers.EvidenceError, "control"):
                peer_controls.transcript("biscuit", changed)

    def test_parse_or_policy_is_not_live_evidence(self):
        self.prepare("gnap-biscuit/1")
        cases = self.report["outcomes"]
        cases["restricted-photo"]["actual"] = "token parsed"
        with self.assertRaisesRegex(peers.EvidenceError, "outcome disagrees"):
            self.check()
        self.prepare("gnap-biscuit/1")
        self.report["outcomes"]["retire"].update(status="unsupported", actual=None, difference="offline")
        self.assertEqual(self.check(), (True, {"observed": 10, "unsupported": 1}))
        self.prepare("gnap-biscuit-policy/1")
        with self.assertRaisesRegex(peers.EvidenceError, "wrong required profile"):
            self.check("gnap-biscuit/1")

    def test_local_controls_require_complete_transcripts(self):
        for name, cases in peer_controls.EXPECTED.items():
            lines = [f"PASS {case}" for case in cases]
            output = ("\n".join(lines) + "\n").encode()
            self.assertEqual(peer_controls.transcript(name, output), lines)
            for changed in (output.split(b"\n", 1)[1], output + b"extra\n"):
                with self.subTest(name=name), self.assertRaisesRegex(peers.EvidenceError, "control"):
                    peer_controls.transcript(name, changed)


class JoseControls(unittest.TestCase):
    def test_only_fixed_stages_reach_stderr_on_initial_failure(self):
        for diagnostic, allowed in (
            (b"JOSE peer: signature\n", True),
            (b"JOSE peer: expected inner compact, refused at replacement payload\n", True),
            (b"JOSE peer: sensitive fixture text\n", False),
            (b"JOSE peer: signature\nsensitive fixture text\n", False),
        ):
            with self.subTest(diagnostic=diagnostic), redirect_stderr(io.StringIO()) as stderr:
                failed = subprocess.CompletedProcess(peer_controls.NODE, 1, b"", diagnostic)
                with patch.object(subprocess, "run", return_value=failed):
                    with self.assertRaises(subprocess.CalledProcessError):
                        peer_controls.verify_jose(b"", {})
                self.assertEqual(stderr.getvalue(), diagnostic.decode() if allowed else "")

    def test_check_both_placements_and_keep_other_fixtures_intact(self):
        def wire(method, value):
            return {"body": value, "detached": None} if method == "jws" else {"body": "request", "detached": value}

        fixtures = [{"method": method, "single": wire(method, "ordinary"), "rotation": wire(method, "linked")}
                    for method in ("jws", "jws", "jwsd", "jwsd")]
        raw = b"".join(json.dumps(row).encode() + b"\n" for row in fixtures)
        success = subprocess.CompletedProcess(peer_controls.NODE, 0, b"", b"")
        failures = [subprocess.CompletedProcess(
            peer_controls.NODE, 1, b"", f"JOSE peer: expected inner compact, refused at {stage}\n".encode()
        ) for stage in ("compact", "replacement payload")]
        with patch.object(subprocess, "run", side_effect=[success, *failures, *failures]) as node:
            self.assertIs(peer_controls.verify_jose(raw, {}), success)
        self.assertEqual(node.call_count, 5)
        for call, index, proof in zip(node.call_args_list[1:], (0, 0, 2, 2), ("", "linked", "", "linked")):
            expected = deepcopy(fixtures)
            expected[index]["single"] = wire(fixtures[index]["method"], proof)
            self.assertEqual([json.loads(line) for line in call.kwargs["input"].splitlines()], expected)
        wrong_stage = [success, *failures, failures[0], failures[0]]
        with patch.object(subprocess, "run", side_effect=wrong_stage):
            with self.assertRaisesRegex(peers.EvidenceError, "incorrect jwsd replacement control at replacement payload"):
                peer_controls.verify_jose(raw, {})
