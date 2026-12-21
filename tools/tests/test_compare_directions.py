"""Verify the comparison driver with isolated synthetic adapters."""

from contextlib import redirect_stdout
from copy import deepcopy
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from tools import compare_directions as driver, direction_profiles as scope
from tools import compare_upstream as original, peer_evidence as peers, peer_matrix as local

REVISION = "a" * 40
TOOLS = {"rust": "rustc", "cargo": "cargo", "node": "node", "python": "python",
         "openssl": "OpenSSL 3.1", "os": "Unix", "arch": "arch"}
VERSIONS = {"receiver_runtime": "synthetic 1.0"}


def spec(profile):
    direction = scope.DIRECTIONS[profile]
    return {"sender": direction.sender, "receiver": direction.receiver,
            "implementation": direction.implementation, "external": deepcopy(direction.external),
            "fixture": {"input": "test"}, "expected": direction.expected.copy(),
            "commands": [["writer"], ["reader"]],
            "bindings": {"upstream_license": "test", "service": "in process"},
            "pending": {case: "no upstream operation" for case in direction.pending}}


def actual(profile):
    direction = scope.DIRECTIONS[profile]
    return {case: "not evaluated" if case in direction.pending else label
            for case, label in direction.expected.items()}


def inputs(profile, values=None):
    raw, data = driver.build(profile, REVISION, spec(profile), VERSIONS, TOOLS)
    pin = original.digest(raw)
    report = driver.comparison(json.loads(raw), pin, actual(profile) if values is None else values)
    return profile, raw, pin, data, report


def matrix():
    reports = {key: peers.record(key, REVISION, "passed", TOOLS) for key in peers.SUITES}
    return local.matrix(reports, REVISION, TOOLS)


class Plans(unittest.TestCase):
    def verify(self, args):
        return driver.verify(*args, matrix(), REVISION, TOOLS)

    def test_scopes_and_unreached_cases(self):
        for profile, observed, unsupported in ((scope.CLIENT, 4, 0), (scope.FILES, 5, 3),
                                               (scope.INTERACTION, 10, 0), (scope.TOKEN, 13, 3)):
            with self.subTest(profile=profile):
                complete, counts = self.verify(inputs(profile))
                self.assertTrue(complete)
                self.assertEqual(counts["observed"], observed)
                self.assertEqual(counts["unsupported"], unsupported)
                self.assertEqual(sum(counts.values()), observed + unsupported)

    def test_same_size_replacement_role_transfer_and_changed_receiver(self):
        for change, reason in (("rename", "cases"), ("unreported", "unaccounted"),
                               ("receiver", "direction"), ("owner", "direction"),
                               ("sender", "direction"), ("other", "criteria")):
            item = spec(scope.FILES)
            if change == "rename":
                item["expected"]["same-size"] = item["expected"].pop("discovery")
            elif change == "unreported":
                del item["pending"]["registration"]
            elif change == "receiver":
                item["external"]["revision"] = "b" * 40
            elif change == "owner":
                item["external"] = scope.SUNET
            elif change == "sender":
                item.update(sender="client", implementation="gnap-client")
            else:
                item["expected"]["authorization"] = "locally authorized"
            with self.subTest(change=change), self.assertRaisesRegex(peers.EvidenceError, reason):
                driver.build(scope.FILES, REVISION, item, VERSIONS, TOOLS)

    def test_pins_cannot_be_overwritten_by_runtime_or_bindings(self):
        for key in ("adapter_revision", "service", "pending.introspection", "rust"):
            with self.subTest(key=key), self.assertRaisesRegex(peers.EvidenceError, "overlapping"):
                driver.build(scope.FILES, REVISION, spec(scope.FILES), {**VERSIONS, key: "other"}, TOOLS)
        with self.assertRaisesRegex(peers.EvidenceError, "identify local tools"):
            driver.build(scope.FILES, REVISION, spec(scope.FILES), VERSIONS, dict(TOOLS, rust=None))

    def test_report_and_plan_cannot_promote_a_pending_operation(self):
        args = inputs(scope.FILES)
        row = args[-1]["outcomes"]["introspection"]
        row.update(status="observed", actual="active introspection", difference=None)
        with self.assertRaisesRegex(peers.EvidenceError, "unexpected result"):
            self.verify(args)
        with self.assertRaisesRegex(peers.EvidenceError, "unexpected comparison case"):
            inputs(scope.CLIENT, {"other": "ok"})

    def test_missing_and_incomplete_are_distinct(self):
        args = inputs(scope.CLIENT, {"options": "private value"})
        self.assertNotIn("private value", json.dumps(args[-1]))
        self.assertEqual(self.verify(args)[1], {"missing": 3, "mismatched": 1})
        del args[-1]["outcomes"]["endpoint-control"]
        with self.assertRaisesRegex(peers.EvidenceError, "operation omitted"):
            self.verify(args)
        args = inputs(scope.FILES)
        args[-1]["outcomes"]["registration"]["difference"] = "irrelevant reason"
        with self.assertRaisesRegex(peers.EvidenceError, "contradictory"):
            self.verify(args)

    def test_only_the_expected_receiver_diagnostics_survive_round_trip(self):
        samples = (
            (scope.CLIENT, "options", "SDK ignored key_rotation_supported"),
            (scope.CLIENT, "options-query", "SDK endpoint mismatch"),
            (scope.CLIENT, "options", "SDK parse"),
            (scope.CLIENT, "extension-control", "extension changed or refused"),
            (scope.CLIENT, "endpoint-control", "different endpoint result"),
            (scope.FILES, "discovery", "GET /.well-known/gnap-as-rs returned 405"),
            (scope.INTERACTION, "redirect-identity", "redirect identity-only changed another field"),
            (scope.INTERACTION, "rfc9635-sha3-512", "rfc9635 sha3-512 finish differed"),
            (scope.TOKEN, "original-notes", "original notes policy deny by no-match"),
        )
        for profile, case, label in samples:
            with self.subTest(case=case, label=label):
                observations = actual(profile) if profile == scope.TOKEN else {}
                args = inputs(profile, {**observations, case: label})
                self.assertEqual(self.verify(args)[1]["mismatched"], 1)
                self.assertEqual(args[-1]["outcomes"][case]["actual"], label)
                extra = inputs(profile, {**observations, case: label + " private value"})
                self.assertNotIn("private value", json.dumps(extra[-1]))
                self.assertEqual(self.verify(extra)[1]["mismatched"], 1)
                extra[-1]["outcomes"][case]["actual"] = label + " private value"
                with self.assertRaisesRegex(peers.EvidenceError, "contradictory"):
                    self.verify(extra)
        swapped = inputs(scope.CLIENT, {"extension-control": "SDK parse"})
        self.assertEqual(swapped[-1]["outcomes"]["extension-control"]["actual"], "other decision")

    def test_only_the_rfc_examples_have_published_finish_values(self):
        for sample in ("rfc9635", "synthetic"):
            for method in ("default", "sha3-512"):
                case = sample + "-" + method
                for suffix in ("", " from published value"):
                    label = f"{sample} {method} finish differed{suffix}"
                    args = inputs(scope.INTERACTION, {case: label})
                    self.assertEqual(self.verify(args)[1]["mismatched"], 1)
                    expected = "other decision" if sample == "synthetic" and suffix else label
                    self.assertEqual(args[-1]["outcomes"][case]["actual"], expected)

    def test_policy_requires_decoding_and_verification_of_the_same_token(self):
        for kind, policies in scope.POLICIES.items():
            observations = actual(scope.TOKEN)
            observations[f"{kind}-decode"] = "failed"
            with self.assertRaisesRegex(peers.EvidenceError, "verification without decoding"):
                inputs(scope.TOKEN, observations)
            observations[f"{kind}-verify"] = "not evaluated"
            with self.assertRaisesRegex(peers.EvidenceError, "policy without verification"):
                inputs(scope.TOKEN, observations)
            for key in policies:
                observations[key] = "not evaluated"
            counts = self.verify(inputs(scope.TOKEN, observations))[1]
            self.assertEqual((counts["mismatched"], counts["unsupported"]), (1, 4 + len(policies)))


    def test_a_mismatch_is_an_evaluation_and_skipping_requires_a_refusal(self):
        for label, edits, reason in (
                ("verify", {"parent-decode": "parent refused", "parent-verify": "parent refused"},
                 "verification without decoding"),
                ("policy", {"parent-verify": "parent refused", "original-notes": "different",
                            "original-photo": "not evaluated"}, "policy without verification"),
                ("unsupported", {"original-notes": "not evaluated"}, "skipped policy without refusal"),
                ("skipped", {"parent-verify": "not evaluated", "original-notes": "not evaluated",
                             "original-photo": "not evaluated"}, "skipped verification without refusal"),
                ("decoding", {"parent-decode": "not evaluated"}, "unexpected unsupported")):
            with self.subTest(case=label), self.assertRaisesRegex(peers.EvidenceError, reason):
                inputs(scope.TOKEN, {**actual(scope.TOKEN), **edits})


class Commands(unittest.TestCase):
    def setUp(self):
        folder = self.enterContext(tempfile.TemporaryDirectory())
        self.plan = Path(folder) / "plan"
        self.matrix = Path(folder) / "matrix.json"
        self.matrix.write_bytes(driver.encode(matrix()))
        self.profile = scope.TOKEN
        self.module = SimpleNamespace(PROFILES={self.profile: spec(self.profile)},
                                      runtime=lambda *a, **k: VERSIONS, observe=self.observe)
        self.enterContext(patch.object(driver, "import_module", return_value=self.module))
        self.enterContext(patch.object(peers, "checkout", return_value=REVISION))
        self.enterContext(patch.object(peers, "environment", return_value=TOOLS))
        self.pin = self.command("plan")[1].decode().strip()

    def observe(self, profile, data, env, work, *, root, python):
        self.assertEqual((profile, data), (self.profile, driver.encode({"input": "test"})))
        self.assertTrue(work.is_dir())
        self.assertEqual(env["CARGO_NET_OFFLINE"], "true")
        self.assertEqual(env["CARGO_TARGET_DIR"], str(work))
        self.work = work
        return actual(profile)

    def command(self, action, report=b""):
        argv = ["compare", action, self.profile, str(self.plan)]
        if action != "plan":
            argv += ["--sha256", self.pin]
        if action == "verify":
            argv += ["--matrix", str(self.matrix)]
        with patch.object(sys, "argv", argv), patch.object(sys, "stdin", io.TextIOWrapper(io.BytesIO(report))):
            buf = io.BytesIO()
            with redirect_stdout(io.TextIOWrapper(buf, write_through=True)) as output:
                rc = driver.main()
                return rc, output.buffer.getvalue()

    def test_partial_run_and_verification_retain_exit_one(self):
        rc, output = self.command("run")
        self.assertEqual(rc, 1)
        self.assertFalse(self.work.exists())
        rc, counts = self.command("verify", output)
        self.assertEqual(rc, 1)
        self.assertIn(b"unsupported=3", counts)
        self.assertIn(b"observed=13", counts)
        self.assertIn(b"Local matrix: complete", counts)

    def test_unavailable_adapter_does_not_disclose_a_command(self):
        def blocked(*args, **kwargs):
            raise subprocess.TimeoutExpired(["private value"], 1)

        self.module.observe = blocked
        rc, output = self.command("run")
        self.assertEqual(rc, 1)
        self.assertNotIn(b"private value", output)
        self.assertIn(b"unavailable=16", self.command("verify", output)[1])

    def test_plan_and_recipe_are_rebuilt_even_with_a_recomputed_digest(self):
        path = self.plan / "plan.json"
        doc = json.loads(path.read_bytes())
        doc["run"]["commands"][0].append("extra")
        path.write_bytes(driver.encode(doc))
        with self.assertRaisesRegex(peers.EvidenceError, "reviewed digest"):
            self.command("run")
        self.pin = original.digest(path.read_bytes())
        with self.assertRaisesRegex(peers.EvidenceError, "plan or recipe differs"):
            self.command("run")
        self.assertFalse(hasattr(self, "work"))

    def test_stale_fixture_and_wrong_tool_are_refused_before_execution(self):
        path = self.plan / "fixture.json"
        data = path.read_bytes()
        path.write_bytes(data + b" ")
        with self.assertRaisesRegex(peers.EvidenceError, "plan or recipe differs"):
            self.command("run")
        path.write_bytes(data)
        self.module.runtime = lambda *a, **k: {"receiver_runtime": "changed"}
        with self.assertRaisesRegex(peers.EvidenceError, "plan or recipe differs"):
            self.command("run")
        self.assertFalse(hasattr(self, "work"))

    def test_changes_during_execution_leave_no_report(self):
        def changed(*args, **kwargs):
            self.module.runtime = lambda *a, **k: {"receiver_runtime": "changed"}
            return actual(self.profile)

        self.module.observe = changed
        with self.assertRaisesRegex(peers.EvidenceError, "inputs changed"):
            self.command("run")
