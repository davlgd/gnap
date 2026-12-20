"""Synthetic records test the local reviewer, never a deployment."""

import copy
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from tools import device_review as device
from tools.tests.git_fixture import GitTestCase

CONFIG = b"synthetic configuration A\n"
HEAD = "a" * 40


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def traces(head=HEAD, source="synthetic"):
    runs = []
    for mode, display in (("user_code", "display_known"), ("user_code_uri", "display_offered")):
        for decision in ("approve", "deny"):
            for delivery in ("early", "late", "withheld", "altered"):
                events = [[display, 0]]
                if delivery in ("early", "late"):
                    push = 4997 if delivery == "early" else 5001
                    events += [["push", push], ["hash_verified", push + 1], ["received", push + 2],
                               ["signed_post", push + 3]]
                    if decision == "approve":
                        events += [["approved", 5100], ["opaque", 5101], ["id_token_verified", 5102]]
                    else:
                        events += [["user_denied", 5100], ["no_identity", 5101]]
                else:
                    events += [["approval_confirmed" if decision == "approve" else "denial_confirmed", 2000]]
                    if delivery == "altered":
                        events += [["push", 4999], ["hash_rejected", 5000]]
                    events += [["no_receipt_post_or_identity", 5001]]
                runs.append({"source": source, "revision": head, "configuration_sha256": digest(CONFIG),
                             "record_sha256": digest(f"synthetic record {len(runs)}".encode()),
                             "mode": mode, "decision": decision, "delivery": delivery,
                             "wait_seconds": 5, "events": events})
    return {"schema": "gnap-device/1", "runs": runs}


class DeviceReview(unittest.TestCase):
    def setUp(self):
        self.document = traces()
        self.runs = self.document["runs"]
        self.early, self.late, self.withheld, self.altered, self.denied = self.runs[:5]
        self.assertEqual(self.review(), 16)

    def review(self):
        return device.review(self.document, "synthetic", HEAD, digest(CONFIG))

    def refused(self, reason):
        with self.assertRaisesRegex(device.Invalid, reason + "$", msg=reason):
            self.review()

    def test_exact_document_and_run_fields(self):
        original = self.document
        for item in ([], {}, dict(original, schema="gnap-device/2"), dict(original, extra=True)):
            self.document = item
            self.refused("invalid device document")
        self.document = dict(original, runs={})
        self.refused("expected a list of runs")
        self.document = original
        for item in ([], dict(self.early, extra=True), {k: v for k, v in self.early.items() if k != "events"}):
            self.runs[0] = item
            self.refused("run 1: missing or unexpected fields")

    def test_only_named_modes_outcomes_and_cases(self):
        for field, value in [("mode", "redirect"), ("decision", "allow"), ("delivery", []), ("delivery", "poll")]:
            self.runs[0] = dict(self.early, **{field: value})
            self.refused("unknown or repeated case")

    def test_distinct_private_record_per_run(self):
        for value in (None, "z" * 64, "A" * 64, "b" * 63, "b" * 65, "b" * 64 + "\n"):
            self.early["record_sha256"] = value
            self.refused("invalid private record digest")
        self.early["record_sha256"] = self.late["record_sha256"]
        self.refused("run 2: repeated private record")

    def test_positive_wait_and_monotonic_integer_clock(self):
        for wait in (0, -1, True, 5.0, None, 2**64):
            self.early["wait_seconds"] = wait
            self.refused("expected a positive continuation wait")
        self.early["wait_seconds"] = 5
        self.withheld["wait_seconds"] = 2**64 - 1
        self.withheld["events"][-1][1] = (2**64 - 1) * 1000 + 1
        self.assertEqual(self.review(), 16)
        for elapsed in (-1, True, 0.0, None):
            self.early["events"][0][1] = elapsed
            self.refused("invalid or decreasing client time")
        self.early["events"][0][1] = 0
        self.early["events"][2][1] = 4996
        self.refused("invalid or decreasing client time")

    def test_each_event_is_one_named_timestamp(self):
        self.early["events"] = {}
        self.refused("expected an event list")
        for event in ([], "ab", [1], ["display_known", 0, 0]):
            self.early["events"] = [event]
            self.refused("expected event and time")
        for event in (([], 1), ("display_known", 1)):
            self.early["events"] = [["display_known", 0], list(event)]
            self.refused("invalid or repeated event")

    def test_before_and_after_are_strict_but_the_wait_is_inclusive(self):
        early = self.early["events"]
        early[3][1], early[4][1] = 5000, 5001
        self.refused("expected receipt before the wait ends")
        early[3][1], early[4][1] = 4998, 4999
        self.refused("signed POST before the wait ends")
        early[4][1] = 5000
        late = self.late["events"]
        late[1][1] = 5000
        self.refused("expected delivery after the wait ends")
        late[1][1] = 5001
        late[4][1] = late[3][1]
        self.refused("receipt must precede the signed POST")

    def test_consumed_grant_requires_the_exact_sequence_for_each_decision(self):
        for index, run in enumerate(self.runs):
            if run["delivery"] not in ("early", "late"):
                continue
            reason = "expected approval" if run["decision"] == "approve" else "expected denial"
            for position, event in enumerate(run["events"]):
                with self.subTest(case=index, event=event[0]):
                    changed = copy.deepcopy(run)
                    changed["events"].pop(position)
                    self.runs[index] = changed
                    self.refused(reason + ".*")
            self.runs[index] = run
        self.early["events"][0][0] = "display_offered"
        self.refused("expected approval.*")
        self.early["events"][0][0] = "display_known"
        self.early["events"][2][0], self.early["events"][3][0] = "received", "hash_verified"
        self.refused("expected approval.*")

    def test_both_identity_forms_follow_approval_and_neither_follows_denial(self):
        events = self.early["events"]
        events[-1][0], events[-2][0] = "opaque", "id_token_verified"
        self.assertEqual(self.review(), 16)
        events[4][0], events[-1][0] = "opaque", "signed_post"
        self.refused("expected approval.*")
        events[4][0], events[-1][0] = "signed_post", "opaque"
        self.denied["events"] += [["opaque", 5200]]
        self.refused("expected denial.*")

    def test_negative_controls_cover_the_full_observation_window(self):
        for run in (self.withheld, self.altered):
            events = run["events"]
            events[-1][1] = 5000
            self.refused("missing observation past the wait")
            events[-1][1] = 5001
            events[-2][1] = 5001
            self.refused("missing observation after the control")
            events[-2][1] = 5000
            for extra in ("push", "received", "signed_post", "opaque", "id_token_verified"):
                if run is self.altered and extra == "push":
                    continue
                events.insert(-1, [extra, 5000])
                self.refused("expected no receipt, POST or identity")
                events.pop(-2)
            events[1][0] = "denial_confirmed"
            self.refused("expected no receipt, POST or identity")
            events[1][0] = "approval_confirmed"
        self.altered["events"][3][0] = "hash_verified"
        self.refused("expected no receipt, POST or identity")


class DeviceCommand(GitTestCase):
    def setUp(self):
        super().setUp()
        self.script = self.root / "tools/device_review.py"
        self.script.parent.mkdir()
        self.script.write_bytes(Path(device.__file__).read_bytes())
        self.git("add", "tools")
        self.git("commit", "-qm", "test fixture")
        self.head = self.git("rev-parse", "HEAD")
        self.config = self.root / "private-example"
        self.config.write_bytes(CONFIG)
        self.file = self.root / "traces"
        self.input = traces(self.head)

    def invoke(self, *args, source="synthetic"):
        return subprocess.run([sys.executable, "-B", self.script, "--configuration", self.config,
                               "--source", source, *args], cwd=self.root, capture_output=True, text=True, timeout=30)

    def reject(self, reason):
        result = self.invoke("--traces", self.file)
        self.assertEqual(result.returncode, 1, reason)
        self.assertEqual(result.stdout, "")
        self.assertEqual(result.stderr, reason + "\n")

    def save(self):
        self.file.write_bytes(json.dumps(self.input).encode())

    def test_template_lists_each_case_without_answers(self):
        result = self.invoke("--template")
        self.assertEqual(result.returncode, 0, result.stderr)
        for run in self.input["runs"]:
            run.update(events=[], record_sha256=None, wait_seconds=None)
        self.input["runs"].sort(key=lambda run: (run["mode"], run["decision"], run["delivery"]))
        self.assertEqual(json.loads(result.stdout), self.input)
        self.save()
        self.reject("run 1: invalid private record digest")

    def test_report_binds_exact_input_bytes_for_each_declared_source(self):
        for source in ("synthetic", "physical-device"):
            self.input = traces(self.head, source)
            self.input["runs"].reverse()
            self.save()
            result = self.invoke("--traces", self.file, source=source)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stderr, "")
            self.assertEqual(json.loads(result.stdout), {
                "schema": "gnap-device-review/1", "source": source, "revision": self.head,
                "configuration_sha256": digest(CONFIG), "traces_sha256": digest(self.file.read_bytes()),
                "runs": 16, "scope": "Trace consistency only. No device or deployment verified."})

    def test_missing_and_same_size_substitution(self):
        runs = self.input["runs"]
        original_size = len(json.dumps(self.input).encode())
        removed = runs.pop()
        self.save()
        self.reject("missing device cases")
        runs.append(dict(runs[-1], record_sha256=removed["record_sha256"]))
        self.save()
        self.file.write_bytes(self.file.read_bytes().ljust(original_size))
        self.assertEqual(self.file.stat().st_size, original_size)
        self.reject("run 16: unknown or repeated case")

    def test_last_run_must_match_source_revision_and_configuration(self):
        original = self.input["runs"][-1]
        for field, value, reason in (("revision", "b" * 40, "revision"),
                                    ("source", "physical-device", "observation source"),
                                    ("configuration_sha256", "d" * 64, "configuration")):
            self.input["runs"][-1] = dict(original, **{field: value})
            self.save()
            self.reject("run 16: wrong " + reason)
        self.input["runs"][-1] = original
        self.save()
        self.config.write_bytes(CONFIG.replace(b"A", b"B"))
        self.reject("run 1: wrong configuration")
        self.config.write_bytes(CONFIG)
        self.git("commit", "--allow-empty", "-qm", "new revision")
        self.reject("run 1: wrong revision")
        self.script.write_bytes(self.script.read_bytes() + b"\n")
        self.reject("reviewer differs from the committed revision")

    def test_missing_delayed_and_inconsistent_callbacks(self):
        self.input["runs"][3]["events"].pop(3)
        self.save()
        self.reject("run 4: expected no receipt, POST or identity")
        self.input = traces(self.head)
        self.input["runs"][2]["events"][-1][1] = 5000
        self.save()
        self.reject("run 3: missing observation past the wait")
        self.input = traces(self.head)
        self.input["runs"][1]["events"].insert(1, ["unsigned_post", 5000])
        self.save()
        self.reject("run 2: expected approval and both identity forms after signed continuation")
        self.input = traces(self.head)
        self.input["runs"][0]["events"][3][1] = 5000
        self.save()
        self.reject("run 1: expected receipt before the wait ends")

    def test_malformed_inputs_never_echo_private_material(self):
        unreadable = "Cannot read committed reviewer or device inputs"
        self.reject(unreadable)
        for data in (b"private-example", b"\xff", b"[" * 2000, b"[truncated"):
            self.file.write_bytes(data)
            self.reject(unreadable)
        self.file.write_bytes(b'{"runs":[{"private-example":1,"private-example":2}]}')
        self.reject("duplicate JSON member")
        self.input["runs"][0]["private-example"] = "private-example"
        self.save()
        self.reject("run 1: missing or unexpected fields")
        for args in ((), ("--template", "--traces", self.file), ("--source", "private-example", "--template")):
            result = self.invoke(*args)
            self.assertEqual(result.returncode, 2)
            self.assertEqual(result.stdout, "")
            self.assertEqual(result.stderr, "Invalid device review arguments. See --help.\n")

    def test_both_file_limits_are_inclusive(self):
        self.save()
        size = 262_144
        for path in (self.file, self.config):
            original = path.read_bytes()
            path.write_bytes(b" \n")
            self.reject("empty input")
            path.write_bytes(original.ljust(size + 1))
            self.reject("input too large")
            path.write_bytes(original.ljust(size))
            if path == self.config:
                for run in self.input["runs"]:
                    run["configuration_sha256"] = digest(path.read_bytes())
                self.save()
            result = self.invoke("--traces", self.file)
            self.assertEqual(result.returncode, 0, result.stderr)
            path.write_bytes(original)
