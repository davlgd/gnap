"""Private record checks with invented observations only, for both source labels."""

import hashlib
from itertools import product
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from tools import device_review as device
from tools import operator_devices as review
from tools.operator_records import MAX_RECORD_BYTES, encode


CTX = {"revision": "a" * 40, "configuration_sha256": "b" * 64, "source": "synthetic"}
OPERATOR = dict(CTX, source="operator")
EARLY = "user_code-approve-early"
LATE = "user_code_uri-deny-late"
ALTERED = "user_code-approve-altered"
WITHHELD = "user_code_uri-deny-withheld"


class DeviceRecords(unittest.TestCase):
    def setUp(self):
        self.raw = review.synthetic(CTX)

    def check(self, case, reason, status="failed", *, ctx=CTX):
        result = review.assess(ctx, self.raw)
        self.assertEqual(list(result), list(review.CASES))
        self.assertTrue(all(r in review.REASONS for _, r in result.values()))
        self.assertEqual(result[case], (status, reason))
        return result

    def change_run(self, case, **values):
        doc = json.loads(self.raw["traces"])
        run, = [r for r in doc["runs"] if "-".join((r["mode"], r["decision"], r["delivery"])) == case]
        run.update(values)
        self.raw["traces"] = encode(doc)

    def store(self, case, record, **trace):
        self.raw[case] = encode(record)
        self.change_run(case, record_sha256=hashlib.sha256(self.raw[case]).hexdigest(), **trace)

    def test_exact_inventory_compared_with_independent_review(self):
        keys = product(("user_code", "user_code_uri"), ("approve", "deny"),
                       ("early", "late", "withheld", "altered"))
        self.assertEqual(review.CASES, ("traces", *sorted("-".join(key) for key in keys)))
        self.assertEqual(list(self.raw), list(review.CASES))
        self.assertEqual(self.raw, review.synthetic(CTX))
        doc = json.loads(self.raw["traces"])
        self.assertEqual(device.review(doc, "synthetic", CTX["revision"], CTX["configuration_sha256"]), 16)
        for run in doc["runs"]:
            case = "-".join((run["mode"], run["decision"], run["delivery"]))
            record = json.loads(self.raw[case])
            self.assertEqual(record["case"], case)
            self.assertEqual(record["schema"], "gnap-device-record/1")
            digest = hashlib.sha256(self.raw[case]).hexdigest()
            self.assertEqual(run, dict({k: record[k] for k in run if k in record}, record_sha256=digest))
        doc["runs"].reverse()
        self.raw["traces"] = encode(doc)
        result = self.check("traces", "trace-consistent", "consistent")
        self.assertEqual([result[k] for k in review.CASES[1:]], [("consistent", "record-matched")] * 16)

    def test_template_has_no_assumed_answers(self):
        for ctx, label in ((CTX, "synthetic"), (OPERATOR, "physical-device")):
            self.raw = review.template(ctx)
            self.assertEqual(list(self.raw), list(review.CASES))
            self.assertEqual(set(review.assess(ctx, self.raw).values()), {("incomplete", "unanswered")})
            for case in review.CASES[1:]:
                record = json.loads(self.raw[case])
                self.assertEqual(record["source"], label)
                self.assertEqual(record["case"], case)
                self.assertIsNone(record["date"])
                self.assertIsNone(record["method"])
                self.assertEqual(record["events"], [])
                self.assertIsNone(record["wait_seconds"])
                for key in ("checks", "interval"):
                    self.assertTrue(record[key])
                    self.assertEqual(set(record[key].values()), {None})
            for run in json.loads(self.raw["traces"])["runs"]:
                self.assertEqual(run["source"], label)
                self.assertEqual((run["wait_seconds"], run["events"], run["record_sha256"]), (None, [], None))

    def test_label_and_method_are_declarations_only(self):
        with self.assertRaisesRegex(ValueError, "synthetic"):
            review.synthetic(OPERATOR)
        for case in review.CASES:
            self.check(case, "wrong-source", ctx=OPERATOR)
        for case in review.CASES[1:]:
            record = json.loads(self.raw[case])
            record["source"] = "physical-device"
            self.store(case, record, source="physical-device")
        self.check(EARLY, "invalid-method", ctx=OPERATOR)
        for case in review.CASES[1:]:
            record = json.loads(self.raw[case])
            self.store(case, dict(record, method="both"))
        self.assertEqual({s for s, _ in review.assess(OPERATOR, self.raw).values()}, {"consistent"})

    def test_missing_and_unanswered_records_are_incomplete(self):
        del self.raw[ALTERED]
        self.check(ALTERED, "missing", "incomplete")
        del self.raw["traces"]
        result = self.check("traces", "missing", "incomplete")
        self.assertEqual(result[WITHHELD], ("incomplete", "trace-required"))
        self.raw = review.synthetic(CTX)
        doc = json.loads(self.raw["traces"])
        doc["runs"].pop()
        self.raw["traces"] = encode(doc)
        self.check("traces", "missing-case", "incomplete")
        self.raw = review.synthetic(CTX)
        self.change_run(EARLY, record_sha256=None)
        self.check("traces", "unanswered", "incomplete")
        record = json.loads(self.raw[LATE])
        record["checks"]["signature_verified"] = None
        self.store(LATE, record)
        self.check(LATE, "unanswered", "incomplete")

    def test_each_record_and_run_binds_the_same_source_revision_and_configuration(self):
        for name, value, reason in (("revision", "c" * 40, "wrong-revision"),
                                    ("source", "physical-device", "wrong-source"),
                                    ("configuration_sha256", "d" * 64, "wrong-configuration"),
                                    ("mode", [], "wrong-case"), ("decision", "other", "wrong-case"),
                                    ("delivery", "missing", "wrong-case")):
            with self.subTest(field=name):
                self.raw = review.synthetic(CTX)
                self.store(LATE, dict(json.loads(self.raw[LATE]), **{name: value}))
                self.check(LATE, reason)
                self.change_run(LATE, **{name: value})
                result = self.check("traces", reason)
                self.assertEqual(result[EARLY], ("incomplete", "trace-required"))

    def test_unknown_wrong_and_repeated_cases(self):
        self.raw[EARLY], self.raw[LATE] = self.raw[LATE], self.raw[EARLY]
        self.check(EARLY, "wrong-case")
        self.check(LATE, "wrong-case")
        self.store(ALTERED, dict(json.loads(self.raw[ALTERED]), case=WITHHELD))
        self.check(ALTERED, "wrong-case")
        doc = json.loads(self.raw["traces"])
        doc["runs"][-1] = doc["runs"][0]
        self.raw["traces"] = encode(doc)
        self.check("traces", "repeated-case")

    def test_digest_checks_cover_raw_bytes_including_whitespace(self):
        self.raw[EARLY] += b" "
        self.check(EARLY, "record-changed")
        self.change_run(EARLY, record_sha256=hashlib.sha256(self.raw[EARLY]).hexdigest())
        self.check(EARLY, "record-matched", "consistent")
        self.change_run(LATE, record_sha256=hashlib.sha256(self.raw[EARLY]).hexdigest())
        self.check("traces", "repeated-digest")
        for value in ("A" * 64, "a" * 63, [], True):
            self.change_run(LATE, record_sha256=value)
            self.check("traces", "invalid-digest")

    def test_rebound_digest_cannot_substitute_another_valid_timeline(self):
        record = json.loads(self.raw[EARLY])
        self.store(EARLY, dict(record, wait_seconds=4))
        self.check(EARLY, "wait-mismatch")
        record["events"][0][1] += 1
        self.store(EARLY, record)
        self.check(EARLY, "events-mismatch")
        self.change_run(EARLY, events=record["events"])
        self.check(EARLY, "record-matched", "consistent")

    def test_recorded_counts_match_the_events_in_every_run(self):
        for run in json.loads(self.raw["traces"])["runs"]:
            case = "-".join((run["mode"], run["decision"], run["delivery"]))
            events = [name for name, _ in run["events"]]
            record = json.loads(self.raw[case])
            totals = {"start_ms": 0, "end_ms": run["events"][-1][1],
                      "pushes": events.count("push"), "receipts": events.count("received"),
                      "continuation_posts": events.count("signed_post"),
                      "opaque_ids": events.count("opaque"), "id_tokens": events.count("id_token_verified")}
            self.assertEqual(record["interval"], totals, case)
            for name in totals:
                self.assertIs(type(record["interval"][name]), int)
            for name in ("code_matches", "address_matches"):
                self.assertIs(record["checks"][name], True)
            if "signed_post" in events:
                for name in ("accepted_reference_returned", "signature_verified"):
                    self.assertIs(record["checks"][name], True)

    def test_monitoring_is_contiguous_and_includes_all_four_delivery_cases(self):
        for case in (EARLY, LATE, WITHHELD, ALTERED):
            record = json.loads(self.raw[case])
            interval = record["interval"]
            self.assertEqual(interval["start_ms"], 0)
            self.assertEqual(interval["end_ms"], record["events"][-1][1])
            for key, value in interval.items():
                for other in (value + 1, True, False, float(value)):
                    with self.subTest(case=case, field=key, changed=other):
                        self.store(case, dict(record, interval=dict(interval, **{key: other})))
                        self.check(case, "wrong-interval")
            self.store(case, record)

    def test_controls_require_an_observation_beyond_both_wait_and_last_control(self):
        for case in (WITHHELD, ALTERED):
            original = self.raw[case]
            for boundary in ("wait", "control"):
                record = json.loads(original)
                events = record["events"]
                if boundary == "wait":
                    if case == ALTERED:
                        events[-3][1], events[-2][1] = 4000, 4002
                        record["checks"]["json_parsed_ms"] = 4001
                    end = 5000
                else:
                    events[-2][1] = end = 6002
                events[-1][1] = record["interval"]["end_ms"] = end
                self.store(case, record, events=events)
                self.check(case, "invalid-timeline")
                self.check("traces", "invalid-timeline")
                events[-1][1] = record["interval"]["end_ms"] = end + 1
                self.store(case, record, events=events)
                self.check(case, "record-matched", "consistent")

    def test_explicit_push_parsing_and_grant_binding(self):
        for case in (EARLY, LATE, ALTERED):
            record = json.loads(self.raw[case])
            checks = record["checks"]
            events = dict(record["events"])
            push = events["push"]
            checked = events["hash_rejected" if case == ALTERED else "hash_verified"]
            self.assertEqual(checks["pending_grant_hash"], "rejected" if case == ALTERED else "verified")
            for elapsed in (push, checked):
                self.store(case, dict(record, checks=dict(checks, json_parsed_ms=elapsed)))
                self.check(case, "record-matched", "consistent")
            for elapsed in (push - 1, checked + 1):
                self.store(case, dict(record, checks=dict(checks, json_parsed_ms=elapsed)))
                self.check(case, "parsing-time")
            self.store(case, record)

    def test_exact_screen_reference_signature_and_hash_observations(self):
        for case in (EARLY, LATE, ALTERED, WITHHELD):
            record = json.loads(self.raw[case])
            checks = record["checks"]
            names = {"code_matches", "address_matches"}
            if case != WITHHELD:
                names.update(("json_parsed_ms", "pending_grant_hash"))
            if case in (EARLY, LATE):
                names.update(("accepted_reference_returned", "signature_verified"))
            self.assertEqual(set(checks), names)
            self.store(case, dict(record, checks=dict(checks, extra=True)))
            self.check(case, "invalid-fields")
            for name in names:
                for value in (False, 1, "other") if name != "json_parsed_ms" else (True, 1.0, -1):
                    with self.subTest(case=case, field=name):
                        self.store(case, dict(record, checks=dict(checks, **{name: value})))
                        self.check(case, "wrong-checks")
                self.store(case, dict(record, checks={k: v for k, v in checks.items() if k != name}))
                self.check(case, "invalid-fields")
            self.store(case, record)

    def test_identity_and_receipt_events_cannot_be_substituted(self):
        for case, event in ((EARLY, "opaque"), (EARLY, "id_token_verified"),
                            (LATE, "no_identity"), (LATE, "received"),
                            (ALTERED, "hash_rejected"), (WITHHELD, "denial_confirmed")):
            self.raw = review.synthetic(CTX)
            record = json.loads(self.raw[case])
            events = record["events"]
            next(pair for pair in events if pair[0] == event)[0] = "unexpected"
            self.store(case, record, events=events)
            self.check(case, "invalid-timeline")
            self.check("traces", "invalid-timeline")

    def test_delivery_timing_holds_even_if_the_trace_and_record_agree(self):
        for case, field, elapsed in ((EARLY, "signed_post", 4999), (EARLY, "received", 5000),
                                     (LATE, "push", 5000), (LATE, "signed_post", 6003)):
            self.raw = review.synthetic(CTX)
            record = json.loads(self.raw[case])
            events = record["events"]
            next(pair for pair in events if pair[0] == field)[1] = elapsed
            self.store(case, record, events=events)
            self.check(case, "invalid-timeline")
            self.check("traces", "invalid-timeline")

    def test_equal_boolean_event_time_cannot_replace_an_integer(self):
        record = json.loads(self.raw[EARLY])
        record["events"][0][1] = 1
        self.store(EARLY, record, events=record["events"])
        self.check(EARLY, "record-matched", "consistent")
        record["events"][0][1] = True
        self.store(EARLY, record)
        self.check(EARLY, "invalid-timeline")

    def test_an_unanswered_field_does_not_hide_a_contradictory_observation(self):
        record = json.loads(self.raw[ALTERED])
        record["method"] = None
        self.store(ALTERED, record)
        self.check(ALTERED, "unanswered", "incomplete")
        record["interval"]["end_ms"] -= 1
        self.store(ALTERED, record)
        self.check(ALTERED, "wrong-interval")
        record["interval"]["end_ms"] = None
        record["checks"]["json_parsed_ms"] = 1
        self.store(ALTERED, record)
        self.check(ALTERED, "parsing-time")

    def test_partial_record_and_partial_document_still_check_available_digests(self):
        record = json.loads(self.raw[LATE])
        record["method"] = None
        self.raw[LATE] = encode(record)
        self.check(LATE, "record-changed")
        self.change_run(EARLY, record_sha256=None)
        results = self.check(LATE, "record-changed")
        self.assertEqual(results["traces"], ("incomplete", "unanswered"))
        self.assertEqual(results[WITHHELD], ("incomplete", "trace-required"))
        self.store(LATE, record)
        self.check(LATE, "unanswered", "incomplete")
        self.raw[LATE] += b" "
        self.check(LATE, "record-changed")

    def test_strict_positive_wait_and_integer_events_on_both_sides(self):
        for values in ({"wait_seconds": True}, {"wait_seconds": 5.0}, {"wait_seconds": 0},
                       {"wait_seconds": 2**64}, {"events": {}}, {"events": [["display_known", True]]}):
            self.raw = review.synthetic(CTX)
            self.store(EARLY, dict(json.loads(self.raw[EARLY]), **values), **values)
            self.check(EARLY, "invalid-timeline")
            self.check("traces", "invalid-timeline")

    def test_blank_wait_defers_only_deadline_checks_on_a_supplied_timeline(self):
        for case in (EARLY, LATE, ALTERED, WITHHELD):
            with self.subTest(case=case):
                self.raw = review.synthetic(CTX)
                record = dict(json.loads(self.raw[case]), wait_seconds=None)
                self.store(case, record, wait_seconds=None)
                self.check(case, "unanswered", "incomplete")
                self.check("traces", "unanswered", "incomplete")
                record["events"][0][1] = -1
                self.store(case, record, events=record["events"])
                self.check(case, "invalid-timeline")
                self.check("traces", "invalid-timeline")
        for reason in ("wrong-interval", "parsing-time"):
            self.raw = review.synthetic(CTX)
            record = dict(json.loads(self.raw[EARLY]), wait_seconds=None)
            if reason == "wrong-interval":
                record["interval"]["end_ms"] -= 1
            else:
                record["checks"]["json_parsed_ms"] = 1
            self.store(EARLY, record, wait_seconds=None)
            self.check(EARLY, reason)

    def test_compare_record_observations_with_the_only_available_events(self):
        for case in (EARLY, LATE, WITHHELD, ALTERED):
            for use_trace in (True, False):
                with self.subTest(case=case, use_trace=use_trace):
                    self.raw = review.synthetic(CTX)
                    record = json.loads(self.raw[case])
                    events = record["events"]
                    if use_trace:
                        record["events"] = []
                    trace = events if use_trace else []
                    self.store(case, record, events=trace)
                    self.check(case, "unanswered" if use_trace else "trace-required", "incomplete")
                    record["interval"]["end_ms"] -= 1
                    self.store(case, record, events=trace)
                    self.check(case, "wrong-interval")
                    if case != WITHHELD:
                        record["interval"]["end_ms"] = None
                        record["checks"]["json_parsed_ms"] = 1
                        self.store(case, record, events=trace)
                        self.check(case, "parsing-time")

    def test_combine_the_two_accounts_for_checks_only(self):
        for case, wait in ((EARLY, 6), (LATE, 6), (WITHHELD, 7), (ALTERED, 7)):
            for trace_has_wait in (True, False):
                with self.subTest(case=case, trace_has_wait=trace_has_wait):
                    self.raw = review.synthetic(CTX)
                    record = json.loads(self.raw[case])
                    events = record["events"]
                    record["events"] = events if trace_has_wait else []
                    for seconds in (5, wait):
                        record["wait_seconds"] = None if trace_has_wait else seconds
                        self.store(case, record, wait_seconds=seconds if trace_has_wait else None,
                                   events=[] if trace_has_wait else events)
                        if seconds == 5:
                            self.check(case, "unanswered", "incomplete")
                        else:
                            self.check(case, "invalid-timeline")

    def test_an_unknown_wait_still_requires_a_possible_whole_second(self):
        for case, name, last_valid, invalid in (
                (EARLY, "signed_post", 4000, 3999), (LATE, "push", 1001, 1000),
                (WITHHELD, "no_receipt_post_or_identity", 1001, 1000),
                (ALTERED, "no_receipt_post_or_identity", 1001, 1000)):
            with self.subTest(case=case):
                self.raw = review.synthetic(CTX)
                record = dict(json.loads(self.raw[case]), wait_seconds=None)
                events = record["events"]
                if case in (WITHHELD, ALTERED):
                    for event in events[:-1]:
                        event[1] //= 10
                    if case == ALTERED:
                        record["checks"]["json_parsed_ms"] = 600
                for elapsed in (last_valid, invalid):
                    next(e for e in events if e[0] == name)[1] = elapsed
                    record["interval"]["end_ms"] = events[-1][1]
                    self.store(case, record, events=events, wait_seconds=None)
                    for key in ("traces", case):
                        if elapsed == last_valid:
                            self.check(key, "unanswered", "incomplete")
                        else:
                            self.check(key, "invalid-timeline")

    def test_minimum_interval_without_either_list_of_events(self):
        for case, offset in ((EARLY, 0), (LATE, 2), (ALTERED, 1), (WITHHELD, 1)):
            for wait in (None, 5):
                with self.subTest(case=case, wait=wait):
                    self.raw = review.synthetic(CTX)
                    record = dict(json.loads(self.raw[case]), wait_seconds=None, events=[])
                    if case != WITHHELD:
                        record["checks"]["json_parsed_ms"] = None
                    record["interval"]["end_ms"] = (wait or 1) * 1000 + offset
                    self.store(case, record, wait_seconds=wait, events=[])
                    self.check(case, "unanswered", "incomplete")
                    record["interval"]["end_ms"] -= 1
                    self.store(case, record, wait_seconds=wait, events=[])
                    self.check(case, "wrong-interval")

    def test_possible_parsing_times_even_without_events(self):
        for case, wait, end, feasible, impossible in (
                (EARLY, 5, None, 4999, 5000), (EARLY, None, 5999, 4999, 5000),
                (EARLY, None, 5000, 4999, 5000),
                (EARLY, None, None, device.MAX_WAIT_SECONDS * 1000 - 1, device.MAX_WAIT_SECONDS * 1000),
                (LATE, 5, None, 5001, 5000), (LATE, None, None, 1001, 1000),
                (LATE, 5, 6000, 5999, 6000), (ALTERED, 5, 6000, 5999, 6000)):
            with self.subTest(case=case, wait=wait, end=end):
                self.raw = review.synthetic(CTX)
                record = dict(json.loads(self.raw[case]), wait_seconds=wait, events=[])
                record["interval"]["end_ms"] = end
                for parsed in (feasible, impossible):
                    record["checks"]["json_parsed_ms"] = parsed
                    self.store(case, record, wait_seconds=None, events=[])
                    if parsed == feasible:
                        self.check(case, "unanswered", "incomplete")
                    else:
                        self.check(case, "parsing-time")

    def test_no_unknown_fields_or_invalid_date_and_method(self):
        record = json.loads(self.raw[LATE])
        for arg, reason in (({"extra": 0}, "invalid-fields"), ({"schema": "unknown"}, "invalid-fields"),
                            ({"method": []}, "invalid-method"), ({"method": "both"}, "invalid-method"),
                            ({"date": "2000-02-31"}, "invalid-date"), ({"date": []}, "invalid-date"),
                            ({"date": "20000101"}, "invalid-date")):
            self.store(LATE, dict(record, **arg))
            self.check(LATE, reason)
        self.change_run(LATE, extra="unexpected")
        self.check("traces", "invalid-fields")
        self.raw["traces"] = encode({"schema": "gnap-device/1", "runs": {}})
        self.check("traces", "invalid-fields")

    def test_malformed_input_and_size_bound_do_not_reflect_contents(self):
        for case in (EARLY, "traces"):
            self.raw = review.synthetic(CTX)
            for data in (b"", b"\xff", b"[]", b'{"private":1,"private":2}', b'{"private":1e999}',
                         b'{"private":NaN}', b"[" * 5000, b" " * (MAX_RECORD_BYTES + 1)):
                self.raw[case] = data
                result = self.check(case, "invalid-json")
                self.assertNotIn("private", str(result))
        self.raw = review.synthetic(CTX)
        self.raw[EARLY] = self.raw[EARLY].ljust(MAX_RECORD_BYTES)
        self.change_run(EARLY, record_sha256=hashlib.sha256(self.raw[EARLY]).hexdigest())
        self.raw["traces"] = self.raw["traces"].ljust(MAX_RECORD_BYTES)
        self.check(EARLY, "record-matched", "consistent")

    def test_independent_reviewer_must_accept_and_unexpected_failures_propagate(self):
        with patch.object(device, "review", side_effect=device.Invalid("private")) as call:
            result = self.check("traces", "invalid-timeline")
            call.assert_called_once_with(json.loads(self.raw["traces"]), "synthetic",
                                         CTX["revision"], CTX["configuration_sha256"])
            self.assertEqual(result[EARLY], ("incomplete", "trace-required"))
            self.assertNotIn("private", str(result))
        with patch.object(device, "review", side_effect=RuntimeError("unexpected")):
            with self.assertRaisesRegex(RuntimeError, "^unexpected$"):
                review.assess(CTX, self.raw)


if __name__ == "__main__":
    unittest.main()
