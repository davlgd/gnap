"""Reconcile redacted continuation traces without contacting a deployment."""

from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from tools import check_delivery as local, operator_delivery as delivery
from tools.operator_records import decode, encode


CTX = {"revision": "a" * 40, "configuration_sha256": "b" * 64, "source": "synthetic"}
OK = ("consistent", "delivery-reconciled")


class Delivery(unittest.TestCase):
    def setUp(self):
        self.raw = delivery.synthetic(CTX)

    def check(self, case, value, reason, status="failed"):
        raw = self.raw.copy()
        raw[case] = encode(value) if isinstance(value, dict) else value
        result = delivery.assess(CTX, raw)
        self.assertEqual(result.pop(case), (status, reason))
        self.assertIn(reason, delivery.REASONS)
        self.assertEqual(result, {other: OK for other in self.raw if other != case})

    def change(self, case, path, value, reason, status="failed"):
        with self.subTest(case=case, path=path, value=value):
            record = decode(self.raw[case])
            target = record
            for key in path[:-1]:
                target = target[key]
            target[path[-1]] = value
            self.check(case, record, reason, status)

    def test_examples_reproduce_the_four_local_continuation_traces(self):
        self.assertEqual(delivery.CASES, ("normal", "before", "after", "outage", "recovered"))
        self.assertEqual(tuple(self.raw), delivery.CASES)
        self.assertEqual(delivery.assess(CTX, self.raw), {case: OK for case in self.raw})
        self.assertEqual(set(local.TRACES), set(self.raw) - {"recovered"})
        for case, trace in local.TRACES.items():
            record = decode(self.raw[case])
            client, store = record["client"], record["store"]
            statuses = {"http-200": 200, "lost": None, "empty-503": 503}
            seen = [("outcome", tuple(store["outcomes"][0][2:]))]
            for post, outcome in zip(client["posts"], store["outcomes"][1:], strict=True):
                seen.extend([("continue", statuses[post[3]]), ("outcome", tuple(outcome[2:]))])
            self.assertEqual(seen, trace[2:])
        recovered = decode(self.raw["recovered"])
        self.assertEqual(recovered["client"]["decisions"], [[50, "hold"], [70, "retry"], [120, "accept"]])
        self.assertEqual(recovered["store"]["outcomes"][1:3], [[40, "unknown", None, None], [60, "pending", 1, 0]])

    def test_operator_forms_have_no_positive_answers_and_allow_different_times(self):
        ctx = dict(CTX, source="operator")
        with self.assertRaisesRegex(ValueError, "synthetic source"):
            delivery.synthetic(ctx)
        forms = delivery.template(ctx)
        empty = {case: ("incomplete", "unanswered") for case in self.raw}
        self.assertEqual(delivery.assess(ctx, forms), empty)
        record = decode(forms["after"])
        self.assertEqual(record, {**ctx, "case": "after", "schema": "gnap-operator-delivery/1",
                                  "client": None, "store": None, "end_ms": None})
        record.update(client={"posts": [[7, 75, "signed-continuation", "lost"]],
                              "decisions": [[98, "stop"]], "retries": 0, "received": 0, "receipt": "none"},
                      store={"posts": [8], "commit_ms": 60, "interruption": ["restart", 65, 81],
                             "outcomes": [[3, "pending", 1, 0], [91, "issued", 2, 1]]}, end_ms=930)
        forms["after"] = encode(record)
        self.assertEqual(delivery.assess(ctx, forms), empty | {"after": OK})
        self.assertEqual(delivery.assess(ctx, self.raw)["after"], ("failed", "wrong-attribution"))

    def test_missing_extra_renamed_and_repeated_cases(self):
        raw = self.raw.copy()
        raw["renamed"] = raw.pop("outage")
        results = delivery.assess(CTX, raw)
        self.assertEqual(set(results), set(delivery.CASES))
        self.assertEqual(results["outage"], ("incomplete", "missing-record"))
        self.assertIn(("failed", "unknown-case"), results.values())
        self.check("before", self.raw["after"], "wrong-case")
        for field in ("revision", "configuration_sha256", "schema", "source"):
            self.change("after", [field], "other", "wrong-attribution")

    def test_malformed_records_never_supply_diagnostics(self):
        raw = self.raw["before"]
        for bad in (b"[]", b"\xff", b'{"a":NaN}', b'{"private":' + raw, b'{"case":"private",' + raw[1:]):
            self.check("before", bad, "invalid-record")
        self.change("after", ["private"], True, "invalid-record")
        self.change("after", ["client", "private"], "value", "invalid-client")
        self.change("after", ["store", "private"], "value", "invalid-store")
        self.change("after", ["client", "posts"], [[]], "invalid-client")
        self.change("after", ["store", "outcomes"], {}, "invalid-store")

    def test_an_observer_or_authoritative_read_can_be_absent(self):
        for key in ("store", "client"):
            self.change("after", [key], None, "missing-" + key, "incomplete")
        self.change("normal", ["store", "outcomes"], [[0, "pending", 1, 0]], "missing-outcome", "incomplete")
        self.change("before", ["store"], None, "retry-without-outcome")
        self.change("before", ["store", "outcomes"], [], "retry-without-outcome")
        record = decode(delivery.template(CTX)["normal"])
        record["end_ms"] = False
        self.check("normal", record, "invalid-time")

    def test_missing_client_never_hides_a_store_contradiction(self):
        for case in self.raw:
            self.change(case, ["client"], None, "missing-client", "incomplete")
        for case, field, value, reason in (
                ("after", "outcomes", [[0, "pending", 1, 0], [40, "issued", 2, 2]], "duplicate-issuance"),
                ("after", "outcomes", [[0, "pending", 1, 0], [40, "pending", 1, 0]], "wrong-decision"),
                ("after", "posts", [15, 16], "silent-repeat"),
                ("after", "posts", [False], "invalid-time"),
                ("after", "commit_ms", 25, "invalid-commit"),
                ("after", "interruption", ["restart", 25, 40], "invalid-order"),
                ("after", "interruption", None, "invalid-interruption"),
                ("normal", "commit_ms", 40, "invalid-commit"),
                ("before", "posts", [15, 40], "invalid-order"),
                ("before", "outcomes", [[0, "pending", 1, 0], [40, "unknown", None, None]], "retry-without-outcome"),
                ("outage", "interruption", ["outage", 25, 65], "invalid-order"),
                ("outage", "interruption", ["outage", 40, 45], "invalid-order"),
                ("outage", "outcomes", {}, "invalid-store")):
            with self.subTest(case=case, field=field, value=value):
                record = decode(self.raw[case])
                record["client"] = None
                record["store"][field] = value
                self.check(case, record, reason)

    def test_missing_authority_never_hides_a_client_contradiction(self):
        for missing in ("store", "outcome"):
            for field, value, reason in (
                    ("receipt", "none", "wrong-receipt"),
                    ("received", 2, "wrong-receipt"),
                    ("decisions", [[50, "stop"]], "wrong-decision"),
                    ("decisions", [[30, "accept"]], "invalid-order"),
                    ("decisions", [[False, "accept"]], "invalid-time"),
                    ("decisions", [[140, "accept"]], "invalid-order"),
                    ("decisions", [[50, "retry"]], "silent-repeat")):
                with self.subTest(missing=missing, field=field, value=value):
                    record = decode(self.raw["normal"])
                    record["client"][field] = value
                    if missing == "store":
                        record["store"] = None
                    else:
                        record["store"]["outcomes"].pop()
                    self.check("normal", record, reason)

    def test_a_missing_final_read_never_hides_known_cross_observer_times(self):
        record = decode(self.raw["after"])
        record["store"]["outcomes"].pop()
        self.check("after", record, "missing-outcome", "incomplete")
        for reopened in (50, 51):
            with self.subTest(reopened=reopened):
                record["store"]["interruption"][2] = reopened
                self.check("after", record, "invalid-order")

        record = decode(self.raw["outage"])
        record["store"]["outcomes"].pop()
        self.check("outage", record, "missing-outcome", "incomplete")
        record["store"]["interruption"][2] = 51
        self.check("outage", record, "invalid-order")
        record["store"]["interruption"][2] = 45
        record["store"]["commit_ms"] = 80
        self.check("outage", record, "invalid-commit")

    def test_a_pause_is_incomplete_until_a_known_outcome(self):
        record = decode(self.raw["recovered"])
        client, store = record["client"], record["store"]
        client.update(posts=client["posts"][:1], decisions=client["decisions"][:1],
                      received=0, receipt="none", retries=0)
        store.update(posts=store["posts"][:1], outcomes=store["outcomes"][:2], commit_ms=None)
        self.check("recovered", record, "unknown-outcome", "incomplete")
        store["commit_ms"] = 20
        self.check("recovered", record, "invalid-commit")
        store.update(interruption=None, commit_ms=None)
        self.check("recovered", record, "unknown-outcome", "incomplete")
        client["decisions"][0][1] = "stop"
        self.check("recovered", record, "wrong-decision")
        client["decisions"].append([70, "hold"])
        store["outcomes"].append([60, "unknown", None, None])
        self.check("recovered", record, "wrong-decision")
        record["store"] = None
        self.check("recovered", record, "wrong-decision")

    def test_a_receipt_without_final_authority_still_needs_review(self):
        record = decode(self.raw["normal"])
        record["store"]["outcomes"][-1][1:] = ["unknown", None, None]
        self.check("normal", record, "wrong-decision")
        record["client"]["decisions"][-1][1] = "hold"
        self.check("normal", record, "wrong-receipt")
        record["client"]["receipt"] = "unchecked"
        self.check("normal", record, "unknown-outcome", "incomplete")
        record["client"]["decisions"].insert(0, [40, "accept"])
        record["store"]["outcomes"].insert(1, [35, "issued", 2, 1])
        record["store"]["outcomes"][-1][0] = 45
        self.check("normal", record, "wrong-decision")

    def test_a_confirmed_retry_without_a_receipt_stops_short_of_delivery(self):
        for case in ("before", "outage", "recovered"):
            for response in ("lost", "empty-503"):
                with self.subTest(case=case, response=response):
                    record = decode(self.raw[case])
                    client, store = record["client"], record["store"]
                    client["posts"][1][3] = response
                    client.update(receipt="none", received=0)
                    client["decisions"][-1][1] = "stop"
                    self.check(case, record, "missing-receipt", "incomplete")
                    client["receipt"] = "matched"
                    self.check(case, record, "wrong-receipt")
                    client["receipt"] = "none"
                    store["outcomes"][-1][3] = 2
                    self.check(case, record, "duplicate-issuance")
                    store["outcomes"][-1][3] = 1
                    committed = store["commit_ms"]
                    store["commit_ms"] = None
                    self.check(case, record, "invalid-commit")
                    store["commit_ms"] = committed
                    issued = store["outcomes"].pop()
                    self.check(case, record, "missing-outcome", "incomplete")
                    store["outcomes"].append([issued[0] - 6, "unknown", None, None])
                    self.check(case, record, "wrong-decision")
                    client["decisions"][-1][1] = "hold"
                    self.check(case, record, "unknown-outcome", "incomplete")
                    client["decisions"].append([issued[0] + 30, "stop"])
                    store["outcomes"].append([issued[0] + 20, *issued[1:]])
                    self.check(case, record, "missing-receipt", "incomplete")

    def test_a_retry_with_a_receipt_cannot_end_with_stop(self):
        for case in ("before", "outage", "recovered"):
            self.change(case, ["client", "decisions", -1, 1], "stop", "wrong-decision")

    def test_a_lost_retry_is_not_permission_for_another_attempt(self):
        record = decode(self.raw["before"])
        record["client"]["posts"][1][3] = "lost"
        record["client"].update(receipt="none", received=0)
        self.check("before", record, "wrong-response")
        record["client"]["decisions"][-1][1] = "hold"
        record["store"]["outcomes"][-1][1:] = ["unknown", None, None]
        record["store"]["commit_ms"] = None
        self.check("before", record, "unknown-outcome", "incomplete")
        record["client"]["posts"].append([110, 125, "fresh-proof-same-continuation", "http-200"])
        record["client"]["retries"] = 2
        self.check("before", record, "retry-count")

    def test_a_hold_needs_a_later_authoritative_pending_observation_before_retry(self):
        path = ["store", "outcomes", 2]
        self.change("recovered", path, [60, "unknown", None, None], "retry-without-outcome")
        self.change("recovered", path, [60, "issued", 2, 1], "retry-after-commit")
        self.change("recovered", path, [60, "pending", 2, 0], "invalid-outcome")
        self.change("recovered", ["store", "outcomes", 1, 2], 1, "invalid-outcome")
        self.change("recovered", ["client", "decisions", 0, 1], "stop", "wrong-decision")
        self.change("recovered", ["client", "decisions"], [[50, "hold"], [70, "retry"]], "wrong-decision")
        self.change("recovered", ["store", "outcomes", 1], [40, "pending", 1, 0], "wrong-decision")
        self.check("recovered", decode(self.raw["before"]) | {"case": "recovered"}, "wrong-decision")

    def test_repeated_uncertainty_can_end_in_a_known_recovery(self):
        record = decode(self.raw["recovered"])
        record["client"]["decisions"].insert(1, [57, "hold"])
        record["store"]["outcomes"].insert(2, [55, "unknown", None, None])
        self.check("recovered", record, "delivery-reconciled", "consistent")
        self.check("before", record | {"case": "before"}, "wrong-decision")
        self.check("before", record | {"case": "before", "store": None}, "wrong-decision")
        record["store"]["outcomes"][3] = [60, "unknown", None, None]
        self.check("recovered", record, "retry-without-outcome")
        record["client"] = None
        self.check("recovered", record, "retry-without-outcome")

    def test_a_receipt_can_take_several_checks_to_match(self):
        record = decode(self.raw["normal"])
        client, store = record["client"], record["store"]
        client["decisions"][:0] = [[34, "hold"], [38, "hold"]]
        store["outcomes"][1:1] = [[31, "unknown", None, None], [36, "unknown", None, None]]
        self.check("normal", record, "delivery-reconciled", "consistent")
        store["commit_ms"] = None
        self.check("normal", record, "invalid-commit")
        client["decisions"].pop()
        client["receipt"] = "unchecked"
        store["outcomes"].pop()
        self.check("normal", record, "unknown-outcome", "incomplete")

    def test_partial_store_reads_still_distinguish_the_two_restart_cases(self):
        record = decode(self.raw["recovered"])
        store = record["store"]
        record["client"] = None
        store.update(posts=store["posts"][:1], outcomes=store["outcomes"][:-1], commit_ms=None)
        self.check("recovered", record, "missing-client", "incomplete")
        self.check("before", record | {"case": "before"}, "wrong-decision")
        store["outcomes"][1] = [40, "pending", 1, 0]
        self.check("recovered", record, "wrong-decision")
        store["outcomes"].pop(1)
        self.check("before", record | {"case": "before"}, "missing-client", "incomplete")
        self.check("recovered", record, "wrong-decision")

    def test_a_later_hold_cannot_replace_the_final_decision(self):
        record = decode(self.raw["outage"])
        record["client"]["decisions"].append([120, "hold"])
        record["store"]["outcomes"].append([110, "unknown", None, None])
        self.check("outage", record, "wrong-decision")
        record["client"] = None
        self.check("outage", record, "wrong-decision")

    def test_each_time_must_follow_its_cause_on_the_shared_clock(self):
        for path, value in ((["store", "outcomes", 0, 0], 10), (["store", "posts", 0], 10),
                            (["store", "interruption", 1], 15), (["store", "interruption", 1], 30),
                            (["store", "interruption", 2], 30), (["store", "interruption", 2], 40),
                            (["client", "decisions", 0, 0], 40), (["store", "outcomes", 2, 0], 50),
                            (["client", "decisions", 1, 0], 60), (["client", "posts", 1, 0], 70),
                            (["store", "posts", 1], 80), (["store", "posts", 1], 100),
                            (["store", "outcomes", 3, 0], 100), (["client", "decisions", 2, 0], 110),
                            (["end_ms"], 120)):
            self.change("recovered", path, value, "invalid-order")

    def test_commit_boundary_and_restart_match_the_case(self):
        for case, invalid in (("after", [15, 25, 27, None]), ("before", [20, 65, 80]),
                              ("outage", [20]), ("normal", [30])):
            for value in invalid:
                self.change(case, ["store", "commit_ms"], value, "invalid-commit")
        for case in ("after", "before", "recovered", "outage"):
            self.change(case, ["store", "interruption"], None, "invalid-interruption")
        self.change("normal", ["store", "interruption"], ["restart", 25, 35], "invalid-interruption")
        self.change("outage", ["store", "interruption", 0], "restart", "invalid-interruption")
        self.change("after", ["store", "interruption", 0], "outage", "invalid-interruption")

    def test_write_recovery_can_follow_a_read_but_must_precede_the_retry_decision(self):
        record = decode(self.raw["outage"])
        self.assertEqual(record["store"]["interruption"], ["outage", 25, 45])
        self.assertEqual(record["store"]["outcomes"][1][0], 40)
        record["store"]["interruption"][2] = 35
        self.check("outage", record, "delivery-reconciled", "consistent")
        for late in (50, 55, 62):
            self.change("outage", ["store", "interruption", 2], late, "invalid-order")

    def test_an_outage_can_still_be_in_progress_when_the_client_pauses(self):
        record = decode(self.raw["outage"])
        client, store = record["client"], record["store"]
        client.update(posts=client["posts"][:1], retries=0, received=0, receipt="none")
        store.update(posts=store["posts"][:1], commit_ms=None,
                     outcomes=[[0, "pending", 1, 0], [40, "unknown", None, None]])
        for paused in (44, 45, 46):
            client["decisions"] = [[paused, "hold"]]
            self.check("outage", record, "unknown-outcome", "incomplete")
        store["interruption"][2] = None
        self.check("outage", record, "unknown-outcome", "incomplete")
        for invalid in (30, record["end_ms"], record["end_ms"] + 1):
            store["interruption"][2] = invalid
            self.check("outage", record, "invalid-order")
        self.change("outage", ["store", "interruption", 2], None, "invalid-interruption")

    def test_a_known_pending_grant_can_still_be_waiting_for_writes(self):
        record = decode(self.raw["outage"])
        client, store = record["client"], record["store"]
        client.update(posts=client["posts"][:1], retries=0, received=0, receipt="none", decisions=[[50, "hold"]])
        store.update(posts=store["posts"][:1], commit_ms=None, outcomes=store["outcomes"][:2])
        for restored in (None, 60):
            with self.subTest(restored=restored):
                store["interruption"][2] = restored
                self.check("outage", record, "writes-unavailable", "incomplete")
                self.check("outage", record | {"client": None}, "missing-client", "incomplete")
        for restored in (45, 50):
            with self.subTest(restored=restored):
                store["interruption"][2] = restored
                self.check("outage", record, "wrong-decision")
        store["interruption"][2] = None
        store["outcomes"].pop()
        self.check("outage", record, "missing-outcome", "incomplete")

    def test_an_outage_can_recover_after_unknown_and_pending_holds(self):
        record = decode(self.raw["outage"])
        client, store = record["client"], record["store"]
        client["decisions"].insert(0, [37, "hold"])
        store["outcomes"].insert(1, [35, "unknown", None, None])
        self.check("outage", record, "delivery-reconciled", "consistent")
        client["decisions"][:1] = [[32, "hold"], [35, "hold"], [38, "hold"]]
        store["outcomes"][1:2] = [[31, "unknown", None, None], [34, "pending", 1, 0], [37, "pending", 1, 0]]
        self.check("outage", record, "delivery-reconciled", "consistent")
        self.check("outage", record | {"client": None}, "missing-client", "incomplete")
        store["outcomes"][3][0] = 35
        self.check("outage", record, "invalid-order")
        store["outcomes"][3][0] = 37
        store["outcomes"].pop()
        self.check("outage", record, "missing-outcome", "incomplete")
        store["interruption"][2] = 50
        self.check("outage", record, "invalid-order")
        store["interruption"][2] = None
        self.check("outage", record, "invalid-interruption")

    def test_a_retry_cannot_use_the_pending_read_that_led_to_a_hold(self):
        record = decode(self.raw["outage"])
        client, store = record["client"], record["store"]
        client["decisions"].insert(0, [37, "hold"])
        store["outcomes"].insert(1, [35, "pending", 1, 0])
        self.check("outage", record, "delivery-reconciled", "consistent")
        store["outcomes"][2] = [40, "unknown", None, None]
        self.check("outage", record, "retry-without-outcome")
        self.check("outage", record | {"client": None}, "retry-without-outcome")
        store["outcomes"][2:] = []
        self.check("outage", record, "retry-without-outcome")
        store["outcomes"].append([40, "pending", 1, 0])
        self.check("outage", record, "missing-outcome", "incomplete")
        store["interruption"][2] = 36
        self.check("outage", record, "wrong-decision")
        record["client"] = None
        self.check("outage", record, "missing-client", "incomplete")
        store["interruption"][2] = 35
        self.check("outage", record, "wrong-decision")

    def test_a_store_alone_must_report_the_outage_behind_a_pending_hold(self):
        record = decode(self.raw["outage"])
        store = record["store"]
        record["client"] = None
        store.update(posts=[15], commit_ms=None, interruption=["outage", 25, None])
        store["outcomes"][-1] = [90, "unknown", None, None]
        self.check("outage", record, "missing-client", "incomplete")
        store["interruption"] = None
        self.check("outage", record, "invalid-interruption")

    def test_client_and_observer_must_both_account_for_every_attempt(self):
        self.change("after", ["store", "posts"], [15, 16], "silent-repeat")
        self.change("after", ["store", "posts"], [15, 60], "silent-repeat")
        self.change("before", ["store", "posts"], [15], "silent-repeat")
        record = decode(self.raw["before"])
        record["store"].update(posts=[15], commit_ms=None,
                               outcomes=[[0, "pending", 1, 0], [40, "unknown", None, None]])
        self.check("before", record, "silent-repeat")
        self.change("before", ["client", "decisions", 0, 1], "hold", "silent-repeat")
        self.change("before", ["client", "retries"], 0, "retry-count")
        record = decode(self.raw["after"])
        record["client"]["posts"].append([60, 80, "fresh-proof-same-continuation", "http-200"])
        record["client"]["retries"] = 1
        self.check("after", record, "retry-after-commit")

    def test_initial_grant_replay_and_substituted_replies_are_out_of_scope(self):
        self.change("normal", ["client", "posts", 0, 2], "signed-grant", "wrong-request")
        for request in ("signed-continuation", "reused-proof", "fresh-proof-new-continuation"):
            self.change("before", ["client", "posts", 1, 2], request, "wrong-request")
        self.change("outage", ["client", "posts", 0, 3], "lost", "wrong-response")
        self.change("before", ["client", "posts", 0, 3], "empty-503", "wrong-response")
        self.change("normal", ["client", "posts", 0, 3], "lost", "wrong-response")
        self.change("before", ["client", "posts", 1, 3], "other", "wrong-response")

    def test_issuance_and_receipt_are_independent(self):
        for case in self.raw:
            self.change(case, ["store", "commit_ms"], None, "invalid-commit")
            self.change(case, ["store", "outcomes", -1, 3], 2, "duplicate-issuance")
            self.change(case, ["store", "outcomes", -1, 3], 0, "invalid-outcome")
            self.change(case, ["store", "outcomes", 0], [0, "issued", 2, 1], "invalid-outcome")
        self.change("normal", ["client", "received"], 2, "wrong-receipt")
        self.change("after", ["client", "received"], 1, "wrong-receipt")
        self.change("after", ["client", "receipt"], "matched", "wrong-receipt")
        self.change("after", ["client", "decisions", 0, 1], "accept", "wrong-decision")
        self.change("before", ["client", "receipt"], "different", "wrong-receipt")

    def test_integers_exclude_booleans_floats_and_negative_values(self):
        for path, value, reason in ((["client", "retries"], True, "retry-count"),
                                    (["client", "received"], 1.0, "wrong-receipt"),
                                    (["store", "outcomes", 0, 2], True, "invalid-outcome"),
                                    (["store", "outcomes", 0, 3], False, "invalid-outcome"),
                                    (["store", "outcomes", -1, 3], 1.0, "invalid-outcome"),
                                    (["store", "outcomes", 0, 0], -1, "invalid-time"),
                                    (["store", "posts", 0], True, "invalid-time"),
                                    (["store", "commit_ms"], 70.0, "invalid-commit"),
                                    (["end_ms"], 500.0, "invalid-time")):
            self.change("before", path, value, reason)
