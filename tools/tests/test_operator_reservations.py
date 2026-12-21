"""Use only synthetic counts, relative seconds and worker ordinals."""

from copy import deepcopy
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from tools import operator_reservations as review
from tools.operator_records import decode, encode

CTX = {"revision": "a" * 40, "configuration_sha256": "b" * 64, "source": "synthetic"}
OPERATOR = {**CTX, "source": "operator"}
CASES = ("snapshot", "reserve", "contention", "reopen", "retention", "expired",
         "cleanup", "linked-contention", "linked-interruption")
SINGLE = "ed25519"
PAIR = "ed25519+ed25519"
OK = ("consistent", "observations-match")
OFF = ("inactive", "linked-disabled")
WAIT = ("incomplete", "snapshot-required")


class Reservations(unittest.TestCase):
    def setUp(self):
        self.raw = review.synthetic(CTX)
        self.samples = {k: decode(v)["observation"] for k, v in self.raw.items()}

    def results(self, **changes):
        raw = self.raw.copy()
        for case, observation in changes.items():
            raw[case] = encode({**decode(raw[case]), "observation": observation})
        result = review.assess(CTX, raw)
        self.assertEqual(set(result), set(CASES))
        self.assertLessEqual({reason for _, reason in result.values()}, review.REASONS)
        return result

    def check_change(self, case, profile, changes, expected=None):
        data = deepcopy(self.samples[case])
        data[profile].update(changes)
        actual = self.results(**{case: data})
        self.assertEqual(actual[case], expected or ("failed", "invalid-" + case))
        self.assertEqual(actual["snapshot"], OK)

    def test_inventory_and_attribution(self):
        self.assertEqual(review.CASES, CASES)
        self.assertEqual(len(set(self.raw.values())), 9)
        self.assertEqual(self.results(), dict.fromkeys(CASES, OK))
        self.assertEqual(self.raw, review.synthetic(CTX))
        for case, raw in self.raw.items():
            record = decode(raw)
            self.assertEqual(record, {**CTX, "case": case, "schema": "gnap-operator-reservations/1",
                                      "observation": self.samples[case]})
            for field, altered in (("revision", "c" * 40), ("source", "operator"), ("extra", True),
                                   ("configuration_sha256", "d" * 64), ("schema", "other"), ("case", "other")):
                replaced = {**self.raw, case: encode({**record, field: altered})}
                self.assertEqual(review.assess(CTX, replaced)[case], ("failed", "wrong-attribution"))
        with self.assertRaisesRegex(ValueError, "synthetic source"):
            review.synthetic(OPERATOR)
        self.assertEqual(set(review.assess(OPERATOR, self.raw).values()), {("failed", "wrong-attribution")})

    def test_missing_unanswered_and_renamed(self):
        for ctx in (CTX, OPERATOR):
            empty = review.template(ctx)
            self.assertEqual(review.assess(ctx, empty), dict.fromkeys(CASES, ("incomplete", "unanswered")))
            self.assertEqual(review.assess(ctx, {}), dict.fromkeys(CASES, ("incomplete", "missing-record")))
        for case in CASES:
            absent = {k: raw for k, raw in self.raw.items() if k != case}
            result = review.assess(CTX, absent)
            self.assertEqual(result[case], ("incomplete", "missing-record"))
            self.assertEqual(self.results(**{case: None})[case], ("incomplete", "unanswered"))
            renamed = {**absent, "renamed": self.raw[case]}
            self.assertEqual(review.assess(CTX, renamed)["snapshot"], ("failed", "unknown-case"))
        replaced = {**self.raw, "expired": self.raw["retention"]}
        self.assertEqual(review.assess(CTX, replaced)["expired"], ("failed", "wrong-attribution"))

    def test_invalid_records_are_redacted(self):
        for raw in (b"\xff", b'{"a":1,"a":2}', b'{"v":NaN}', b"{}", b"[]", b'{"example":', b"private example"):
            result = review.assess(CTX, {**self.raw, "reopen": raw})
            self.assertEqual(result, {**dict.fromkeys(CASES, OK), "reopen": ("failed", "invalid-record")})

    def test_snapshot_and_prerequisites(self):
        for field, value in (("workers", 1), ("hosts", True), ("hosts", 2), ("store", "other"),
                             ("skew_seconds", -1), ("skew_seconds", 300.0), ("window_seconds", 599),
                             ("window_seconds", 1 << 64), ("single", []), ("single", [SINGLE, SINGLE]),
                             ("single", ["other"]), ("linked", []), ("linked", [PAIR, PAIR]),
                             ("linked", [SINGLE]), ("linked", [{}]), ("unknown", "field")):
            data = {**self.samples["snapshot"], field: value}
            waiting = dict.fromkeys(CASES[1:], WAIT)
            self.assertEqual(self.results(snapshot=data), {"snapshot": ("failed", "invalid-snapshot"), **waiting})
        bad = self.results(reserve=None)
        for case in ("reopen", "retention", "expired", "cleanup"):
            self.assertEqual(bad[case], ("incomplete", "reserve-required"))
        for case in ("contention", "linked-contention", "linked-interruption"):
            self.assertEqual(bad[case], OK)
        for case in ("expired", "cleanup"):
            self.assertEqual(self.results(retention=None)[case], ("incomplete", "retention-required"))

    def test_partial_pair_fails_even_without_a_usable_snapshot(self):
        broken = deepcopy(self.samples)
        broken["linked-interruption"][PAIR]["reopened"] = 1
        broken["linked-contention"][PAIR]["writers"][1][2] = 1
        broken["retention"][PAIR]["fresh_same_nonce"][0] = 599
        raw = {k: encode({**decode(self.raw[k]), "observation": v}) for k, v in broken.items() if k != "snapshot"}
        invalid = encode({**decode(self.raw["snapshot"]), "observation": {"workers": 1}})
        empty = review.template(CTX)["snapshot"]
        for record, reason in ((None, ("incomplete", "missing-record")), (empty, ("incomplete", "unanswered")),
                               (invalid, ("failed", "invalid-snapshot")), (b"[]", ("failed", "invalid-record")),
                               (self.raw["reopen"], ("failed", "wrong-attribution"))):
            with self.subTest(reason=reason):
                result = review.assess(CTX, raw if record is None else {**raw, "snapshot": record})
                self.assertEqual(result, {**dict.fromkeys(CASES, WAIT), "snapshot": reason,
                                          "linked-interruption": ("failed", "invalid-linked-interruption"),
                                          "linked-contention": ("failed", "invalid-workers"),
                                          "retention": ("failed", "invalid-retention")})

    def test_intrinsic_failures_need_no_other_observations(self):
        for case, name, changes in (
                ("reserve", PAIR, {"stored": 1}), ("reserve", SINGLE, {"created": -1}),
                ("reserve", SINGLE, {"created": True}), ("reserve", PAIR, {"created": 1 << 63}),
                ("reopen", SINGLE, {"new_process": False}), ("reopen", PAIR, {"stored": 1}),
                ("retention", SINGLE, {"same_proof": []}), ("retention", SINGLE, {"same_proof": None}),
                ("retention", PAIR, {"same_proof": [[0, "replay"], [20, "replay"], [41, "replay"]]}),
                ("retention", SINGLE, {"fresh_same_nonce": [599, "replay"]}),
                ("retention", PAIR, {"same_proof": [[0, "replay"]], "fresh_same_nonce": [0, "replay"]}),
                ("retention", SINGLE, {"fresh_same_nonce": [(1 << 64) - 1, "replay"]}),
                ("expired", SINGLE, {"store_calls": 1}), ("expired", PAIR, {"decision": "expired"}),
                ("expired", PAIR, {"at": 600}), ("expired", SINGLE, {"at": "601"}),
                ("cleanup", PAIR, {"removed": [[600, 0], [601, 1]]}), ("cleanup", SINGLE, {"removed": []}),
                ("cleanup", SINGLE, {"repeat": [600, "replay", 1]}),
                ("contention", SINGLE, {"writers": [[1, "reserved", 1], [2, "reserved", 1]]}),
                ("linked-contention", PAIR, {"partial_visible": True}), ("linked-interruption", PAIR, {"visible": 1})):
            with self.subTest(case=case, changes=changes):
                sample = {name: {**self.samples[case][name], **changes}}
                row = encode({**decode(self.raw[case]), "observation": sample})
                self.assertEqual(review.assess(CTX, {case: row})[case], ("failed", "invalid-" + case))

    def test_worker_count_is_unknown_without_a_snapshot(self):
        for case, name, width in (("contention", SINGLE, 1), ("linked-contention", PAIR, 2)):
            winner = [1, "reserved", width]
            for other in ([1, "replay", 0], [0, "replay", 0], [2.0, "replay", 0], [2, "replay", 1]):
                sample = {name: {**self.samples[case][name], "writers": [winner, other]}}
                self.assertEqual(self.results(snapshot=None, **{case: sample})[case], ("failed", "invalid-workers"))
            for rows in ([], [winner], [[1, "replay", 0], [2, "replay", 0]], [winner, [90, "replay", 0]]):
                sample = {name: {**self.samples[case][name], "writers": rows}}
                self.assertEqual(self.results(snapshot=None, **{case: sample})[case], WAIT)

    def test_profiles_without_a_snapshot(self):
        for case, name in (("reserve", "unknown"), ("contention", PAIR), ("linked-interruption", SINGLE)):
            sample = next(iter(self.samples[case].values()))
            self.assertEqual(self.results(snapshot=None, **{case: {name: sample}})[case], ("failed", "invalid-profiles"))
        linked = ("linked-contention", "linked-interruption")
        for case in CASES[1:]:
            self.assertEqual(self.results(snapshot=None, **{case: {}})[case], WAIT)
            self.assertEqual(self.results(snapshot=None, **{case: "disabled"})[case],
                             ("failed", "unexpected-disablement"))
        singles = {case: {SINGLE: self.samples[case][SINGLE]} for case in CASES[1:] if case not in linked}
        result = self.results(snapshot=None, **singles, **dict.fromkeys(linked, "disabled"))
        self.assertEqual(result, {"snapshot": ("incomplete", "unanswered"), **dict.fromkeys(CASES[1:], WAIT)})

    def test_timing_must_agree_without_assuming_the_snapshot(self):
        reserve = deepcopy(self.samples["reserve"])
        reserve[PAIR]["created"] = 299
        result = self.results(snapshot=None, reserve=reserve, retention=None, expired=None, cleanup=None)
        self.assertEqual(result["reserve"], ("failed", "invalid-reserve"))
        # Both times are possible separately, but cannot describe the same verifier.
        for case, changes, other in (("expired", {"at": 603}, "cleanup"), ("expired", {"at": 599}, "reserve"),
                                     ("retention", {"fresh_same_nonce": [601, "replay"]}, "cleanup")):
            data = dict.fromkeys(CASES)
            data[case] = {SINGLE: {**self.samples[case][SINGLE], **changes}}
            data[other] = self.samples[other]
            result = self.results(**data)
            self.assertEqual(result[case], ("failed", "invalid-" + case))
            self.assertEqual(result[other], ("failed", "invalid-" + other))
            data[other] = None
            self.assertEqual(self.results(**data)[case], WAIT)

    def test_disabled_needs_a_declaration_and_both_records(self):
        linked = ("linked-contention", "linked-interruption")
        changes = {"snapshot": {**self.samples["snapshot"], "linked": "disabled"}}
        for case in CASES[1:]:
            changes[case] = "disabled" if case in linked else {SINGLE: self.samples[case][SINGLE]}
            self.assertEqual(self.results(**{case: "disabled"})[case], ("failed", "unexpected-disablement"))
        self.assertEqual(self.results(**changes), {**dict.fromkeys(CASES, OK), **dict.fromkeys(linked, OFF)})
        for case in linked:
            absent = {k: encode({**decode(self.raw[k]), "observation": v}) for k, v in changes.items() if k != case}
            self.assertEqual(review.assess(CTX, absent)[case], ("incomplete", "missing-record"))
            for value, expected in ((None, ("incomplete", "unanswered")),
                                    (self.samples[case], ("failed", "unexpected-disablement"))):
                self.assertEqual(self.results(**{**changes, case: value})[case], expected)
        with_pair = {**changes, "reserve": self.samples["reserve"]}
        self.assertEqual(self.results(**with_pair)["reserve"], ("failed", "invalid-profiles"))

    def test_every_enabled_combination_needs_its_own_observation(self):
        data = deepcopy(self.samples)
        data["snapshot"].update(single=[SINGLE, "ps256"], linked=[PAIR, "ps256+es256"])
        for case in CASES[1:]:
            for old, new in ((SINGLE, "ps256"), (PAIR, "ps256+es256")):
                if old in data[case]:
                    data[case][new] = deepcopy(data[case][old])
        self.assertEqual(self.results(**data), dict.fromkeys(CASES, OK))
        for case in CASES[1:]:
            for name in data[case]:
                subset = {k: v for k, v in data[case].items() if k != name}
                self.assertEqual(self.results(**{**data, case: subset})[case], ("incomplete", "missing-profile"))
                swapped = {**subset, "other": data[case][name]}
                self.assertEqual(self.results(**{**data, case: swapped})[case], ("failed", "invalid-profiles"))

    def test_single_winner_among_separate_workers(self):
        for case, name, width in (("contention", SINGLE, 1), ("linked-contention", PAIR, 2)):
            winner, other = [1, "reserved", width], [2, "replay", 0]
            self.check_change(case, name, {"writers": [winner]}, ("incomplete", "missing-worker"))
            self.check_change(case, name, {"writers": [other]}, ("incomplete", "missing-worker"))
            for worker in (1, 3, 0, False, 2.0):
                self.check_change(case, name, {"writers": [winner, [worker, "replay", 0]]},
                                  ("failed", "invalid-workers"))
            self.check_change(case, name, {"writers": [winner, [2, "replay", 1]]}, ("failed", "invalid-workers"))
            self.check_change(case, name, {"writers": [winner, [2, "replay", False]]}, ("failed", "invalid-workers"))
            self.check_change(case, name, {"writers": [winner, [2, "unavailable", 0]]}, ("failed", "invalid-workers"))
            for rows in ([winner, [2, "reserved", width]], [[1, "replay", 0], other]):
                self.check_change(case, name, {"writers": rows})
            self.check_change(case, name, {"overlap": False})
            self.check_change(case, name, {"committed": width - 1})
        data = deepcopy(self.samples)
        data["snapshot"].update(store="shared", hosts=2, workers=3)
        for case, name, width in (("contention", SINGLE, 1), ("linked-contention", PAIR, 2)):
            data[case][name]["writers"] = [[2, "replay", 0], [1, "replay", 0], [3, "reserved", width]]
        self.assertEqual(self.results(**data), dict.fromkeys(CASES, OK))

    def test_reservation_reopen_and_expiry_are_distinct(self):
        for profile in (SINGLE, PAIR):
            for changed in ({"stored": True}, {"at": False}, {"created": 299}, {"decision": "replay"}):
                self.check_change("reserve", profile, changed)
            for changed in ({"new_process": False}, {"same_store": False}, {"same_proof": 1}, {"stored": 0}):
                self.check_change("reopen", profile, changed)
            for changed in ({"decision": "replay"}, {"store_calls": 1}, {"at": 600}, {"same_proof": False}):
                self.check_change("expired", profile, changed)

    def test_inclusive_window_and_cleanup(self):
        for name, count in ((SINGLE, 1), (PAIR, 2)):
            times = [[0, "replay"], [300, "replay"], [599, "replay"]]
            for changed in ({"same_proof": times}, {"first_seen": 300}, {"fresh_same_nonce": [599, "replay"]}):
                self.check_change("retention", name, changed)
            for changed in ({"removed": [[600, count], [601, 0]]}, {"kept_newer": 0},
                            {"fresh_same_nonce": [600, "reserved", count]}, {"repeat": [601, "reserved", count]}):
                self.check_change("cleanup", name, changed)

    def test_retention_can_outlast_proof_validity(self):
        for skew, last in ((0, 900), (120, 900), (0, 1), ((1 << 63) - 1, (1 << 64) - 2)):
            data = deepcopy(self.samples)
            data["snapshot"].update(skew_seconds=skew, window_seconds=last)
            for name, count in ((SINGLE, 1), (PAIR, 2)):
                data["reserve"][name]["created"] = skew
                times = [0] if not skew else [0, skew, 2 * skew]
                data["retention"][name].update(same_proof=[[at, "replay"] for at in times],
                                               fresh_same_nonce=[last, "replay"])
                data["expired"][name]["at"] = 2 * skew + 1
                data["cleanup"][name].update(removed=[[last, 0], [last + 1, count]],
                                             fresh_same_nonce=[last + 1, "reserved", count],
                                             repeat=[last + 1, "replay", count])
            self.assertEqual(self.results(**data), dict.fromkeys(CASES, OK))
            self.assertEqual(self.results(**{**data, "snapshot": None}),
                             {"snapshot": ("incomplete", "unanswered"), **dict.fromkeys(CASES[1:], WAIT)})
            if last > 2 * skew:
                data["expired"][PAIR]["at"] = last + 1
                self.assertEqual(self.results(**data)["expired"], ("failed", "invalid-expired"))

    def test_interrupted_pair_is_never_partial(self):
        for changed in ({"visible": 1}, {"reopened": 1}, {"reopened_after_commit": 1},
                        {"interrupted": "before-write"}, {"retry": "replay"}, {"repeat": "reserved"}):
            self.check_change("linked-interruption", PAIR, changed)
        for changed in ({"partial_visible": True}, {"shared": "neither"}, {"committed": 1}):
            self.check_change("linked-contention", PAIR, changed)
