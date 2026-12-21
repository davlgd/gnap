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
from tools import twigbush
from tools.tests.test_twigbush import encoded, receipt

REVISION = "a" * 40
TOOLS = {"rust": "rustc", "cargo": "cargo", "node": "node", "python": "python",
         "openssl": "OpenSSL 3.1", "os": "Unix", "arch": "arch"}
VERSIONS = {"receiver_runtime": "synthetic 1.0"}


def spec(profile):
    direction = scope.DIRECTIONS[profile]
    bindings = {"upstream_license": "test", "service": "in process"}
    if profile == scope.TOKEN:
        bindings.update(token_source="gnap-biscuit Issuer::mint and VerifiedToken::attenuate",
                        local_control="gnap-client signs local reads")
    return {"sender": direction.sender, "receiver": direction.receiver,
            "implementation": direction.implementation, "external": deepcopy(direction.external),
            "fixture": {"input": "test"}, "expected": direction.expected.copy(),
            "commands": [["writer"], ["reader"]],
            "bindings": bindings,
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
            (scope.CLIENT, "options-query",
             "OPTIONS /grants?test=1 returned 200 application/json (object) with SDK endpoint mismatch"),
            (scope.CLIENT, "options", "OPTIONS /grants returned 200 application/json (object) with SDK parse"),
            (scope.CLIENT, "extension-control", "extension changed or refused"),
            (scope.CLIENT, "endpoint-control", "different endpoint result"),
            (scope.FILES, "discovery", "GET /.well-known/gnap-as-rs returned 405"),
            (scope.INTERACTION, "redirect-identity", "redirect identity-only changed another field"),
            (scope.INTERACTION, "rfc9635-sha3-512", "rfc9635 sha3-512 finish differed"),
            (scope.TOKEN, "original-notes", "original notes policy deny by no-match"),
        )
        for profile, case, label in samples:
            with self.subTest(case=case, label=label):
                observations = {} if case == "options-query" else actual(profile)
                args = inputs(profile, {**observations, case: label})
                self.assertEqual(self.verify(args)[1]["mismatched"], 1)
                self.assertEqual(args[-1]["outcomes"][case]["actual"], label)
                extra = inputs(profile, {**observations, case: label + " private value"})
                self.assertNotIn("private value", json.dumps(extra[-1]))
                self.assertEqual(self.verify(extra)[1]["mismatched"], 1)
                extra[-1]["outcomes"][case]["actual"] = label + " private value"
                with self.assertRaisesRegex(peers.EvidenceError, "contradictory"):
                    self.verify(extra)
        swapped = inputs(scope.CLIENT, {**actual(scope.CLIENT), "extension-control": "SDK parse"})
        self.assertEqual(swapped[-1]["outcomes"]["extension-control"]["actual"], "other decision")

    def test_discovery_outcomes_keep_separate_http_and_sdk_results(self):
        decision = {
            "authorization": "Unavailable", "reference": "Authorized",
            "calls": [{"method": "GET", "url": twigbush.DISCOVERY, "status": 200, "active": None},
                      {"method": "POST", "url": twigbush.INTROSPECT, "status": 200, "active": True}],
        }
        for status in (405, 500):
            label = f"GET /.well-known/gnap-as-rs returned {status}"
            trace = [receipt("GET", twigbush.DISCOVERY, status, "text/plain")]
            routes = twigbush.checked_trace(encoded(trace), trace, [("GET", twigbush.DISCOVERY)])
            args = inputs(scope.FILES, twigbush.resource(routes, decision))
            self.assertEqual(self.verify(args)[1], {"observed": 4, "mismatched": 1, "unsupported": 3})
            rows = args[-1]["outcomes"]
            self.assertEqual(rows["discovery"]["actual"], label)
            self.assertEqual(rows["authorization"]["actual"], "Unavailable after one GET and zero POSTs")
        for verdict in ("authorized", "denied"):
            args = inputs(scope.FILES, {"reference-discovery": "reference GET returned 200",
                                        "reference-introspection": "reference POST returned 200 inactive",
                                        "reference-authorization": "same signed read " + verdict})
            self.assertEqual(self.verify(args)[1]["mismatched"], 1 + (verdict == "denied"))
        for error in ("parse", "protocol"):
            label = f"OPTIONS /grants?test=1 returned 200 application/json (object) with SDK {error}"
            args = inputs(scope.CLIENT, {**actual(scope.CLIENT), "options-query": label,
                                        "extension-control": "extension changed or refused",
                                        "endpoint-control": "different endpoint result"})
            self.assertEqual(self.verify(args)[1], {"observed": 1, "mismatched": 3})

    def test_a_transport_error_supplies_no_query_response(self):
        error = {"options-query": "SDK transport"}
        self.assertEqual(self.verify(inputs(scope.CLIENT, error))[1], {"mismatched": 1, "missing": 3})
        for key, mismatch in (("extension-control", "extension changed or refused"),
                              ("endpoint-control", "different endpoint result")):
            for value in (actual(scope.CLIENT)[key], mismatch):
                with self.subTest(case=key, value=value):
                    pair = inputs(scope.CLIENT, {"options-query": actual(scope.CLIENT)["options-query"], key: value})
                    pair[-1]["outcomes"]["options-query"].update(
                        status="mismatched", actual="SDK transport", difference="different decision")
                    with self.assertRaisesRegex(peers.EvidenceError, "control without query response"):
                        self.verify(pair)
                    with self.assertRaisesRegex(peers.EvidenceError, "control without query response"):
                        inputs(scope.CLIENT, {**error, key: value})

    def test_client_refusal_retains_the_status_and_media_category_without_free_text(self):
        requests = [("OPTIONS", twigbush.GRANT), ("OPTIONS", twigbush.QUERY)]
        for status, media, kind in ((201, ["application/json"], "application/json"),
                                    (404, ["application/json"], "application/json"),
                                    (200, ["private value"], "other-media"),
                                    (200, ["application/json", "private value"], "multiple-media"),
                                    (200, [], "missing-media")):
            for index, key in enumerate(("options", "options-query")):
                with self.subTest(status=status, kind=kind, key=key):
                    trace = [receipt(method, url, 200) for method, url in requests]
                    trace[index].update(status=status, media=media)
                    routes = twigbush.checked_trace(encoded(trace), trace, requests)
                    result = {}
                    for j, name in enumerate(("plain", "query")):
                        wire = twigbush.advertised(requests[j][1])
                        sdk = "protocol" if j == index else {"accepted": wire, "extensions": {}}
                        result[name] = {"wire": wire, "sdk": sdk}
                    extra = {"fixture_extension": 17}
                    result.update(extension={"accepted": {**result["query"]["wire"], **extra}, "extensions": extra},
                                  different="endpoint mismatch")
                    if key == "options-query":
                        result.update(extension="protocol", different="protocol")
                    args = inputs(scope.CLIENT, twigbush.client(routes, result))
                    mismatches = 1 if key == "options" else 3
                    self.assertEqual(self.verify(args)[1], {"mismatched": mismatches, "observed": 4 - mismatches})
                    path = ("/grants", "/grants?test=1")[index]
                    label = f"OPTIONS {path} returned {status} {kind} (object) with SDK protocol"
                    self.assertEqual(args[-1]["outcomes"][key]["actual"], label)
                    self.assertNotIn("private value", json.dumps(args[-1]))
                    wrong = "options" if index == 1 else "options-query"
                    for replacement in (label + " private value", label.replace(kind, "private value"),
                                        label.replace(str(status), "600"), label.replace("protocol", "unknown")):
                        self.assertFalse(scope.diagnostic(scope.CLIENT, key, replacement))
                    self.assertFalse(scope.diagnostic(scope.CLIENT, wrong, label))
                    self.assertFalse(scope.diagnostic(scope.CLIENT, key, "SDK protocol"))

    def test_unexecuted_controls_differ_from_evaluated_refusals(self):
        routes = [receipt("OPTIONS", url, 200) for url in (twigbush.GRANT, twigbush.QUERY)]
        plain = twigbush.advertised(twigbush.GRANT)
        for error in ("parse", "protocol"):
            result = {"plain": {"wire": plain, "sdk": {"accepted": plain, "extensions": {}}},
                      "query": {"wire": None, "sdk": error}, "extension": None, "different": None}
            values = twigbush.client(routes, result)
            args = inputs(scope.CLIENT, values)
            self.assertEqual(self.verify(args)[1], {"observed": 1, "mismatched": 1, "unsupported": 2})
            query = args[-1]["outcomes"]["options-query"]
            self.assertEqual(query["actual"],
                             f"OPTIONS /grants?test=1 returned 200 application/json (non-object) with SDK {error}")
            with self.assertRaisesRegex(peers.EvidenceError, "unexpected unsupported"):
                inputs(scope.CLIENT, {**values, "options": "not evaluated"})
            for key, mismatch in (("extension-control", "extension changed or refused"),
                                  ("endpoint-control", "different endpoint result")):
                self.assertEqual(args[-1]["outcomes"][key]["difference"], "prerequisite not observed")
                for label in (actual(scope.CLIENT)[key], mismatch):
                    with self.subTest(key=key, label=label):
                        with self.assertRaisesRegex(peers.EvidenceError, "control without query object"):
                            inputs(scope.CLIENT, {**values, key: label})
                        edited = deepcopy(args)
                        row = edited[-1]["outcomes"][key]
                        if label == mismatch:
                            row.update(status="mismatched", actual=label, difference="different decision")
                        else:
                            row.update(status="observed", actual=label, difference=None)
                        with self.assertRaisesRegex(peers.EvidenceError, "control without query object"):
                            self.verify(edited)
            result.update(query={"wire": {}, "sdk": error}, extension=error, different=error)
            evaluated = twigbush.client(routes, result)
            self.assertEqual(self.verify(inputs(scope.CLIENT, evaluated))[1], {"observed": 1, "mismatched": 3})
            with self.assertRaisesRegex(peers.EvidenceError, "unexpected unsupported"):
                inputs(scope.CLIENT, {**values, "options-query": evaluated["options-query"]})

    def test_a_control_must_change_the_original_query_as_planned(self):
        routes = [receipt("OPTIONS", url, 200) for url in (twigbush.GRANT, twigbush.QUERY)]
        plain, query = [twigbush.advertised(url) for url in (twigbush.GRANT, twigbush.QUERY)]
        extra = {"fixture_extension": 17}
        result = {"plain": {"wire": plain, "sdk": {"accepted": plain, "extensions": {}}},
                  "extension": {"accepted": {**query, **extra}, "extensions": extra},
                  "different": "endpoint mismatch"}
        wrong = "query endpoint missing or different"
        present = "query already contains fixture_extension"
        for value in (17, None):
            wire = {**query, "fixture_extension": value}
            with self.subTest(wire=wire):
                sdk = {"accepted": wire, "extensions": {"fixture_extension": value}}
                result["query"] = {"wire": wire, "sdk": sdk}
                args = inputs(scope.CLIENT, twigbush.client(routes, result))
                self.assertEqual(self.verify(args)[1]["mismatched"], 2)
                self.assertEqual(args[-1]["outcomes"]["extension-control"]["actual"], present)
                with self.assertRaisesRegex(peers.EvidenceError, "control contradicts query"):
                    inputs(scope.CLIENT, {**actual(scope.CLIENT), "extension-control": present})
        for wire, refusal in ((plain, "endpoint mismatch"), ({**query, "grant_request_endpoint": "other"}, "protocol"),
                              ({}, "parse")):
            with self.subTest(wire=wire):
                result.update(query={"wire": wire, "sdk": refusal}, extension=refusal)
                args = inputs(scope.CLIENT, twigbush.client(routes, result))
                self.assertEqual(self.verify(args)[1], {"observed": 1, "mismatched": 3})
                self.assertEqual(args[-1]["outcomes"]["endpoint-control"]["actual"], wrong)
        with self.assertRaisesRegex(peers.EvidenceError, "control contradicts query"):
            inputs(scope.CLIENT, {**actual(scope.CLIENT), "endpoint-control": wrong})

    def check_extension_refusal(self, values, counts):
        args = inputs(scope.CLIENT, values)
        self.assertEqual(self.verify(args)[1], counts)
        success = actual(scope.CLIENT)["extension-control"]
        with self.subTest(operation="construct"):
            with self.assertRaisesRegex(peers.EvidenceError, "control contradicts query"):
                inputs(scope.CLIENT, {**values, "extension-control": success})
        with self.subTest(operation="verify"):
            row = args[-1]["outcomes"]["extension-control"]
            row.update(status="observed", actual=success, difference=None)
            with self.assertRaisesRegex(peers.EvidenceError, "control contradicts query"):
                self.verify(args)

    def test_an_added_extension_cannot_supply_or_replace_the_query_endpoint(self):
        prefix = "OPTIONS /grants?test=1 returned 200 "
        labels = [f"{prefix}{media} (object) with SDK {decision}"
                  for media in ("application/json", "other-media")
                  for decision in ("parse", "protocol", "other refusal")]
        labels.extend((prefix + "other-media (object) with SDK accepted", "invalid discovery document", driver.OTHER))
        for label in labels:
            with self.subTest(query=label):
                values = {**actual(scope.CLIENT), "options-query": label,
                          "extension-control": "extension changed or refused",
                          "endpoint-control": "query endpoint missing or different"}
                self.check_extension_refusal(values, {"observed": 1, "mismatched": 3})

    def test_an_added_extension_cannot_repair_the_advertised_fields(self):
        optional = set(twigbush.advertised(twigbush.QUERY)) - {"grant_request_endpoint"}
        self.assertEqual(len(optional), 6)
        for name in sorted(optional):
            for change in ("missing", "different"):
                with self.subTest(field=name, change=change):
                    values = {**actual(scope.CLIENT), "options-query": f"{change} advertised {name}",
                              "extension-control": "extension changed or refused"}
                    self.check_extension_refusal(values, {"observed": 2, "mismatched": 2})
                    del values["endpoint-control"]
                    self.check_extension_refusal(values, {"observed": 1, "mismatched": 2, "missing": 1})
            for diagnostic in ("SDK ignored ", "SDK changed "):
                with self.subTest(field=name, diagnostic=diagnostic):
                    values = {**actual(scope.CLIENT), "options-query": diagnostic + name}
                    self.assertEqual(self.verify(inputs(scope.CLIENT, values))[1], {"observed": 3, "mismatched": 1})

    def test_verify_control_outcomes_against_the_routed_query(self):
        prefix = "OPTIONS /grants?test=1 returned "

        def guarded(label, extension, endpoint, reason):
            values = {"options-query": label, "extension-control": extension, "endpoint-control": endpoint}
            with self.assertRaisesRegex(peers.EvidenceError, reason):
                inputs(scope.CLIENT, values)
            args = inputs(scope.CLIENT)
            for key, value in values.items():
                if value != actual(scope.CLIENT)[key]:
                    args[-1]["outcomes"][key].update(status="mismatched", actual=value,
                                                     difference="different decision")
            with self.assertRaisesRegex(peers.EvidenceError, reason):
                self.verify(args)

        extension = actual(scope.CLIENT)["extension-control"]
        endpoint = actual(scope.CLIENT)["endpoint-control"]
        changed, different = "extension changed or refused", "different endpoint result"
        wrong = "query endpoint missing or different"
        for label in ("missing advertised grant_request_endpoint", "different advertised grant_request_endpoint",
                      prefix + "200 application/json (object) with SDK endpoint mismatch"):
            with self.subTest(label=label):
                args = inputs(scope.CLIENT, {"options-query": label, "extension-control": changed,
                                             "endpoint-control": wrong})
                self.assertEqual(self.verify(args)[1]["mismatched"], 3)
                guarded(label, changed, endpoint, "control contradicts query")
                guarded(label, extension, wrong, "control contradicts query")
                guarded(label, changed, different, "control contradicts query")
                # The query alone can rule out preservation, even without the endpoint control.
                self.check_extension_refusal({"options-query": label, "extension-control": changed},
                                             {"mismatched": 2, "missing": 2})
        for label in ("missing advertised key_rotation_supported", "different advertised key_proofs_supported",
                      "SDK ignored grant_request_endpoint", "SDK changed grant_request_endpoint",
                      "unexpected discovery extensions",
                      prefix + "201 application/json with seven matching SDK fields"):
            with self.subTest(label=label):
                guarded(label, changed, wrong, "control contradicts query")
        for route in ("201 application/json", "404 application/json", "200 multiple-media", "200 missing-media"):
            with self.subTest(route=route):
                label = prefix + route + " (object) with SDK protocol"
                args = inputs(scope.CLIENT, {"options-query": label, "extension-control": changed,
                                             "endpoint-control": different})
                self.assertEqual(self.verify(args)[1]["mismatched"], 3)
                guarded(label, extension, different, "control contradicts query")
                guarded(label, changed, endpoint, "control contradicts query")
        # A sole Content-Type can differ in casing or include parameters.
        label = prefix + "200 other-media (object) with SDK accepted"
        self.assertEqual(self.verify(inputs(scope.CLIENT, {**actual(scope.CLIENT), "options-query": label}))[1],
                         {"observed": 3, "mismatched": 1})
        duplicate = prefix + "200 application/json (object) with SDK accepted"
        self.assertFalse(scope.diagnostic(scope.CLIENT, "options-query", duplicate))
        with self.assertRaisesRegex(peers.EvidenceError, "control contradicts query"):
            inputs(scope.CLIENT, {"options-query": prefix + "201 application/json with seven matching SDK fields",
                                  "endpoint-control": endpoint})
        with self.assertRaisesRegex(peers.EvidenceError, "control contradicts query"):
            inputs(scope.CLIENT, {"options-query": prefix + "201 application/json with seven matching SDK fields",
                                  "extension-control": "query already contains fixture_extension"})

    def test_discovery_outcomes_require_the_requests_that_produced_them(self):
        for profile, key, required, mismatch, reason in (
                (scope.FILES, "authorization", "discovery",
                 "Denied after one GET and zero POSTs", "unattributed discovery stop"),
                (scope.FILES, "reference-introspection", "reference-discovery",
                 "reference POST returned 200 inactive", "introspection without discovery"),
                (scope.FILES, "reference-authorization", "reference-introspection",
                 "same signed read denied", "authorization without introspection"),
                (scope.CLIENT, "endpoint-control", "options-query",
                 "different endpoint result", "control without query response"),
                (scope.CLIENT, "extension-control", "options-query",
                 "extension changed or refused", "control without query response")):
            for label in (actual(profile)[key], mismatch):
                with self.subTest(case=key, label=label):
                    values = {**actual(profile), key: label}
                    if profile == scope.CLIENT:
                        del values["extension-control" if key == "endpoint-control" else "endpoint-control"]
                    args = inputs(profile, values)
                    args[-1]["outcomes"][required].update(status="missing", actual=None, difference="no result")
                    with self.assertRaisesRegex(peers.EvidenceError, reason):
                        self.verify(args)
                    del values[required]
                    with self.assertRaisesRegex(peers.EvidenceError, reason):
                        inputs(profile, values)
                    if required == "reference-discovery":
                        with self.assertRaisesRegex(peers.EvidenceError, reason):
                            inputs(profile, {**values, required: "reference GET returned 404"})

    def test_token_source_and_local_signer_are_part_of_the_reviewed_plan(self):
        for key in ("token_source", "local_control"):
            item = spec(scope.TOKEN)
            item["bindings"][key] = "other"
            with self.subTest(key=key), self.assertRaisesRegex(peers.EvidenceError, "token source or local control"):
                driver.build(scope.TOKEN, REVISION, item, VERSIONS, TOOLS)

    def test_byte_receiver_cannot_report_native_only_reasons(self):
        for reason in ("before-issue", "expired"):
            label = f"original notes policy deny by {reason}"
            self.assertEqual(original.policy_label("original-notes", reason), label)
            args = inputs(scope.TOKEN, {**actual(scope.TOKEN), "original-notes": label})
            row = args[-1]["outcomes"]["original-notes"]
            self.assertEqual(row["actual"], "other decision")
            self.assertEqual(self.verify(args)[1]["mismatched"], 1)
            row["actual"] = label
            with self.assertRaisesRegex(peers.EvidenceError, "contradictory"):
                self.verify(args)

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
