"""Public inputs only. The optional Go process runs separately from these checks."""

import copy
import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from tools import twigbush as peer
from tools.peer_evidence import EvidenceError


def receipt(method, url, status, media="application/json"):
    return {"method": method, "url": url, "status": status, "media": [media],
            "digest": "sha-256=:" + "A" * 43 + "=:"}


def encoded(routes):
    return b"".join((json.dumps(route) + "\n").encode() for route in routes)


class Discovery(unittest.TestCase):
    def setUp(self):
        self.routes = [receipt("OPTIONS", url, 200) for url in (peer.GRANT, peer.QUERY)]
        self.requests = [("OPTIONS", peer.GRANT), ("OPTIONS", peer.QUERY)]
        plain, query = [peer.advertised(url) for url in (peer.GRANT, peer.QUERY)]
        self.result = {
            "plain": {"wire": plain, "sdk": {"accepted": plain.copy(), "extensions": {}}},
            "query": {"wire": query, "sdk": {"accepted": query.copy(), "extensions": {}}},
            "extension": {"accepted": {**query, "fixture_extension": 17},
                          "extensions": {"fixture_extension": 17}},
            "different": "endpoint mismatch",
        }

    def test_commands_name_our_adapter_separately_from_the_receiver(self):
        for profile, count in [(peer.CLIENT, 2), (peer.RS, 1)]:
            commands = peer.PROFILES[profile]["commands"]
            adapter = "<work>/gnap-discovery-router"
            self.assertEqual(commands.count([adapter]), count)
            self.assertIn([*peer.SENDER, adapter], commands)
            self.assertEqual(peer.BUILD[-2], "../gnap-discovery-router")
            self.assertEqual(peer.PROFILES[profile]["external"]["implementation"], "BuildASRouter")

    def test_check_archive_and_recipe_before_running_tools(self):
        with tempfile.TemporaryDirectory() as work:
            folder = Path(work)
            path = folder / "source.tar.gz"
            path.write_bytes(b"changed")
            with self.assertRaisesRegex(EvidenceError, "unexpected TwigBush archive"):
                peer.runtime(peer.CLIENT, root=path, python=None)
            with self.assertRaisesRegex(EvidenceError, "unexpected discovery recipe"):
                peer.observe(peer.CLIENT, b"{}", {}, folder, root=path, python=None)

    def test_limits_and_preexisting_receipts(self):
        with tempfile.TemporaryDirectory() as work:
            folder = Path(work)
            path = folder / "routes.jsonl"
            path.write_bytes(b"x" * peer.MAX_FRAME)
            self.assertEqual(len(peer.read_limited(path, peer.MAX_FRAME)), peer.MAX_FRAME)
            with self.assertRaisesRegex(EvidenceError, "oversized"):
                peer.read_limited(path, peer.MAX_FRAME - 1)
            data = (json.dumps(peer.PROFILES[peer.CLIENT]["fixture"], indent=2, sort_keys=True) + "\n").encode()
            with self.assertRaisesRegex(EvidenceError, "stale router receipts"):
                peer.observe(peer.CLIENT, data, {}, folder, root=None, python=None)

    def test_verify_go_modules_and_replacement(self):
        local = [peer.ADAPTER, peer.MODULE + " v0.0.0  ../source", peer.PACKAGE]
        dep = "example.org/m v1.2.0 h1:checksum"

        def check(lines):
            return peer.check_graph("\n".join(lines), "\texample.org/m v1.2.0 // indirect", dep)

        self.assertEqual(len(check([*local, dep, dep])), 64)
        for changed in [local, [dep], [*local[:2], dep], [local[0], local[1] + "-old", local[2], dep],
                        [*local, dep.replace("v1", "v2")], [*local, dep + "x"],
                        [*local, dep + " ../other"]]:
            with self.assertRaises(EvidenceError):
                check(changed)

    def test_require_the_go_and_sdk_traces_in_order(self):
        routes = self.routes
        self.assertEqual(peer.checked_trace(encoded(routes), routes, self.requests), routes)
        for wrong in [[], routes[:1], routes * 2, routes[::-1]]:
            with self.assertRaises(EvidenceError):
                peer.checked_trace(encoded(wrong), routes, self.requests)
            with self.assertRaises(EvidenceError):
                peer.checked_trace(encoded(wrong), wrong, self.requests)
        for name, value in [("method", "GET"), ("url", peer.QUERY), ("status", 404), ("status", 200.0),
                            ("media", []), ("digest", "sha-256=:" + "B" * 43 + "=:")]:
            changed = [{**routes[0], name: value}, routes[1]]
            with self.assertRaisesRegex(EvidenceError, "router and caller"):
                peer.checked_trace(encoded(routes), changed, self.requests)

    def test_client_checks_all_fields_and_distinguishes_the_controls(self):
        expected = peer.PROFILES[peer.CLIENT]["expected"]
        self.assertEqual(peer.client(self.routes, self.result), expected)
        for key in peer.advertised(peer.GRANT):
            omitted = copy.deepcopy(self.result)
            del omitted["plain"]["sdk"]["accepted"][key]
            self.assertEqual(peer.client(self.routes, omitted)["options"], "SDK ignored " + key)
            del omitted["plain"]["wire"][key]
            self.assertEqual(peer.client(self.routes, omitted)["options"], "missing advertised " + key)
            for value in (None, 1):
                changed = copy.deepcopy(self.result)
                changed["plain"]["sdk"]["accepted"][key] = value
                result = peer.client(self.routes, changed)
                self.assertEqual(result["options"], "SDK changed " + key)
                changed["plain"]["wire"][key] = value
                result = peer.client(self.routes, changed)
                self.assertEqual(result["options"], "different advertised " + key)
        for case in ("wire", "sdk"):
            changed = copy.deepcopy(self.result)
            doc = changed["query"][case]
            (doc["accepted"] if case == "sdk" else doc)["extra"] = True
            self.assertEqual(peer.client(self.routes, changed)["options-query"],
                             "unexpected discovery extensions")
        for changed in ({**self.result, "different": "protocol"},
                        {**self.result, "extension": self.result["query"]["sdk"]}):
            self.assertNotEqual(peer.client(self.routes, changed), expected)
        self.result["query"]["sdk"] = "parse"
        self.assertEqual(peer.client(self.routes, self.result)["options-query"],
                         "OPTIONS /grants?test=1 returned 200 application/json (object) with SDK parse")

    def test_only_a_query_object_can_supply_control_inputs(self):
        for wire in (None, [], "value", False, 0):
            with self.subTest(wire=wire):
                result = {**self.result, "query": {"wire": wire, "sdk": "parse"},
                          "extension": None, "different": None}
                comparison = peer.client(self.routes, result)
                self.assertEqual(comparison["options-query"],
                                 "OPTIONS /grants?test=1 returned 200 application/json (non-object) with SDK parse")
                for field, key in (("extension", "extension-control"), ("different", "endpoint-control")):
                    self.assertEqual(comparison[key], "not evaluated")
                    with self.assertRaisesRegex(EvidenceError, "control without query object"):
                        peer.client(self.routes, {**result, field: self.result[field]})
        for field in ("extension", "different"):
            with self.assertRaisesRegex(EvidenceError, "missing client control"):
                peer.client(self.routes, {**self.result, field: None})

    def test_client_observes_status_and_media_type(self):
        expected = peer.PROFILES[peer.CLIENT]["expected"]
        for key, value in [("status", 201), ("media", ["text/plain"]),
                           ("media", ["application/json", "application/json"])]:
            routes = [{**self.routes[0], key: value}, self.routes[1]]
            self.assertNotEqual(peer.client(routes, self.result)["options"], expected["options"])
        refused = {**self.result, "plain": {"wire": None, "sdk": "protocol"}}
        routes = [{**self.routes[0], "status": 204, "media": []}, self.routes[1]]
        observed = peer.client(peer.checked_trace(encoded(routes), routes, self.requests), refused)
        self.assertEqual(observed["options"],
                         "OPTIONS /grants returned 204 missing-media (non-object) with SDK protocol")
        self.assertEqual(observed["extension-control"], expected["extension-control"])
        self.assertEqual(observed["endpoint-control"], expected["endpoint-control"])


class ResourceDiscovery(unittest.TestCase):
    def setUp(self):
        self.trace = [receipt("GET", peer.DISCOVERY, 404, "text/plain; charset=utf-8")]
        self.result = {
            "authorization": "Unavailable", "reference": "Authorized",
            "calls": [
                {"method": "GET", "url": peer.DISCOVERY, "status": 200, "active": None},
                {"method": "POST", "url": peer.INTROSPECT, "status": 200, "active": True},
            ],
        }
        self.cases = peer.PROFILES[peer.RS]

    def test_require_the_real_stop_and_keep_unreached_operations_open(self):
        requests = [("GET", peer.DISCOVERY)]
        routed = encoded(self.trace)
        observed = peer.resource(peer.checked_trace(routed, self.trace, requests), self.result)
        self.assertEqual(self.cases["pending"].keys(), {"introspection", "registration", "derivation"})
        for name, result in self.cases["expected"].items():
            self.assertEqual(observed[name], "not evaluated" if name in self.cases["pending"] else result)
        staged = [receipt("GET", peer.DISCOVERY, 200)]
        for trace in ([], staged, self.trace + [receipt("POST", peer.INTROSPECT, 200)]):
            with self.assertRaises(EvidenceError):
                peer.checked_trace(routed, trace, requests)
        self.assertNotEqual(peer.resource(staged, self.result)["discovery"], observed["discovery"])
        with self.assertRaises(EvidenceError):
            peer.checked_trace(b"", [], requests)
        for result in ("Denied", "Authorized"):
            self.result["authorization"] = result
            self.assertNotEqual(peer.resource(self.trace, self.result)["authorization"], observed["authorization"])

    def test_require_the_reference_authorization_and_active_response_after_discovery(self):
        expected = self.cases["expected"]
        calls = self.result["calls"]
        for invalid in [[], calls[:1], calls[::-1], calls * 2, [calls[0], {**calls[1], "active": 1}]]:
            with self.assertRaises(EvidenceError):
                peer.resource(self.trace, {**self.result, "calls": invalid})
        for index, key, value, case in [(0, "status", 404, "reference-discovery"),
                                        (1, "status", 401, "reference-introspection"),
                                        (1, "active", False, "reference-introspection")]:
            altered = copy.deepcopy(self.result)
            altered["calls"][index][key] = value
            self.assertNotEqual(peer.resource(self.trace, altered)[case], expected[case])
        self.result["reference"] = "Denied"
        self.assertNotEqual(peer.resource(self.trace, self.result)["reference-authorization"],
                            expected["reference-authorization"])


if __name__ == "__main__":
    unittest.main()
