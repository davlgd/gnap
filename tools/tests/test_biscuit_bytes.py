"""Check the comparison without installing Go or compiling the Rust application."""

import base64
from copy import deepcopy
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from tools import biscuit_bytes as adapter, compare_upstream as upstream, peer_evidence as peers
from tools.peer_profiles import POLICY

PROFILE = "gnap-biscuit-bytes/1"
INPUT = (json.dumps(adapter.FIXTURE, indent=2, sort_keys=True) + "\n").encode()
STAGES = {
    "parent-decode": "decoded", "parent-verify": "verified",
    "restricted-decode": "decoded", "restricted-verify": "verified",
    "notes-only-decode": "decoded", "notes-only-verify": "verified",
}
DECISIONS = {
    "original-notes": "allow", "original-photo": "allow", "restricted-notes": "allow",
    "restricted-photo": "resource", "before-cutoff": "allow", "at-cutoff": "time",
    "no-shorter-deadline": "allow",
}


def encoded(data):
    return base64.urlsafe_b64encode(data).decode()


def message():
    # Opaque stand-ins only. The optional Go tests use real in-memory samples.
    return {"root": encoded(b"x" * 32), "local": DECISIONS.copy(),
            "tokens": {k: encoded(k.encode()) for k in ("parent", "restricted", "notes-only")}}


def packed(value):
    return json.dumps(value).encode()


class BiscuitBytes(unittest.TestCase):
    def observe(self, data=INPUT):
        return adapter.observe(PROFILE, data, {}, Path.cwd(), root=None, python=None)

    def test_only_the_original_values_reach_the_receiver(self):
        spec = adapter.PROFILES[PROFILE]
        self.assertEqual(spec["bindings"]["token_source"], "gnap-biscuit Issuer::mint and VerifiedToken::attenuate")
        self.assertEqual(spec["bindings"]["local_control"], "gnap-client signs local reads")
        source = message()

        def run(argv, env, cwd, data):
            if argv == adapter.SENDER:
                self.assertEqual(data, INPUT)
                return packed(source)
            self.assertEqual(argv, ["go", "run", "-mod=readonly", "./cmd/bytes"])
            self.assertEqual(cwd, peers.ROOT / "tools/interop/upstream/biscuit")
            self.assertEqual((env["GOPROXY"], env["GOWORK"]), ("off", "off"))
            frame = json.loads(data)
            self.assertEqual(set(frame), {"profile", "recipe", "root", "tokens"})
            self.assertEqual(frame["root"], source["root"])
            self.assertEqual(frame["tokens"], source["tokens"])
            self.assertEqual((frame["profile"], frame["recipe"]), (PROFILE, spec["fixture"]["recipe"]))
            return packed({**STAGES, **DECISIONS})

        with patch.object(upstream, "policy", return_value=POLICY) as native:
            with patch.object(upstream, "child", side_effect=run) as child:
                answers = self.observe()
                self.assertEqual(child.call_count, 2)
            native.assert_called_once_with(upstream.fixture(upstream.BISCUIT), {})
        self.assertEqual(len(answers), 16)
        self.assertEqual({k: v for k, v in answers.items() if k in POLICY}, POLICY)
        skipped = {k for k, v in answers.items() if v == "not evaluated"}
        self.assertEqual(skipped, {"possession", "retirement", "live-status"})
        self.assertEqual({k: v for k, v in answers.items() if k not in skipped},
                         {k: v for k, v in spec["expected"].items() if k not in skipped})

    def test_require_the_recipe_and_all_seven_native_decisions_first(self):
        with patch.object(upstream, "child") as child, patch.object(upstream, "policy", return_value={}) as native:
            child.side_effect = AssertionError("byte exchange started before the native control passed")
            with self.assertRaisesRegex(peers.EvidenceError, "different file recipe"):
                self.observe(INPUT.replace(b"1700000120", b"1700000121"))
            native.assert_not_called()
            for omitted in POLICY:
                native.return_value = {k: v for k, v in POLICY.items() if k != omitted}
                with self.assertRaisesRegex(peers.EvidenceError, "different native"):
                    self.observe()
            child.assert_not_called()

    def test_bound_and_validate_the_private_frame(self):
        source = message()
        full = packed(source).ljust(72 * 1024)
        self.assertEqual(json.loads(adapter.forward(full))["tokens"], source["tokens"])
        with self.assertRaisesRegex(peers.EvidenceError, "oversized Rust"):
            adapter.forward(full + b" ")
        largest = deepcopy(source)
        largest["tokens"]["restricted"] = encoded(b"x" * (16 * 1024))
        self.assertEqual(json.loads(adapter.forward(packed(largest)))["tokens"], largest["tokens"])
        for text in ("+w==", "/w=="):
            with patch.object(base64, "b64decode", side_effect=AssertionError("non-URL alphabet reached decoder")):
                with self.assertRaisesRegex(peers.EvidenceError, "invalid Biscuit input encoding"):
                    adapter.decoded_size(text)
        for text in ("", "not-base64", "+w==", "/w==", "eB==",
                     encoded(b"x" * (16 * 1024 + 1)), source["tokens"]["parent"]):
            altered = deepcopy(source)
            altered["tokens"]["restricted"] = text
            with self.assertRaises(peers.EvidenceError):
                adapter.forward(packed(altered))
        for field in ("parent", "restricted", "notes-only"):
            altered = deepcopy(source)
            del altered["tokens"][field]
            with self.assertRaisesRegex(peers.EvidenceError, "file tokens"):
                adapter.forward(packed(altered))
        with self.assertRaisesRegex(peers.EvidenceError, "root size"):
            adapter.forward(packed({**source, "root": encoded(b"x" * 31)}))
        source["local"]["at-cutoff"] = "allow"
        with self.assertRaisesRegex(peers.EvidenceError, "different Rust"):
            adapter.forward(packed(source))

    def test_omissions_and_swapped_reasons_cannot_count_as_success(self):
        data = {**STAGES, **DECISIONS}
        for omitted in DECISIONS:
            partial = adapter.observations(packed({k: v for k, v in data.items() if k != omitted}))
            self.assertNotIn(omitted, partial)
        swapped = adapter.observations(packed({**data, "restricted-photo": "time", "at-cutoff": "resource"}))
        for name in ("restricted-photo", "at-cutoff"):
            self.assertNotEqual(swapped[name], POLICY[name])
        for verdict in ("before-issue", "expired"):
            self.assertIn(verdict, upstream.policy_decisions(packed({"original-photo": verdict}))["original-photo"])
            with self.subTest(verdict=verdict), self.assertRaisesRegex(peers.EvidenceError, "unknown byte policy"):
                adapter.observations(packed({**data, "original-photo": verdict}))
        for verdict in ("allow", "no-match", "denied", "resource", "time"):
            result = adapter.observations(packed({**data, "original-photo": verdict}))
            self.assertEqual(result["original-photo"], upstream.policy_label("original-photo", verdict))
        for raw in (packed(data) + b" " * 4096, packed({**data, "possession": "verified"}),
                    packed({**data, "original-photo": "unknown"}), packed({**data, "parent-verify": "decoded"}),
                    b'{"parent-decode":"decoded","parent-decode":"refused"}'):
            with self.assertRaises(peers.EvidenceError):
                adapter.observations(raw)

    def test_scope_of_a_refusal(self):
        for kind, cases in adapter.CASES.items():
            for stage in ("decode", "verify"):
                key = f"{kind}-{stage}"
                data = {**STAGES, **DECISIONS, key: "refused"}
                with self.assertRaisesRegex(peers.EvidenceError, "unexpected result after"):
                    adapter.observations(packed(data))
                later = set(cases) | ({f"{kind}-verify"} if stage == "decode" else set())
                actual = adapter.observations(packed({k: v for k, v in data.items() if k not in later}))
                self.assertEqual(actual[key], f"{kind} refused")
                self.assertEqual({k for k, v in actual.items() if v == "not evaluated"},
                                 later | set(adapter.PENDING))

    def test_pin_both_dependency_graphs_and_the_checked_module(self):
        with tempfile.TemporaryDirectory() as work:
            folder = Path(work)
            (folder / "LICENSE").write_bytes(b"synthetic license")
            info = folder / "release.info"
            module = {"Version": upstream.GO_VERSION, "Path": upstream.GO_MODULE, "Sum": upstream.GO_SUM,
                      "Dir": work, "GoMod": str(folder / "release.mod")}
            graph = "\n".join(adapter.MODULES).encode()
            version = b"go version go1.23.1 linux/arm64"
            good = [version, packed(module), graph, graph, b"all modules verified"]

            def run(outputs, revision=upstream.GO_REVISION, license_digest=upstream.digest(b"synthetic license")):
                info.write_bytes(packed({"Version": upstream.GO_VERSION, "Origin": {"Hash": revision}}))
                with patch.object(adapter, "LICENSE", license_digest):
                    with patch.object(upstream, "child", side_effect=outputs) as child:
                        result = adapter.runtime(PROFILE, root=None, python=None)
                    args = [c.args[0] for c in child.call_args_list]
                    self.assertEqual(args, adapter.PROFILES[PROFILE]["commands"][:5])
                    return result

            self.assertEqual(run(good), {"receiver_runtime": version.decode()})
            with patch.object(adapter, "AUTH_CHECKSUM", "0" * 64):
                with self.assertRaisesRegex(peers.EvidenceError, "Biscuit issuer"):
                    run(good)
            with self.assertRaisesRegex(peers.EvidenceError, "Go license"):
                run(good, license_digest="0" * 64)
            with self.assertRaisesRegex(peers.EvidenceError, "Go revision"):
                run(good, "a" * 40)
            for index, value in ((1, packed({**module, "Replace": {}})), (1, packed({**module, "Sum": "other"})),
                                 (2, graph.splitlines()[0]), (3, graph + b" replaced"), (4, b"")):
                changed = good.copy()
                changed[index] = value
                with self.assertRaises(peers.EvidenceError):
                    run(changed)
