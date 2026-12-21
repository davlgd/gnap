"""Check the SUNET interaction comparison without installing the upstream packages."""

from base64 import urlsafe_b64encode
from copy import deepcopy
import hashlib
from importlib.metadata import FileHash, PackagePath
import json
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from tools import compare_upstream as upstream, peer_evidence as peers
from tools import sunet_interaction as provider, upstream_source as source
from tools.interop.upstream import interaction as receiver


class Selection(unittest.TestCase):
    def test_interaction_keeps_the_speedups_extra_and_the_upstream_hashes(self):
        packages = set("""
            aiodns aiohappyeyeballs aiohttp[speedups] aiosignal annotated-types attrs backports-zstd
            brotli cffi cryptography frozenlist idna jwcrypto multidict propcache pycares pycparser
            pydantic pydantic-core pydantic-settings python-dotenv pyyaml typing-extensions
            typing-inspection yarl
        """.split())
        entries = {name: f"{name}==1.0 --hash=sha256:{'a' * 64} --hash=sha256:{'b' * 64}\n"
                   for name in sorted(packages | source.WHEELS)}
        manifest = "--index-url https://example.invalid\n" + "".join(entries.values())
        self.assertEqual(source.select(manifest, interaction=True),
                         "".join(entries[name] for name in sorted(packages)))
        self.assertEqual(source.select(manifest),
                         "".join(entries[name] for name in sorted(source.WHEELS)))

        for missing in ("aiohttp[speedups]", "pycares", "backports-zstd"):
            with self.subTest(missing), self.assertRaisesRegex(peers.EvidenceError, "incomplete upstream wheel"):
                source.select(manifest.replace(entries[missing], ""), interaction=True)
        for changed in (manifest + entries["aiodns"], manifest.replace("b" * 64, "invalid")):
            with self.assertRaisesRegex(peers.EvidenceError, "unexpected upstream wheel entry"):
                source.select(changed, interaction=True)


class Environment(unittest.TestCase):
    def test_pins_are_checked_before_the_model_runs(self):
        manifest = "aiohttp[speedups]==3.14.5 --hash=sha256:" + "a" * 64 + "\n"
        probe = {"runtime": "CPython 3.13.16", "packages": {"aiohttp": "3.14.5"}, "files_sha256": "b" * 64}
        root = Path.cwd()
        python = root / "test" / "bin" / "python"

        def runtime():
            return provider.runtime(provider.PROFILE, root=root, python=python)

        with patch.object(provider, "MANIFEST_SHA256", upstream.digest(manifest.encode())), \
                patch.object(source, "checked_source", return_value=manifest) as check, \
                patch.object(upstream, "child", return_value=json.dumps(probe).encode()) as child:
            self.assertEqual(runtime(), {"requirements": "aiohttp[speedups]==3.14.5",
                                         "receiver_runtime": probe["runtime"], "wheel_files_sha256": "b" * 64})
            check.assert_called_once_with(root, interaction=True)
            child.assert_called_once_with([python, "-IB", peers.ROOT / provider.ADAPTER, "--runtime"],
                                          {}, peers.ROOT, timeout=30)
            for bad in ({"packages": {}}, {"packages": {"aiohttp": "3.14.6"}},
                        {"runtime": "CPython 3.12.0"}, {"files_sha256": ""}):
                child.return_value = json.dumps({**probe, **bad}).encode()
                with self.subTest(bad), self.assertRaises(peers.EvidenceError):
                    runtime()
            check.return_value = manifest.replace("a" * 64, "b" * 64)
            child.reset_mock()
            child.return_value = json.dumps(probe).encode()
            with self.assertRaisesRegex(peers.EvidenceError, "different SUNET interaction requirements"):
                runtime()
            child.assert_not_called()

    def test_the_installed_module_must_still_match_its_record(self):
        with tempfile.TemporaryDirectory() as work:
            folder = Path(work)
            module = folder / "example.py"
            module.write_bytes(b"synthetic\n")
            record = urlsafe_b64encode(hashlib.sha256(module.read_bytes()).digest()).rstrip(b"=").decode()
            item = PackagePath(module.name)
            item.hash = FileHash("sha256=" + record)
            item.dist = SimpleNamespace(name="Example_module", version="1", files=[item],
                                        locate_file=folder.joinpath)
            with patch.object(sys, "prefix", work), \
                    patch.object(receiver, "distributions", return_value=[item.dist]):
                self.assertEqual(receiver.runtime()["packages"], {"example-module": "1"})
                module.write_bytes(b"different\n")
                with self.assertRaisesRegex(ValueError, "different wheel file"):
                    receiver.runtime()


class Model(unittest.TestCase):
    def test_sunet_receives_the_four_arguments_with_or_without_the_explicit_method(self):
        compute = Mock(return_value="computed")
        method = Mock(return_value=object())
        modules = {"auth_server.models.gnap": SimpleNamespace(GrantRequest=object, HashMethod=method),
                   "auth_server.utils": SimpleNamespace(get_interaction_hash=compute),
                   "pydantic": SimpleNamespace(ValidationError=ValueError)}
        samples, _ = provider.samples()
        with patch.dict(sys.modules, modules), patch.object(sys, "path", sys.path.copy()):
            output = receiver.evaluate(Path.cwd(), {"finishes": samples, "requests": {}})
        self.assertEqual(output["finishes"], dict.fromkeys(samples, "computed"))
        for case, call in zip(samples, compute.call_args_list, strict=True):
            sample = samples[case]
            self.assertEqual(call.args, (sample["client_nonce"], sample["as_nonce"],
                                        sample["interact_ref"], sample["grant_endpoint"]))
            expected = {} if case.endswith("-default") else {"hash_method": method.return_value}
            self.assertEqual(call.kwargs, expected)
        self.assertEqual([call.args for call in method.call_args_list], [("sha3-512",)] * 2)

    def test_require_the_single_missing_field_and_compare_both_parts_of_the_grant(self):
        class Validation(Exception):
            def errors(self):
                return self.args

        def result(sent, received):
            def parse(raw):
                self.assertEqual(json.loads(raw), sent)
                if isinstance(received, Validation):
                    raise received
                return SimpleNamespace(model_dump=lambda **kwargs: received)
            return receiver.model_result(json.dumps(sent), SimpleNamespace(model_validate_json=parse), Validation)

        identity = {"client": "reader", "interact": {"start": ["user_code"]}}
        token = {**identity, "access_token": {"access": ["read"]}}
        missing = {"loc": ("access_token",), "type": "missing"}
        self.assertEqual(result(identity, Validation(missing)), "refused for missing access_token")
        for errors in (({**missing, "loc": ("client",)},), ({**missing, "type": "value_error"},),
                       (missing, {**missing, "loc": ("interact",)})):
            self.assertEqual(result(identity, Validation(*errors)), "refused for another reason")
        self.assertEqual(result(token, token), "preserved")
        self.assertEqual(result(token, identity), "changed token request")
        self.assertEqual(result(token, {**token, "interact": {}}), "changed interaction")
        self.assertEqual(result(token, {**token, "client": "other"}), "changed another field")


class Comparison(unittest.TestCase):
    def setUp(self):
        self.payload = (json.dumps(provider.FIXTURE, indent=2, sort_keys=True) + "\n").encode()
        self.samples, self.answers = provider.samples()
        self.outcomes = {
            "redirect-identity": "redirect identity-only refused for missing access_token",
            "user_code-identity": "user_code identity-only refused for missing access_token",
            "user_code_uri-identity": "user_code_uri identity-only refused for missing access_token",
            "redirect-token": "redirect with access_token preserved",
            "user_code-token": "user_code with access_token preserved",
            "user_code_uri-token": "user_code_uri with access_token preserved",
            "synthetic-default": "synthetic default finish matched",
            "synthetic-sha3-512": "synthetic sha3-512 finish matched",
            "rfc9635-default": "rfc9635 default finish matched",
            "rfc9635-sha3-512": "rfc9635 sha3-512 finish matched",
        }
        bodies, results = {}, {}
        for mode, method in (("redirect", "redirect"), ("user_code", "push"), ("user_code_uri", "push")):
            path = "finish" if method == "redirect" else "push"
            finish = {"method": method, "uri": "https://client.example/" + path, "nonce": "sample-client"}
            if mode == "user_code_uri":
                finish["hash_method"] = "sha3-512"
            request = {"client": "reader",
                       "subject": {"sub_id_formats": ["opaque"], "assertion_formats": ["id_token"]},
                       "interact": {"start": [mode], "finish": finish}}
            for variant, outcome in (("identity", "refused for missing access_token"), ("token", "preserved")):
                if variant == "token":
                    request["access_token"] = provider.FIXTURE["access_token"]
                case = f"{mode}-{variant}"
                bodies[case] = json.dumps(request)
                results[case] = {"body_sha256": upstream.digest(bodies[case].encode()), "result": outcome}
        values = {**self.answers, "synthetic-default": "a" * 43, "synthetic-sha3-512": "b" * 86}
        self.sender = {"requests": bodies, "finishes": values}
        self.receiver = {"requests": results, "finishes": values.copy()}

    def observe(self):
        work = Path.cwd()
        return provider.observe(provider.PROFILE, self.payload, {"CARGO_NET_OFFLINE": "true"},
                                work, root=work / "sunet", python=work / "env/bin/python")

    def calls(self):
        return [json.dumps(x).encode() for x in (self.sender, self.receiver)]

    def test_the_receiver_sees_unchanged_bodies_and_inputs_only(self):
        self.assertEqual(provider.EXPECTED, self.outcomes)
        with patch.object(upstream, "child", side_effect=self.calls()) as child:
            self.assertEqual(self.observe(), self.outcomes)
        sender, target = child.call_args_list
        self.assertEqual(sender.args[0], provider.SENDER)
        self.assertEqual(target.args[1:3], ({}, Path.cwd()))
        self.assertEqual(json.loads(target.args[3]),
                         {"requests": self.sender["requests"], "finishes": self.samples})
        self.assertEqual(json.loads(sender.args[3])["finishes"], self.samples)
        for call in (sender, target):
            for value in self.sender["finishes"].values():
                self.assertNotIn(value.encode(), call.args[3])
        for case, inputs in self.samples.items():
            if case.endswith("-default"):
                self.assertNotIn("hash_method", inputs)
            else:
                self.assertEqual(inputs["hash_method"], "sha3-512")

    def test_different_fixture_or_changed_fields_stop_before_the_receiver(self):
        with patch.object(upstream, "child", side_effect=self.calls()) as child:
            with patch.dict(provider.FIXTURE["rfc9635"], sha256="0" * 64), \
                    self.assertRaisesRegex(peers.EvidenceError, "different interaction vectors"):
                provider.samples()
            self.payload += b" "
            with self.assertRaisesRegex(peers.EvidenceError, "different interaction fixture"):
                self.observe()
            child.assert_not_called()
        self.payload = self.payload[:-1]
        for field in ("interact", "access_token", "subject"):
            frame = deepcopy(self.sender)
            body = json.loads(frame["requests"]["user_code-token"])
            del body[field]
            changed = json.dumps(body)
            frame["requests"]["user_code-token"] = changed
            reply = deepcopy(self.receiver)
            reply["requests"]["user_code-token"]["body_sha256"] = upstream.digest(changed.encode())
            outputs = [json.dumps(data).encode() for data in (frame, reply)]
            with self.subTest(field), patch.object(upstream, "child", side_effect=outputs) as child:
                with self.assertRaisesRegex(peers.EvidenceError, "SDK request differs"):
                    self.observe()
                child.assert_called_once()

    def test_a_swapped_or_missing_case_cannot_pass(self):
        for group in ("requests", "finishes"):
            for name in self.receiver[group]:
                reply = deepcopy(self.receiver)
                del reply[group][name]
                outcomes = provider.decisions(json.dumps(reply), self.sender, self.answers)
                self.assertEqual(outcomes, {k: v for k, v in self.outcomes.items() if k != name})
                original = deepcopy(self.sender)
                del original[group][name]
                with self.assertRaisesRegex(peers.EvidenceError, "unexpected fields in SDK"):
                    provider.check_sender(json.dumps(original), self.samples)
        rows = self.receiver["requests"]
        rows["redirect-token"], rows["user_code-token"] = rows["user_code-token"], rows["redirect-token"]
        with self.assertRaisesRegex(peers.EvidenceError, "SUNET result for a different request"):
            provider.decisions(json.dumps(self.receiver), self.sender, self.answers)

    def test_both_helpers_must_match_each_other_and_the_published_example(self):
        values = self.receiver["finishes"]
        first, second = "synthetic-default", "rfc9635-default"
        values[first], values[second] = values[second], values[first]
        observed = provider.decisions(json.dumps(self.receiver), self.sender, self.answers)
        self.assertEqual(observed[first], "synthetic default finish differed")
        self.assertEqual(observed[second], "rfc9635 default finish differed")
        self.sender["finishes"][second] = values[second]
        observed = provider.decisions(json.dumps(self.receiver), self.sender, self.answers)
        self.assertEqual(observed[second], "rfc9635 default finish differed from published value")

    def test_outputs_are_bounded_and_only_known_labels_leave_the_provider(self):
        self.assertEqual(provider.frame(b"{}".ljust(provider.MAX_FRAME_BYTES), "frame"), {})
        with self.assertRaisesRegex(peers.EvidenceError, "oversized interaction frame"):
            provider.frame(b"{}".ljust(provider.MAX_FRAME_BYTES + 1), "frame")
        with patch.dict(self.receiver["finishes"], {"synthetic-default": "short"}), \
                self.assertRaisesRegex(peers.EvidenceError, "invalid finish value"):
            provider.decisions(json.dumps(self.receiver), self.sender, self.answers)
        self.receiver["requests"]["redirect-token"]["result"] = "private marker"
        with self.assertRaisesRegex(peers.EvidenceError, "^unknown SUNET result$"):
            provider.decisions(json.dumps(self.receiver), self.sender, self.answers)


if __name__ == "__main__":
    unittest.main()
