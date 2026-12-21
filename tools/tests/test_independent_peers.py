"""Synthetic examples of an offline agreement and a separate comparison."""

from contextlib import redirect_stderr
from copy import deepcopy
import hashlib
import io
import json
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from tools import independent_peers as comparison, peer_evidence as peers, peer_matrix as local

REVISION = "a" * 40
FIXTURE = b'["allow", "deny"]'
ENV = {"os": "test", "node": "v26", "rust": "rustc", "cargo": "cargo", "openssl": "OpenSSL 3.1.0"}


def example_plan():
    return {
        "schema": "gnap-peer-plan/1",
        "run": {
            "direction": ["client", "as"],
            "roles": {
                "client": {"owner": "davlgd", "repository": "github.com/davlgd/gnap",
                           "implementation": "gnap-client", "revision": REVISION},
                "as": {"owner": "example", "repository": "example.invalid/example/server",
                       "implementation": "example-as", "revision": "b" * 40},
            },
            "profile": "C.1 redirect, httpsig PS256, pinned issuer, identity only, pipes",
            "fixture": {"kind": "synthetic", "origin": "example.invalid/example/server/cases.json",
                        "revision": "b" * 40, "license": "CC0-1.0",
                        "sha256": hashlib.sha256(FIXTURE).hexdigest()},
            "environment": {"os": "example", "adapter_repository": "example.invalid/example/adapter",
                            "adapter_revision": "c" * 40},
            "commands": [["example-adapter", "--offline", "cases.json"]],
        },
        "expected": {"allow": "identity", "deny": "rejected"},
    }


def example_report(plan, pin):
    return {
        "schema": "gnap-peer-comparison/1",
        "plan_sha256": pin,
        "run": deepcopy(plan["run"]),
        "outcomes": {
            "allow": {"status": "observed", "actual": "identity", "difference": None},
            "deny": {"status": "observed", "actual": "rejected", "difference": None},
        },
    }


class ComparisonTests(unittest.TestCase):
    def setUp(self):
        self.reports = {key: peers.record(key, REVISION, "passed", ENV) for key in peers.SUITES}
        self.matrix = local.matrix(self.reports, REVISION, ENV)
        self.plan = example_plan()
        self.pin_plan()
        self.assertEqual(self.verify(), (True, {"observed": 2}))

    def pin_plan(self):
        self.raw = json.dumps(self.plan, ensure_ascii=False).encode()
        self.pin = hashlib.sha256(self.raw).hexdigest()
        self.report = example_report(self.plan, self.pin)

    def verify(self, fixture=FIXTURE):
        return comparison.verify(self.raw, self.pin, fixture, self.report, self.matrix, REVISION, ENV)

    def test_independent_sender(self):
        run = self.plan["run"]
        run["roles"]["as"], run["roles"]["client"] = run["roles"]["client"], run["roles"]["as"]
        run["roles"]["as"]["implementation"] = "gnap-as"
        run["roles"]["client"]["implementation"] = "example-client"
        self.pin_plan()
        self.assertEqual(self.verify(), (True, {"observed": 2}))

    def test_project_implementation_with_a_foreign_label(self):
        server = self.plan["run"]["roles"]["as"]
        server.update(owner="unrelated")
        self.pin_plan()
        with self.assertRaisesRegex(peers.EvidenceError, "repository and owner"):
            self.verify()
        server.update(repository="github.com/davlgd/gnap", implementation="c1_peer.mjs", revision=REVISION)
        self.pin_plan()
        with self.assertRaisesRegex(peers.EvidenceError, "repository and owner"):
            self.verify()
        server.update(repository="example.invalid/example/server", owner="example", revision="b" * 40)
        self.pin_plan()
        with self.assertRaisesRegex(peers.EvidenceError, "basename collides"):
            self.verify()
        server.update(implementation="example-as", revision=REVISION)
        self.pin_plan()
        with self.assertRaisesRegex(peers.EvidenceError, "project peer"):
            self.verify()

    def test_foreign_repository_with_project_owner(self):
        # Keep the independent implementation name and revision from the passing plan.
        self.plan["run"]["roles"]["as"].update(repository="example.invalid/davlgd/server", owner="davlgd")
        self.pin_plan()
        with self.assertRaisesRegex(peers.EvidenceError, "project peer"):
            self.verify()

    def test_project_paths_in_foreign_peer_names(self):
        for name in (r"tools\interop\c1_peer.mjs", "tools/interop/C1_PEER.MJS",
                     r"C:\src/identity\Client.MJS. ", " tools/interop/rs/files.mjs ",
                     "./cmd/bytes", "tools/interop/upstream/biscuit", r"cmd\ByTes", r"upstream\BiScUiT"):
            with self.subTest(name=name):
                self.plan["run"]["roles"]["as"]["implementation"] = name
                self.pin_plan()
                with self.assertRaisesRegex(peers.EvidenceError, "basename collides"):
                    self.verify()

    def test_project_control_executables_cannot_identify_an_independent_peer(self):
        for executable in ("identity_peer", "resource_servers", "jose_peer", "policy_peer",
                           "grant_peer", "proof_compare", "sunet.py", "discovery_peer",
                           "gnap-discovery-router", "bytes_peer", "interaction_peer", "interaction.py"):
            for name in (executable, f"examples/{executable.upper()}"):
                with self.subTest(name=name):
                    self.plan["run"]["roles"]["as"]["implementation"] = name
                    self.pin_plan()
                    with self.assertRaisesRegex(peers.EvidenceError, "basename collides"):
                        self.verify()

    def test_independent_implementation_name_collisions(self):
        for name, reason in (("as", "basename collides"), ("server/client", "basename collides"),
                             ("server/..", "empty implementation basename")):
            with self.subTest(name=name):
                self.plan["run"]["roles"]["as"]["implementation"] = name
                self.pin_plan()
                with self.assertRaisesRegex(peers.EvidenceError, reason):
                    self.verify()

    def test_role_aliases_even_with_matching_keys(self):
        for alias in ("client ", " client", "Client", "CLIENT", "other role"):
            with self.subTest(alias=alias):
                self.plan = example_plan()
                run = self.plan["run"]
                run["direction"][1] = alias
                run["roles"][alias] = run["roles"].pop("as")
                self.pin_plan()
                with self.assertRaisesRegex(peers.EvidenceError, "distinct ordered roles"):
                    self.verify()

    def test_environment_pins_adapter(self):
        env = self.plan["run"]["environment"]
        env["adapter_revision"] = "d" * 64
        self.pin_plan()
        self.assertEqual(self.verify(), (True, {"observed": 2}))
        for value in (None, "HEAD", "d" * 7, "0" * 40, "0" * 64):
            with self.subTest(value=value):
                if value is None:
                    del env["adapter_revision"]
                else:
                    env["adapter_revision"] = value
                self.pin_plan()
                with self.assertRaisesRegex(peers.EvidenceError, "adapter revision"):
                    self.verify()

    def test_adapter_repository_is_part_of_the_reviewed_run(self):
        env = self.report["run"]["environment"]
        env["adapter_repository"] = "example.invalid/example/other"
        self.assertEqual(self.cli(json.dumps(self.report)), (2, "run differs from reviewed plan\n"))

    def test_both_roles_project_owned(self):
        self.plan["run"]["roles"]["as"].update(
            owner="davlgd", repository="github.com/davlgd/gnap", implementation="c1_peer.mjs", revision=REVISION)
        self.pin_plan()
        with self.assertRaisesRegex(peers.EvidenceError, "one independent peer"):
            self.verify()

    def test_neither_role_project_owned(self):
        self.plan["run"]["roles"]["client"].update(
            owner="another", repository="example.invalid/another/client",
            implementation="another-client", revision="d" * 40)
        self.pin_plan()
        with self.assertRaisesRegex(peers.EvidenceError, "expected one project peer and one independent peer"):
            self.verify()

    def test_exact_plan_fields(self):
        for path, label in (((), "plan"), (("run",), "run"), (("run", "fixture"), "fixture"),
                            (("run", "roles", "as"), "peer"), (("run", "roles"), "roles")):
            with self.subTest(label=label):
                self.plan = example_plan()
                target = self.plan
                for key in path:
                    target = target[key]
                target["extra"] = deepcopy(self.plan["run"]["roles"]["as"])
                self.pin_plan()
                with self.assertRaisesRegex(peers.EvidenceError, f"unexpected fields in {label}"):
                    self.verify()
        self.plan = example_plan()
        del self.plan["run"]["roles"]["as"]
        self.pin_plan()
        with self.assertRaisesRegex(peers.EvidenceError, "unexpected fields in roles"):
            self.verify()

    def test_exact_report_fields(self):
        self.report["extra"] = "x"
        with self.assertRaisesRegex(peers.EvidenceError, "unexpected fields in comparison"):
            self.verify()
        self.report = example_report(self.plan, self.pin)
        self.report["outcomes"]["allow"]["extra"] = "x"
        with self.assertRaisesRegex(peers.EvidenceError, "unexpected fields in outcome"):
            self.verify()
        self.report = example_report(self.plan, self.pin)
        del self.report["outcomes"]["allow"]["difference"]
        with self.assertRaisesRegex(peers.EvidenceError, "unexpected fields in outcome"):
            self.verify()

    def test_binding_of_the_run(self):
        for key, value in (("direction", ["as", "client"]), ("profile", "different"),
                           ("environment", {}), ("commands", [["changed"]]), ("fixture", {})):
            with self.subTest(key=key):
                self.report = example_report(self.plan, self.pin)
                self.report["run"][key] = value
                with self.assertRaisesRegex(peers.EvidenceError, "run differs"):
                    self.verify()
        self.report = example_report(self.plan, self.pin)
        self.report["run"]["roles"]["as"]["owner"] = "other"
        with self.assertRaisesRegex(peers.EvidenceError, "run differs"):
            self.verify()

    def test_separate_plan_and_fixture(self):
        with self.assertRaisesRegex(peers.EvidenceError, "different fixture"):
            self.verify(fixture=FIXTURE + b" ")
        self.report["plan_sha256"] = "0" * 64
        with self.assertRaisesRegex(peers.EvidenceError, "comparison schema or plan digest"):
            self.verify()
        original = self.pin
        self.plan["run"]["direction"].reverse()
        self.pin_plan()
        self.pin = original
        self.report["plan_sha256"] = original
        with self.assertRaisesRegex(peers.EvidenceError, "reviewed digest"):
            self.verify()

    def test_empty_fixture_with_matching_digest(self):
        self.plan["run"]["fixture"]["sha256"] = hashlib.sha256(b"").hexdigest()
        self.pin_plan()
        with self.assertRaisesRegex(peers.EvidenceError, "empty or different fixture"):
            self.verify(fixture=b"")

    def test_wrong_report_schema_with_correct_digest(self):
        self.report["schema"] = "gnap-peer-comparison/2"
        with self.assertRaisesRegex(peers.EvidenceError, "comparison schema or plan digest"):
            self.verify()

    def test_local_directions_and_reports_still_required(self):
        self.assertIn("Third-party peer", self.matrix["unverified"])
        self.assertEqual(sum(len(row["checks"]) for row in self.matrix["directions"].values()), 35)
        self.matrix["directions"].pop("C.1 Rust client to Node AS")
        with self.assertRaisesRegex(peers.EvidenceError, "missing or inconsistent direction"):
            self.verify()
        self.reports.pop("c1-rust-client")
        self.matrix = local.matrix(self.reports, REVISION, ENV)
        self.assertEqual(self.verify(), (False, {"observed": 2}))

    def test_missing_and_nonmatching_cases(self):
        rows = self.report["outcomes"]
        del rows["deny"]
        self.assertEqual(self.verify(), (True, {"observed": 1, "missing": 1}))
        for status in ("missing", "unavailable", "unsupported", "mismatched"):
            with self.subTest(status=status):
                actual = "unexpected" if status == "mismatched" else None
                rows["deny"] = {"status": status, "actual": actual, "difference": "example reason"}
                self.assertEqual(self.verify(), (True, {"observed": 1, status: 1}))
        rows["extra"] = rows["deny"]
        with self.assertRaisesRegex(peers.EvidenceError, "unexpected case"):
            self.verify()

    def test_inconsistent_status(self):
        for status, actual, reason, error in (
            ("passed", "identity", None, "unknown outcome"),
            ("observed", "rejected", None, "disagrees"),
            ("observed", "identity", "example", "inconsistent difference"),
            ("mismatched", "", "example", "disagrees"),
            ("mismatched", "identity", "example", "disagrees"),
            ("unsupported", "identity", "example", "unexpected observation"),
            ("unavailable", None, "", "inconsistent difference"),
        ):
            with self.subTest(status=status, actual=actual):
                self.report["outcomes"]["allow"] = {"status": status, "actual": actual, "difference": reason}
                with self.assertRaisesRegex(peers.EvidenceError, error):
                    self.verify()

    def test_invalid_plans(self):
        for keys, value, reason in (
            (["schema"], "gnap-peer-plan/2", "versioned plan"),
            (["expected"], {}, "named cases"),
            (["expected"], ["allow"], "named cases"),
            (["expected"], {"": "identity"}, "named cases"),
            (["expected"], {"allow": 7}, "named cases"),
            (["run", "profile"], " ", "profile or environment"),
            (["run", "profile"], "C.1\n", "profile or environment"),
            (["run", "direction"], "as", "distinct ordered roles"),
            (["run", "direction"], ["client"], "distinct ordered roles"),
            (["run", "direction"], ["client", "as", "rs"], "distinct ordered roles"),
            (["run", "direction"], ["client", 7], "distinct ordered roles"),
            (["run", "direction"], ["client", "client"], "distinct ordered roles"),
            (["run", "roles", "client", "implementation"], "gnap-as", "project role or revision"),
            (["run", "roles", "client", "owner"], "davlgd/gnap", "repository and owner disagree"),
            (["run", "roles", "as", "repository"], "EXAMPLE.invalid/example/server", "repository and owner"),
            (["run", "roles", "as", "repository"], "../example/server", "repository and owner"),
            (["run", "roles", "as", "implementation"], ".", "empty implementation basename"),
            (["run", "roles", "as", "implementation"], "server\n", "invalid peer or revision"),
            (["run", "roles", "as", "implementation"], 5, "invalid peer or revision"),
            (["run", "roles", "client", "revision"], "c" * 40, "project role or revision"),
            (["run", "roles", "as", "revision"], "HEAD", "invalid peer or revision"),
            (["run", "roles", "as", "revision"], "0" * 40, "invalid peer or revision"),
            (["run", "commands"], ["shell"], "argument lists"),
            (["run", "commands"], {"adapter": []}, "argument lists"),
            (["run", "commands"], [], "argument lists"),
            (["run", "commands"], [[]], "argument lists"),
            (["run", "commands"], [["adapter", ""]], "argument lists"),
            (["run", "environment"], {}, "profile or environment"),
            (["run", "environment"], ["os"], "profile or environment"),
            (["run", "environment", "os"], 7, "profile or environment"),
            (["run", "environment"], {"adapter_revision": REVISION}, "profile or environment"),
            (["run", "environment"], {"os": "example", "adapter_revision": "c" * 40}, "adapter repository"),
            (["run", "environment", "adapter_repository"], "example.invalid/adapter", "adapter repository"),
            (["run", "environment", "adapter_repository"], "EXAMPLE.invalid/example/adapter", "adapter repository"),
            (["run", "environment", "adapter_repository"], "example.invalid/a/b/c", "adapter repository"),
            (["run", "environment", "adapter_repository"], "git..invalid/a/b", "adapter repository"),
            (["run", "environment", "adapter_repository"], "git.-invalid/a/b", "adapter repository"),
            (["run", "environment", "adapter_repository"], "git-.invalid/a/b", "adapter repository"),
            (["run", "fixture", "kind"], "live", "synthetic fixture"),
            (["run", "fixture", "origin"], "", "invalid synthetic fixture provenance"),
            (["run", "fixture", "license"], "", "invalid synthetic fixture provenance"),
            (["run", "fixture", "revision"], "HEAD", "invalid synthetic fixture provenance"),
        ):
            with self.subTest(keys=keys, value=value):
                self.plan = example_plan()
                source = self.plan
                for key in keys[:-1]:
                    source = source[key]
                source[keys[-1]] = value
                self.pin_plan()
                with self.assertRaisesRegex(peers.EvidenceError, reason):
                    self.verify()
                code, diagnostic = self.cli(json.dumps(self.report))
                self.assertEqual(code, 2)
                self.assertIn(reason, diagnostic)

    def cli(self, document, *, pin=None, matrix=None, initial_revision=REVISION,
            final_revision=REVISION, final_environment=ENV):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "plan").write_bytes(self.raw)
            (root / "fixture").write_bytes(FIXTURE)
            (root / "matrix").write_bytes(json.dumps(self.matrix).encode() if matrix is None else matrix)
            argv = ["independent_peers.py", "--plan", str(root / "plan"), "--sha256",
                    self.pin if pin is None else pin, "--fixture", str(root / "fixture"),
                    "--matrix", str(root / "matrix")]
            # The process locale must not determine how any JSON input is decoded.
            raw = document.encode() if isinstance(document, str) else document
            with (io.TextIOWrapper(io.BytesIO(raw), encoding="latin-1") as stdin,
                  patch.object(sys, "argv", argv), patch.object(sys, "stdin", stdin),
                  patch.object(sys, "path", sys.path.copy()),
                  patch.object(peers, "checkout", side_effect=[initial_revision, final_revision]),
                  patch.object(peers, "environment", side_effect=[ENV, final_environment]),
                  patch.object(peers.subprocess, "Popen") as process, redirect_stderr(io.StringIO()) as err):
                with self.assertRaises(SystemExit) as result:
                    runpy.run_path(comparison.__file__, run_name="__main__")
                process.assert_not_called()
                return result.exception.code, err.getvalue()

    def test_cli_uppercase_digest(self):
        upper = self.pin.upper()
        self.assertNotEqual(upper, self.pin)
        code, summary = self.cli(json.dumps(self.report), pin=upper)
        self.assertEqual(code, 0)
        self.assertIn("observed=2", summary)
        wrong = ("0" if upper[0] != "0" else "1") + upper[1:]
        self.assertEqual(self.cli(json.dumps(self.report), pin=wrong),
                         (2, "plan differs from reviewed digest\n"))

    def test_cli_decodes_json_bytes_independently_of_stdin_encoding(self):
        self.plan["run"]["profile"] = "Délégation"
        self.pin_plan()
        document = json.dumps(self.report, ensure_ascii=False)
        code, summary = self.cli(document.encode("utf-8"))
        self.assertEqual(code, 0)
        self.assertIn("observed=2", summary)
        self.assertEqual(self.cli(document.encode("latin-1")),
                         (2, "Invalid JSON or encoding in comparison\n"))

    def test_cli_names_the_invalid_json_input(self):
        report = json.dumps(self.report)
        for raw, reason in ((b'{"nested":{"key":1,"key":2}}', "duplicate field"),
                            (b'{', "Invalid JSON or encoding")):
            with self.subTest(reason=reason):
                self.assertEqual(self.cli(raw), (2, f"{reason} in comparison\n"))
                self.assertEqual(self.cli(report, matrix=raw), (2, f"{reason} in matrix\n"))
                with patch.object(self, "raw", raw):
                    self.assertEqual(self.cli(report, pin=hashlib.sha256(raw).hexdigest()),
                                     (2, f"{reason} in plan\n"))

    def test_cli_rejects_reversed_direction(self):
        self.report["run"]["direction"].reverse()
        self.assertEqual(self.cli(json.dumps(self.report)), (2, "run differs from reviewed plan\n"))

    def test_cli_rejects_swapped_peers(self):
        roles = self.report["run"]["roles"]
        roles["client"], roles["as"] = roles["as"], roles["client"]
        self.assertEqual(self.cli(json.dumps(self.report)), (2, "run differs from reviewed plan\n"))

    def test_cli_rejects_removed_local_direction(self):
        direction = "C.1 Rust client to Node AS"
        del self.matrix["directions"][direction]
        self.assertEqual(self.cli(json.dumps(self.report)),
                         (2, f"missing or inconsistent direction: {direction}\n"))

    def test_cli_checkout_failure(self):
        failure = subprocess.CalledProcessError(1, ["git", "rev-parse", "HEAD"])
        self.assertEqual(self.cli(json.dumps(self.report), initial_revision=failure),
                         (2, "Unable to read comparison inputs or checkout\n"))

    def test_cli_rechecks_revision_and_environment(self):
        for changed in ({"final_revision": "e" * 40}, {"final_environment": dict(ENV, node="other")}):
            with self.subTest(changed=changed):
                self.assertEqual(self.cli(json.dumps(self.report), **changed),
                                 (2, "checkout or environment changed during verification\n"))

    def test_cli_no_execution_and_separate_verdicts(self):
        code, summary = self.cli(json.dumps(self.report))
        self.assertEqual(code, 0)
        self.assertIn("observed=2", summary)
        self.assertNotIn("example-adapter", summary)
        self.assertNotIn("identity", summary)
        self.assertIn("cannot authenticate", summary)
        self.assertEqual(self.cli('{"run": {}, "run": {}}'), (2, "duplicate field in comparison\n"))
        row = self.report["outcomes"].pop("deny")
        code, summary = self.cli(json.dumps(self.report))
        self.assertEqual(code, 1)
        self.assertIn("missing=1", summary)
        self.report["outcomes"]["deny"] = row
        self.reports.pop("jose")
        self.matrix = local.matrix(self.reports, REVISION, ENV)
        code, summary = self.cli(json.dumps(self.report))
        self.assertEqual(code, 1)
        self.assertIn("Local matrix: incomplete", summary)


if __name__ == "__main__":
    unittest.main()
