"""Reconcile local, upstream, unsupported and entirely open directions."""

from contextlib import redirect_stdout
from copy import deepcopy
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from tools import compare_directions as driver, compare_upstream as original
from tools import direction_inventory as inventory, direction_profiles as scope, peer_evidence as peers
from tools.tests.test_compare_directions import REVISION, TOOLS, VERSIONS, actual, matrix, spec


def prepare(profile, revision, args):
    if profile in driver.MODULES:
        return driver.build(profile, revision, spec(profile), VERSIONS, TOOLS)
    data = original.fixture(profile)
    return original.build(profile, revision, TOOLS, data), data


def replay(profile, pair, revision, args):
    raw, _ = pair
    fn = driver.comparison if profile in driver.MODULES else original.response
    return fn(json.loads(raw), original.digest(raw), actual(profile))


class GrantEnvironment(unittest.TestCase):
    def test_require_the_installed_grant_packages_before_accepting_a_plan(self):
        manifest = "a==1.0 --hash=sha256:" + "a" * 64 + "\n"
        probe = {"runtime": "CPython 3.13.18", "packages": {"a": "1.0"}, "files_sha256": "b" * 64}
        with patch.object(inventory, "checked_source", return_value=manifest), \
                patch.object(inventory, "options", return_value=("root", "grant-python")), \
                patch.object(original, "runtime", side_effect=lambda *a: TOOLS.copy()), \
                patch.object(original, "child", return_value=driver.encode(probe)) as child:
            data, _ = inventory.prepare(original.GRANT, REVISION, None)
            settings = json.loads(data)["run"]["environment"]
            commands = json.loads(data)["run"]["commands"]
            self.assertEqual(commands[0], ["python", "-IB", "tools/interop/upstream/interaction.py", "--runtime"])
            self.assertEqual(commands[1:], [original.SENDER, original.RECEIVER])
            legacy, _ = prepare(original.GRANT, REVISION, None)
            self.assertEqual(json.loads(legacy)["run"]["commands"], commands[1:])
            self.assertEqual(settings["requirements"], "a==1.0")
            self.assertEqual(settings["wheel_files_sha256"], "b" * 64)
            self.assertEqual(child.call_args.args[0][0], "grant-python")
            child.return_value = driver.encode({**probe, "files_sha256": "c" * 64})
            self.assertNotEqual(data, inventory.prepare(original.GRANT, REVISION, None)[0])
            for packages in ({}, {"a": "2.0"}, {"a": "1.0", "b": "1.0"}):
                child.return_value = driver.encode({**probe, "packages": packages})
                with self.subTest(packages=packages), self.assertRaisesRegex(peers.EvidenceError, "dependencies"):
                    inventory.prepare(original.GRANT, REVISION, None)


class DirectionInventory(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.object(inventory, "prepare", side_effect=prepare))
        self.prepared = inventory.prepare_all(REVISION, None)
        self.reports = {profile: replay(profile, pair, REVISION, None) for profile, pair in self.prepared.items()}

    def review(self):
        return inventory.inventory(self.prepared, self.reports, matrix(), REVISION, TOOLS)

    def test_inventory_keeps_unobserved_operations_and_separates_local_controls(self):
        result, passed = self.review()
        self.assertFalse(passed)
        self.assertEqual(len(result["local"]), 7)
        self.assertEqual(sum(len(x["checks"]) for x in result["local"].values()), 35)
        self.assertEqual(result["without_exchange"], [
            "grant issuance", "C.1 redirect and continuation", "C.2 push and continuation",
            "JOSE linked rotation", "Biscuit HTTP request with live status",
        ])
        rows = result["comparisons"]
        self.assertEqual(len(rows), 6)
        self.assertEqual([x["counts"]["observed"] for x in rows.values()], [5, 7, 4, 5, 10, 13])
        files = rows[scope.FILES]["operations"]
        self.assertEqual(files["resource authorizer discovery"], {"discovery": "observed", "authorization": "observed"})
        for key in ("introspection", "registration", "derivation"):
            self.assertEqual(files[key], {key: "unsupported"})
        self.assertEqual(set(files["local authorization control"]),
                         {"reference-discovery", "reference-introspection", "reference-authorization"})
        token = rows[scope.TOKEN]["operations"]
        self.assertEqual(token["live status"], {"live-status": "unsupported"})
        self.assertEqual(token["parent retirement"], {"retirement": "unsupported"})

    def test_a_missing_comparison_cannot_be_substituted(self):
        self.reports["new"] = self.reports.pop(scope.TOKEN)
        with self.assertRaisesRegex(peers.EvidenceError, "missing or unexpected"):
            self.review()

    def test_scope_keeps_coverage_even_if_size_matches(self):
        ops = deepcopy(inventory.OPERATIONS)
        ops[scope.FILES]["introspection"] = ("registration",)
        with patch.object(inventory, "OPERATIONS", ops), self.assertRaisesRegex(peers.EvidenceError, "overlapping"):
            inventory.prepare_all(REVISION, None)

    def test_assign_every_external_operation_and_local_control_to_the_right_cases(self):
        policy = "original-notes original-photo restricted-notes restricted-photo before-cutoff at-cutoff no-shorter-deadline"
        rows = self.review()[0]["comparisons"]
        expected = {
            original.GRANT: {"grant model": "grant missing-client scalar-actions", "grant proof": "httpsig unsigned"},
            original.BISCUIT: {"native file policy": policy},
            scope.CLIENT: {"AS discovery": "options options-query",
                           "local discovery controls": "extension-control endpoint-control"},
            scope.FILES: {"resource authorizer discovery": "discovery authorization",
                          "local authorization control": "reference-discovery reference-introspection reference-authorization",
                          "introspection": "introspection", "registration": "registration", "derivation": "derivation"},
            scope.INTERACTION: {"C.1 request model": "redirect-identity redirect-token",
                                "C.2 request model": "user_code-identity user_code-token user_code_uri-identity user_code_uri-token",
                                "finish helper": "rfc9635-default rfc9635-sha3-512 synthetic-default synthetic-sha3-512"},
            scope.TOKEN: {"Biscuit bytes": "parent-decode parent-verify restricted-decode restricted-verify notes-only-decode notes-only-verify",
                          "policy on received bytes": policy, "file proof": "possession",
                          "live status": "live-status", "parent retirement": "retirement"},
        }
        for profile, groups in expected.items():
            with self.subTest(profile=profile):
                actual_groups = rows[profile]["operations"]
                self.assertEqual({name: set(cases) for name, cases in actual_groups.items()},
                                 {name: set(keys.split()) for name, keys in groups.items()})

    def test_an_existing_local_control_cannot_replace_the_upstream_exchange(self):
        rows = self.reports[scope.FILES]["outcomes"]
        rows["introspection"] = rows.pop("reference-introspection")
        with self.assertRaisesRegex(peers.EvidenceError, "disagrees"):
            self.review()

    def test_a_refused_grant_cannot_claim_verified_proof(self):
        row = self.reports[original.GRANT]["outcomes"]["grant"]
        row.update(status="mismatched", actual="refused", difference="different decision")
        with self.assertRaisesRegex(peers.EvidenceError, "proof without accepted"):
            self.review()
        for case in ("httpsig", "unsigned"):
            self.reports[original.GRANT]["outcomes"][case].update(
                status="unsupported", actual=None, difference="receiver declined the grant model")
        self.assertEqual(self.review()[0]["comparisons"][original.GRANT]["counts"]["unsupported"], 2)

    def test_the_reference_read_requires_its_preceding_get_and_post(self):
        for case, reason in (("reference-discovery", "without discovery"),
                             ("reference-introspection", "without introspection"),
                             ("discovery", "discovery stop")):
            outcomes = deepcopy(self.reports[scope.FILES]["outcomes"])
            outcomes[case].update(status="missing", actual=None, difference="no result")
            with self.subTest(case=case), self.assertRaisesRegex(peers.EvidenceError, reason):
                scope.check_dependencies(scope.FILES, outcomes)

    def test_accepted_or_changed_grant_cannot_explain_unsupported_proofs(self):
        rows = self.reports[original.GRANT]["outcomes"]
        for key in ("httpsig", "unsigned"):
            rows[key].update(status="unsupported", actual=None, difference="receiver declined the grant model")
        for decision in ("accepted", "changed"):
            if decision == "changed":
                rows["grant"].update(status="mismatched", actual=decision, difference="different decision")
            with self.subTest(decision=decision), self.assertRaisesRegex(peers.EvidenceError, "unknown SUNET"):
                self.review()

    def test_a_mismatch_still_needs_a_decision_from_that_receiver_and_case(self):
        for profile, key, wrong, reason in (
                (original.GRANT, "httpsig", "accepted", "unknown SUNET"),
                (original.GRANT, "scalar-actions", "changed", "unknown SUNET"),
                (original.BISCUIT, "original-photo", "original notes policy allow", "unknown policy")):
            row = self.reports[profile]["outcomes"][key]
            saved = row.copy()
            row.update(status="mismatched", actual=wrong, difference="different decision")
            with self.subTest(case=key), self.assertRaisesRegex(peers.EvidenceError, reason):
                self.review()
            row.update(saved)
        self.assertEqual(self.review()[0]["comparisons"][original.GRANT]["counts"]["observed"], 5)

    def test_missing_case_and_incorrect_receiver_preserve_no_claim(self):
        report = self.reports[original.BISCUIT]
        row = report["outcomes"].pop("at-cutoff")
        with self.assertRaisesRegex(peers.EvidenceError, "operation omitted"):
            self.review()
        report["outcomes"]["at-cutoff"] = row
        report["run"]["roles"]["files"] = scope.SUNET
        with self.assertRaisesRegex(peers.EvidenceError, "run differs"):
            self.review()

    def test_digest_of_all_plans_and_new_directory_for_each_run(self):
        temp = Path(self.enterContext(tempfile.TemporaryDirectory()))
        folder, records = temp / "plans", temp / "results"
        (temp / "matrix.json").write_bytes(driver.encode(matrix()))
        self.enterContext(patch.object(inventory, "replay", side_effect=replay))
        self.enterContext(patch.object(peers, "checkout", return_value=REVISION))
        self.enterContext(patch.object(peers, "environment", return_value=TOOLS))

        def command(action, pin=None):
            argv = ["inventory", action, str(folder), "--router", "archive", "--sunet", "source",
                    "--grant-python", "python", "--interaction-python", "python"]
            if pin:
                argv += ["--matrix", str(temp / "matrix.json"), "--reports", str(records), "--sha256", pin]
            buf = io.BytesIO()
            with patch.object(sys, "argv", argv), redirect_stdout(io.TextIOWrapper(buf, write_through=True)) as output:
                rc = inventory.main()
                return rc, output.buffer.getvalue()

        rc, digest = command("plan")
        self.assertEqual(rc, 0)
        digest = digest.decode().strip()
        self.assertEqual(digest, original.digest((folder / "plans.json").read_bytes()))
        with self.assertRaisesRegex(peers.EvidenceError, "plan digest"):
            command("run", "0" * 64)
        self.assertFalse(records.exists())
        rc, output = command("run", digest)
        self.assertEqual(rc, 1)
        self.assertEqual(json.loads(output)["index_sha256"], digest)
        self.assertEqual(command("verify", digest), (rc, output))
        with self.assertRaises(FileExistsError):
            command("run", digest)
        case = records / "gnap-client-discovery.json"
        case.rename(records / "other.json")
        with self.assertRaisesRegex(peers.EvidenceError, "report inventory"):
            command("verify", digest)
        (records / "other.json").rename(case)
        (folder / "gnap-grant-model" / "fixture.json").write_bytes(b"{}")
        with self.assertRaisesRegex(peers.EvidenceError, "recipe changed"):
            command("verify", digest)
