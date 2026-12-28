"""Check the external contract runner's selection and failure reporting."""

from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from pathlib import Path
from subprocess import CompletedProcess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from tools import check_contracts as contracts
from tools import check_consumers as imports
from tools.conformance_ledger import LedgerError

ORIGINAL = ("owned_messages_and_typed_errors",)
EXTENDED = ORIGINAL + (
    "roles::client_distinguishes_local_error_from_server_refusal",
    "roles::stale_grant_write_preserves_the_committed_extension",
    "roles::resource_distinguishes_outage_denial_and_authorized_content",
)
SESSION = EXTENDED + ("roles::a_partial_grant_sends_only_the_named_read",)
PREVIOUS = contracts.WIRE + ("the_024_reader_normalizes_non_object_fields",)
CURRENT = contracts.WIRE + ("present_response_fields_require_objects",)


class ContractRun(unittest.TestCase):
    def test_external_inventory_by_role(self):
        for version in ("0.7.0", "0.10.0", "0.17.0", "0.17.12"):
            self.assertEqual(contracts.consumers(version), {"wire": contracts.WIRE, "calls": ORIGINAL})
        for version in ("0.18.0", "0.18.1", "0.22.0", "0.23.0", "0.23.1"):
            self.assertEqual(contracts.consumers(version), {"wire": contracts.WIRE, "calls": EXTENDED})
        for version in ("0.24.0", "0.24.1", "0.24.12"):
            with self.subTest(version=version):
                self.assertEqual(contracts.consumers(version), {"wire": PREVIOUS, "calls": SESSION})
        for version in (None, "0.25.0", "0.25.1", "1.0.0"):
            self.assertEqual(contracts.consumers(version), {"wire": CURRENT, "calls": SESSION})
        self.assertCountEqual(contracts.WIRE, [
            "direct_and_facade_share_identity_and_extension_data",
            "detailed_start_has_an_independent_wire_oracle",
            "malformed_forms_are_distinct_from_unknown_values",
            "typed_errors_keep_codes_and_canonicalize_descriptions",
            "local_name_type_preserves_method",
        ])
        self.assertEqual(contracts.ADAPTERS, {
            "scenario": ("gnap-conformance", (
                "a_pending_grant_is_polled_until_the_operator_approves",
                "an_unanswered_or_denied_interaction_is_not_a_deviation",
                "an_interrupt_stops_the_scenario_before_its_next_step",
            )),
            "key_types": ("gnap-as", ("every_key_type_runs_a_grant_and_changes_to_every_other",)),
            "storage_failures": ("gnap-as", ("lost_commit_acknowledgement_cannot_reissue_an_approved_grant",)),
            "authorize": ("gnap-rs", (
                "policy_refusal_preserves_the_nonce_and_a_later_replay_is_refused",
                "network_status_mime_json_and_body_limits_are_redacted_unavailability",
            )),
            "id_token": ("gnap-subject", ("issuance_verification_and_redacted_identity_agree",)),
            "file_profile": ("gnap-biscuit", ("mint_attenuate_sign_authorize_then_revoke_parent",)),
        })

    def test_downstream_scenario_includes_its_reply_tests(self):
        def project(path, dependencies, features):
            imports.project(path, dependencies, features, seed_lock=b"")

        with tempfile.TemporaryDirectory() as work:
            for published in (None, "0.24.0"):
                with self.subTest(published=published):
                    path = Path(work) / (published or "workspace")
                    with (patch.object(contracts, "project", project),
                          patch.object(contracts, "resolved"), redirect_stdout(StringIO())):
                        contracts.prepare(path, published)
                    source = contracts.ROOT / "crates/gnap-conformance/tests"
                    for name in ("scenario.rs", "scenario/reply_shapes.rs"):
                        copy = path / "tests" / name
                        self.assertTrue(copy.is_file(), name)
                        self.assertEqual(copy.read_bytes(), (source / name).read_bytes())

    def test_selected_cargo_covers_resolution_and_each_binary(self):
        for version, toolchain, wire, expected in (
            (None, None, CURRENT, SESSION),
            ("0.17.0", "1.98.0", contracts.WIRE, ORIGINAL),
            ("0.18.0", "1.98.0", contracts.WIRE, EXTENDED),
            ("0.24.0", "1.98.0", PREVIOUS, SESSION),
        ):
            args = ["--published", version] if version else []
            if toolchain:
                args.extend(["--toolchain", toolchain])
            seen = []

            def prepare(path, selected):
                self.assertEqual(selected, version)
                seen.append(("prepare", imports.CARGO[1]))

            def run(path, target, cases, show_failures):
                self.assertFalse(show_failures)
                seen.append((target, contracts.CARGO[1], cases))

            saved = imports.CARGO.copy()
            with patch.object(contracts, "prepare", prepare), patch.object(contracts, "run", run):
                contracts.main(args)
            self.assertEqual(imports.CARGO, saved)
            cargo = "+" + (toolchain or "1.95.0")
            self.assertEqual(seen, [("prepare", cargo), ("wire", cargo, wire), ("calls", cargo, expected),
                                    *((target, cargo, cases) for target, (_, cases) in contracts.ADAPTERS.items())])

    def test_only_the_published_024_reader_uses_the_old_wire_contract(self):
        for cases in (PREVIOUS, CURRENT, contracts.WIRE):
            names = "\n".join(f"test {name} ... ok" for name in cases)
            result = CompletedProcess([], 0, stdout=(
                f"running {len(cases)} tests\n{names}\n\n"
                f"test result: ok. {len(cases)} passed; 0 failed; 0 ignored; 0 measured; "
                "0 filtered out; finished in 0.01s\n"
            ))
            with patch.object(contracts.subprocess, "run", return_value=result) as invoke, redirect_stdout(StringIO()):
                contracts.run(Path("."), "wire", cases)
                features = ["--features", "wire-024"] if cases == PREVIOUS else []
                self.assertEqual(invoke.call_args.args[0], [
                    *contracts.CARGO, "test", "--locked", *features, "--test", "wire",
                    "--", "--test-threads=1", "--exact", *cases,
                ])
                if cases != contracts.WIRE:
                    replacement = CURRENT if cases == PREVIOUS else PREVIOUS
                    result.stdout = result.stdout.replace(cases[-1], replacement[-1])
                    with self.assertRaisesRegex(LedgerError, "wire.*Wrong or missing SDK tests"):
                        contracts.run(Path("."), "wire", cases)

    def test_role_calls_are_opt_in_and_counted_by_exact_name(self):
        for cases, feature in ((ORIGINAL, None), (EXTENDED, "role-calls"), (SESSION, "session-calls")):
            names = "\n".join(f"test {name} ... ok" for name in cases)
            count = len(cases)
            output = (f"running {count} test{'s' if count > 1 else ''}\n{names}\n\n"
                      f"test result: ok. {count} passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; "
                      "finished in 0.01s\n")
            result = CompletedProcess([], 0, stdout=output)
            with patch.object(contracts.subprocess, "run", return_value=result) as invoke, redirect_stdout(StringIO()):
                contracts.run(Path("."), "calls", cases)
                features = ["--features", feature] if feature else []
                self.assertEqual(invoke.call_args.args[0], [
                    *contracts.CARGO, "test", "--locked", *features, "--test", "calls",
                    "--", "--test-threads=1", "--exact", *cases,
                ])
                result.stdout = output.replace(cases[-1], "unrelated")
                with self.assertRaisesRegex(LedgerError, "calls.*Wrong or missing SDK tests"):
                    contracts.run(Path("."), "calls", cases)

    def test_selects_all_wire_cases_and_rejects_an_empty_result(self):
        names = contracts.WIRE
        result = CompletedProcess([], 0, stdout="running 0 tests\n")
        with patch.object(contracts.subprocess, "run", return_value=result) as invoke:
            with self.assertRaisesRegex(LedgerError, "wire.*local_name_type.*test count"):
                contracts.run(Path("."), "wire", names)
        command = invoke.call_args.args[0]
        self.assertEqual(command[command.index("--exact") + 1:], list(names))
        self.assertEqual(command[command.index("--test") + 1], "wire")
        self.assertIn("--locked", command)

    def test_failure_names_the_case_without_repeating_assertion_data(self):
        name = contracts.WIRE[0]
        result = CompletedProcess([], 101, stdout=f"test {name} ... FAILED\nsynthetic detail\n")
        diagnostics = StringIO()
        with patch.object(contracts.subprocess, "run", return_value=result), redirect_stderr(diagnostics):
            with self.assertRaises(SystemExit) as failure:
                contracts.run(Path("."), "wire", contracts.WIRE)
            self.assertEqual(diagnostics.getvalue(), "")
            with self.assertRaises(SystemExit):
                contracts.run(Path("."), "wire", contracts.WIRE, show_failures=True)
            self.assertIn("synthetic detail", diagnostics.getvalue())
        self.assertIn(name, str(failure.exception))
        self.assertIn("--show-failures", str(failure.exception))
        self.assertNotIn("synthetic detail", str(failure.exception))


if __name__ == "__main__":
    unittest.main()
