"""Check the external contract runner's selection and failure reporting."""

from contextlib import redirect_stderr
from io import StringIO
from pathlib import Path
from subprocess import CompletedProcess
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from tools import check_contracts as contracts
from tools.conformance_ledger import LedgerError


class ContractRun(unittest.TestCase):
    def test_external_inventory_by_role(self):
        self.assertEqual(contracts.CONSUMERS, {
            "wire": contracts.WIRE,
            "calls": ("owned_messages_and_typed_errors",),
        })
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
