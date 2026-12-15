"""Check the external contract runner's selection and failure reporting."""

from pathlib import Path
from subprocess import CompletedProcess
import unittest
from unittest.mock import patch

from tools import check_contracts as contracts
from tools.conformance_ledger import LedgerError


class ContractRun(unittest.TestCase):
    def test_selects_all_wire_cases_and_rejects_an_empty_result(self):
        names = contracts.WIRE
        self.assertEqual(len(set(names)), 5)
        self.assertEqual(sum(len(group) for _, group in contracts.ADAPTERS.values()), 9)
        result = CompletedProcess([], 0, stdout="running 0 tests\n")
        with patch.object(contracts.subprocess, "run", return_value=result) as invoke:
            with self.assertRaisesRegex(LedgerError, "test count"):
                contracts.run(Path("."), "wire", names)
        command = invoke.call_args.args[0]
        self.assertEqual(command[command.index("--exact") + 1:], list(names))
        self.assertEqual(command[command.index("--test") + 1], "wire")
        self.assertIn("--locked", command)

    def test_failure_names_the_case_without_repeating_assertion_data(self):
        name = contracts.WIRE[0]
        result = CompletedProcess([], 101, stdout=f"test {name} ... FAILED\nsynthetic detail\n")
        with patch.object(contracts.subprocess, "run", return_value=result):
            with self.assertRaises(SystemExit) as failure:
                contracts.run(Path("."), "wire", contracts.WIRE)
        self.assertIn(name, str(failure.exception))
        self.assertNotIn("synthetic detail", str(failure.exception))
