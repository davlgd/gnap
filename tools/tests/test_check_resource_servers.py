"""Regression tests for the CI transcript checker."""

from importlib.util import module_from_spec, spec_from_file_location
import io
from pathlib import Path
import unittest

SPEC = spec_from_file_location(
    "check_resource_servers", Path(__file__).resolve().parents[1] / "check_resource_servers.py"
)
checker = module_from_spec(SPEC)
SPEC.loader.exec_module(checker)
LINES = checker.EXPECTED.splitlines(keepends=True)


class TranscriptTests(unittest.TestCase):
    def test_exact_transcript(self):
        output = io.BytesIO()
        checker.check(io.BytesIO(checker.EXPECTED), output)
        self.assertEqual(output.getvalue(), checker.EXPECTED)

    def test_flush_before_next_read(self):
        # Observe the underlying stream while the next line is still pending.
        sink = io.BytesIO()
        output = io.BufferedWriter(sink)
        source = io.BytesIO(checker.EXPECTED)

        class Input:
            def readline(inner, limit):
                self.assertEqual(sink.getvalue(), checker.EXPECTED[:source.tell()])
                return source.readline(limit)

            def read(inner, limit):
                self.assertEqual(sink.getvalue(), checker.EXPECTED)
                return source.read(limit)

        checker.check(Input(), output)

    def refused(self, data, index):
        output = io.BytesIO()
        with self.assertRaises(SystemExit) as caught:
            checker.check(io.BytesIO(data), output)
        self.assertEqual(output.getvalue(), b"".join(LINES[:index]))
        reason = (
            "Unexpected output after the last resource scenario"
            if index == len(LINES)
            else f"Unexpected or missing scenario output on line {index + 1}"
        )
        self.assertEqual(str(caught.exception), reason)

    def test_each_omission(self):
        for index in range(len(LINES)):
            with self.subTest(line=index + 1):
                self.refused(b"".join(LINES[:index] + LINES[index + 1:]), index)

    def test_changed_line(self):
        self.refused(checker.EXPECTED.replace(LINES[1], b"unrecognized data\n"), 1)

    def test_truncated_last_line(self):
        self.refused(checker.EXPECTED[:-1], len(LINES) - 1)

    def test_extra_output(self):
        self.refused(checker.EXPECTED + b"unrecognized data\n", len(LINES))
