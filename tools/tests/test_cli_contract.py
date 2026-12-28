"""Refuse superficially successful or contradictory CLI captures."""

from contextlib import redirect_stderr
import errno
from http.client import HTTPConnection, HTTPResponse, IncompleteRead
from io import StringIO
import json
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import MagicMock, patch
from urllib.parse import urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from tools import check_cli as cli


LITERALS = ["--rotate-key", "--read-only", "-V", "--access=read", "-r"]
FIRST, ROTATED = f"GNAP {cli.MARKER}-first", f"GNAP {cli.MARKER}-next"
MANAGE_FIRST, MANAGE_ROTATED = f"GNAP manage-{cli.MARKER}-first", f"GNAP manage-{cli.MARKER}-next"
SUCCESS_CALLS = [
    ("OPTIONS", "/as", None, ()),
    ("POST", "/as", ["read"], ()),
    ("GET", "/file", None, (FIRST,)),
    ("POST", "/manage", None, (MANAGE_FIRST,)),
    ("GET", "/file", None, (ROTATED,)),
    ("DELETE", "/manage", None, (MANAGE_ROTATED,)),
    ("GET", "/file", None, (ROTATED,)),
]
REFUSED_CALLS = [("POST", "/as", LITERALS, ())]
# Send exactly the first rejected line length, without trailing headers.
LONG_LINE = b"GET /" + b"x" * (65_537 - len(b"GET / HTTP/1.1\r\n")) + b" HTTP/1.1\r\n"


class CliContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.index = cli.idx.build()
        cls.saved = cli.parse((cli.ROOT / "compatibility/c1-0.8.0.json").read_text())

    def check(self, capture):
        cli.local(self.index, "c1", "0.8.0", capture)

    def test_published_example(self):
        with patch.dict(cli.profiles.DETAILS, c1="future wording"):
            cli.historical(self.saved)
            with self.assertRaisesRegex(cli.LedgerError, "finding details changed"):
                self.check(self.saved)
        report = json.loads(self.saved["stdout"])
        report["findings"][0]["detail"] += " changed"
        with self.assertRaisesRegex(cli.LedgerError, "differs from the published"):
            cli.historical(dict(self.saved, stdout=json.dumps(report)))

    def test_usage_and_version_require_the_exact_process_result(self):
        prefix = "import sys\nif sys.argv[1] == '--version':\n    print('gnap-conformance 0.8.0')\n    sys.exit(0)\n"
        error = "print('gnap-conformance: usage', file=sys.stderr)\n"
        with tempfile.TemporaryDirectory() as work:
            binary = Path(work) / "cli"
            for body, reason in [
                ("print('wrong version')", "Unexpected CLI version"),
                (prefix + error, "usage error"),
                (prefix + "sys.exit(2)", "usage error"),
                (prefix + error + "print('extra')\nsys.exit(2)", "usage error"),
                (prefix + "print(sys.argv)", "synthetic marker"),
                (prefix + "print(sys.argv, file=sys.stderr)", "synthetic marker"),
            ]:
                binary.write_text("#!/usr/bin/env python3\n" + body)
                binary.chmod(0o700)
                with self.subTest(body=body), self.assertRaisesRegex(cli.LedgerError, reason):
                    cli.usage(binary, work, "0.8.0")

    def test_timeout_identifies_only_the_command(self):
        timeout = subprocess.TimeoutExpired(["cli", "probe", cli.MARKER], cli.TIMEOUT)
        with patch.object(cli.subprocess, "run", side_effect=timeout), \
                self.assertRaisesRegex(cli.LedgerError, f"^probe: no exit within {cli.TIMEOUT} seconds$"):
            cli.execute("cli", ".", "probe", cli.MARKER)

    def test_terminal_waits_for_a_complete_prompt_within_one_deadline(self):
        child = MagicMock()
        child.poll.return_value = None
        prefix = b"Use a file for long lines. Press Ctrl-D."
        ready = ([child.stderr], [], [])
        with patch.object(cli.select, "select", return_value=ready) as wait, \
                patch.object(cli.time, "monotonic", side_effect=[0, 0, 1]), \
                patch.object(cli.os, "read", side_effect=[prefix, b"\n"]) as read:
            cli.terminal_prompt(child)
            self.assertEqual([c.args[-1] for c in wait.call_args_list], [cli.PROMPT_TIMEOUT, cli.PROMPT_TIMEOUT - 1])
            self.assertEqual([c.args[-1] for c in read.call_args_list],
                             [cli.MAX_PROMPT_BYTES, cli.MAX_PROMPT_BYTES - len(prefix)])
        with patch.object(cli.select, "select", return_value=ready), \
                patch.object(cli.time, "monotonic", side_effect=[0, 0, cli.PROMPT_TIMEOUT]), \
                patch.object(cli.os, "read", return_value=prefix), \
                self.assertRaisesRegex(cli.LedgerError, "Missing prompt"):
            cli.terminal_prompt(child)
        with patch.object(cli.select, "select", side_effect=[ready, ([], [], [])]), \
                patch.object(cli.os, "read", return_value=prefix), \
                self.assertRaisesRegex(cli.LedgerError, "Missing prompt"):
            cli.terminal_prompt(child)

    def test_terminal_requires_one_bounded_prompt_from_a_running_command(self):
        child = MagicMock()
        child.poll.return_value = None
        exact = b"Use a file for long lines. Press Ctrl-D.".ljust(cli.MAX_PROMPT_BYTES - 1) + b"\n"
        with patch.object(cli.select, "select", return_value=([child.stderr], [], [])):
            with patch.object(cli.os, "read", return_value=exact):
                cli.terminal_prompt(child)
            for output, reason in [
                (b"", "Incomplete"),
                (exact.rstrip(b"\n") + b" ", "too long"),
                (b"\n", "end-of-file"),
                (b"file for long lines\n", "end-of-file"),
                (b"Ctrl-D\nfile for long lines\n", "end-of-file"),
                (b"Ctrl-D file for long lines\nextra", "end-of-file"),
                (b"Ctrl-D file\n", "recommend a file"),
                (b"Ctrl-D long lines\n", "recommend a file"),
            ]:
                with self.subTest(reason=reason), patch.object(cli.os, "read", side_effect=[output, b""]), \
                        self.assertRaisesRegex(cli.LedgerError, reason):
                    cli.terminal_prompt(child)
            child.poll.return_value = 0
            with patch.object(cli.os, "read", return_value=exact), self.assertRaisesRegex(cli.LedgerError, "exited"):
                cli.terminal_prompt(child)

    def test_terminal_writer_handles_partial_writes_and_one_eof(self):
        child = MagicMock()
        child.poll.return_value = None
        ready = ([], [7], [])
        with patch.object(cli.select, "select", return_value=ready) as wait, \
                patch.object(cli.time, "monotonic", side_effect=[0, 0, 1, 2]), \
                patch.object(cli.os, "write", side_effect=[BlockingIOError(), 2, 1]) as write:
            cli.terminal_write(7, child, b"{\n")
        self.assertEqual([c.args for c in wait.call_args_list],
                         [([child.stderr], [7], [], cli.TIMEOUT - n) for n in range(3)])
        self.assertEqual([bytes(c.args[1]) for c in write.call_args_list], [b"{\n\x04", b"{\n\x04", b"\x04"])

    def test_terminal_writer_stops_on_a_stalled_or_closed_terminal(self):
        child = MagicMock()
        child.poll.return_value = None
        ready = ([], [7], [])
        for result, reason in [(([child.stderr], [], []), "before terminal EOF"),
                               (([], [], []), "Timed out writing")]:
            with patch.object(cli.select, "select", return_value=result), \
                    patch.object(cli.os, "write", side_effect=AssertionError("write before terminal was ready")), \
                    self.assertRaisesRegex(cli.LedgerError, reason):
                cli.terminal_write(7, child, b"{\n")
        with patch.object(cli.select, "select", return_value=ready), \
                patch.object(cli.time, "monotonic", side_effect=[0, 0, cli.TIMEOUT]), \
                patch.object(cli.os, "write", side_effect=[1, 2]), self.assertRaisesRegex(cli.LedgerError, "Timed out writing"):
            cli.terminal_write(7, child, b"{\n")
        with patch.object(cli.select, "select", return_value=ready), patch.object(cli.os, "write", side_effect=[0, 3]), \
                self.assertRaisesRegex(cli.LedgerError, "Incomplete terminal write"):
            cli.terminal_write(7, child, b"{\n")
        child.poll.return_value = 2
        with self.assertRaisesRegex(cli.LedgerError, "Process exited"):
            cli.terminal_write(7, child, b"{\n")

    def test_terminal_requires_utf8_json(self):
        body = '{"kind":"grant_response","n":1}'
        self.assertEqual(cli.terminal_report(body.encode()), json.loads(body))
        invalid = [body.encode("utf-16"), body.encode("utf-32"), b"\xff"]
        invalid.extend(body.replace("1", literal).encode() for literal in ("NaN", "Infinity", "-Infinity"))
        for data in invalid:
            with self.subTest(data=data), self.assertRaisesRegex(cli.LedgerError, "invalid JSON report"):
                cli.terminal_report(data)

    @unittest.skipUnless(hasattr(cli.os, "openpty"), "needs a pseudo-terminal")
    def test_terminal_timeout_reports_eof_and_stops_the_process(self):
        with patch.object(cli.subprocess, "Popen") as start, \
                patch.object(cli, "terminal_prompt"), patch.object(cli, "terminal_write"):
            child = start.return_value.__enter__.return_value
            child.poll.return_value = None
            child.communicate.side_effect = subprocess.TimeoutExpired([cli.MARKER], cli.TIMEOUT)
            with self.assertRaisesRegex(cli.LedgerError, f"^analyze: no exit within {cli.TIMEOUT} seconds of terminal EOF$"):
                cli.terminal_import("cli", ".")
            child.communicate.assert_called_once_with(timeout=cli.TIMEOUT)
            child.kill.assert_called_once_with()

    @unittest.skipUnless(hasattr(cli.os, "openpty"), "needs a pseudo-terminal")
    def test_terminal_check_requires_all_input_to_be_consumed(self):
        with patch.object(cli.subprocess, "Popen") as start, patch.object(cli, "terminal_prompt"), \
                patch.object(cli, "terminal_write") as write:
            child = start.return_value.__enter__.return_value
            child.poll.return_value = 2
            child.communicate.return_value = (b"", b"")

            def leave_input(master, _, data):
                slave = start.call_args.kwargs["stdin"]
                self.assertEqual(cli.os.write(master, data), len(data))
                self.assertEqual(cli.select.select([slave], [], [], 5)[0], [slave])

            write.side_effect = leave_input
            with self.assertRaisesRegex(cli.LedgerError, "Unread terminal input"):
                cli.terminal_session("cli", ".", b"{\n")

    def test_terminal_refusals_require_the_exit_code_empty_stdout_and_exact_reason(self):
        large = b"gnap-conformance: import envelope exceeds 65536 bytes"
        invalid = b"gnap-conformance: invalid import envelope. Use a known kind and a body string."
        with patch.object(cli, "terminal_session", side_effect=[(2, b"", large), (2, b"", invalid)]) as run:
            cli.terminal_refusals("cli", ".")
            long, short = [call.args[-1] for call in run.call_args_list]
            self.assertGreater(len(long), 65_536)
            self.assertTrue(long.endswith(b"\n") and long.isspace())
            self.assertLess(max(map(len, long.splitlines())), 128)
            self.assertEqual(short, b"{\n")
        for result in [(0, b"", large), (1, b"", large), (2, b"{}", large), (2, b"", invalid),
                       (2, b"", large + b"x")]:
            with self.subTest(result=result), patch.object(cli, "terminal_session", side_effect=[result, (2, b"", invalid)]), \
                    self.assertRaisesRegex(cli.LedgerError, "Expected a terminal refusal"):
                cli.terminal_refusals("cli", ".")

    @unittest.skipUnless(hasattr(cli.os, "openpty"), "needs a pseudo-terminal")
    def test_terminal_check_requires_the_warning_and_import_report(self):
        prompt = "Use a file for long lines. Press Ctrl-D to finish."
        report = '{"kind":"grant_response"}'
        with tempfile.TemporaryDirectory() as work:
            binary = Path(work) / "cli"

            def run(message, output, extra="", code=0):
                binary.write_text(
                    "#!/usr/bin/env python3\nimport sys\n"
                    f"print({message!r}, file=sys.stderr, flush=True)\n"
                    "assert sys.stdin.isatty() and sys.stdin.read().endswith('}\\n')\n"
                    f"sys.stderr.write({extra!r})\n"
                    f"print({output!r})\n"
                    f"sys.exit({code})\n"
                )
                binary.chmod(0o700)
                cli.terminal_import(binary, work)

            run(prompt, report)
            for code in (1, 2):
                with self.subTest(code=code), self.assertRaisesRegex(cli.LedgerError, "Expected the import report"):
                    run(prompt, report, code=code)
            with self.assertRaisesRegex(cli.LedgerError, "Unexpected stderr"):
                run(prompt, report, "extra")
            for message, output, reason in [
                ("Press Ctrl-D.", report, "recommend a file"),
                (prompt, "{", "invalid JSON report"),
                (prompt, '{"kind":"a","kind":"grant_response"}', "invalid JSON report"),
                (prompt, '{"kind":"grant_response","n":NaN}', "invalid JSON report"),
                (prompt, "[]", "Expected the import report"),
                (prompt, "{}", "Expected the import report"),
                (prompt, '{"kind":"grant_request"}', "Expected the import report"),
            ]:
                with self.subTest(message=message, output=output), self.assertRaisesRegex(cli.LedgerError, reason):
                    run(message, output)

    def send_extra(self, port, raw, status):
        with socket.create_connection(("127.0.0.1", port), timeout=5) as client:
            client.sendall(raw)
            if status == "closed":
                self.assertEqual(client.recv(1), b"")
                return
            client.shutdown(socket.SHUT_WR)
            if not raw:
                self.assertEqual(client.recv(1), b"")
                return
            if status is None:
                return  # Exit without consuming the reply.
            with HTTPResponse(client) as response:
                response.begin()
                self.assertEqual(response.status, status)
                response.read()

    def drive_probe(self, requests, headers, extra=None):
        def send(command, url, *_):
            target = urlsplit(url)
            for method, path, body in requests:
                client = HTTPConnection(target.hostname, target.port, timeout=5)
                try:
                    client.request(method, path, body, headers=headers)
                    client.getresponse().read()
                finally:
                    client.close()
            if extra is not None:
                self.send_extra(target.port, *extra)
            report = dict(self.network_report(command), target=url)
            return dict(self.saved, exit=1, stdout=json.dumps(report))

        cli.probe(send, "0.8.0")

    def test_probe_counts_all_requests_including_other_methods(self):
        expected = {"Content-Type": "application/json", "Accept": "application/json"}
        post = ("POST", "/tx", b"{")
        self.drive_probe([post], expected)
        with self.assertRaisesRegex(cli.LedgerError, "one fixed probe"):
            self.drive_probe([post], expected, extra=(LONG_LINE, 414))
        for requests in ([], [post, post], [("OPTIONS", "/tx", None), post], [post, ("GET", "/tx", None)],
                         [("POST", "/other", b"{")], [("POST", "/tx", b"{}")]):
            with self.subTest(requests=requests), self.assertRaisesRegex(cli.LedgerError, "one fixed probe"):
                self.drive_probe(requests, expected)
        for name in expected:
            for value in (None, "text/plain", "duplicate"):
                headers = expected.copy()
                if value is None:
                    del headers[name]
                elif value == "duplicate":
                    headers[name.lower()] = expected[name]
                else:
                    headers[name] = value
                with self.subTest(name=name, value=value), self.assertRaisesRegex(cli.LedgerError, "one fixed probe"):
                    self.drive_probe([post], headers)

    def test_probe_reports_failure_on_an_accepted_incomplete_extra_request(self):
        setup = cli.SyntheticPeer.setup
        partial = b"POST /"

        def inject(peer):
            setup(peer)
            if peer.server.observed:
                def interrupted(*args):
                    received.append(peer.rfile.read(len(partial)) == partial)
                    raise error(cli.MARKER)

                peer.rfile.readline = interrupted

        post = [("POST", "/tx", b"{")]
        headers = {"Content-Type": "application/json", "Accept": "application/json"}
        self.drive_probe(post, headers)
        for error in (TimeoutError, ValueError):
            received, errors = [], StringIO()
            with self.subTest(error=error.__name__), patch.object(cli.SyntheticPeer, "setup", inject), \
                    redirect_stderr(errors), self.assertRaisesRegex(cli.LedgerError, "^Probe fixture failed$"):
                self.drive_probe(post, headers, extra=(partial, "closed"))
            self.assertEqual(received, [True])
            self.assertFalse(bool(errors.getvalue()), "Probe handler wrote diagnostics")

    def test_probe_rejects_malformed_or_truncated_lengths_as_request_mismatches(self):
        prefix = (b"POST /tx HTTP/1.1\r\nContent-Type: application/json\r\n"
                  b"Accept: application/json\r\nContent-Length: ")
        self.drive_probe([], {}, extra=(prefix + b"1\r\n\r\n{", 200))
        for length in (b"bad", b"-1", b"1\r\nContent-Length: 1", b"65537", b"9" * 24, b"2"):
            errors = StringIO()
            with self.subTest(length=length), redirect_stderr(errors), self.assertRaisesRegex(
                    cli.LedgerError, "^Expected one fixed probe$"):
                self.drive_probe([], {}, extra=(prefix + length + b"\r\n\r\n{", 400))
            self.assertFalse(bool(errors.getvalue()), "Probe handler wrote diagnostics")

    def test_bad_live_output_names_command_and_status_only(self):
        for stdout in ("", cli.MARKER, '{"x":0,"x":1}'):
            capture = {"exit": 2, "stdout": stdout, "stderr": cli.MARKER}
            with self.subTest(stdout=stdout), patch.object(cli, "execute", return_value=capture), \
                    self.assertRaises(cli.LedgerError) as failure:
                cli.live("cli", ".", "discover")
            self.assertEqual(str(failure.exception), "discover: invalid JSON report (exit 2)")

    def test_only_live_json_must_match_the_invocation_window(self):
        for started in (99, 100, 101, 102, 103, 100.0):
            capture = {"stdout": json.dumps({"started": started})}
            with self.subTest(started=started), patch.object(cli, "execute", return_value=capture), \
                    patch.object(cli.time, "time", side_effect=[100.9, 102.1]):
                if type(started) is int and started in (100, 101, 102):
                    self.assertIs(cli.live("cli", ".", "c1"), capture)
                else:
                    with self.assertRaisesRegex(cli.LedgerError, "c1: start time outside invocation"):
                        cli.live("cli", ".", "c1")

    def test_verify_names_the_failure_without_printing_the_capture(self):
        report = json.loads(self.saved["stdout"])
        report["schema"] = cli.MARKER
        with tempfile.TemporaryDirectory() as work:
            path = Path(work) / "capture.json"
            path.write_text(json.dumps(dict(self.saved, stdout=json.dumps(report))))
            result = subprocess.run([sys.executable, "-B", cli.__file__, "--verify", path],
                                    cwd=work, text=True, capture_output=True)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout, "")
        self.assertEqual(result.stderr, "CLI check failed: C.1 output differs from the published 0.8.0 example\n")

    def test_reports_require_the_right_schema_producer_and_findings(self):
        for field, value, reason in [
            ("schema", "gnap-conformance/2", "wrong schema"),
            ("version", "0.3.0", "wrong version"),
            ("findings", [], "missing findings"),
            ("scope", "all commands", "wrong scope"),
        ]:
            with self.subTest(field=field), self.assertRaisesRegex(cli.LedgerError, reason):
                report = json.loads(self.saved["stdout"])
                report[field] = value
                self.check(dict(self.saved, stdout=json.dumps(report)))

    def test_green_summary_with_a_failed_check_is_not_success(self):
        report = json.loads(self.saved["stdout"])
        report["findings"][0]["outcome"] = "failed"
        self.assertEqual(report["summary"]["passed"], 36)
        with self.assertRaisesRegex(cli.LedgerError, "c1-allow-client-start: expected passed"):
            self.check(dict(self.saved, stdout=json.dumps(report)))

    def test_capture_requires_matching_status_and_streams(self):
        for change, reason in (({"exit": 1}, "process status"), ({"exit": False}, "process status"),
                               ({"stderr": "warning"}, "Unexpected streams"),
                               ({"stdout": ""}, "invalid JSON"), ({"stdout": self.saved["stdout"] + "{}"}, "invalid JSON")):
            with self.subTest(change=list(change)), self.assertRaisesRegex(cli.LedgerError, reason):
                self.check(dict(self.saved, **change))
            with self.assertRaisesRegex(cli.LedgerError, reason if "stdout" not in change else "differs"):
                cli.historical(dict(self.saved, **change))

    def network_report(self, command="discover"):
        report = json.loads(self.saved["stdout"])
        report.update(command=command, target="http://127.0.0.1:1234/tx", scope=(
            "Selected checks only, each scoped by its detail. Passing them is not GNAP conformance "
            "or certification, and a failure is a deviation from the stated expectation, "
            "which its reference qualifies."
        ))
        results = {
            "discover": {"inconclusive": ["discovery-exchange"]},
            "probe": {"failed": ["malformed-request-gnap-error-only", "malformed-request-http-4xx",
                                 "error-response-json", "error-response-no-store"],
                      "skipped": ["known-error-code", "authenticated-flow"]},
            "lifecycle": {"inconclusive": ["key-rotation", "grant-request"],
                          "skipped": ["token-issued", "resource-access", "token-rotation",
                                      "resource-access-before-revocation", "token-revocation",
                                      "revoked-token-refused"]},
        }[command]
        if command == "lifecycle":
            report["profile"] = {"proof": "httpsig", "alg": "ES256", "access": 1,
                                 "resource": True, "rotate_key": True, "wait": 0}
        report["findings"] = [
            {"id": name, "outcome": outcome, "reference": "fixture", "detail": "fixture"}
            for outcome, names in results.items() for name in names
        ]
        report["summary"] = {key: len(results.get(key, [])) for key in cli.OUTCOMES}
        return report

    def network(self, report, status=2):
        capture = dict(self.saved, exit=status, stdout=json.dumps(report))
        cli.network(capture, "0.8.0", report["command"], report["target"], status)

    def drive_lifecycle(self, case, calls, *, allow_disconnect=False, on_issue=None, extra=None):
        """Keep the CLI report valid while varying the actual HTTP exchange."""
        def fake_run(command, url, *args):
            target = urlsplit(url)
            self.assertEqual((command, target.scheme, target.hostname, target.path),
                             ("lifecycle", "http", "127.0.0.1", "/as"))
            options = ("--allow-loopback-http", "--json", "--wait", "0")
            if case == "success":
                options += ("--access", "read", "--rotate-key", "--resource", url[:-3] + "/file")
            else:
                options += tuple("--access=" + item for item in LITERALS)
            self.assertEqual(args, options)
            for method, path, access, values in calls:
                body = json.dumps({"access_token": {"access": access}}).encode() if access is not None else b""
                client = HTTPConnection("127.0.0.1", target.port, timeout=5)
                try:
                    client.putrequest(method, path)
                    for value in values:
                        client.putheader("Authorization", value)
                    client.putheader("Content-Length", str(len(body)))
                    client.endheaders(body)
                    with client.getresponse() as response:
                        if path != "/file":
                            data = response.read()
                            if on_issue and method == "POST" and response.status == 200:
                                on_issue(json.loads(data)["access_token"])
                except (ConnectionError, IncompleteRead):
                    if not allow_disconnect:
                        raise
                finally:
                    client.close()
            if extra is not None:
                self.send_extra(target.port, *extra)
            report = dict(self.network_report(command), target=url)
            if case == "invalid_client":
                report["profile"].update(access=5, resource=False, rotate_key=False)
            observations = cli.SUCCESS if case == "success" else cli.INVALID_CLIENT
            report["findings"] = [{"id": name, "outcome": outcome, "reference": "fixture",
                                   "detail": "fixture"} for name, outcome in observations.items()]
            report["summary"] = {key: list(observations.values()).count(key) for key in cli.OUTCOMES}
            return {"exit": 0 if case == "success" else 2, "stdout": json.dumps(report), "stderr": ""}

        cli.lifecycle(fake_run, "0.8.0", case)

    def test_lifecycle_counts_and_orders_actual_requests(self):
        for case, calls in (("success", SUCCESS_CALLS), ("invalid_client", REFUSED_CALLS)):
            self.drive_lifecycle(case, calls)
            method, path, access, values = calls[-1]
            for label, changed in (
                ("absent", []),
                ("extra", calls + calls[-1:]),
                ("path", calls[:-1] + [(method, "/other", access, values)]),
                ("method", calls[:-1] + [("OPTIONS", path, access, values)]),
            ):
                with self.subTest(case=case, change=label), self.assertRaisesRegex(
                        cli.LedgerError, f"^{case}: unexpected lifecycle requests$"):
                    self.drive_lifecycle(case, changed)
        for calls in (SUCCESS_CALLS[:-1], [*SUCCESS_CALLS[:2], SUCCESS_CALLS[3], SUCCESS_CALLS[2],
                                          *SUCCESS_CALLS[4:]]):
            with self.assertRaisesRegex(cli.LedgerError, "success: unexpected lifecycle requests"):
                self.drive_lifecycle("success", calls)

    def test_lifecycle_counts_each_extra_request_line_once(self):
        class RecordingServer(cli.FixtureServer):
            def server_close(self):
                observed.extend(self.observed)
                super().server_close()

        with patch.object(cli, "FixtureServer", RecordingServer):
            for raw, status in (
                (LONG_LINE, 414),
                (LONG_LINE.replace(b"x", b"", 1) + b"\r\n", 400),
                (b"PATCH /as HTTP/1.1\r\n\r\n", 501),
            ):
                observed = []
                with self.subTest(status=status), self.assertRaisesRegex(
                        cli.LedgerError, "^success: unexpected lifecycle requests$"):
                    self.drive_lifecycle("success", SUCCESS_CALLS, extra=(raw, status))
                self.assertEqual(observed, [True] * 7 + [False])
            observed = []
            self.drive_lifecycle("success", SUCCESS_CALLS, extra=(b"", None))
            self.assertEqual(observed, [True] * 7)

    def test_queued_requests_without_a_reply_still_invalidate_both_reports(self):
        def serve_script(peer, _interval):
            # Leave the last connection in the real listen queue. No sleep
            # or race between the client and serve_forever decides this test.
            peer.timeout = 5
            for _ in range(len(peer.script) if hasattr(peer, "script") else 1):
                peer.handle_request()

        extra = (b"GET /extra HTTP/1.1\r\nHost: localhost\r\n\r\n", None)
        post = [("POST", "/tx", b"{")]
        headers = {"Content-Type": "application/json", "Accept": "application/json"}
        with patch.object(cli.HTTPServer, "serve_forever", serve_script), \
                patch.object(cli.HTTPServer, "shutdown", return_value=None):
            self.drive_probe(post, headers)
            with self.subTest(case="probe"), self.assertRaisesRegex(
                    cli.LedgerError, "^Expected one fixed probe$"):
                self.drive_probe(post, headers, extra=extra)
            for case, calls in (("success", SUCCESS_CALLS), ("invalid_client", REFUSED_CALLS)):
                self.drive_lifecycle(case, calls)
                with self.subTest(case=case), self.assertRaisesRegex(
                        cli.LedgerError, f"^{case}: unexpected lifecycle requests$"):
                    self.drive_lifecycle(case, calls, extra=extra)

    def test_backlog_ignores_only_bounded_clean_disconnects(self):
        for count, last, pending in (
            (16, BlockingIOError(), False),
            (17, BlockingIOError(), True),
            (1, (MagicMock(), None), True),
            (0, OSError(), True),
        ):
            peer = MagicMock()
            closed = MagicMock()
            closed.recv.return_value = b""
            if isinstance(last, tuple):
                last[0].recv.side_effect = BlockingIOError()
            peer.socket.accept.side_effect = [(closed, None)] * count + [last]
            with self.subTest(disconnects=count):
                self.assertIs(cli.pending_request(peer), pending)
                peer.socket.setblocking.assert_called_once_with(False)
                self.assertLessEqual(peer.socket.accept.call_count, 17)
                if count:
                    closed.setblocking.assert_called_with(False)
                    self.assertEqual(closed.__exit__.call_count, count)

    def test_lifecycle_fixture_body_length(self):
        length = cli.LifecyclePeer.body_length
        self.assertEqual(length(["0"]), 0)
        self.assertEqual(length(["065536"]), 65536)
        for values in (["65537"], ["9" * 5000], ["-1"], ["٠"], ["bad"], ["2", "2"]):
            self.assertIsNone(length(values))

    def test_malformed_grant_calls_are_request_mismatches(self):
        def fake_run(command, url, *args):
            for body, lengths in calls:
                client = HTTPConnection("127.0.0.1", urlsplit(url).port, timeout=5)
                try:
                    client.putrequest("POST", "/as")
                    for length in lengths:
                        client.putheader("Content-Length", length)
                    client.endheaders(body)
                    if body and lengths == [str(len(body) + 1)]:
                        client.sock.shutdown(socket.SHUT_WR)
                    with client.getresponse() as response:
                        self.assertEqual(response.status, 400)
                        response.read()
                finally:
                    client.close()
            return {}

        valid = json.dumps({"access_token": {"access": LITERALS}}).encode()
        malformed = [
            b"", b"{", b"[]", b"{}", b'{"access_token":null}', b'{"access_token":[]}',
            b'{"access_token":"read"}', b'{"access_token":{}}',
            b'{"access_token":{},"access_token":{}}',
        ]
        for body in malformed:
            calls = [(body, [str(len(body))])]
            with self.subTest(body=body), self.assertRaisesRegex(
                    cli.LedgerError, "^invalid_client: unexpected lifecycle requests$"):
                cli.lifecycle(fake_run, "0.8.0", "invalid_client")
        for body, lengths in ((b"", ["bad"]), (b"", ["-1"]), (b"", ["0", "0"]),
                              (b"", ["65537"]), (b"", ["9" * 24]), (valid, [str(len(valid) + 1)])):
            calls = [(body, lengths)]
            with self.subTest(lengths=lengths), self.assertRaisesRegex(
                    cli.LedgerError, "^invalid_client: unexpected lifecycle requests$"):
                cli.lifecycle(fake_run, "0.8.0", "invalid_client")
        calls = [(valid, [str(len(valid))]), (b"{", ["1"])]
        with patch.object(cli, "parse", wraps=cli.parse) as parse, self.assertRaisesRegex(
                cli.LedgerError, "^invalid_client: unexpected lifecycle requests$"):
            cli.lifecycle(fake_run, "0.8.0", "invalid_client")
        parse.assert_called_once_with(valid)

    def test_lifecycle_preserves_access_lists_including_literal_options(self):
        for case, calls, index, changed in (
            ("success", SUCCESS_CALLS, 1, ["write"]),
            ("invalid_client", REFUSED_CALLS, 0, LITERALS[1:]),
            ("invalid_client", REFUSED_CALLS, 0, list(reversed(LITERALS))),
            ("invalid_client", REFUSED_CALLS, 0, ["rotate-key", *LITERALS[1:]]),
        ):
            requests = list(calls)
            requests[index] = ("POST", "/as", changed, ())
            with self.subTest(case=case, count=len(changed)), self.assertRaisesRegex(
                    cli.LedgerError, f"^{case}: unexpected lifecycle requests$"):
                self.drive_lifecycle(case, requests)

    def test_lifecycle_checks_each_synthetic_authorization_before_and_after_rotation(self):
        for case, calls in (("success", SUCCESS_CALLS), ("invalid_client", REFUSED_CALLS)):
            for index, (method, path, access, values) in enumerate(calls):
                first, next_value = ((MANAGE_FIRST, MANAGE_ROTATED) if path == "/manage"
                                     else (FIRST, ROTATED))
                other = (next_value,) if values == (first,) else (first,)
                changes = [("unexpected", other)] if not values else [
                    ("wrong", other), ("missing", ()), ("duplicate", values * 2)
                ]
                for label, changed in changes:
                    requests = list(calls)
                    requests[index] = (method, path, access, changed)
                    with self.subTest(case=case, index=index, change=label), self.assertRaisesRegex(
                            cli.LedgerError, f"^{case}: unexpected lifecycle requests$"):
                        self.drive_lifecycle(case, requests)

    def test_each_emitted_value_is_detected_in_either_cli_stream(self):
        checks = []

        def check_issued(token):
            for value in (token["value"], token["manage"]["access_token"]["value"]):
                for stream in ("stdout", "stderr"):
                    result = subprocess.CompletedProcess(["cli", "lifecycle"], 0, stdout=b"", stderr=b"")
                    setattr(result, stream, b"unexpected " + value.encode())
                    with patch.object(cli.subprocess, "run", return_value=result), self.assertRaisesRegex(
                            cli.LedgerError, "^A synthetic marker appeared in the output$"):
                        cli.execute("cli", ".", "lifecycle")
                    checks.append(stream)

        self.drive_lifecycle("success", SUCCESS_CALLS, on_issue=check_issued)
        self.assertEqual(checks, ["stdout", "stderr"] * 4)

    def test_lifecycle_reports_handler_failure_before_comparing_requests(self):
        post = cli.LifecyclePeer.do_POST

        def fail(peer):
            if after_reply:
                post(peer)
            raise ValueError(cli.MARKER)

        for after_reply in (False, True):
            errors = StringIO()
            with self.subTest(after_reply=after_reply), patch.object(cli.LifecyclePeer, "do_POST", fail), \
                    patch.object(cli, "pending_request", return_value=after_reply), \
                    redirect_stderr(errors), self.assertRaisesRegex(cli.LedgerError, "^Lifecycle fixture failed$"):
                self.drive_lifecycle("invalid_client", REFUSED_CALLS, allow_disconnect=True)
            self.assertFalse(bool(errors.getvalue()), "Lifecycle handler wrote diagnostics")

    def test_cli_marker_failure_survives_simultaneous_fixture_failure(self):
        post = cli.LifecyclePeer.do_POST
        failures = []

        def fail_after_reply(peer):
            post(peer)
            failures.append(peer.path)
            raise ValueError(cli.MARKER)

        def leak(token):
            result = subprocess.CompletedProcess(["cli"], 0, stdout=b"", stderr=token["value"].encode())
            with patch.object(cli.subprocess, "run", return_value=result):
                cli.execute("cli", ".", "lifecycle")

        errors = StringIO()
        with patch.object(cli.LifecyclePeer, "do_POST", fail_after_reply), redirect_stderr(errors), \
                patch.object(cli, "pending_request") as pending, \
                self.assertRaisesRegex(cli.LedgerError, "^A synthetic marker appeared in the output$"):
            self.drive_lifecycle("success", SUCCESS_CALLS, on_issue=leak)
        pending.assert_not_called()
        self.assertEqual(failures, ["/as"])
        self.assertFalse(bool(errors.getvalue()), "Lifecycle handler wrote diagnostics")

    def test_lifecycle_timeouts_are_reported_even_before_parsing_or_after_a_reply(self):
        setup = cli.LifecyclePeer.setup

        def inject(peer):
            setup(peer)
            stream = getattr(peer, channel)
            original = getattr(stream, operation)
            calls = 0

            def timed(*args):
                nonlocal calls
                calls += 1
                if calls == position:
                    # Complete the write first. Even a client with a valid
                    # response must learn that the fixture itself failed.
                    if operation == "write":
                        original(*args)
                    injected.append(stage)
                    raise TimeoutError(cli.MARKER)
                return original(*args)

            setattr(stream, operation, timed)

        for stage, channel, operation, position in (
            ("request line", "rfile", "readline", 1),
            ("request headers", "rfile", "readline", 2),
            ("request body", "rfile", "read", 1),
            ("response headers", "wfile", "write", 1),
            ("response body", "wfile", "write", 2),
        ):
            injected, errors = [], StringIO()
            with self.subTest(stage=stage), patch.object(cli.LifecyclePeer, "setup", inject), \
                    redirect_stderr(errors), self.assertRaisesRegex(cli.LedgerError, "^Lifecycle fixture failed$"):
                self.drive_lifecycle("invalid_client", REFUSED_CALLS, allow_disconnect=True)
            self.assertEqual(injected, [stage])
            self.assertFalse(bool(errors.getvalue()), "Timeout wrote diagnostics")

    def test_lifecycle_only_tolerates_early_close_on_file_reads(self):
        send_headers = cli.LifecyclePeer.end_headers

        def disconnect(peer):
            send_headers(peer)
            if (peer.command, peer.path) == interrupted:
                observed.append(peer.command)
                raise error(number, cli.MARKER)

        for platform, error, number, accepted in (
            ("linux", BrokenPipeError, errno.EPIPE, True),
            ("linux", ConnectionResetError, errno.ECONNRESET, True),
            ("darwin", OSError, errno.EPROTOTYPE, True),
            ("linux", OSError, errno.EPROTOTYPE, False),
            ("darwin", OSError, errno.EIO, False),
            ("darwin", TimeoutError, errno.ETIMEDOUT, False),
            ("darwin", TimeoutError, errno.EPROTOTYPE, False),
        ):
            with self.subTest(platform=platform, error=error.__name__, number=number), \
                    patch.object(cli.LifecyclePeer, "platform", platform), \
                    patch.object(cli.LifecyclePeer, "end_headers", disconnect):
                interrupted, observed = ("GET", "/file"), []
                if accepted:
                    self.drive_lifecycle("success", SUCCESS_CALLS)
                else:
                    with self.assertRaisesRegex(cli.LedgerError, "^Lifecycle fixture failed$"):
                        self.drive_lifecycle("success", SUCCESS_CALLS)
                self.assertEqual(observed, ["GET"] * 3)
                # A complete 204 needs no body. Only the server can detect this failure.
                interrupted, observed = ("DELETE", "/manage"), []
                with self.assertRaisesRegex(cli.LedgerError, "^Lifecycle fixture failed$"):
                    self.drive_lifecycle("success", SUCCESS_CALLS)
                self.assertEqual(observed, ["DELETE"])

        # Vary just the method or just the path of a file read. The write
        # failure must win over the resulting script mismatch.
        error, number = OSError, errno.EPROTOTYPE
        for method, path in (("GET", "/other"), ("POST", "/file")):
            interrupted, observed = (method, path), []
            calls = SUCCESS_CALLS.copy()
            calls[2] = (method, path, None, (FIRST,))
            with self.subTest(method=method, path=path), patch.object(cli.LifecyclePeer, "platform", "darwin"), \
                    patch.object(cli.LifecyclePeer, "end_headers", disconnect), \
                    self.assertRaisesRegex(cli.LedgerError, "^Lifecycle fixture failed$"):
                self.drive_lifecycle("success", calls, allow_disconnect=True)
            self.assertEqual(observed, [method])

    def test_unknown_lifecycle_fixture_and_cli_scenarios(self):
        with self.assertRaisesRegex(cli.LedgerError, "^Unknown lifecycle fixture$"):
            cli.lifecycle(lambda *_: self.fail("unexpected CLI invocation"), "0.8.0", "unknown")
        for command, status, case in (("lifecycle", 2, "unknown"), ("probe", 1, "success"),
                                      ("discover", 2, "invalid_client")):
            report = self.network_report(command)
            capture = {"exit": status, "stdout": json.dumps(report), "stderr": ""}
            cli.network(capture, "0.8.0", command, report["target"], status)
            with self.assertRaisesRegex(cli.LedgerError, "^Unexpected CLI scenario$"):
                cli.network(capture, "0.8.0", command, report["target"], status, case=case)

    def test_lifecycle_rejects_consistent_but_wrong_observations(self):
        report = self.network_report("lifecycle")
        rows = [{"id": name, "outcome": "passed", "reference": "fixture", "detail": "fixture"}
                for name in ("grant-request", "token-issued", "resource-access", "token-rotation",
                             "resource-access-before-revocation", "token-revocation", "revoked-token-refused")]
        rows.extend([dict(rows[0], id="key-rotation", outcome="skipped"),
                     dict(rows[0], id="grant-revocation", outcome="not_applicable")])

        def check(findings, status=0):
            report["findings"] = findings
            report["summary"] = {key: sum(row["outcome"] == key for row in findings) for key in cli.OUTCOMES}
            capture = {"exit": status, "stdout": json.dumps(report), "stderr": ""}
            cli.network(capture, "0.8.0", "lifecycle", report["target"], 0, case="success")

        check(rows)
        with self.assertRaisesRegex(cli.LedgerError, "inconsistent observations"):
            check(rows[:2] + rows[3:])
        with self.assertRaisesRegex(cli.LedgerError, "inconsistent observations"):
            check([dict(row, outcome="passed") if row["id"] == "key-rotation" else row for row in rows])
        with self.assertRaisesRegex(cli.LedgerError, "exit or stderr"):
            check(rows, 2)

    def test_invalid_client_requires_its_own_plan_and_outcomes(self):
        report = self.network_report("lifecycle")
        report["profile"].update(access=5, resource=False, rotate_key=False)
        row = next(item for item in report["findings"] if item["id"] == "key-rotation")
        row["outcome"] = "skipped"
        report["summary"].update(inconclusive=1, skipped=7)

        def check():
            capture = {"exit": 2, "stdout": json.dumps(report), "stderr": ""}
            cli.network(capture, "0.8.0", "lifecycle", report["target"], 2, case="invalid_client")

        check()
        profile = report["profile"]
        for key, value in (("access", 1), ("access", 5.0), ("resource", True), ("resource", 0),
                           ("rotate_key", True), ("rotate_key", 0), ("wait", False)):
            report["profile"] = dict(profile, **{key: value})
            with self.subTest(key=key, value=value), self.assertRaisesRegex(
                    cli.LedgerError, "^Unexpected lifecycle plan$"):
                check()
        report["profile"] = profile
        row["outcome"] = "inconclusive"
        report["summary"].update(inconclusive=2, skipped=6)
        with self.assertRaisesRegex(cli.LedgerError, "inconsistent observations"):
            check()

    def test_network_checks_recompute_status_and_summary(self):
        report = self.network_report()
        self.network(report)
        with self.assertRaisesRegex(cli.LedgerError, "inconsistent status"):
            self.network(report, 0)
        for value in (True, 0):
            report["summary"]["inconclusive"] = value
            with self.assertRaisesRegex(cli.LedgerError, "contradictory"):
                self.network(report)

    def test_network_requires_exact_capture_fields_and_text_stdout(self):
        for command, status in (("discover", 2), ("probe", 1), ("lifecycle", 2)):
            report = self.network_report(command)
            args = ("0.8.0", command, report["target"], status)
            capture = {"exit": status, "stdout": json.dumps(report), "stderr": ""}
            cli.network(capture, *args)
            # json.loads would also accept the same report as bytes.
            with self.subTest(command=command, change="bytes"), self.assertRaisesRegex(
                    cli.LedgerError, "^Unexpected CLI stdout$"):
                cli.network(dict(capture, stdout=capture["stdout"].encode()), *args)
            for field in ("exit", "stdout", "stderr", "extra"):
                changed = capture.copy()
                if field == "extra":
                    changed[field] = None
                else:
                    del changed[field]
                with self.subTest(command=command, field=field), self.assertRaisesRegex(
                        cli.LedgerError, "^Unexpected or missing fields in CLI capture$"):
                    cli.network(changed, *args)

    def test_network_checks_exact_summary_and_profile_fields(self):
        report = self.network_report("lifecycle")
        self.network(report)
        for field, remove, reason in (
            ("summary", "passed", "^Unexpected or missing fields in summary$"),
            ("profile", "wait", "^Unexpected lifecycle plan$"),
        ):
            missing = report[field].copy()
            del missing[remove]
            for changed in (missing, dict(report[field], extra=0)):
                with self.subTest(field=field, keys=list(changed)), self.assertRaisesRegex(cli.LedgerError, reason):
                    self.network(dict(report, **{field: changed}))

    def test_network_process_and_header(self):
        report = self.network_report("probe")
        capture = dict(self.saved, exit=1, stdout=json.dumps(report))
        for change in ({"exit": 2}, {"exit": True}, {"stderr": "warning"}):
            with self.subTest(change=change), self.assertRaisesRegex(cli.LedgerError, "probe: exit or stderr"):
                cli.network(dict(capture, **change), "0.8.0", "probe", report["target"], 1)

        for field, value in (("command", "discover"), ("target", "http://127.0.0.1:1234/other"),
                             ("schema", "gnap-conformance/2"), ("version", "0.3.0"),
                             ("tool", "other"), ("scope", cli.profiles.SCOPE)):
            changed = dict(capture, stdout=json.dumps(dict(report, **{field: value})))
            with self.subTest(field=field), self.assertRaisesRegex(cli.LedgerError, "probe: unexpected header"):
                cli.network(changed, "0.8.0", "probe", report["target"], 1)

    def test_network_finding_shape_and_uniqueness(self):
        report = self.network_report()
        row = report["findings"][0]
        for rows, reason in [
            ([], "missing findings"), ([row, row], "Unexpected finding"),
            ([dict(row, id="")], "Unexpected finding"), ([dict(row, detail=" ")], "Unexpected finding"),
            ([dict(row, reference=1)], "Unexpected finding"), ([dict(row, outcome="other")], "Unexpected finding"),
            ([{k: v for k, v in row.items() if k != "reference"}], "Unexpected or missing fields in finding"),
            ([dict(row, extra="extra")], "Unexpected or missing fields in finding"),
        ]:
            with self.subTest(rows=rows), self.assertRaisesRegex(cli.LedgerError, reason):
                self.network(dict(report, findings=rows))

    def test_network_timestamp_and_required_fields(self):
        for valid in (0, 2**64 - 1):
            self.network(dict(self.network_report(), started=valid))
        for change, reason in (({"started": -1}, "invalid start time"), ({"started": True}, "invalid start time"),
                               ({"started": 2**64}, "invalid start time"), ({"profile": None}, "Unexpected or missing fields")):
            with self.subTest(change=change), self.assertRaisesRegex(cli.LedgerError, reason):
                self.network(dict(self.network_report(), **change))
        for field in ("started", "scope", "profile"):
            report = self.network_report("lifecycle")
            del report[field]
            with self.subTest(field=field), self.assertRaisesRegex(cli.LedgerError, "Unexpected or missing fields"):
                self.network(report)

    def test_lifecycle_plan_checks_each_value_and_type(self):
        for key, value in (("proof", "jws"), ("alg", "RS256"), ("access", 2), ("access", True),
                           ("resource", 1), ("rotate_key", False), ("rotate_key", 1), ("wait", 0.0)):
            report = self.network_report("lifecycle")
            report["profile"][key] = value
            with self.subTest(key=key, value=value), self.assertRaisesRegex(cli.LedgerError, "lifecycle plan"):
                self.network(report)

    def test_consistent_counts_cannot_hide_missing_scenario_steps(self):
        for command, status in [("probe", 1), ("lifecycle", 2)]:
            report = self.network_report(command)
            self.network(report, status)
            removed = report["findings"].pop()
            report["summary"][removed["outcome"]] -= 1
            with self.subTest(command=command), self.assertRaisesRegex(cli.LedgerError, "observations"):
                self.network(report, status)


if __name__ == "__main__":
    unittest.main()
